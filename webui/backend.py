# SPDX-License-Identifier: Apache-2.0
"""FastACL backend abstraction: live VPP (vpp_papi) and built-in Simulator/Mock."""

from __future__ import annotations

import functools
import glob
import os
import random
import re
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .models import (
    IPSET_NONE,
    ActionSpec,
    MatchSpec,
    OffsetTerm,
    RuleRecord,
    RuleSpec,
    RuleStats,
    ValidationError,
    rule_precedence_cmp,
)


class BackendError(RuntimeError):
    """Base error for backend failures."""


class DuplicateRuleError(BackendError):
    """Raised when adding a rule with the same (order, match) as an existing rule."""


class NotFoundError(BackendError):
    """Raised when a requested rule or interface does not exist."""


class FastACLBackend(ABC):
    """Thread-safe backend interface for managing Spillway (VPP FastACL)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()

    @abstractmethod
    def _raw_dump_rules(self) -> list[RuleRecord]:
        ...

    @abstractmethod
    def _raw_add_rule(self, spec: RuleSpec) -> None:
        ...

    @abstractmethod
    def _raw_add_batch(self, specs: list[RuleSpec]) -> int:
        ...

    @abstractmethod
    def _raw_del_rule(self, rule_index: int) -> None:
        ...

    @abstractmethod
    def _raw_del_all_rules(self) -> None:
        ...

    @abstractmethod
    def get_counters(self) -> dict[str, Any]:
        ...

    @abstractmethod
    def clear_counters(self) -> None:
        ...

    @abstractmethod
    def list_interfaces(self) -> list[dict[str, Any]]:
        ...

    @abstractmethod
    def set_interface(self, sw_if_index: int, enable: bool) -> None:
        ...

    @abstractmethod
    def get_engine_status(self) -> dict[str, Any]:
        ...

    @abstractmethod
    def set_rule_stats(self, enable: bool) -> None:
        ...

    @abstractmethod
    def set_psample(self, enable: bool) -> None:
        ...

    @abstractmethod
    def get_tuples(self) -> dict[str, Any]:
        ...

    @abstractmethod
    def list_ipsets(self) -> list[dict[str, Any]]:
        ...

    @abstractmethod
    def create_ipset(self, name: str, is_ip6: bool = False) -> dict[str, Any]:
        ...

    @abstractmethod
    def delete_ipset(self, set_id: int) -> None:
        ...

    @abstractmethod
    def clear_ipset(self, set_id: int) -> None:
        ...

    @abstractmethod
    def ipset_entry_add_del(self, set_id: int, prefix: str, is_add: bool = True) -> None:
        ...

    @abstractmethod
    def get_scrub_config(self) -> dict[str, Any]:
        ...

    @abstractmethod
    def set_scrub_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        ...

    def export_state(self, ipset_entries_map: dict[str, list[str]] | None = None) -> dict[str, Any]:
        """Export complete portable configuration snapshot (rules, ipsets, scrub config)."""
        with self._lock:
            ipsets = self.list_ipsets()
            ipsets_out = []
            for s in ipsets:
                entries = list(s.get("entries", []))
                if not entries and ipset_entries_map:
                    entries = list(ipset_entries_map.get(s["name"], []))
                ipsets_out.append(
                    {
                        "name": s["name"],
                        "is_ip6": bool(s["is_ip6"]),
                        "entries": entries,
                    }
                )
            rules = self.list_rules()
            return {
                "version": 2,
                "ipsets": ipsets_out,
                "rules": [
                    {
                        "order": r.order,
                        "match": r.match.to_dict(),
                        "action": r.action.to_dict(),
                    }
                    for r in rules
                ],
                "scrub": self.get_scrub_config(),
            }

    def restore_state(self, state: dict[str, Any]) -> dict[str, Any]:
        """Apply a portable configuration snapshot (rules, ipsets, scrub config)."""
        with self._lock:
            # 1. Clear rules first (so IP sets can be modified/deleted if needed)
            self.delete_all_rules()

            # 2. Ensure IP sets exist and sync entries
            existing_sets = {s["name"]: s for s in self.list_ipsets()}
            name_to_id: dict[str, int] = {name: s["set_id"] for name, s in existing_sets.items()}
            for sdef in state.get("ipsets", []):
                name = str(sdef["name"])
                is_ip6 = bool(sdef.get("is_ip6", False))
                if name in name_to_id:
                    sid = name_to_id[name]
                    self.clear_ipset(sid)
                else:
                    created = self.create_ipset(name, is_ip6=is_ip6)
                    sid = int(created["set_id"])
                    name_to_id[name] = sid
                for pfx in sdef.get("entries", []):
                    self.ipset_entry_add_del(sid, str(pfx), is_add=True)

            # 3. Restore rules
            specs = [RuleSpec.from_dict(r) for r in state.get("rules", [])]
            res = self.add_rules_batch(specs)

            # 4. Restore scrub config if present
            if isinstance(state.get("scrub"), dict):
                self.set_scrub_config(state["scrub"])

            return {
                "restored_rules": res["added"],
                "restored_ipsets": len(state.get("ipsets", [])),
            }

    def get_datapath(self) -> dict[str, Any]:
        """Compute live Dirty (Ingress) -> Spillway -> Clean (Egress) datapath topology."""
        with self._lock:
            ifaces = self.list_interfaces()
            counters = self.get_counters()
            engine = self.get_engine_status()
            rules = self.list_rules()

            dirty = [i for i in ifaces if i.get("role") == "dirty"]
            clean = [i for i in ifaces if i.get("role") == "clean"]
            idle = [i for i in ifaces if i.get("role") not in ("dirty", "clean")]

            links: list[dict[str, Any]] = []
            by_name = {i["name"]: i for i in ifaces}
            for src in dirty:
                mode = src.get("mode", "l3")
                if mode == "l2-xconnect" and src.get("xconnect_peer") in by_name:
                    links.append(
                        {
                            "from": src["name"],
                            "to": src["xconnect_peer"],
                            "kind": "l2-xconnect",
                            "label": "L2 xconnect",
                        }
                    )
                elif mode == "l2-bridge" and src.get("bridge_domain") is not None:
                    bd = src["bridge_domain"]
                    for dst in clean:
                        if dst.get("mode") == "l2-bridge" and dst.get("bridge_domain") == bd:
                            links.append(
                                {
                                    "from": src["name"],
                                    "to": dst["name"],
                                    "kind": "l2-bridge",
                                    "label": f"L2 BD {bd}",
                                }
                            )
                else:
                    for dst in clean:
                        if dst.get("mode", "l3") == "l3":
                            links.append(
                                {
                                    "from": src["name"],
                                    "to": dst["name"],
                                    "kind": "l3-route",
                                    "label": "L3 FIB",
                                }
                            )

            passed_pps = max(0.0, float(counters["total_pps"]) - float(counters["dropped_pps"]))
            passed_l1 = max(0.0, float(counters["total_l1_bps"]) - float(counters["dropped_l1_bps"]))
            passed_l3 = max(0.0, float(counters["total_l3_bps"]) - float(counters["dropped_l3_bps"]))

            return {
                "interfaces": ifaces,
                "dirty": dirty,
                "clean": clean,
                "idle": idle,
                "links": links,
                "scrub": self.get_scrub_config(),
                "filter": {
                    "rules_count": len(rules),
                    "drop_rules_count": sum(1 for r in rules if r.action.type == "drop"),
                    "police_rules_count": sum(1 for r in rules if r.action.type == "police"),
                    "redirect_rules_count": sum(1 for r in rules if r.action.type == "redirect"),
                    "permit_rules_count": sum(1 for r in rules if r.action.type == "permit"),
                    "shadow_rules_count": sum(1 for r in rules if r.action.shadow),
                    "tuple_merge": engine["tuple_merge"],
                    "tuples_count": engine["tuples_count"],
                    "total_processed": counters["total_processed"],
                    "total_dropped": counters["total_dropped"],
                    "total_passed": counters["total_passed"],
                    "total_pps": counters["total_pps"],
                    "dropped_pps": counters["dropped_pps"],
                    "passed_pps": passed_pps,
                    "total_l1_bps": counters["total_l1_bps"],
                    "dropped_l1_bps": counters["dropped_l1_bps"],
                    "passed_l1_bps": passed_l1,
                    "total_l3_bps": counters["total_l3_bps"],
                    "dropped_l3_bps": counters["dropped_l3_bps"],
                    "passed_l3_bps": passed_l3,
                    "drop_ratio": counters["drop_ratio"],
                    "total_policed": counters.get("total_policed", 0),
                    "total_per_src_rl": counters.get("total_per_src_rl", 0),
                    "total_shadow": counters.get("total_shadow", 0),
                    "total_redirected": counters.get("total_redirected", 0),
                    "syn_challenges_sent": counters.get("syn_challenges_sent", 0),
                    "syn_cookies_passed": counters.get("syn_cookies_passed", 0),
                    "syn_cookies_failed": counters.get("syn_cookies_failed", 0),
                    "dns_tc_sent": counters.get("dns_tc_sent", 0),
                    "udp_knock_dropped": counters.get("udp_knock_dropped", 0),
                    "udp_knock_verified": counters.get("udp_knock_verified", 0),
                },
            }

    def close(self) -> None:
        """Release any backend resources."""

    # ------------------------------------------------------------------
    # Shared high-level operations (hitless updates, drag-and-drop reorder)
    # ------------------------------------------------------------------

    def list_rules(self) -> list[RuleRecord]:
        with self._lock:
            rules = self._raw_dump_rules()
            rules.sort(key=functools.cmp_to_key(rule_precedence_cmp))
            return rules

    def add_rule(self, spec: RuleSpec) -> RuleRecord:
        with self._lock:
            existing = self._raw_dump_rules()
            for r in existing:
                if r.order == spec.order and r.match == spec.match:
                    raise DuplicateRuleError(
                        f"Duplicate rule: order={spec.order} with the same match already exists "
                        f"(rule #{r.rule_index})"
                    )
            self._raw_add_rule(spec)
            for r in self.list_rules():
                if r.order == spec.order and r.match == spec.match:
                    return r
            raise BackendError("Rule was added but could not be read back from backend")

    def add_rules_batch(self, specs: list[RuleSpec]) -> dict[str, Any]:
        if not specs:
            return {"requested": 0, "added": 0, "skipped_duplicates": 0}
        with self._lock:
            n_added = self._raw_add_batch(specs)
            return {
                "requested": len(specs),
                "added": n_added,
                "skipped_duplicates": max(0, len(specs) - n_added),
            }

    def delete_rule(self, rule_index: int) -> None:
        with self._lock:
            self._raw_del_rule(rule_index)

    def delete_rules_bulk(self, rule_indices: list[int]) -> dict[str, Any]:
        deleted: list[int] = []
        not_found: list[int] = []
        with self._lock:
            for idx in dict.fromkeys(rule_indices):
                try:
                    self._raw_del_rule(idx)
                    deleted.append(idx)
                except NotFoundError:
                    not_found.append(idx)
        return {"deleted": deleted, "not_found": not_found}

    def delete_all_rules(self) -> None:
        with self._lock:
            self._raw_del_all_rules()

    def update_rule(self, rule_index: int, new_spec: RuleSpec) -> RuleRecord:
        """Update an existing rule. Hitless (add-before-delete) whenever (order, match) changes."""
        with self._lock:
            rules = self._raw_dump_rules()
            by_idx = {r.rule_index: r for r in rules}
            old = by_idx.get(rule_index)
            if old is None:
                raise NotFoundError(f"Rule #{rule_index} not found")

            same_key = old.order == new_spec.order and old.match == new_spec.match
            if not same_key:
                # Check for collision with another rule before mutating
                for r in rules:
                    if r.rule_index != rule_index and r.order == new_spec.order and r.match == new_spec.match:
                        raise DuplicateRuleError(
                            f"Cannot update rule #{rule_index}: rule #{r.rule_index} already has "
                            f"order={new_spec.order} and the same match"
                        )
                # Hitless: insert new rule first, then remove old rule
                self._raw_add_rule(new_spec)
                self._raw_del_rule(rule_index)
            else:
                # Same (order, match): action or sampling changed — delete then re-add
                self._raw_del_rule(rule_index)
                try:
                    self._raw_add_rule(new_spec)
                except Exception:
                    # Best-effort restore
                    try:
                        self._raw_add_rule(old.to_spec())
                    except Exception:
                        pass
                    raise

            for r in self.list_rules():
                if r.order == new_spec.order and r.match == new_spec.match:
                    return r
            raise BackendError("Updated rule could not be read back from backend")

    def reorder_rules(
        self,
        *,
        ordered_indices: list[int] | None = None,
        assignments: list[tuple[int, int]] | None = None,
        start: int = 10,
        step: int = 10,
    ) -> dict[str, Any]:
        """Reorder rules hitlessly (add new order before deleting old order whenever non-colliding).

        Provide either:
        - `ordered_indices`: rule indices in desired sequence -> assigned `start, start+step, ...`
        - `assignments`: explicit list of `(rule_index, new_order)` pairs
        """
        with self._lock:
            rules = self._raw_dump_rules()
            by_idx = {r.rule_index: r for r in rules}

            target_orders: dict[int, int] = {}
            if ordered_indices is not None:
                if len(set(ordered_indices)) != len(ordered_indices):
                    raise ValidationError("ordered_indices must not contain duplicates")
                cur = start
                for idx in ordered_indices:
                    if idx not in by_idx:
                        raise NotFoundError(f"Rule #{idx} not found")
                    target_orders[idx] = cur
                    cur += step
            elif assignments is not None:
                for idx, new_order in assignments:
                    if idx not in by_idx:
                        raise NotFoundError(f"Rule #{idx} not found")
                    target_orders[idx] = new_order
            else:
                raise ValidationError("Either ordered_indices or assignments is required")

            # Validate final state has no duplicate (order, match) pairs
            final_keys: set[tuple[int, MatchSpec]] = set()
            for r in rules:
                eff_order = target_orders.get(r.rule_index, r.order)
                key = (eff_order, r.match)
                if key in final_keys:
                    raise DuplicateRuleError(
                        f"Reorder would create duplicate (order={eff_order}, match)"
                    )
                final_keys.add(key)

            # Determine moves where order actually changes
            pending: dict[int, tuple[RuleRecord, int]] = {}
            for idx, new_order in target_orders.items():
                rec = by_idx[idx]
                if rec.order != new_order:
                    pending[idx] = (rec, new_order)

            if not pending:
                return {"moved": 0, "rules": self.list_rules(), "remapped": {}}

            moved_targets = [(rec.rule_index, new_order, rec.match) for rec, new_order in pending.values()]
            active_keys: set[tuple[int, MatchSpec]] = {(r.order, r.match) for r in rules}
            moved = 0

            # Phase 1: hitless moves (add new order before deleting old order)
            while pending:
                progressed = False
                for idx in list(pending.keys()):
                    rec, new_order = pending[idx]
                    new_key = (new_order, rec.match)
                    if new_key not in active_keys:
                        new_spec = RuleSpec(order=new_order, match=rec.match, action=rec.action)
                        self._raw_add_rule(new_spec)
                        self._raw_del_rule(rec.rule_index)
                        active_keys.discard((rec.order, rec.match))
                        active_keys.add(new_key)
                        del pending[idx]
                        moved += 1
                        progressed = True
                if not progressed:
                    break

            # Phase 2: pure swap cycles (identical match swapping orders)
            if pending:
                cycle_items = list(pending.values())
                for rec, _ in cycle_items:
                    self._raw_del_rule(rec.rule_index)
                specs = [
                    RuleSpec(order=new_order, match=rec.match, action=rec.action)
                    for rec, new_order in cycle_items
                ]
                self._raw_add_batch(specs)
                moved += len(cycle_items)

            final_rules = self.list_rules()
            by_key = {(r.order, r.match): r.rule_index for r in final_rules}
            remapped: dict[int, int] = {}
            for old_idx, new_order, match in moved_targets:
                new_idx = by_key.get((new_order, match))
                if new_idx is not None:
                    remapped[old_idx] = new_idx
            return {"moved": moved, "rules": final_rules, "remapped": remapped}


# ---------------------------------------------------------------------------
# Live VPP Backend (vpp_papi)
# ---------------------------------------------------------------------------

def _discover_fastacl_api_json(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
        raise BackendError(f"fastacl.api.json not found at {explicit}")

    env = os.environ.get("FASTACL_API_JSON")
    if env and Path(env).is_file():
        return Path(env)

    repo_root = Path(__file__).resolve().parent.parent
    candidates: list[Path] = [
        Path("/usr/share/vpp/api/plugins/fastacl.api.json"),
        Path("/usr/local/share/vpp/api/plugins/fastacl.api.json"),
    ]
    build_dir = os.environ.get("FASTACL_BUILD_DIR")
    if build_dir:
        candidates.extend(Path(build_dir).rglob("fastacl.api.json"))
    default_build = repo_root / "build"
    if default_build.is_dir():
        candidates.extend(default_build.rglob("fastacl.api.json"))

    for c in candidates:
        if c.is_file():
            return c
    raise BackendError(
        "Could not locate fastacl.api.json. Set FASTACL_API_JSON or pass --api-json."
    )


class VPPBackend(FastACLBackend):
    """Live VPP backend using vpp_papi binary API (thread-safe against workers)."""

    def __init__(
        self,
        *,
        api_socket: str = "/run/vpp/api.sock",
        api_json: str | None = None,
        client_name: str = "fastacl-webui",
        vpp_client: Any = None,
    ) -> None:
        super().__init__()
        self.api_socket = api_socket
        self.api_json = api_json
        self.client_name = client_name
        self._vpp: Any = vpp_client
        self._owns_client = vpp_client is None
        self._if_rate_prev: dict[str, tuple[float, int, int, int, int]] = {}
        if self._vpp is None:
            self._connect()

    def _connect(self) -> None:
        try:
            from vpp_papi import VPPApiClient
        except ImportError as exc:
            raise BackendError(
                "python3-vpp-api (vpp_papi) is not installed; use --backend mock or install python3-vpp-api"
            ) from exc

        fastacl_json = _discover_fastacl_api_json(self.api_json)
        jsonfiles = sorted(glob.glob("/usr/share/vpp/api/core/*.api.json"))
        if str(fastacl_json) not in jsonfiles:
            jsonfiles.append(str(fastacl_json))

        client = VPPApiClient(apifiles=jsonfiles, server_address=self.api_socket)
        client.connect(self.client_name)
        self._vpp = client

    def _ensure_connected(self) -> Any:
        if self._vpp is None:
            self._connect()
        return self._vpp

    def _cli(self, cmd: str) -> str:
        vpp = self._ensure_connected()
        r = vpp.api.cli_inband(cmd=cmd)
        if r.retval != 0:
            raise BackendError(f"VPP CLI '{cmd}' failed (rv={r.retval}): {r.reply}")
        return str(r.reply)

    def close(self) -> None:
        with self._lock:
            if self._owns_client and self._vpp is not None:
                try:
                    self._vpp.disconnect()
                except Exception:
                    pass
                self._vpp = None

    def _raw_dump_rules(self) -> list[RuleRecord]:
        vpp = self._ensure_connected()
        details = vpp.api.fastacl_rule_dump()
        out: list[RuleRecord] = []
        for d in details:
            out.append(
                RuleRecord(
                    rule_index=int(d.rule_index),
                    order=int(d.order),
                    match=MatchSpec.from_vpp_api(d.match),
                    action=ActionSpec.from_vpp_api(d.action),
                    stats=RuleStats(
                        packet_count=int(d.packet_count),
                        byte_count=int(d.byte_count),
                        pps=float(d.pps),
                        l3_bps=float(d.l3_bps),
                        l1_bps=float(d.l1_bps),
                        sample_count=int(d.sample_count),
                        sample_missed=int(d.sample_missed),
                        generation=int(d.generation),
                        remaining_ttl_sec=int(getattr(d, "remaining_ttl_sec", 0)),
                    ),
                )
            )
        return out

    def _raw_add_rule(self, spec: RuleSpec) -> None:
        vpp = self._ensure_connected()
        r = vpp.api.fastacl_rule_add(
            order=spec.order,
            match=spec.match.to_vpp_api(),
            action=spec.action.to_vpp_api(),
        )
        if r.retval != 0:
            raise BackendError(f"fastacl_rule_add failed with retval={r.retval}")

    def _raw_add_batch(self, specs: list[RuleSpec]) -> int:
        vpp = self._ensure_connected()
        entries = [
            {
                "order": s.order,
                "match": s.match.to_vpp_api(),
                "action": s.action.to_vpp_api(),
            }
            for s in specs
        ]
        # Chunk large batches to keep individual VPP API messages modest
        total_added = 0
        chunk_size = 512
        for off in range(0, len(entries), chunk_size):
            chunk = entries[off : off + chunk_size]
            r = vpp.api.fastacl_rule_add_batch(count=len(chunk), rules=chunk)
            if r.retval != 0:
                raise BackendError(f"fastacl_rule_add_batch failed with retval={r.retval}")
            total_added += int(r.n_added)
        return total_added

    def _raw_del_rule(self, rule_index: int) -> None:
        vpp = self._ensure_connected()
        r = vpp.api.fastacl_rule_del(rule_index=rule_index)
        if r.retval != 0:
            # Check if it didn't exist
            existing = {rec.rule_index for rec in self._raw_dump_rules()}
            if rule_index not in existing:
                raise NotFoundError(f"Rule #{rule_index} not found")
            raise BackendError(f"fastacl_rule_del({rule_index}) failed with retval={r.retval}")

    def _raw_del_all_rules(self) -> None:
        vpp = self._ensure_connected()
        r = vpp.api.fastacl_rule_del_all()
        if r.retval != 0:
            raise BackendError(f"fastacl_rule_del_all failed with retval={r.retval}")

    def get_counters(self) -> dict[str, Any]:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_counters_get()
            if r.retval != 0:
                raise BackendError(f"fastacl_counters_get failed with retval={r.retval}")
            total_p = int(r.total_processed)
            drop_p = int(r.total_dropped)
            return {
                "total_processed": total_p,
                "total_dropped": drop_p,
                "total_passed": max(0, total_p - drop_p),
                "total_bytes_processed": int(r.total_bytes_processed),
                "total_bytes_dropped": int(r.total_bytes_dropped),
                "total_pps": float(r.total_pps),
                "dropped_pps": float(r.dropped_pps),
                "total_l3_bps": float(r.total_l3_bps),
                "total_l1_bps": float(r.total_l1_bps),
                "dropped_l3_bps": float(r.dropped_l3_bps),
                "dropped_l1_bps": float(r.dropped_l1_bps),
                "n_hit_rules": int(r.n_hit_rules),
                "drop_ratio": (drop_p / total_p) if total_p > 0 else 0.0,
                "total_policed": int(getattr(r, "total_policed", 0)),
                "total_per_src_rl": int(getattr(r, "total_per_src_rl", 0)),
                "total_shadow": int(getattr(r, "total_shadow", 0)),
                "total_redirected": int(getattr(r, "total_redirected", 0)),
                "syn_challenges_sent": int(getattr(r, "syn_challenges_sent", 0)),
                "syn_cookies_passed": int(getattr(r, "syn_cookies_passed", 0)),
                "syn_cookies_failed": int(getattr(r, "syn_cookies_failed", 0)),
                "dns_tc_sent": int(getattr(r, "dns_tc_sent", 0)),
                "udp_knock_dropped": int(getattr(r, "udp_knock_dropped", 0)),
                "udp_knock_verified": int(getattr(r, "udp_knock_verified", 0)),
            }

    def clear_counters(self) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_counters_clear()
            if r.retval != 0:
                raise BackendError(f"fastacl_counters_clear failed with retval={r.retval}")

    def list_interfaces(self) -> list[dict[str, Any]]:
        with self._lock:
            vpp = self._ensure_connected()
            enabled_names: set[str] = set()
            out = self._cli("show fastacl interface")
            if "no interfaces" not in out.lower():
                for line in out.splitlines():
                    name = line.strip()
                    if name:
                        enabled_names.add(name)

            modes = parse_show_mode(self._cli("show mode"))
            addrs = parse_show_interface_address(self._cli("show interface address"))
            stats = parse_show_interface_counters(self._cli("show interface"))
            now = time.monotonic()

            ifaces: list[dict[str, Any]] = []
            for sw in vpp.api.sw_interface_dump():
                name = str(sw.interface_name).rstrip("\x00")
                flags = int(sw.flags)
                admin_up = bool(flags & 1)
                link_up = bool(flags & 2)
                fastacl_on = name in enabled_names
                m_info = modes.get(name, {"mode": "l3", "bridge_domain": None, "xconnect_peer": None})
                c_info = stats.get(name, {"rx_packets": 0, "rx_bytes": 0, "tx_packets": 0, "tx_bytes": 0, "drops": 0})

                rx_pps = 0.0
                rx_bps = 0.0
                tx_pps = 0.0
                tx_bps = 0.0
                prev = self._if_rate_prev.get(name)
                if prev is not None:
                    dt = now - prev[0]
                    if dt >= 0.25:
                        dp_rx = max(0, c_info["rx_packets"] - prev[1])
                        db_rx = max(0, c_info["rx_bytes"] - prev[2])
                        dp_tx = max(0, c_info["tx_packets"] - prev[3])
                        db_tx = max(0, c_info["tx_bytes"] - prev[4])
                        rx_pps = round(dp_rx / dt, 1)
                        rx_bps = round((db_rx * 8.0) / dt, 1)
                        tx_pps = round(dp_tx / dt, 1)
                        tx_bps = round((db_tx * 8.0) / dt, 1)
                self._if_rate_prev[name] = (
                    now,
                    c_info["rx_packets"],
                    c_info["rx_bytes"],
                    c_info["tx_packets"],
                    c_info["tx_bytes"],
                )

                if fastacl_on:
                    role = "dirty"
                elif name != "local0" and (admin_up or link_up):
                    role = "clean"
                else:
                    role = "idle"

                ifaces.append(
                    {
                        "sw_if_index": int(sw.sw_if_index),
                        "name": name,
                        "admin_up": admin_up,
                        "link_up": link_up,
                        "fastacl_enabled": fastacl_on,
                        "role": role,
                        "mode": m_info["mode"],
                        "bridge_domain": m_info["bridge_domain"],
                        "xconnect_peer": m_info["xconnect_peer"],
                        "addresses": addrs.get(name, []),
                        "rx_packets": c_info["rx_packets"],
                        "rx_bytes": c_info["rx_bytes"],
                        "tx_packets": c_info["tx_packets"],
                        "tx_bytes": c_info["tx_bytes"],
                        "drops": c_info["drops"],
                        "rx_pps": rx_pps,
                        "rx_bps": rx_bps,
                        "tx_pps": tx_pps,
                        "tx_bps": tx_bps,
                    }
                )
            ifaces.sort(key=lambda item: item["sw_if_index"])
            return ifaces

    def set_interface(self, sw_if_index: int, enable: bool) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_interface_enable_disable(
                sw_if_index=sw_if_index, enable_disable=bool(enable)
            )
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_interface_enable_disable({sw_if_index}, {enable}) failed (rv={r.retval})"
                )

    def get_tuples(self) -> dict[str, Any]:
        with self._lock:
            out = self._cli("show fastacl tuples")
            return parse_show_tuples(out)

    def get_engine_status(self) -> dict[str, Any]:
        with self._lock:
            vpp = self._ensure_connected()
            ver_reply = vpp.api.show_version()
            vpp_version = str(getattr(ver_reply, "version", "unknown")).rstrip("\x00")

            tuples_info = self.get_tuples()

            stats_out = self._cli("fastacl per-rule-stats")
            rule_stats_enabled = "enabled" in stats_out.lower()

            sampling_out = self._cli("show fastacl sampling")
            psample_enabled = False
            psample_group_id = 0
            for line in sampling_out.splitlines():
                low = line.strip().lower()
                if low.startswith("psample:"):
                    psample_enabled = "enabled" in low
                elif "multicast group id:" in low:
                    m = re.search(r"(\d+)", line)
                    if m:
                        psample_group_id = int(m.group(1))

            return {
                "backend": "vpp",
                "connected": True,
                "vpp_version": vpp_version,
                "api_socket": self.api_socket,
                "tuple_merge": tuples_info["tuple_merge"],
                "tuples_count": tuples_info["tuples_count"],
                "rule_stats_enabled": rule_stats_enabled,
                "psample_enabled": psample_enabled,
                "psample_group_id": psample_group_id,
            }

    def set_rule_stats(self, enable: bool) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_rule_stats_set(enable=bool(enable))
            if r.retval != 0:
                raise BackendError(f"fastacl_rule_stats_set failed with retval={r.retval}")

    def set_psample(self, enable: bool) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_psample_enable(enable=bool(enable))
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_psample_enable({enable}) failed (rv={r.retval}); "
                    "is the Linux psample kernel module loaded?"
                )

    def list_ipsets(self) -> list[dict[str, Any]]:
        with self._lock:
            vpp = self._ensure_connected()
            out: list[dict[str, Any]] = []
            for d in vpp.api.fastacl_ipset_dump():
                name = str(d.name).rstrip("\x00")
                out.append(
                    {
                        "set_id": int(d.set_id),
                        "name": name,
                        "is_ip6": bool(d.is_ip6),
                        "n_entries": int(d.n_entries),
                    }
                )
            out.sort(key=lambda s: s["set_id"])
            return out

    def create_ipset(self, name: str, is_ip6: bool = False) -> dict[str, Any]:
        clean = name.strip()
        if not clean or len(clean) >= 64:
            raise ValidationError("IP set name must be 1..63 characters")
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_ipset_create(name=clean, is_ip6=bool(is_ip6))
            if r.retval != 0:
                raise BackendError(f"fastacl_ipset_create({clean!r}) failed (rv={r.retval})")
            return {"set_id": int(r.set_id), "name": clean, "is_ip6": bool(is_ip6), "n_entries": 0}

    def delete_ipset(self, set_id: int) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_ipset_del(set_id=int(set_id))
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_ipset_del({set_id}) failed (rv={r.retval}); set may be in use by a rule"
                )

    def clear_ipset(self, set_id: int) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_ipset_clear(set_id=int(set_id))
            if r.retval != 0:
                raise BackendError(f"fastacl_ipset_clear({set_id}) failed (rv={r.retval})")

    def ipset_entry_add_del(self, set_id: int, prefix: str, is_add: bool = True) -> None:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_ipset_entry_add_del(
                set_id=int(set_id), is_add=bool(is_add), prefix=prefix.strip()
            )
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_ipset_entry_add_del({set_id}, {prefix!r}, {is_add}) failed (rv={r.retval})"
                )

    def get_scrub_config(self) -> dict[str, Any]:
        with self._lock:
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_scrub_config_get()
            if r.retval != 0:
                raise BackendError(f"fastacl_scrub_config_get failed (rv={r.retval})")
            return {
                "syn_cookie_enabled": bool(r.syn_cookie_enabled),
                "dns_tc_enabled": bool(r.dns_tc_enabled),
                "udp_knock_enabled": bool(r.udp_knock_enabled),
                "tunnel_decap_enabled": bool(r.tunnel_decap_enabled),
                "verified_ttl_sec": int(r.verified_ttl_sec),
                "syn_dst_ipset_id": None if int(r.syn_dst_ipset_id) == IPSET_NONE else int(r.syn_dst_ipset_id),
                "dns_dst_ipset_id": None if int(r.dns_dst_ipset_id) == IPSET_NONE else int(r.dns_dst_ipset_id),
                "udp_knock_dst_ipset_id": (
                    None if int(r.udp_knock_dst_ipset_id) == IPSET_NONE else int(r.udp_knock_dst_ipset_id)
                ),
                "udp_knock_window_ms": int(r.udp_knock_window_ms),
            }

    def set_scrub_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cur = self.get_scrub_config()
            merged = {**cur, **cfg}
            vpp = self._ensure_connected()
            r = vpp.api.fastacl_scrub_config_set(
                syn_cookie_enabled=bool(merged.get("syn_cookie_enabled", False)),
                dns_tc_enabled=bool(merged.get("dns_tc_enabled", False)),
                udp_knock_enabled=bool(merged.get("udp_knock_enabled", False)),
                tunnel_decap_enabled=bool(merged.get("tunnel_decap_enabled", False)),
                verified_ttl_sec=int(merged.get("verified_ttl_sec", 300)),
                syn_dst_ipset_id=(
                    IPSET_NONE if merged.get("syn_dst_ipset_id") in (None, "") else int(merged["syn_dst_ipset_id"])
                ),
                dns_dst_ipset_id=(
                    IPSET_NONE if merged.get("dns_dst_ipset_id") in (None, "") else int(merged["dns_dst_ipset_id"])
                ),
                udp_knock_dst_ipset_id=(
                    IPSET_NONE
                    if merged.get("udp_knock_dst_ipset_id") in (None, "")
                    else int(merged["udp_knock_dst_ipset_id"])
                ),
                udp_knock_window_ms=int(merged.get("udp_knock_window_ms", 5000)),
            )
            if r.retval != 0:
                raise BackendError(f"fastacl_scrub_config_set failed (rv={r.retval})")
            return self.get_scrub_config()


def parse_show_mode(text: str) -> dict[str, dict[str, Any]]:
    """Parse output of VPP `show mode` into per-interface forwarding metadata."""
    out: dict[str, dict[str, Any]] = {}
    for raw in text.splitlines():
        parts = raw.strip().split()
        if len(parts) < 2:
            continue
        if parts[0] == "l3":
            out[parts[1]] = {"mode": "l3", "bridge_domain": None, "xconnect_peer": None}
        elif parts[0] == "l2" and parts[1] == "bridge" and len(parts) >= 5:
            bd = int(parts[4]) if parts[3] == "bd_id" and parts[4].isdigit() else None
            out[parts[2]] = {"mode": "l2-bridge", "bridge_domain": bd, "xconnect_peer": None}
        elif parts[0] == "l2" and parts[1] == "xconnect" and len(parts) >= 4:
            out[parts[2]] = {"mode": "l2-xconnect", "bridge_domain": None, "xconnect_peer": parts[3]}
    return out


def parse_show_interface_address(text: str) -> dict[str, list[str]]:
    """Parse output of VPP `show interface address` into per-interface CIDR lists."""
    out: dict[str, list[str]] = {}
    cur: str | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if not raw[0].isspace():
            m = re.match(r"^(\S+)\s+\(", raw.strip())
            if m:
                cur = m.group(1)
                out.setdefault(cur, [])
        elif cur is not None:
            m_l3 = re.match(r"^\s*L3\s+(\S+)", raw)
            if m_l3:
                out[cur].append(m_l3.group(1))
    return out


def parse_show_interface_counters(text: str) -> dict[str, dict[str, int]]:
    """Parse RX/TX/drop counters from VPP `show interface`."""
    out: dict[str, dict[str, int]] = {}
    cur: str | None = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("Name "):
            continue
        # Header line for an interface starts at col 0 with name, idx, state, mtu...
        if not raw[0].isspace():
            parts = raw.split()
            if len(parts) >= 4 and parts[1].isdigit():
                cur = parts[0]
                out[cur] = {"rx_packets": 0, "rx_bytes": 0, "tx_packets": 0, "tx_bytes": 0, "drops": 0}
                rest = " ".join(parts[4:])
                _parse_counter_pair(rest, out[cur])
        elif cur is not None:
            _parse_counter_pair(raw.strip(), out[cur])
    return out


def _parse_counter_pair(fragment: str, bucket: dict[str, int]) -> None:
    for label, key in (
        ("rx packets", "rx_packets"),
        ("rx bytes", "rx_bytes"),
        ("tx packets", "tx_packets"),
        ("tx bytes", "tx_bytes"),
        ("drops", "drops"),
    ):
        m = re.search(rf"\b{label}\s+(\d+)\b", fragment)
        if m:
            bucket[key] = int(m.group(1))


def parse_show_tuples(text: str) -> dict[str, Any]:
    """Parse output of VPP `show fastacl tuples`."""
    tuples_count = 0
    tuple_merge = True
    rows: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("tuples:"):
            m = re.search(r"(\d+)", line)
            if m:
                tuples_count = int(m.group(1))
        elif line.startswith("tuple-merge:"):
            tuple_merge = "on" in line.lower()
        elif line.startswith("id ") or line.startswith("id\t"):
            continue
        else:
            parts = line.split()
            if len(parts) >= 10 and parts[0].isdigit():
                rows.append(
                    {
                        "id": int(parts[0]),
                        "flags": parts[1],
                        "dplen": int(parts[2]),
                        "splen": int(parts[3]),
                        "v6": bool(int(parts[4])),
                        "key": parts[5],
                        "rules": int(parts[6]),
                        "chains": int(parts[7]),
                        "chained": int(parts[8]),
                        "deepest": int(parts[9]),
                    }
                )
    return {
        "tuple_merge": tuple_merge,
        "tuples_count": tuples_count,
        "tuples": rows,
    }


# ---------------------------------------------------------------------------
# In-memory Simulator / Mock Backend (for local dev, demo mode, and unit tests)
# ---------------------------------------------------------------------------

class MockBackend(FastACLBackend):
    """Full-fidelity in-memory FastACL simulator (with optional live demo traffic)."""

    def __init__(self, *, demo: bool = False, simulate_traffic: bool = False) -> None:
        super().__init__()
        self._rules: dict[int, RuleRecord] = {}
        self._next_index = 0
        self._generation = 0
        self._rule_stats_enabled = True
        self._psample_enabled = False
        self._tuple_merge = True
        self._simulate_traffic = simulate_traffic
        self._last_tick = time.monotonic()

        self._total_processed = 0
        self._total_dropped = 0
        self._total_bytes_processed = 0
        self._total_bytes_dropped = 0
        self._total_pps = 0.0
        self._dropped_pps = 0.0
        self._total_l3_bps = 0.0
        self._total_l1_bps = 0.0
        self._dropped_l3_bps = 0.0
        self._dropped_l1_bps = 0.0
        self._scrub_counters: dict[str, int] = {
            "total_policed": 0,
            "total_per_src_rl": 0,
            "total_shadow": 0,
            "total_redirected": 0,
            "syn_challenges_sent": 0,
            "syn_cookies_passed": 0,
            "syn_cookies_failed": 0,
            "dns_tc_sent": 0,
            "udp_knock_dropped": 0,
            "udp_knock_verified": 0,
        }
        self._scrub_cfg: dict[str, Any] = {
            "syn_cookie_enabled": False,
            "dns_tc_enabled": False,
            "udp_knock_enabled": False,
            "tunnel_decap_enabled": False,
            "verified_ttl_sec": 300,
            "syn_dst_ipset_id": None,
            "dns_dst_ipset_id": None,
            "udp_knock_dst_ipset_id": None,
            "udp_knock_window_ms": 5000,
        }
        self._ipsets: dict[int, dict[str, Any]] = {}
        self._next_ipset_id = 0
        self._rule_expires: dict[int, float] = {}

        self._interfaces: dict[int, dict[str, Any]] = {
            0: {
                "sw_if_index": 0,
                "name": "local0",
                "admin_up": False,
                "link_up": False,
                "fastacl_enabled": False,
                "mode": "l3",
                "bridge_domain": None,
                "xconnect_peer": None,
                "addresses": [],
            },
            1: {
                "sw_if_index": 1,
                "name": "HundredGigabitEthernet3/0/0",
                "admin_up": True,
                "link_up": True,
                "fastacl_enabled": True,
                "mode": "l3",
                "bridge_domain": None,
                "xconnect_peer": None,
                "addresses": ["203.0.113.2/30", "2001:db8:ff::2/126"],
            },
            2: {
                "sw_if_index": 2,
                "name": "HundredGigabitEthernet3/0/1",
                "admin_up": True,
                "link_up": True,
                "fastacl_enabled": False,
                "mode": "l3",
                "bridge_domain": None,
                "xconnect_peer": None,
                "addresses": ["198.51.100.1/24", "2001:db8:2::1/64"],
            },
            3: {
                "sw_if_index": 3,
                "name": "TenGigabitEthernet5/0/0",
                "admin_up": True,
                "link_up": True,
                "fastacl_enabled": True,
                "mode": "l2-bridge",
                "bridge_domain": 10,
                "xconnect_peer": None,
                "addresses": [],
            },
            4: {
                "sw_if_index": 4,
                "name": "TenGigabitEthernet5/0/1",
                "admin_up": True,
                "link_up": True,
                "fastacl_enabled": False,
                "mode": "l2-bridge",
                "bridge_domain": 10,
                "xconnect_peer": None,
                "addresses": [],
            },
        }

        if demo:
            self._seed_demo_rules()

    def _seed_demo_rules(self) -> None:
        bl = self.create_ipset("botnet-blocklist", is_ip6=False)
        for pfx in ("203.0.113.40/32", "198.18.0.0/16", "192.0.2.0/24"):
            self.ipset_entry_add_del(bl["set_id"], pfx, True)
        self._scrub_cfg["syn_cookie_enabled"] = True
        self._scrub_cfg["tunnel_decap_enabled"] = True
        self._scrub_counters.update(
            {
                "total_policed": 148200,
                "total_per_src_rl": 84110,
                "total_shadow": 31904,
                "total_redirected": 12040,
                "syn_challenges_sent": 942100,
                "syn_cookies_passed": 61204,
                "syn_cookies_failed": 880896,
                "dns_tc_sent": 14500,
                "udp_knock_dropped": 0,
                "udp_knock_verified": 0,
            }
        )
        demo_specs = [
            RuleSpec(
                order=10,
                match=MatchSpec(ip_version=4, src="203.0.113.0/24", dst="198.51.100.0/24"),
                action=ActionSpec(type="permit"),
            ),
            RuleSpec(
                order=15,
                match=MatchSpec(ip_version=4, src_ipset_id=bl["set_id"]),
                action=ActionSpec(type="drop"),
            ),
            RuleSpec(
                order=20,
                match=MatchSpec(ip_version=4, dst="198.51.100.0/24", proto=17, src_port=(53, 53), pkt_len=(512, 65535)),
                action=ActionSpec(type="drop", sample_ratio=1000, sample_group=1),
            ),
            RuleSpec(
                order=25,
                match=MatchSpec(ip_version=4, dst="198.51.100.0/24", proto=17, dst_port=(27015, 27050)),
                action=ActionSpec(type="police", per_src_pps=250, per_src_burst=500),
            ),
            RuleSpec(
                order=30,
                match=MatchSpec(ip_version=4, dst="198.51.100.10/32", proto=6, dst_port=(443, 443), tcp_flags=(0x02, 0x12)),
                action=ActionSpec(type="drop", ttl_sec=1800),
            ),
            RuleSpec(
                order=40,
                match=MatchSpec(ip_version=4, dst="198.51.100.0/24", fragment=(0x02, 0x06)),
                action=ActionSpec(type="drop"),
            ),
            RuleSpec(
                order=50,
                match=MatchSpec(
                    ip_version=4,
                    dst="198.51.100.0/24",
                    proto=17,
                    dst_port=(123, 123),
                    offsets=(
                        OffsetTerm(
                            base="payload",
                            byte_offset=0,
                            bit_offset=0,
                            bit_len=32,
                            value=0x1700032A,
                            mask=0x07FFFFFF,
                        ),
                    ),
                ),
                action=ActionSpec(type="drop", shadow=True),
            ),
            RuleSpec(
                order=60,
                match=MatchSpec(ip_version=6, dst="2001:db8:2::/64", proto=17, dst_port=(1000, 2000)),
                action=ActionSpec(type="drop"),
            ),
            RuleSpec(
                order=70,
                match=MatchSpec(ip_version=4, dst="198.51.100.0/24", proto=1, icmp_type=8, icmp_code=0, dscp=0),
                action=ActionSpec(type="redirect", set_dscp=8),
            ),
        ]
        for idx, spec in enumerate(demo_specs):
            self._raw_add_rule(spec)
            rec = self._rules[idx]
            if spec.action.type == "drop":
                pkts = random.randint(150_000, 4_500_000)
                avg_len = random.randint(84, 1180)
                rec.stats.packet_count = pkts
                rec.stats.byte_count = pkts * avg_len
                rec.stats.pps = float(random.randint(12_000, 380_000))
                rec.stats.l3_bps = rec.stats.pps * avg_len * 8.0
                rec.stats.l1_bps = rec.stats.pps * (avg_len + 38) * 8.0
                if spec.action.sample_ratio > 0:
                    rec.stats.sample_count = pkts // spec.action.sample_ratio
            else:
                pkts = random.randint(50_000, 800_000)
                avg_len = 512
                rec.stats.packet_count = pkts
                rec.stats.byte_count = pkts * avg_len
                rec.stats.pps = float(random.randint(5_000, 60_000))
                rec.stats.l3_bps = rec.stats.pps * avg_len * 8.0
                rec.stats.l1_bps = rec.stats.pps * (avg_len + 38) * 8.0

        self._recompute_aggregates()

    def _recompute_aggregates(self) -> None:
        drop_pkts = sum(r.stats.packet_count for r in self._rules.values() if r.action.type == "drop")
        drop_bytes = sum(r.stats.byte_count for r in self._rules.values() if r.action.type == "drop")
        drop_pps = sum(r.stats.pps for r in self._rules.values() if r.action.type == "drop")
        drop_l3 = sum(r.stats.l3_bps for r in self._rules.values() if r.action.type == "drop")
        drop_l1 = sum(r.stats.l1_bps for r in self._rules.values() if r.action.type == "drop")

        clean_pkts = max(drop_pkts * 2, 1_000_000) if self._simulate_traffic else 0
        clean_bytes = clean_pkts * 640
        clean_pps = max(drop_pps * 1.6, 250_000.0) if self._simulate_traffic else 0.0
        clean_l3 = clean_pps * 640 * 8.0
        clean_l1 = clean_pps * 678 * 8.0

        self._total_dropped = drop_pkts
        self._total_bytes_dropped = drop_bytes
        self._dropped_pps = drop_pps
        self._dropped_l3_bps = drop_l3
        self._dropped_l1_bps = drop_l1

        self._total_processed = drop_pkts + clean_pkts
        self._total_bytes_processed = drop_bytes + clean_bytes
        self._total_pps = drop_pps + clean_pps
        self._total_l3_bps = drop_l3 + clean_l3
        self._total_l1_bps = drop_l1 + clean_l1

    def _maybe_tick_traffic(self) -> None:
        if not self._simulate_traffic:
            return
        now = time.monotonic()
        dt = now - self._last_tick
        if dt < 1.0:
            return
        self._last_tick = now
        for r in self._rules.values():
            if not self._rule_stats_enabled:
                continue
            jitter = random.uniform(0.85, 1.18)
            base_pps = r.stats.pps if r.stats.pps > 0 else random.uniform(2_000, 45_000)
            new_pps = max(0.0, base_pps * jitter)
            delta_pkts = int(new_pps * dt)
            avg_sz = 920 if r.match.pkt_len else 128
            r.stats.packet_count += delta_pkts
            r.stats.byte_count += delta_pkts * avg_sz
            r.stats.pps = round(new_pps, 1)
            r.stats.l3_bps = round(new_pps * avg_sz * 8.0, 1)
            r.stats.l1_bps = round(new_pps * (avg_sz + 38) * 8.0, 1)
            if self._psample_enabled and r.action.sample_ratio > 0:
                r.stats.sample_count += delta_pkts // max(1, r.action.sample_ratio)
        self._recompute_aggregates()

    def _raw_dump_rules(self) -> list[RuleRecord]:
        self._maybe_tick_traffic()
        now = time.monotonic()
        out: list[RuleRecord] = []
        for r in self._rules.values():
            st = RuleStats(**r.stats.to_dict())
            exp = self._rule_expires.get(r.rule_index)
            if exp is not None:
                rem = exp - now
                st.remaining_ttl_sec = max(0, int(rem + 0.999)) if rem > 0 else 0
            out.append(
                RuleRecord(
                    rule_index=r.rule_index,
                    order=r.order,
                    match=r.match,
                    action=r.action,
                    stats=st,
                )
            )
        return out

    def _raw_add_rule(self, spec: RuleSpec) -> None:
        for r in self._rules.values():
            if r.order == spec.order and r.match == spec.match:
                raise DuplicateRuleError("duplicate rule")
        if spec.match.dst_ipset_id is not None and spec.match.dst_ipset_id not in self._ipsets:
            raise ValidationError(f"Unknown dst_ipset_id {spec.match.dst_ipset_id}")
        if spec.match.src_ipset_id is not None and spec.match.src_ipset_id not in self._ipsets:
            raise ValidationError(f"Unknown src_ipset_id {spec.match.src_ipset_id}")
        idx = self._next_index
        self._next_index += 1
        self._generation += 1
        if spec.action.ttl_sec > 0:
            self._rule_expires[idx] = time.monotonic() + spec.action.ttl_sec
        self._rules[idx] = RuleRecord(
            rule_index=idx,
            order=spec.order,
            match=spec.match,
            action=spec.action,
            stats=RuleStats(generation=self._generation, remaining_ttl_sec=spec.action.ttl_sec),
        )

    def _raw_add_batch(self, specs: list[RuleSpec]) -> int:
        added = 0
        for s in specs:
            try:
                self._raw_add_rule(s)
                added += 1
            except DuplicateRuleError:
                pass
        return added

    def _raw_del_rule(self, rule_index: int) -> None:
        if rule_index not in self._rules:
            raise NotFoundError(f"Rule #{rule_index} not found")
        del self._rules[rule_index]

    def _raw_del_all_rules(self) -> None:
        self._rules.clear()

    def get_counters(self) -> dict[str, Any]:
        with self._lock:
            self._maybe_tick_traffic()
            n_hit = sum(1 for r in self._rules.values() if r.stats.packet_count > 0)
            total_p = self._total_processed
            drop_p = self._total_dropped
            return {
                "total_processed": total_p,
                "total_dropped": drop_p,
                "total_passed": max(0, total_p - drop_p),
                "total_bytes_processed": self._total_bytes_processed,
                "total_bytes_dropped": self._total_bytes_dropped,
                "total_pps": self._total_pps,
                "dropped_pps": self._dropped_pps,
                "total_l3_bps": self._total_l3_bps,
                "total_l1_bps": self._total_l1_bps,
                "dropped_l3_bps": self._dropped_l3_bps,
                "dropped_l1_bps": self._dropped_l1_bps,
                "n_hit_rules": n_hit,
                "drop_ratio": (drop_p / total_p) if total_p > 0 else 0.0,
                **self._scrub_counters,
            }

    def clear_counters(self) -> None:
        with self._lock:
            self._total_processed = 0
            self._total_dropped = 0
            self._total_bytes_processed = 0
            self._total_bytes_dropped = 0
            self._total_pps = 0.0
            self._dropped_pps = 0.0
            self._total_l3_bps = 0.0
            self._total_l1_bps = 0.0
            self._dropped_l3_bps = 0.0
            self._dropped_l1_bps = 0.0
            for k in self._scrub_counters:
                self._scrub_counters[k] = 0
            for r in self._rules.values():
                gen = r.stats.generation
                r.stats = RuleStats(generation=gen)

    def list_interfaces(self) -> list[dict[str, Any]]:
        with self._lock:
            self._maybe_tick_traffic()
            dirty_ids = [idx for idx, v in self._interfaces.items() if v["fastacl_enabled"]]
            clean_ids = [
                idx
                for idx, v in self._interfaces.items()
                if not v["fastacl_enabled"] and v["name"] != "local0" and (v["admin_up"] or v["link_up"])
            ]

            passed_pkts = max(0, self._total_processed - self._total_dropped)
            passed_bytes = max(0, self._total_bytes_processed - self._total_bytes_dropped)
            passed_pps = max(0.0, self._total_pps - self._dropped_pps)
            passed_bps = max(0.0, self._total_l3_bps - self._dropped_l3_bps)

            # Weight primary 100G port higher than secondary 10G port for realistic split
            def _share(idx: int, group: list[int]) -> float:
                if not group:
                    return 0.0
                weights = {i: (0.82 if "HundredGig" in self._interfaces[i]["name"] else 0.18) for i in group}
                total_w = sum(weights.values()) or 1.0
                return weights[idx] / total_w

            out: list[dict[str, Any]] = []
            for idx, v in sorted(self._interfaces.items()):
                item = dict(v)
                item["addresses"] = list(v.get("addresses", []))
                if v["fastacl_enabled"]:
                    role = "dirty"
                    s = _share(idx, dirty_ids)
                    item.update(
                        {
                            "role": role,
                            "rx_packets": int(self._total_processed * s),
                            "rx_bytes": int(self._total_bytes_processed * s),
                            "tx_packets": 0,
                            "tx_bytes": 0,
                            "drops": int(self._total_dropped * s),
                            "rx_pps": round(self._total_pps * s, 1),
                            "rx_bps": round(self._total_l3_bps * s, 1),
                            "tx_pps": 0.0,
                            "tx_bps": 0.0,
                        }
                    )
                elif idx in clean_ids:
                    role = "clean"
                    s = _share(idx, clean_ids)
                    item.update(
                        {
                            "role": role,
                            "rx_packets": 0,
                            "rx_bytes": 0,
                            "tx_packets": int(passed_pkts * s),
                            "tx_bytes": int(passed_bytes * s),
                            "drops": 0,
                            "rx_pps": 0.0,
                            "rx_bps": 0.0,
                            "tx_pps": round(passed_pps * s, 1),
                            "tx_bps": round(passed_bps * s, 1),
                        }
                    )
                else:
                    item.update(
                        {
                            "role": "idle",
                            "rx_packets": 0,
                            "rx_bytes": 0,
                            "tx_packets": 0,
                            "tx_bytes": 0,
                            "drops": 0,
                            "rx_pps": 0.0,
                            "rx_bps": 0.0,
                            "tx_pps": 0.0,
                            "tx_bps": 0.0,
                        }
                    )
                out.append(item)
            return out

    def set_interface(self, sw_if_index: int, enable: bool) -> None:
        with self._lock:
            if sw_if_index not in self._interfaces:
                raise NotFoundError(f"Interface index {sw_if_index} not found")
            self._interfaces[sw_if_index]["fastacl_enabled"] = bool(enable)

    def get_tuples(self) -> dict[str, Any]:
        with self._lock:
            grouped: dict[tuple[int, int, int, int], int] = {}
            for r in self._rules.values():
                api_m = r.match.to_vpp_api()
                # Mirror VPP's tuple key: prefixes + proto + is_ip6
                t_flags = api_m["flags"] & (1 | 2 | 4 | (1 << 15))
                key = (t_flags, api_m["dst_prefix_len"], api_m["src_prefix_len"], 1 if r.match.is_ip6 else 0)
                grouped[key] = grouped.get(key, 0) + 1
            rows = []
            for tid, ((t_flags, dplen, splen, v6), count) in enumerate(sorted(grouped.items())):
                key_w = "40B" if (v6 and dplen and splen) else ("24B" if v6 else "16B")
                rows.append(
                    {
                        "id": tid,
                        "flags": f"0x{t_flags:x}",
                        "dplen": dplen,
                        "splen": splen,
                        "v6": bool(v6),
                        "key": key_w,
                        "rules": count,
                        "chains": 1 if count > 1 else 0,
                        "chained": count if count > 1 else 0,
                        "deepest": count if count > 1 else 1,
                    }
                )
            return {
                "tuple_merge": self._tuple_merge,
                "tuples_count": len(rows),
                "tuples": rows,
            }

    def get_engine_status(self) -> dict[str, Any]:
        with self._lock:
            tuples = self.get_tuples()
            return {
                "backend": "mock",
                "connected": True,
                "vpp_version": "simulator (mock mode)",
                "api_socket": None,
                "tuple_merge": self._tuple_merge,
                "tuples_count": tuples["tuples_count"],
                "rule_stats_enabled": self._rule_stats_enabled,
                "psample_enabled": self._psample_enabled,
                "psample_group_id": 1 if self._psample_enabled else 0,
            }

    def set_rule_stats(self, enable: bool) -> None:
        with self._lock:
            self._rule_stats_enabled = bool(enable)

    def set_psample(self, enable: bool) -> None:
        with self._lock:
            self._psample_enabled = bool(enable)

    def list_ipsets(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "set_id": sid,
                    "name": s["name"],
                    "is_ip6": s["is_ip6"],
                    "n_entries": len(s["entries"]),
                    "entries": sorted(s["entries"]),
                }
                for sid, s in sorted(self._ipsets.items())
            ]

    def create_ipset(self, name: str, is_ip6: bool = False) -> dict[str, Any]:
        clean = name.strip()
        if not clean or len(clean) >= 64:
            raise ValidationError("IP set name must be 1..63 characters")
        with self._lock:
            for s in self._ipsets.values():
                if s["name"] == clean:
                    raise DuplicateRuleError(f"IP set {clean!r} already exists")
            sid = self._next_ipset_id
            self._next_ipset_id += 1
            self._ipsets[sid] = {"name": clean, "is_ip6": bool(is_ip6), "entries": set()}
            return {"set_id": sid, "name": clean, "is_ip6": bool(is_ip6), "n_entries": 0, "entries": []}

    def delete_ipset(self, set_id: int) -> None:
        with self._lock:
            if set_id not in self._ipsets:
                raise NotFoundError(f"IP set #{set_id} not found")
            for r in self._rules.values():
                if r.match.dst_ipset_id == set_id or r.match.src_ipset_id == set_id:
                    raise BackendError(f"IP set #{set_id} is referenced by rule #{r.rule_index}")
            del self._ipsets[set_id]

    def clear_ipset(self, set_id: int) -> None:
        with self._lock:
            if set_id not in self._ipsets:
                raise NotFoundError(f"IP set #{set_id} not found")
            self._ipsets[set_id]["entries"].clear()

    def ipset_entry_add_del(self, set_id: int, prefix: str, is_add: bool = True) -> None:
        import ipaddress as _ipa

        with self._lock:
            if set_id not in self._ipsets:
                raise NotFoundError(f"IP set #{set_id} not found")
            s = self._ipsets[set_id]
            try:
                net = _ipa.ip_network(prefix.strip(), strict=False)
            except ValueError as exc:
                raise ValidationError(f"Invalid CIDR prefix {prefix!r}: {exc}") from exc
            if (net.version == 6) != bool(s["is_ip6"]):
                raise ValidationError(
                    f"IP set {s['name']!r} is IPv{6 if s['is_ip6'] else 4}, got IPv{net.version}"
                )
            norm = f"{net.network_address}/{net.prefixlen}"
            if is_add:
                s["entries"].add(norm)
            else:
                s["entries"].discard(norm)

    def get_scrub_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._scrub_cfg)

    def set_scrub_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            for k in (
                "syn_cookie_enabled",
                "dns_tc_enabled",
                "udp_knock_enabled",
                "tunnel_decap_enabled",
            ):
                if k in cfg:
                    self._scrub_cfg[k] = bool(cfg[k])
            for k in ("verified_ttl_sec", "udp_knock_window_ms"):
                if k in cfg and cfg[k] is not None:
                    self._scrub_cfg[k] = max(1, int(cfg[k]))
            for k in ("syn_dst_ipset_id", "dns_dst_ipset_id", "udp_knock_dst_ipset_id"):
                if k in cfg:
                    v = cfg[k]
                    if v in (None, "", IPSET_NONE):
                        self._scrub_cfg[k] = None
                    else:
                        iv = int(v)
                        if iv not in self._ipsets:
                            raise NotFoundError(f"IP set #{iv} not found")
                        self._scrub_cfg[k] = iv
            return dict(self._scrub_cfg)
