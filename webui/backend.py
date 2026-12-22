# SPDX-License-Identifier: Apache-2.0
"""FastACL backend abstraction: live VPP (vpp_papi) and built-in Simulator/Mock."""

from __future__ import annotations

import functools
import glob
import ipaddress
import json
import logging
import math
import os
import random
import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from .models import (
    IPSET_NONE,
    SUBSTR_MAX_LEN,
    U32_MAX,
    ActionSpec,
    MatchSpec,
    OffsetTerm,
    RuleRecord,
    RuleSpec,
    RuleStats,
    ValidationError,
    _offsets_cmp,
    _parse_bool,
    _parse_int,
    _prefix_cmp,
    rule_precedence_cmp,
)


_LOG = logging.getLogger(__name__)

_prefix_key = functools.cmp_to_key(_prefix_cmp)
_offsets_key = functools.cmp_to_key(_offsets_cmp)

# IP set names must survive as a single VPP CLI token. Checked on CREATE only:
# live sets with other names (created before this rule) keep reconciling fine,
# and restore recreates them (legacy_name) with control characters still refused.
_IPSET_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,63}")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _check_new_ipset_name(name: str, legacy_name: bool = False) -> str:
    clean = name.strip()
    valid = not _CONTROL_CHAR_RE.search(clean) if legacy_name else _IPSET_NAME_RE.fullmatch(clean)
    if not clean or len(clean) >= 64 or not valid:
        raise ValidationError("IP set name must be 1..63 characters from A-Za-z0-9_.-")
    return clean


def ipset_sizes(state: dict[str, Any]) -> dict[str, int]:
    """How many entries each IP set of a saved state has in VPP once it is applied."""
    return {str(s["name"]).strip(): len(_normalized_prefixes(s.get("entries", [])) or ())
            for s in state.get("ipsets", [])}


def _normalized_prefixes(prefixes: Any) -> set[str] | None:
    """Canonicalize prefixes the way VPP stores them (host bits masked, deduped).

    Returns None when a prefix is unparseable, so callers treat the list as
    untrustworthy.
    """
    try:
        return {str(ipaddress.ip_network(str(p), strict=False)) for p in prefixes}
    except ValueError:
        return None


def _dataplane_match_key(match: MatchSpec) -> tuple:
    # fastacl_flowspec_cmp in fastacl_flowspec.h differs from the UI's FlowSpec
    # comparator: negation comes first, ipsets follow offsets, and substrings
    # compare length and depth before bytes.
    def present(value: Any) -> tuple[bool, Any]:
        return value is None, value

    substr = match.substr.encode("utf-8")[:SUBSTR_MAX_LEN] if match.substr else b""
    return (
        match.is_ip6, match.negate_flags, _prefix_key(match.dst), _prefix_key(match.src),
        present(match.proto), present(match.either_port), present(match.dst_port),
        present(match.src_port), present(match.icmp_type), present(match.icmp_code),
        present(match.tcp_flags), present(match.pkt_len), present(match.dscp),
        present(match.fragment), _offsets_key(match.offsets), present(match.dst_ipset_id),
        present(match.src_ipset_id), present(match.ttl), present(match.ip_id), present(match.vlan),
        present((len(substr), match.substr_max_depth, substr) if substr else None),
    )


class BackendError(RuntimeError):
    """Base error for backend failures."""


class RecoveryRequiredError(BackendError):
    """The outcome of a backend operation is uncertain; reconcile before retrying."""


class DuplicateRuleError(BackendError):
    """Raised when adding a rule with the same (order, match) as an existing rule."""


# VNET_API_ERROR_TABLE_TOO_BIG: the plugin has no room for a rule.
VPP_TABLE_TOO_BIG = -99
TABLE_FULL = "VPP rule table is full (max-rules, max-tuples, tuple-memory or heap budget); no rule was changed"


class IncompleteBatchError(BackendError):
    """Raised when VPP did not install every new rule of a request (a batch, or one rule on a
    full table); the caller's rule transaction has removed what it did install."""


class NotFoundError(BackendError):
    """Raised when a requested rule or interface does not exist."""


def _stored_match(match: MatchSpec, ip6_sets: set[int]) -> MatchSpec:
    """The match as the plugin stores it: naming an IPv6 IP set makes the rule IPv6."""
    # With an IPv4 prefix the plugin refuses such a rule instead.
    if match.dst is None and match.src is None and not ip6_sets.isdisjoint((match.dst_ipset_id, match.src_ipset_id)):
        return replace(match, ip_version=6)
    return match


class FastACLBackend(ABC):
    """Thread-safe backend interface for managing Spillway (VPP FastACL)."""

    recovery_required = False

    def __init__(self) -> None:
        self._lock = threading.RLock()
        # The sets written in the innermost configuration transaction, with the prefixes added or removed.
        self._written_ipsets: dict[int, set[str]] = {}
        # Set when rules may have new indices which saved ones do not follow yet.
        self.rules_readded = False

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
    def create_ipset(self, name: str, is_ip6: bool = False, *, legacy_name: bool = False) -> dict[str, Any]:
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

    def _ipset_entries(self, info: dict[str, Any]) -> list[str] | None:
        return info.get("entries")

    def _note_ipset_entries(self, info: dict[str, Any], entries: set[str]) -> None:
        """Let backends which cannot list the entries of a set remember them."""

    def replace_ipset_entries(self, info: dict[str, Any], entries: set[str], maybe: Iterable[str]) -> None:
        """Give a set exactly these normalized entries. Those it has already stay live throughout.

        ``maybe`` are entries it can have if its contents are unknown. Any others can only be
        removed by clearing the set, which lets traffic through until it is filled again.
        """
        set_id = info["set_id"]
        known = self._ipset_entries(info)
        old = _normalized_prefixes(maybe if known is None else known) or set()
        # Adding an entry the set has already changes nothing.
        for pfx in sorted(entries if known is None else entries - old):
            self.ipset_entry_add_del(set_id, pfx)
        for pfx in sorted(old - entries):
            self.ipset_entry_add_del(set_id, pfx, is_add=False)
        # It has all of them now, so if the number is right too, it has no others.
        if next(s["n_entries"] for s in self.list_ipsets() if s["set_id"] == set_id) != len(entries):
            self.clear_ipset(set_id)
            for pfx in sorted(entries):
                self.ipset_entry_add_del(set_id, pfx)
        self._note_ipset_entries(info, entries)

    def _interface_names(self) -> dict[int, str]:
        return {i["sw_if_index"]: i["name"] for i in self.list_interfaces()}

    def interface_filters(self) -> dict[str, tuple[int, bool]]:
        """The index of each interface and whether it is filtered, by name."""
        return {i["name"]: (i["sw_if_index"], bool(i["fastacl_enabled"])) for i in self.list_interfaces()}

    def export_state(self, ipset_entries_map: dict[str, list[str]] | None = None) -> dict[str, Any]:
        """Export complete portable configuration snapshot (rules, ipsets, scrub config).

        IP sets whose live entries cannot be dumped (VPP reports only counts) fall
        back to the supplied committed list, drifted or not: reconcile, not export,
        is the drift-repair tool, so capture never refuses on drift.
        """
        with self._lock:
            ipsets = self.list_ipsets()
            ipsets_out = []
            for s in ipsets:
                entries = self._ipset_entries(s)
                if entries is None:
                    entries = (ipset_entries_map or {}).get(s["name"], [])
                ipsets_out.append(
                    {
                        "name": s["name"],
                        "set_id": s["set_id"],
                        "is_ip6": bool(s["is_ip6"]),
                        "entries": list(entries),
                    }
                )
            rules = self.list_rules()
            captured_at = time.time()
            # sw_if_index is not stable across VPP restarts, so redirect targets
            # are also recorded by name; None marks a target which is already gone.
            redirects = any(r.action.redirect_sw_if_index is not None for r in rules)
            names = self._interface_names() if redirects else {}
            return {
                "version": 2,
                "ipsets": ipsets_out,
                "rules": [
                    {
                        "order": r.order,
                        "match": r.match.to_dict(),
                        "action": r.action.to_dict(),
                        **({"expires_at": captured_at + r.stats.remaining_ttl_sec,
                            "remaining_ttl_sec": r.stats.remaining_ttl_sec} if r.action.ttl_sec else {}),
                        **({"redirect_interface": names.get(r.action.redirect_sw_if_index)}
                           if r.action.redirect_sw_if_index is not None else {}),
                    }
                    for r in rules
                ],
                "scrub": self.get_scrub_config(),
            }

    @contextmanager
    def _rollback(self, compensate: Callable[[], None]) -> Iterator[None]:
        try:
            yield
        except RecoveryRequiredError:
            # An ambiguous transport failure must not be retried by rolling back
            # on a new connection. The caller must reconcile committed state.
            raise
        except Exception as exc:
            try:
                compensate()
            except Exception as rollback_error:
                self._require_recovery()
                raise RecoveryRequiredError(f"Backend rollback failed: {rollback_error}") from exc
            self.rules_readded = True
            raise

    def _require_recovery(self) -> None:
        """Let backends fence operations when compensation did not complete."""

    @contextmanager
    def configuration_transaction(
        self, *, ipset_entries_map: dict[str, list[str]] | None = None
    ) -> Iterator[None]:
        """Compensate configuration changes on failure; acquire before the store transaction.

        This is not packet-level atomicity. VPP may allocate new indices on rollback.
        A set whose live entries are unknown or drifted does not block the transaction:
        its rollback target is the supplied committed list, see replace_ipset_entries().
        The entries of a set this transaction did not write are left alone.
        """
        with self._lock:
            before = self.export_state(ipset_entries_map)
            outer, self._written_ipsets = self._written_ipsets, {}
            written = self._written_ipsets
            try:
                with self._rollback(lambda: self._apply_state(
                    before, prune=True, force_entries=True, written_ipsets=written
                )):
                    yield
            finally:
                for sid, prefixes in written.items():
                    outer.setdefault(sid, set()).update(prefixes)
                self._written_ipsets = outer

    def restore_state(
        self, state: dict[str, Any], *, ipset_entries_map: dict[str, list[str]] | None = None,
        rejected: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Apply a snapshot, compensating all previous writes if any step fails."""
        return self.reconcile(state, ipset_entries_map=ipset_entries_map, rejected=rejected)

    def reconcile(
        self, desired: dict[str, Any], actual: list[RuleRecord] | None = None, *,
        ipset_entries_map: dict[str, list[str]] | None = None, rejected: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Converge rules, named sets and scrub config to a committed snapshot.

        Re-read actual rules under the lock; an optional stale observation is rejected.
        Unreferenced extra IP sets are preserved, as in legacy snapshot restore.
        """
        with self._lock:
            if actual is not None:
                def identities(rules: list[RuleRecord]) -> dict:
                    return {r.rule_index: (r.stats.generation, r.to_spec()) for r in rules}

                if identities(actual) != identities(self.list_rules()):
                    raise BackendError("Observed rules changed before reconcile")
            with ExitStack() as stack:
                return self._apply_state(desired, ipset_entries_map=ipset_entries_map,
                                         rejected=rejected, transaction=stack)

    def _apply_state(
        self, state: dict[str, Any], *, prune: bool = False, force_entries: bool = False,
        ipset_entries_map: dict[str, list[str]] | None = None, rejected: list[dict[str, Any]] | None = None,
        written_ipsets: dict[int, set[str]] | None = None, transaction: ExitStack | None = None,
    ) -> dict[str, Any]:
        if not isinstance(state, dict) or not isinstance(state.get("rules"), list):
            raise ValidationError("Snapshot requires a rules list")
        if not isinstance(state.get("ipsets", []), list) or not isinstance(state.get("scrub", {}), dict):
            raise ValidationError("Snapshot requires an IP set list and scrub object when supplied")
        existing = {s["name"]: s for s in self.list_ipsets()}
        definitions: dict[str, tuple[bool, set[str]]] = {}
        source_names: dict[int, str] = {}
        for sdef in state.get("ipsets", []):
            if not isinstance(sdef, dict) or not isinstance(sdef.get("name"), str):
                raise ValidationError("Snapshot IP set requires a name")
            if not isinstance(sdef.get("entries", []), list):
                raise ValidationError("Snapshot IP set entries must be a list")
            name = sdef["name"].strip()
            if name not in existing:
                _check_new_ipset_name(name, legacy_name=True)
            is_ip6 = _parse_bool(sdef.get("is_ip6", False), "is_ip6")
            if not 0 < len(name) < 64 or name in definitions:
                raise ValidationError(f"Invalid or duplicate IP set name {name!r}")
            if name in existing and bool(existing[name]["is_ip6"]) != is_ip6:
                raise ValidationError(f"IP set {name!r} already exists with a different family")
            entries = set()
            for prefix in sdef.get("entries", []):
                try:
                    net = ipaddress.ip_network(prefix, strict=False)
                except ValueError as exc:
                    raise ValidationError(f"Invalid CIDR prefix {prefix!r}") from exc
                if (net.version == 6) != is_ip6:
                    raise ValidationError(f"Wrong address family for IP set {name!r}: {prefix!r}")
                entries.add(str(net))
            definitions[name] = (is_ip6, entries)
            sid = sdef.get("set_id")
            if sid is not None:
                if type(sid) is not int or not 0 <= sid < IPSET_NONE or sid in source_names:
                    raise ValidationError(f"Invalid or duplicate snapshot IP set ID {sid!r}")
                source_names[sid] = name
        if not source_names:
            source_names = self._guess_set_ids(list(definitions), existing)

        specs = []
        ttl_limits = {}
        now, started = time.time(), time.monotonic()
        # prune marks a rollback, which restores live rules even if their target is gone.
        candidates = state.get("rules", [])
        if prune:
            # A rule which expired during the change is not put back, so it need not be usable.
            candidates = [raw for raw in candidates if float(raw.get("expires_at", math.inf)) > now]
        keep: set[int] = set()
        kept_live: list[dict[str, Any]] = []
        if rejected is not None:
            candidates = self._set_aside_unusable(candidates, source_names, rejected, keep, kept_live)
        elif prune:
            # A rollback leaves such a live rule alone too, but cannot bring back a removed one.
            lost: list[dict[str, Any]] = []
            candidates = self._set_aside_unusable(candidates, source_names, lost, keep, kept_live)
            if lost:
                raise ValidationError(lost[0]["error"])
        raw_rules, unresolved = self._resolve_redirects(candidates, keep_gone=prune)
        if unresolved and rejected is None:
            raise ValidationError(unresolved[0][1])
        for raw in raw_rules:
            spec = RuleSpec.from_dict(raw)
            if spec.action.ttl_sec and "expires_at" in raw:
                # Wall time is required for a deadline persisted across reboots.
                # Do not extend the captured lifetime if the wall clock went back.
                remaining = min(spec.action.ttl_sec, int(raw.get("remaining_ttl_sec", spec.action.ttl_sec)),
                                math.ceil(float(raw["expires_at"]) - now))
                if remaining <= 0:
                    continue
                ttl_limits[(spec.order, spec.match)] = remaining
            specs.append(spec)
        if len({(r.order, r.match) for r in specs}) != len(specs):
            raise ValidationError("Snapshot contains duplicate rule keys")
        scrub = dict(state.get("scrub") or {})
        match_fields = ("dst_ipset_id", "src_ipset_id")
        scrub_fields = ("syn_dst_ipset_id", "dns_dst_ipset_id", "udp_knock_dst_ipset_id")
        for key in ("syn_cookie_enabled", "dns_tc_enabled", "udp_knock_enabled", "tunnel_decap_enabled"):
            if key in scrub:
                _parse_bool(scrub[key], key)
        for key in ("verified_ttl_sec", "udp_knock_window_ms"):
            if key in scrub:
                scrub[key] = _parse_int(scrub[key], key, 0, U32_MAX)
        for key in scrub_fields:
            if scrub.get(key) not in (None, ""):
                scrub[key] = _parse_int(scrub[key], key, 0, U32_MAX)
        scrub_errors: list[str] = []
        if rejected is not None:
            features = ("syn_cookie_enabled", "dns_tc_enabled", "udp_knock_enabled")
            for field, feature in zip(scrub_fields, features):
                sid = scrub.get(field)
                if sid not in (None, "", IPSET_NONE) and str(sid) not in map(str, source_names):
                    del scrub[field]
                    error = f"{field}: cannot identify IP set #{sid}"
                    # Without a set the feature covers every destination: do not turn it on.
                    if scrub.get(feature):
                        del scrub[feature]
                        error += f"; {feature} not restored"
                    scrub_errors.append(error)
                    _LOG.warning("Scrub setting not restored: %s", scrub_errors[-1])
        references = [getattr(r.match, field) for r in specs for field in match_fields]
        references.extend(scrub.get(field) for field in scrub_fields)
        for sid in references:
            if sid not in (None, "", IPSET_NONE) and int(sid) not in source_names:
                raise ValidationError(f"Snapshot cannot identify IP set #{sid}; re-export with set IDs")

        # Enter compensation only after validation. Rollback and fenced recovery
        # call this directly and must never start another transaction.
        if transaction is not None:
            transaction.enter_context(self.configuration_transaction(ipset_entries_map=ipset_entries_map))
        live_ids: dict[str, int] = {}
        for name, (is_ip6, entries) in definitions.items():
            info = existing.get(name)
            untouched = info is not None and written_ipsets is not None and info["set_id"] not in written_ipsets
            if info is None:
                info = self.create_ipset(name, is_ip6, legacy_name=True)
            sid = info["set_id"]
            supplied = (ipset_entries_map or {}).get(name, [])
            committed = _normalized_prefixes(supplied)
            if untouched:
                pass
            elif (self._ipset_entries(info) is None and not force_entries and committed is not None
                  and len(committed) == info["n_entries"]):
                # VPP reports only counts. The supplied committed list is a usable view of the
                # live entries while its size matches, but no proof, so it is not remembered.
                for pfx in sorted(entries - committed):
                    self.ipset_entry_add_del(sid, pfx)
                for pfx in sorted(committed - entries):
                    self.ipset_entry_add_del(sid, pfx, is_add=False)
            else:
                self.replace_ipset_entries(info, entries, [*supplied, *(written_ipsets or {}).get(sid, ())])
            live_ids[name] = sid

        def remap(sid: int | None) -> int | None:
            return None if sid in (None, "", IPSET_NONE) else live_ids[source_names[int(sid)]]

        def rebind(match: MatchSpec) -> MatchSpec:
            return replace(match, **{field: remap(getattr(match, field)) for field in match_fields})

        specs = [replace(r, match=rebind(r.match)) for r in specs]
        elapsed = int(time.monotonic() - started)  # many IP set entries take a while
        limits = {(order, rebind(match)): remaining - elapsed for (order, match), remaining in ttl_limits.items()}
        refused: list[tuple[RuleSpec, str]] | None = None if rejected is None else []
        self._reconcile_rules(specs, limits, refused, keep)
        if rejected is not None:
            originals = list(unresolved)
            if refused:
                gone = [raw for raw, _ in unresolved]
                by_key = {}
                for raw in candidates:
                    if raw not in gone:
                        spec = RuleSpec.from_dict({k: v for k, v in raw.items() if k != "redirect_interface"})
                        by_key[(spec.order, rebind(spec.match))] = raw
                originals += [(by_key[(spec.order, spec.match)], error) for spec, error in refused]
            for raw, error in originals:
                # IP set IDs change across restarts, so a later retry rebinds by name.
                match = MatchSpec.from_dict(raw.get("match", {}))
                sets = {f: source_names.get(getattr(match, f)) for f in match_fields}
                sets = {f: name for f, name in sets.items() if name is not None}
                rejected.append({"rule": raw, "ipsets": sets, "error": error, "at": time.time()})
        for field in scrub_fields:
            if field in scrub:
                scrub[field] = remap(scrub[field])
        if scrub:
            current = self.get_scrub_config()
            if any(current.get(key) != val for key, val in scrub.items()):
                self.set_scrub_config(scrub)
        if prune:
            for name in existing.keys() - definitions.keys():
                self.delete_ipset(existing[name]["set_id"])
        installed = len(specs) - len(refused or ())
        result: dict[str, Any] = {"restored_rules": installed, "restored_ipsets": len(definitions)}
        if scrub_errors:
            result["scrub_errors"] = scrub_errors
        if kept_live:
            result["kept_live"] = kept_live
        return result

    @staticmethod
    def _guess_set_ids(names: list[str], existing: dict[str, dict[str, Any]]) -> dict[int, str]:
        """The sets by the IDs a state of the previous release had them at.

        It saved no set IDs: it listed sets in ascending ID order and restored rules
        with those IDs unchanged. Take the ID of the live set of the same name, else
        the list position. Live IDs that break the ascending order cannot be the saved
        ones, so use positions only.
        """
        ids: Any = [existing.get(name, {}).get("set_id", position) for position, name in enumerate(names)]
        if any(a >= b for a, b in zip(ids, ids[1:])):
            ids = range(len(names))
        return dict(zip(ids, names))

    def missing_from_live(self, state: dict[str, Any], *, sizes: bool = False) -> dict[str, int]:
        """How many rules, IP sets and scrub settings of a saved state are not live. Writes nothing.

        Rules which have expired since do not count, nor does what is live without being saved.
        An IP set which has entries does not count either: VPP reports only how many, and they
        can differ from the saved ones for good if something besides the web UI writes the set.
        With ``sizes``, one with another number of entries than the saved one counts.
        """
        with self._lock:
            existing = {s["name"]: s for s in self.list_ipsets()}
            saved_sets = {str(s["name"]).strip(): s for s in state.get("ipsets", [])}
            set_names = {s["set_id"]: name for name, s in saved_sets.items() if s.get("set_id") is not None}
            if not set_names:
                set_names = self._guess_set_ids(list(saved_sets), existing)
            missing_sets = 0
            for name, saved in saved_sets.items():
                live = existing.get(name)
                if live is None or bool(live["is_ip6"]) != bool(saved.get("is_ip6", False)) or (
                    live["n_entries"] != len(_normalized_prefixes(saved.get("entries", [])) or ())
                    if sizes else not live["n_entries"] and saved.get("entries")
                ):
                    missing_sets += 1

            def live_id(sid: Any) -> int | None:
                if sid in (None, "", IPSET_NONE):
                    return None
                return existing.get(set_names.get(int(sid), ""), {}).get("set_id", -1)

            lost: list[dict[str, Any]] = []
            usable = self._set_aside_unusable(state.get("rules", []), set_names, lost, set(), [])
            usable, unresolved = self._resolve_redirects(usable, keep_gone=True)
            missing_rules = len(lost) + len(unresolved)
            rules = {(r.order, r.match): r for r in self._raw_dump_rules()}
            now = time.time()
            for raw in usable:
                spec = RuleSpec.from_dict(raw)
                # VPP counts whole seconds, so a rule can be gone a little before its saved deadline.
                if spec.action.ttl_sec and "expires_at" in raw and float(raw["expires_at"]) <= now + 2:
                    continue
                match = replace(spec.match, dst_ipset_id=live_id(spec.match.dst_ipset_id),
                                src_ipset_id=live_id(spec.match.src_ipset_id))
                rule = rules.get((spec.order, match))
                if rule is None or not rule.matches_spec(replace(spec, match=match)):
                    missing_rules += 1
            current = self.get_scrub_config()
            missing_scrub = sum(
                current.get(key) != (live_id(value) if key.endswith("_ipset_id") else value)
                for key, value in (state.get("scrub") or {}).items())
            return {"rules": missing_rules, "ipsets": missing_sets, "scrub": missing_scrub}

    def _set_aside_unusable(
        self, raw_rules: Any, source_names: dict[int, str], rejected: list[dict[str, Any]],
        keep: set[int], kept_live: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Return the saved rules which can be applied; set the others aside.

        One which is live, as the previous release accepted it, stays: its index
        is added to ``keep`` and it is reported in ``kept_live``. The others can
        never install, so they are added to ``rejected`` as permanent.
        """
        if not isinstance(raw_rules, list):
            raise ValidationError("rules must be a list")
        usable: list[dict[str, Any]] = []
        keys: set[tuple[int, MatchSpec]] = set()
        unusable: list[dict[str, Any]] = []
        for raw in raw_rules:
            try:
                spec = RuleSpec.from_dict(raw)
                for sid in (spec.match.dst_ipset_id, spec.match.src_ipset_id):
                    if sid not in (None, IPSET_NONE) and sid not in source_names:
                        raise ValidationError(f"Snapshot cannot identify IP set #{sid}")
                if (spec.order, spec.match) in keys:
                    raise ValidationError("Snapshot contains duplicate rule keys")
            except ValidationError as exc:
                match = raw.get("match") if isinstance(raw, dict) else None
                sets = {f: match.get(f) for f in ("dst_ipset_id", "src_ipset_id")} if isinstance(match, dict) else {}
                sets = {f: source_names[sid] for f, sid in sets.items() if type(sid) is int and sid in source_names}
                unusable.append({"rule": raw, "ipsets": sets, "error": str(exc), "at": time.time(),
                                 "permanent": True})
                continue
            keys.add((spec.order, spec.match))
            usable.append({**raw, "match": raw.get("match") or {}})
        if not unusable:
            return usable

        # Live rules are compared as export_state() saved them: a rule which does
        # not parse has no MatchSpec. Earlier decoders saved a depth without substr as 0.
        def key(order: Any, match: dict[str, Any]) -> str:
            match = {k: v for k, v in match.items() if v is not None}
            if match.get("substr") is None:
                match.pop("substr_max_depth", None)
            return json.dumps([order, match], sort_keys=True)

        wanted = {key(order, match.to_dict()) for order, match in keys}
        live: dict[str, list[int]] = {}
        for rule in self._raw_dump_rules():
            live.setdefault(key(rule.order, rule.match.to_dict()), []).append(rule.rule_index)
        for entry in unusable:
            raw = entry["rule"]
            match = raw.get("match") if isinstance(raw, dict) else None
            saved = key(raw.get("order"), match) if isinstance(match, dict) else None
            # A duplicate of a usable rule is left to the reconcile.
            if saved in live and saved not in wanted:
                keep.update(live[saved])
                kept_live.append({"order": raw.get("order"), "error": entry["error"]})
            else:
                rejected.append(entry)
        return usable

    def _resolve_redirects(
        self, raw_rules: list[Any], *, keep_gone: bool = False
    ) -> tuple[list[Any], list[tuple[dict[str, Any], str]]]:
        """Point saved redirect targets at the current index of the named interface.

        Returns the usable rules, without the name, and (original rule, error)
        for those whose interface is gone. Rules saved without a name keep
        their index, as do, with keep_gone, those saved after it was gone.
        """
        if not any(isinstance(r, dict) and "redirect_interface" in r for r in raw_rules):
            return raw_rules, []
        indices = {name: idx for idx, name in self._interface_names().items()}
        usable: list[Any] = []
        unresolved: list[tuple[dict[str, Any], str]] = []
        for raw in raw_rules:
            if not isinstance(raw, dict) or "redirect_interface" not in raw:
                usable.append(raw)
                continue
            rule = dict(raw)
            name = rule.pop("redirect_interface")
            if name is None and keep_gone:
                usable.append(rule)
            elif name in indices:
                rule["action"] = {**rule["action"], "redirect_sw_if_index": indices[name]}
                usable.append(rule)
            else:
                label = "is gone" if name is None else f"{name!r} is not present"
                unresolved.append((raw, f"redirect interface {label}"))
        return usable, unresolved

    def retry_rules(
        self, entries: list[dict[str, Any]], *, dropped: list[dict[str, Any]] | None = None
    ) -> list[dict[str, Any]]:
        """Try to install quarantined rules; return the entries which still fail.

        Entries which expired, or whose (order, match) is already live, are dropped
        and, with ``dropped``, appended there with the reason.
        """
        with self._lock:
            pending = []
            for entry in entries:
                try:
                    usable, unresolved = self._resolve_redirects([entry["rule"]])
                    if unresolved:
                        raise ValidationError(unresolved[0][1])
                    raw = dict(usable[0])
                    set_ids = {s["name"]: s["set_id"] for s in self.list_ipsets()}
                    for field, name in entry.get("ipsets", {}).items():
                        if name not in set_ids:
                            raise ValidationError(f"IP set {name!r} no longer exists")
                        raw["match"] = {**raw["match"], field: set_ids[name]}
                    spec = RuleSpec.from_dict(raw)
                    if spec.action.ttl_sec and "expires_at" in raw:
                        remaining = min(spec.action.ttl_sec, math.ceil(float(raw["expires_at"]) - time.time()))
                        if remaining <= 0:
                            if dropped is not None:
                                dropped.append({"entry": entry, "reason": "expired"})
                            continue
                        spec = replace(spec, action=replace(spec.action, ttl_sec=remaining))
                    self.add_rule(spec)
                except RecoveryRequiredError:
                    raise
                except DuplicateRuleError:
                    if dropped is not None:
                        dropped.append({"entry": entry, "reason": "superseded"})
                    continue
                except (BackendError, ValidationError) as exc:
                    pending.append({**entry, "error": str(exc)})
            return pending

    def _del_unless_expired(self, rule_index: int, action: ActionSpec) -> None:
        """Delete a rule seen live before; a timed one may have expired since.

        Any other rule that is missing was deleted by somebody else, so what was seen of
        the other rules may be outdated too, and the caller must not go on.
        """
        try:
            self._raw_del_rule(rule_index)
        except NotFoundError:
            if not action.ttl_sec:
                raise

    def _reconcile_rules(
        self, desired: list[RuleSpec], ttl_limits: dict[tuple[int, MatchSpec], int] | None = None,
        refused: list[tuple[RuleSpec, str]] | None = None, keep: set[int] | None = None,
    ) -> None:
        """Only remove or replace drift; leave unchanged rules and counters alone."""
        ttl_limits = ttl_limits or {}
        wanted = {(r.order, r.match): r for r in desired if ttl_limits.get((r.order, r.match), 1) > 0}
        remove: list[RuleRecord] = []
        for rule in self._raw_dump_rules():
            if keep and rule.rule_index in keep:
                continue
            key = (rule.order, rule.match)
            spec = wanted.get(key)
            remaining = ttl_limits.get(key)
            if spec is not None and (spec == rule.to_spec() if remaining is None else (
                rule.matches_spec(spec) and 0 < rule.stats.remaining_ttl_sec <= remaining + 1
            )):
                del wanted[key]
            else:
                remove.append(rule)
        for rule in remove:
            self._del_unless_expired(rule.rule_index, rule.action)
        additions = [replace(r, action=replace(r.action, ttl_sec=ttl_limits[key])) if key in ttl_limits else r
                     for key, r in wanted.items()]
        if not additions:
            return
        if refused is None:
            if self._raw_add_batch(additions) != len(additions):
                raise BackendError("Could not install all desired rules")
            return
        try:
            if self._raw_add_batch(additions) == len(additions):
                return
        except RecoveryRequiredError:
            raise
        except (BackendError, ValidationError):
            pass
        # A batch does not say which rule it refused: add the missing ones singly.
        live = {(r.order, r.match) for r in self._raw_dump_rules()}
        for spec in additions:
            if (spec.order, spec.match) in live:
                continue
            try:
                self._raw_add_rule(spec)
            except RecoveryRequiredError:
                raise
            except (BackendError, ValidationError) as exc:
                refused.append((spec, str(exc)))

    @contextmanager
    def rule_transaction(self, *, scrub: bool = False) -> Iterator[None]:
        """Compensate rule changes and optionally scrub changes, without touching IP sets."""
        with self._lock:
            observed = self._raw_dump_rules()
            captured_at = time.monotonic()
            before = [r.to_spec() for r in observed]
            before_scrub = self.get_scrub_config() if scrub else None

            def compensate() -> None:
                elapsed = int(time.monotonic() - captured_at)
                self._reconcile_rules(before, {(r.order, r.match): r.stats.remaining_ttl_sec - elapsed
                                               for r in observed if r.action.ttl_sec})
                if before_scrub is not None and self.get_scrub_config() != before_scrub:
                    self.set_scrub_config(before_scrub)

            with self._rollback(compensate):
                yield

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

    def _ip6_sets(self, specs: list[RuleSpec]) -> set[int]:
        if all(s.match.dst_ipset_id is None and s.match.src_ipset_id is None for s in specs):
            return set()
        return {s["set_id"] for s in self.list_ipsets() if s["is_ip6"]}

    def add_rule(self, spec: RuleSpec) -> RuleRecord:
        with self.rule_transaction():
            match = _stored_match(spec.match, self._ip6_sets([spec]))
            existing = self._raw_dump_rules()
            for r in existing:
                if r.order == spec.order and r.match == match:
                    raise DuplicateRuleError(
                        f"Duplicate rule: order={spec.order} with the same match already exists "
                        f"(rule #{r.rule_index})"
                    )
            self._raw_add_rule(spec)
            for r in self.list_rules():
                if r.order == spec.order and r.match == match:
                    return r
            raise BackendError("Rule was added but could not be read back from backend")

    def add_rules_batch(self, specs: list[RuleSpec]) -> dict[str, Any]:
        if not specs:
            return {"requested": 0, "added": 0, "skipped_duplicates": 0}
        with self.rule_transaction():
            # VPP counts only the rules it installed: a duplicate and a refusal (e.g. no
            # memory) both lower n_added, so tell them apart by the duplicates expected.
            live = {(r.order, r.match): r for r in self._raw_dump_rules()}
            ip6_sets = self._ip6_sets(specs)
            keys = {(spec.order, _stored_match(spec.match, ip6_sets)) for spec in specs}
            new = len(keys - live.keys())
            # A timed rule may expire before VPP gets the batch: what repeats it is new then.
            timed = sum(1 for key in keys & live.keys() if live[key].action.ttl_sec)
            n_added = self._raw_add_batch(specs)
            if not new <= n_added <= new + timed:
                # Raised inside the transaction, so the rules VPP did take are removed again.
                raise IncompleteBatchError(f"VPP installed {n_added} of {new} new rules; no rule was changed")
            return {
                "requested": len(specs),
                "added": n_added,
                "skipped_duplicates": len(specs) - n_added,
            }

    def delete_rule(self, rule_index: int) -> None:
        with self._lock:
            self._raw_del_rule(rule_index)

    def delete_rule_if_matches(self, rule_index: int, spec: RuleSpec) -> bool:
        """Check a remembered index under the same lock as Web UI rule mutations."""
        with self._lock:
            for rule in self.list_rules():
                if rule.rule_index == rule_index and rule.matches_spec(spec):
                    try:
                        self.delete_rule(rule_index)
                    except NotFoundError:
                        return False
                    return True
            return False

    def delete_rules_bulk(self, rule_indices: list[int]) -> dict[str, Any]:
        deleted: list[int] = []
        not_found: list[int] = []
        with self.rule_transaction():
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
        with self.rule_transaction():
            rules = self._raw_dump_rules()
            by_idx = {r.rule_index: r for r in rules}
            old = by_idx.get(rule_index)
            if old is None:
                raise NotFoundError(f"Rule #{rule_index} not found")
            match = _stored_match(new_spec.match, self._ip6_sets([new_spec]))

            same_key = old.order == new_spec.order and old.match == match
            if not same_key:
                # Check for collision with another rule before mutating
                for r in rules:
                    if r.rule_index != rule_index and r.order == new_spec.order and r.match == match:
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
                self._raw_add_rule(new_spec)

            for r in self.list_rules():
                if r.order == new_spec.order and r.match == match:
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
        """Reorder without removing a rule or inverting unchanged precedence pairs.

        Provide either:
        - `ordered_indices`: rule indices in desired sequence -> assigned `start, start+step, ...`
        - `assignments`: explicit list of `(rule_index, new_order)` pairs
        """
        with self.rule_transaction():
            listed_at = time.monotonic()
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

            old_orders = {idx: r.order for idx, r in by_idx.items()}
            final_orders = old_orders | target_orders
            final_keys: set[tuple[int, MatchSpec]] = set()
            for idx, order in final_orders.items():
                if not 0 <= order <= U32_MAX:
                    raise ValidationError(f"order must be between 0 and {U32_MAX}")
                key = (order, by_idx[idx].match)
                if key in final_keys:
                    raise DuplicateRuleError(f"Reorder would create duplicate (order={order}, match)")
                final_keys.add(key)

            moved = sum(old_orders[idx] != order for idx, order in final_orders.items())
            if not moved:
                return {"moved": 0, "rules": self.list_rules(), "remapped": {}}

            match_keys = {idx: _dataplane_match_key(r.match) for idx, r in by_idx.items()}

            def ranked(orders: dict[int, int]) -> list[int]:
                result = sorted(by_idx, key=lambda idx: (orders[idx], match_keys[idx]))
                for a, b in zip(result, result[1:]):
                    if orders[a] == orders[b] and match_keys[a] == match_keys[b]:
                        # A re-add can allocate a different pool index, so index-only
                        # ties between noncanonical matches cannot be planned safely.
                        raise ValidationError("Cannot reorder rules tied on dataplane order and match")
                return result

            def sweep(current: dict[int, int], destination: dict[int, int], rank: list[int]) -> list[int]:
                # Earlier moves take effect at add, later moves at delete. Work
                # from each end of the destination ranking so neither end crosses
                # a rule that should stay ahead of it (or behind it, respectively).
                return [idx for idx in rank if destination[idx] < current[idx]] + [
                    idx for idx in reversed(rank) if destination[idx] > current[idx]
                ]

            def seconds_left(idx: int) -> int:
                return by_idx[idx].stats.remaining_ttl_sec - int(time.monotonic() - listed_at)

            def apply(indices: list[int], orders: dict[int, int], installed: dict[int, int]) -> None:
                for idx in indices:
                    r, action = by_idx[idx], by_idx[idx].action
                    if action.ttl_sec:
                        # Moving is not renewing: keep the remaining lifetime. A rule about to expire
                        # stays: its index may already belong to a rule added here.
                        left = seconds_left(idx)
                        if left <= 1 or idx not in installed:
                            continue
                        action = replace(action, ttl_sec=left)
                    elif idx not in installed:
                        raise NotFoundError(f"Rule #{idx} not found")
                    self._raw_add_rule(RuleSpec(order=orders[idx], match=r.match, action=action))
                    self._del_unless_expired(installed[idx], action)

            old_rank, final_rank = ranked(old_orders), ranked(final_orders)
            moves = sweep(old_orders, final_orders, final_rank)
            installed = {idx: idx for idx in by_idx}
            active_keys = {(r.order, r.match) for r in rules}
            for idx in moves:
                key = (final_orders[idx], by_idx[idx].match)
                if key in active_keys:
                    # The direct sweep collides. Pack rules into an empty band
                    # in old precedence order, then sweep out in final order.
                    # A rule leaving the band takes its final precedence against
                    # every rule still in the band, even if their orders flip.
                    base = 0
                    occupied = set(old_orders.values()) | set(final_orders.values())
                    for order in sorted(occupied):
                        if order - base >= len(rules):
                            break
                        base = order + 1
                    if base + len(rules) - 1 > U32_MAX:
                        raise BackendError("No free order band for hitless reorder")
                    staging = {idx: base + i for i, idx in enumerate(old_rank)}
                    moves = sweep(staging, final_orders, final_rank)
                    apply(sweep(old_orders, staging, old_rank), staging, installed)
                    staged_indices = {r.order: r.rule_index for r in self._raw_dump_rules()}
                    installed = {idx: staged_indices[order] for idx, order in staging.items() if order in staged_indices}
                    break
                active_keys.remove((old_orders[idx], by_idx[idx].match))
                active_keys.add(key)

            apply(moves, final_orders, installed)

            final_rules = self.list_rules()
            by_key = {(r.order, r.match): r.rule_index for r in final_rules}
            for idx, order in final_orders.items():
                if (order, by_idx[idx].match) not in by_key and (
                    not by_idx[idx].action.ttl_sec or seconds_left(idx) > 1
                ):
                    raise BackendError(f"Rule #{idx} was lost while reordering; no rule was changed")
            remapped = {
                idx: by_key[(final_orders[idx], by_idx[idx].match)]
                for idx in moves
                if (final_orders[idx], by_idx[idx].match) in by_key
            }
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
        self._recovery_required = False
        self._known_ipsets: dict[int, tuple[str, set[str]]] = {}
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
        try:
            client.connect(self.client_name)
        except OSError as exc:
            self._disconnect(client)
            raise RecoveryRequiredError("Could not connect to VPP API socket") from exc
        self._vpp = client

    @property
    def recovery_required(self) -> bool:
        return self._recovery_required

    @staticmethod
    def _disconnect(client: Any) -> None:
        try:
            client.disconnect()
        except Exception:
            pass

    def _require_recovery(self) -> None:
        self._invalidate()

    def _invalidate(self) -> None:
        client, self._vpp = self._vpp, None
        self._recovery_required = True
        self._known_ipsets.clear()
        self._if_rate_prev.clear()
        if self._owns_client and client is not None:
            self._disconnect(client)

    def reconnect_and_reconcile(
        self, desired: dict[str, Any] | None = None, *, vpp_client: Any = None
    ) -> dict[str, Any]:
        """Reconnect explicitly and push committed state. Never replay the failed call.

        Only a connect or transport failure leaves normal operations gated. Once
        connected, rules which cannot be applied are skipped and listed under
        "rejected" (unmappable scrub references under "scrub_errors"), and any
        other failure to apply the state is reported as "error". If using
        externally owned PAPI clients, pass a fresh, already connected client for
        each recovery. Without a committed snapshot (fresh install) only
        reconnect; live rules configured out-of-band are then left untouched.
        """
        with self._lock:
            self._invalidate()
            result: dict[str, Any] = {"restored_rules": 0, "restored_ipsets": 0}
            try:
                if vpp_client is not None:
                    self._vpp = vpp_client
                    self._owns_client = False
                elif self._owns_client:
                    self._connect()
                else:
                    raise BackendError("Recovery requires a replacement VPP client")
            except Exception:
                self._invalidate()
                raise
            if desired is not None:
                rejected: list[dict[str, Any]] = []
                try:
                    # The live contents may be partial/unknown, so they are not a valid
                    # rollback target. Force unknown IP sets to the committed contents.
                    result = self._apply_state(desired, force_entries=True, rejected=rejected)
                    if rejected:
                        result["rejected"] = rejected
                except (OSError, RecoveryRequiredError):
                    self._invalidate()
                    raise
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
            self._recovery_required = False
            return result

    def _api_call(self, method: str, **kwargs: Any) -> Any:
        if self._vpp is None:
            raise RecoveryRequiredError("VPP unavailable; reconnect and reconcile committed state")
        try:
            return getattr(self._vpp.api, method)(**kwargs)
        except OSError as exc:
            self._invalidate()
            raise RecoveryRequiredError("VPP API connection lost; operation outcome is unknown") from exc

    def _cli(self, cmd: str) -> str:
        r = self._api_call("cli_inband", cmd=cmd)
        if r.retval != 0:
            raise BackendError(f"VPP CLI '{cmd}' failed (rv={r.retval}): {r.reply}")
        return str(r.reply)

    def close(self) -> None:
        with self._lock:
            self._invalidate()

    def _interface_names(self) -> dict[int, str]:
        return {int(sw.sw_if_index): str(sw.interface_name).rstrip("\x00")
                for sw in self._api_call("sw_interface_dump")}

    def _filtered_names(self) -> set[str]:
        out = self._cli("show fastacl interface")
        if "no interfaces" in out.lower():
            return set()
        return {name for line in out.splitlines() if (name := line.strip())}

    def interface_filters(self) -> dict[str, tuple[int, bool]]:
        # Not from list_interfaces(), whose rates cover the time since its last call.
        with self._lock:
            filtered = self._filtered_names()
            return {name: (index, name in filtered) for index, name in self._interface_names().items()}

    def _raw_dump_rules(self) -> list[RuleRecord]:
        details = self._api_call("fastacl_rule_dump")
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
        r = self._api_call(
            "fastacl_rule_add",
            order=spec.order,
            match=spec.match.to_vpp_api(),
            action=spec.action.to_vpp_api(),
        )
        if r.retval == VPP_TABLE_TOO_BIG:
            raise IncompleteBatchError(TABLE_FULL)
        if r.retval != 0:
            raise BackendError(f"fastacl_rule_add failed with retval={r.retval}")

    def _raw_add_batch(self, specs: list[RuleSpec]) -> int:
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
            r = self._api_call("fastacl_rule_add_batch", count=len(chunk), rules=chunk)
            # Callers run in a rule transaction, which removes what this and earlier chunks added.
            if r.retval == VPP_TABLE_TOO_BIG:
                raise IncompleteBatchError(TABLE_FULL)
            if r.retval != 0:
                raise IncompleteBatchError(f"VPP refused the rule batch (retval={r.retval}); no rule was changed")
            total_added += int(r.n_added)
        return total_added

    def _raw_del_rule(self, rule_index: int) -> None:
        r = self._api_call("fastacl_rule_del", rule_index=rule_index)
        if r.retval != 0:
            # Check if it didn't exist
            existing = {rec.rule_index for rec in self._raw_dump_rules()}
            if rule_index not in existing:
                raise NotFoundError(f"Rule #{rule_index} not found")
            raise BackendError(f"fastacl_rule_del({rule_index}) failed with retval={r.retval}")

    def _raw_del_all_rules(self) -> None:
        r = self._api_call("fastacl_rule_del_all")
        if r.retval != 0:
            raise BackendError(f"fastacl_rule_del_all failed with retval={r.retval}")

    def get_counters(self) -> dict[str, Any]:
        with self._lock:
            r = self._api_call("fastacl_counters_get")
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
            r = self._api_call("fastacl_counters_clear")
            if r.retval != 0:
                raise BackendError(f"fastacl_counters_clear failed with retval={r.retval}")

    def list_interfaces(self) -> list[dict[str, Any]]:
        with self._lock:
            enabled_names = self._filtered_names()
            modes = parse_show_mode(self._cli("show mode"))
            addrs = parse_show_interface_address(self._cli("show interface address"))
            stats = parse_show_interface_counters(self._cli("show interface"))
            now = time.monotonic()

            ifaces: list[dict[str, Any]] = []
            for sw in self._api_call("sw_interface_dump"):
                name = str(sw.interface_name).rstrip("\x00")
                flags = int(sw.flags)
                admin_up = bool(flags & 1)
                link_up = bool(flags & 2)
                fastacl_on = name in enabled_names
                m_info = modes.get(name, {"mode": "l3", "bridge_domain": None, "xconnect_peer": None})
                c_info = stats.get(name, {"rx_packets": 0, "rx_bytes": 0, "tx_packets": 0, "tx_bytes": 0, "drops": 0, "rx_miss": 0})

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
                        "rx_miss": c_info["rx_miss"],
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
            r = self._api_call(
                "fastacl_interface_enable_disable",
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
            ver_reply = self._api_call("show_version")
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
            r = self._api_call("fastacl_rule_stats_set", enable=bool(enable))
            if r.retval != 0:
                raise BackendError(f"fastacl_rule_stats_set failed with retval={r.retval}")

    def set_psample(self, enable: bool) -> None:
        with self._lock:
            r = self._api_call("fastacl_psample_enable", enable=bool(enable))
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_psample_enable({enable}) failed (rv={r.retval}); "
                    "is the Linux psample kernel module loaded?"
                )

    def list_ipsets(self) -> list[dict[str, Any]]:
        with self._lock:
            out: list[dict[str, Any]] = []
            for d in self._api_call("fastacl_ipset_dump"):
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

    def _ipset_entries(self, info: dict[str, Any]) -> list[str] | None:
        if not info["n_entries"]:
            return []
        cached = self._known_ipsets.get(info["set_id"])
        if cached and cached[0] == info["name"] and len(cached[1]) == info["n_entries"]:
            return sorted(cached[1])
        return None

    def _note_ipset_entries(self, info: dict[str, Any], entries: set[str]) -> None:
        self._known_ipsets[info["set_id"]] = (info["name"], set(entries))

    def _write_ipset(self, method: str, set_id: int, **kwargs: Any) -> Any:
        """Call an IP set write; record the set unless the write certainly did not happen."""
        written = True
        try:
            r = self._api_call(method, set_id=int(set_id), **kwargs)
            written = r.retval == 0
            return r
        except ValueError:  # vpp_papi could not encode the arguments, so it sent nothing
            written = False
            raise
        finally:
            if written:
                prefixes = self._written_ipsets.setdefault(int(set_id), set())
                if "prefix" in kwargs:
                    prefixes.add(kwargs["prefix"])

    def create_ipset(self, name: str, is_ip6: bool = False, *, legacy_name: bool = False) -> dict[str, Any]:
        clean = _check_new_ipset_name(name, legacy_name)
        with self._lock:
            r = self._api_call("fastacl_ipset_create", name=clean, is_ip6=bool(is_ip6))
            if r.retval != 0:
                raise BackendError(f"fastacl_ipset_create({clean!r}) failed (rv={r.retval})")
            sid = int(r.set_id)
            self._known_ipsets[sid] = (clean, set())
            self._written_ipsets.setdefault(sid, set())
            return {"set_id": sid, "name": clean, "is_ip6": bool(is_ip6), "n_entries": 0}

    def delete_ipset(self, set_id: int) -> None:
        with self._lock:
            r = self._write_ipset("fastacl_ipset_del", set_id)
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_ipset_del({set_id}) failed (rv={r.retval}); set may be in use by a rule"
                )
            self._known_ipsets.pop(set_id, None)

    def clear_ipset(self, set_id: int) -> None:
        with self._lock:
            r = self._write_ipset("fastacl_ipset_clear", set_id)
            if r.retval != 0:
                raise BackendError(f"fastacl_ipset_clear({set_id}) failed (rv={r.retval})")
            if set_id in self._known_ipsets:
                self._known_ipsets[set_id][1].clear()

    def ipset_entry_add_del(self, set_id: int, prefix: str, is_add: bool = True) -> None:
        with self._lock:
            r = self._write_ipset(
                "fastacl_ipset_entry_add_del", set_id, is_add=bool(is_add), prefix=prefix.strip()
            )
            if r.retval != 0:
                raise BackendError(
                    f"fastacl_ipset_entry_add_del({set_id}, {prefix!r}, {is_add}) failed (rv={r.retval})"
                )
            cached = self._known_ipsets.get(set_id)
            if cached is not None:
                canonical = str(ipaddress.ip_network(prefix, strict=False))
                (cached[1].add if is_add else cached[1].discard)(canonical)

    def get_scrub_config(self) -> dict[str, Any]:
        with self._lock:
            r = self._api_call("fastacl_scrub_config_get")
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
            r = self._api_call(
                "fastacl_scrub_config_set",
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
                out[cur] = {"rx_packets": 0, "rx_bytes": 0, "tx_packets": 0, "tx_bytes": 0, "drops": 0, "rx_miss": 0}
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
        ("rx-miss", "rx_miss"),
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
        for idx in [idx for idx, expires in self._rule_expires.items() if expires <= now]:
            self._raw_del_rule(idx)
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
        match = _stored_match(spec.match, {sid for sid, s in self._ipsets.items() if s["is_ip6"]})
        for r in self._rules.values():
            if r.order == spec.order and r.match == match:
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
            match=match,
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
        self._rule_expires.pop(rule_index, None)

    def _raw_del_all_rules(self) -> None:
        self._rules.clear()
        self._rule_expires.clear()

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

    def create_ipset(self, name: str, is_ip6: bool = False, *, legacy_name: bool = False) -> dict[str, Any]:
        clean = _check_new_ipset_name(name, legacy_name)
        with self._lock:
            for s in self._ipsets.values():
                if s["name"] == clean:
                    raise DuplicateRuleError(f"IP set {clean!r} already exists")
            sid = self._next_ipset_id
            self._next_ipset_id += 1
            self._ipsets[sid] = {"name": clean, "is_ip6": bool(is_ip6), "entries": set()}
            self._written_ipsets.setdefault(sid, set())
            return {"set_id": sid, "name": clean, "is_ip6": bool(is_ip6), "n_entries": 0, "entries": []}

    def delete_ipset(self, set_id: int) -> None:
        with self._lock:
            if set_id not in self._ipsets:
                raise NotFoundError(f"IP set #{set_id} not found")
            for r in self._rules.values():
                if r.match.dst_ipset_id == set_id or r.match.src_ipset_id == set_id:
                    raise BackendError(f"IP set #{set_id} is referenced by rule #{r.rule_index}")
            del self._ipsets[set_id]
            self._written_ipsets.setdefault(set_id, set())

    def clear_ipset(self, set_id: int) -> None:
        with self._lock:
            if set_id not in self._ipsets:
                raise NotFoundError(f"IP set #{set_id} not found")
            self._ipsets[set_id]["entries"].clear()
            self._written_ipsets.setdefault(set_id, set())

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
            self._written_ipsets.setdefault(set_id, set()).add(norm)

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
