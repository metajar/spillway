# SPDX-License-Identifier: Apache-2.0
"""Live GoBGP integration: managed or external gobgpd control, neighbors, unicast diversion RIB, and RFC 8955/8956 FlowSpec sync."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .models import (
    U32_MAX, U64_MAX, ActionSpec, MatchSpec, RuleSpec, ValidationError,
    _bounded_text, _check_keys, _normalize_prefix, _parse_int,
)

SESSION_STATES = {
    0: "UNKNOWN",
    1: "IDLE",
    2: "CONNECT",
    3: "ACTIVE",
    4: "OPENSENT",
    5: "OPENCONFIRM",
    6: "ESTABLISHED",
}

AFI_SAFI_NAMES = {
    (1, 1): "ipv4-unicast",
    (2, 1): "ipv6-unicast",
    (1, 133): "ipv4-flowspec",
    (2, 133): "ipv6-flowspec",
}

PROTO_TO_GOBGP = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    47: "gre",
    58: "icmp6",
    132: "sctp",
}

# Private-ASN BGP communities used internally by GoBGP export policy to scope
# routes to specific peers (64999:0 = scoped sentinel, 64999:<peer_id> = allow peer).
PEER_SCOPE_ASN = 64999
PEER_SCOPE_SENTINEL = f"{PEER_SCOPE_ASN}:0"

TCP_FLAG_LETTERS = (
    (0x01, "F"),
    (0x02, "S"),
    (0x04, "R"),
    (0x08, "P"),
    (0x10, "A"),
    (0x20, "U"),
)


def normalize_peer_ids(target_peer_ids: list[int] | None) -> list[int]:
    if target_peer_ids is None:
        return []
    if not isinstance(target_peer_ids, list) or len(target_peer_ids) > 256:
        raise ValidationError("target_peer_ids must be a list of at most 256 peer IDs")
    return sorted({_parse_int(pid, "target_peer_id", 1, 65535) for pid in target_peer_ids})


def _scope_communities_for_peers(ids: list[int]) -> list[str]:
    return [PEER_SCOPE_SENTINEL, *[f"{PEER_SCOPE_ASN}:{pid}" for pid in ids]] if ids else []


def _address(value: Any, field: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    text = _bounded_text(value, field, 128).strip()
    try:
        if "%" not in text:
            return ipaddress.ip_address(text)
    except ValueError:
        pass
    raise ValidationError(f"{field} must be an unscoped IP address")


def _neighbor_parameters(address, peer_asn, local_asn, families, ttl):
    addr = str(_address(address, "neighbor_address"))
    peer_asn = _parse_int(peer_asn, "peer_asn", 1, U32_MAX)
    local_asn = _parse_int(local_asn, "local_asn", 0, U32_MAX) if local_asn is not None else 0
    ttl = _parse_int(ttl, "ebgp_multihop_ttl", 0, 255)
    if families is None or families == []:
        families = list(AFI_SAFI_NAMES.values())
    if (not isinstance(families, list) or len(families) > len(AFI_SAFI_NAMES)
            or any(f not in AFI_SAFI_NAMES.values() for f in families)):
        raise ValidationError("families must be a list of supported address families")
    return addr, peer_asn, local_asn, families, ttl


_WELL_KNOWN_COMMUNITIES = {"internet", "no-export", "no-advertise", "local-as", "no-export-subconfed"}


def _unicast_parameters(prefix, nexthop, community, target_peer_ids):
    addr, plen, version = _normalize_prefix(prefix, "prefix")
    nh = _address(nexthop, "nexthop")
    if version == 6 and nh.version == 4:
        nh = ipaddress.IPv6Address("::1")  # Preserve the IPv6 fallback for IPv4 peer defaults.
    elif version != nh.version:
        raise ValidationError("nexthop address family must match the announced prefix")
    community = _bounded_text(community, "community", 2048).strip()
    values = [c.strip() for c in community.split(",") if c.strip()]
    if len(values) > 128:
        raise ValidationError("At most 128 communities are allowed")
    for value in values:
        if value in _WELL_KNOWN_COMMUNITIES:
            continue
        if not re.fullmatch(r"[0-9]{1,5}:[0-9]{1,5}|[0-9]{1,10}", value):
            raise ValidationError("Invalid BGP community")
        parts = [int(part) for part in value.split(":")]
        if len(parts) == 2 and max(parts) <= 65535:
            asn = parts[0]
        elif len(parts) == 1 and parts[0] <= U32_MAX:
            asn = parts[0] >> 16
        else:
            raise ValidationError("BGP community is out of range")
        if asn == PEER_SCOPE_ASN:
            raise ValidationError("BGP community is reserved for peer scoping")
    return f"{addr}/{plen}", f"ipv{version}", str(nh), community, values, normalize_peer_ids(target_peer_ids)


def _split_scope_communities(communities: list[str]) -> tuple[list[str], list[int]]:
    """Separate user-visible BGP communities from internal 64999:<id> peer-scoping tags."""
    user_comms: list[str] = []
    target_ids: list[int] = []
    prefix = f"{PEER_SCOPE_ASN}:"
    for c in communities:
        if c.startswith(prefix):
            try:
                val = int(c.split(":", 1)[1])
                if val > 0:
                    target_ids.append(val)
            except ValueError:
                pass
        else:
            user_comms.append(c)
    return user_comms, sorted(set(target_ids))


def _parse_gobgp_tcp_flags(val: Any) -> Any:
    if not isinstance(val, str):
        return val
    text = _bounded_text(val, "tcp-flags", 16).strip().upper()
    if not text:
        return None
    if not re.fullmatch(r"=?[FSRPAU]{1,6}", text):
        raise ValidationError("tcp-flags must contain only F, S, R, P, A, U and optional leading '='")
    bits = sum(bit for bit, ch in TCP_FLAG_LETTERS if ch in text)
    return {"value": bits, "mask": 63 if text.startswith("=") else bits}


class GoBGPError(RuntimeError):
    """Raised when a live GoBGP CLI/gRPC call fails."""


def _fmt_community(val: int) -> str:
    return f"{(val >> 16) & 0xFFFF}:{val & 0xFFFF}"


def _parse_numeric_ops(items: list[dict[str, Any]], max_val: int) -> tuple[int, int] | None:
    """Decode RFC 8955 numeric operator items [{op, value}, ...] into (lo, hi)."""
    if not items:
        return None
    lo = 0
    hi = max_val
    exact: int | None = None
    for item in items:
        op = int(item.get("op", 0))
        v = int(item.get("value", 0))
        lt = bool(op & 0x04)
        gt = bool(op & 0x02)
        eq = bool(op & 0x01)
        if eq and not lt and not gt:
            exact = v
        elif gt and eq:
            lo = max(lo, v)
        elif gt:
            lo = max(lo, v + 1)
        elif lt and eq:
            hi = min(hi, v)
        elif lt:
            hi = min(hi, v - 1)
    if exact is not None:
        return (exact, exact)
    if lo > hi:
        return None
    return (lo, hi)


def gobgp_flowspec_entry_to_rule(
    entry: dict[str, Any], *, is_ip6: bool = False, order: int = 100
) -> RuleSpec | None:
    """Convert a representable GoBGP path or skip a malformed/unsupported path."""
    try:
        return _decode_flowspec_entry(entry, is_ip6=is_ip6, order=order)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def _decode_flowspec_entry(entry: dict[str, Any], *, is_ip6: bool, order: int) -> RuleSpec | None:
    nlri = entry.get("nlri") or {}
    comps = nlri.get("value") or []
    if not comps:
        return None

    m: dict[str, Any] = {"ip_version": 6 if is_ip6 else 4}
    seen = set()
    for comp in comps:
        ctype = int(comp.get("type", 0))
        if ctype in seen:
            return None
        seen.add(ctype)
        val = comp.get("value")
        if ctype == 1 and isinstance(val, dict) and val.get("prefix"):
            m["dst"] = str(val["prefix"])
        elif ctype == 2 and isinstance(val, dict) and val.get("prefix"):
            m["src"] = str(val["prefix"])
        elif ctype == 3 and isinstance(val, list) and val:
            m["proto"] = int(val[0].get("value", 0))
        elif ctype == 4 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng is None:
                return None
            m["either_port"] = list(rng)
        elif ctype == 5 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng is None:
                return None
            m["dst_port"] = list(rng)
        elif ctype == 6 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng is None:
                return None
            m["src_port"] = list(rng)
        elif ctype == 7 and isinstance(val, list) and val:
            m["icmp_type"] = int(val[0].get("value", 0))
        elif ctype == 8 and isinstance(val, list) and val:
            m["icmp_code"] = int(val[0].get("value", 0))
        elif ctype == 9 and isinstance(val, list):
            tf_val = 0
            tf_mask = 0
            for item in val:
                op = int(item.get("op", 0))
                bits = int(item.get("value", 0)) & 0xFF
                is_not = bool(op & 0x02)
                tf_mask |= bits
                if not is_not:
                    tf_val |= bits
            if tf_mask:
                m["tcp_flags"] = {"value": tf_val, "mask": tf_mask}
        elif ctype == 10 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng is None:
                return None
            m["pkt_len"] = list(rng)
        elif ctype == 11 and isinstance(val, list) and val:
            m["dscp"] = int(val[0].get("value", 0)) & 0x3F
        elif ctype == 12 and isinstance(val, list) and val:
            fl = int(val[0].get("value", 0)) & 0x0F
            if not fl:
                return None
            m["fragment"] = {"flags": fl, "mask": fl}
        else:
            return None

    # Parse extended community action (type 16)
    action: dict[str, Any] = {"type": "drop"}
    for attr in entry.get("attrs") or []:
        if int(attr.get("type", 0)) != 16:
            continue
        for ec in attr.get("value") or []:
            etype = int(ec.get("type", 0))
            subtype = int(ec.get("subtype", 0))
            if etype == 128 and subtype == 6:
                rate_Bps = float(ec.get("rate", 0))
                if not math.isfinite(rate_Bps) or rate_Bps < 0:
                    return None
                if rate_Bps == 0:
                    action = {"type": "drop"}
                else:
                    action = {"type": "police", "rate_bps": max(8, int(rate_Bps * 8))}
            elif etype == 128 and subtype == 9:
                dscp = int(ec.get("dscp", 0)) & 0x3F
                action = {"type": "redirect", "set_dscp": dscp}

    return RuleSpec(order=order, match=MatchSpec.from_dict(m), action=ActionSpec.from_dict(action))


def build_gobgp_flowspec_args(spec: dict[str, Any]) -> tuple[str, list[str]]:
    """Build (afi_name, gobgp CLI tokens) for announcing/withdrawing a FlowSpec rule in GoBGP."""
    afi, tokens, _ = _prepare_flowspec(spec)
    return afi, tokens


_FLOW_ALIASES = {
    "destination": "dst", "source": "src", "protocol": "proto", "destination-port": "dst_port",
    "source-port": "src_port", "port": "either_port", "packet-length": "pkt_len", "tcp-flags": "tcp_flags",
}
_FLOW_METADATA = {"action", "order", "target_peer_ids", "install_local", "announce_gobgp", "ttl_sec", "cli"}


def _prepare_flowspec(spec: dict[str, Any]) -> tuple[str, list[str], RuleSpec]:
    if not isinstance(spec, dict):
        raise ValidationError("Expected FlowSpec JSON object")
    match_data = spec.get("match", spec)
    if not isinstance(match_data, dict):
        raise ValidationError("FlowSpec match must be an object")
    if "match" in spec:
        _check_keys(spec, _FLOW_METADATA | {"match"}, "FlowSpec")
    data: dict[str, Any] = {}
    for key, value in match_data.items():
        if match_data is spec and key in _FLOW_METADATA:
            continue
        field = _FLOW_ALIASES.get(key, key)
        if field in data:
            raise ValidationError(f"Duplicate FlowSpec match field: {field}")
        data[field] = value
    if "tcp_flags" in data:
        raw_tf = data["tcp_flags"]
        if isinstance(raw_tf, dict) and "mask" not in raw_tf:
            raw_tf = {"mask": raw_tf.get("value", 0), **raw_tf}
        data["tcp_flags"] = _parse_gobgp_tcp_flags(raw_tf)
    match = MatchSpec.from_dict(data)
    if (match.fragment or match.offsets or match.dst_ipset_id is not None or match.src_ipset_id is not None
            or match.ttl or match.ip_id or match.vlan is not None or match.substr is not None
            or match.substr_max_depth or match.negate_flags):
        raise ValidationError("FlowSpec announcement contains unsupported match conditions")

    tokens = ["match"]
    for value, name in ((match.dst, "destination"), (match.src, "source")):
        if value is not None:
            tokens.extend([name, value])
    if match.proto is not None:
        tokens.extend(["protocol", PROTO_TO_GOBGP.get(match.proto, str(match.proto))])
    for pair, name in ((match.dst_port, "destination-port"), (match.src_port, "source-port"),
                       (match.either_port, "port"), (match.pkt_len, "packet-length")):
        if pair is not None:
            lo, hi = pair
            tokens.extend([name, str(lo) if lo == hi else f">={lo}&<={hi}"])
    for value, name in ((match.icmp_type, "icmp-type"), (match.icmp_code, "icmp-code"), (match.dscp, "dscp")):
        if value is not None:
            tokens.extend([name, str(value)])
    if match.tcp_flags is not None:
        bits, mask = match.tcp_flags
        if not bits or bits & ~mask or mask & ~63:
            raise ValidationError("Unsupported FlowSpec TCP flag value/mask")
        letters = "".join(ch for bit, ch in TCP_FLAG_LETTERS if bits & bit)
        tokens.extend(["tcp-flags", f"={letters}" if mask & ~bits else letters])
    if len(tokens) == 1:
        raise ValidationError("FlowSpec announcement requires at least one match condition (e.g., dst, proto, port)")

    raw_action = spec.get("action", "drop")
    tokens.append("then")
    if isinstance(raw_action, dict) and "rate-limit" in raw_action:
        _check_keys(raw_action, {"rate-limit"}, "FlowSpec action")
        rate = _parse_int(raw_action["rate-limit"], "rate-limit", 0, U64_MAX // 8)
        action = ActionSpec(type="police", rate_bps=rate * 8) if rate else ActionSpec()
    elif isinstance(raw_action, dict) and "traffic-action" in raw_action:
        _check_keys(raw_action, {"traffic-action"}, "FlowSpec action")
        if raw_action["traffic-action"] != "discard":
            raise ValidationError("Unsupported FlowSpec traffic-action")
        action = ActionSpec()
    else:
        if isinstance(raw_action, dict):
            raw_action = {"type": "drop", **raw_action}
        action = ActionSpec.from_dict(raw_action)
    if action.type == "police" and action.rate_bps > 0:
        tokens.extend(["rate-limit", str(max(1, action.rate_bps // 8))])
    elif action.type == "redirect" and action.set_dscp is not None:
        tokens.extend(["mark", str(action.set_dscp)])
    elif action.type == "drop":
        tokens.append("discard")
    else:
        raise ValidationError("Unsupported FlowSpec action: expected drop, bit-rate policing, or DSCP marking")
    afi = f"ipv{match.ip_version}-flowspec"
    order = _parse_int(spec.get("order", 90), "order", 0, U32_MAX)
    # Local-install metadata: ingest_bgp_flowspec_json ints ttl_sec, so validate it here.
    _parse_int(spec.get("ttl_sec", 0), "ttl_sec", 0, U32_MAX)
    return afi, tokens, RuleSpec(order=order, match=match, action=action)


class GoBGPClient:
    """Live GoBGP controller talking to gobgpd via the gobgp CLI/gRPC client."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 50051,
        gobgp_bin: str | None = None,
        gobgpd_bin: str | None = None,
        managed: bool = False,
        local_asn: int = 65001,
        router_id: str = "192.0.2.1",
        listen_port: int = -1,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.gobgp_bin = gobgp_bin or os.environ.get("FASTACL_GOBGP_BIN") or shutil.which("gobgp") or "gobgp"
        self.gobgpd_bin = gobgpd_bin or os.environ.get("FASTACL_GOBGPD_BIN") or shutil.which("gobgpd") or "gobgpd"
        self.managed = managed
        self.local_asn = int(local_asn)
        self.router_id = router_id
        self.listen_port = int(listen_port)
        self._proc: subprocess.Popen[bytes] | None = None
        self._tmpdir: Path | None = None
        self._lock = threading.RLock()

        if self.managed:
            self.start_managed()

    def start_managed(self) -> None:
        """Spawn a local gobgpd process supervised by Spillway."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return
            self.close()
            try:
                self._tmpdir = Path(tempfile.mkdtemp(prefix="fastacl-gobgp-"))
                cfg_path = self._tmpdir / "gobgpd.toml"
                cfg_path.write_text(
                    f'[global.config]\n  as = {self.local_asn}\n  router-id = "{self.router_id}"\n  port = {self.listen_port}\n',
                    encoding="utf-8",
                )
                self._proc = subprocess.Popen(
                    [self.gobgpd_bin, "-f", str(cfg_path), "--api-hosts", f"{self.host}:{self.port}"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                # Wait up to 3s for gRPC API to respond
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if self._proc.poll() is not None:
                        err = (self._proc.stderr.read() if self._proc.stderr else b"").decode("utf-8", errors="replace")
                        raise GoBGPError(f"Managed gobgpd exited early: {err.strip()}")
                    try:
                        self._run(["global"], parse_json=True, timeout=max(0.01, deadline - time.monotonic()))
                        return
                    except Exception:
                        time.sleep(0.1)
                raise GoBGPError(f"Timed out waiting for managed gobgpd on {self.host}:{self.port}")
            except BaseException:
                # A failed constructor gives the caller no client to close.
                self.close()
                raise

    def close(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait()
                finally:
                    if self._proc.stderr is not None:
                        self._proc.stderr.close()
                self._proc = None
            if self._tmpdir is not None:
                shutil.rmtree(self._tmpdir, ignore_errors=True)
                self._tmpdir = None

    def _run(self, args: list[str], *, parse_json: bool = False, timeout: float = 5.0) -> Any:
        cmd = [self.gobgp_bin, "-u", self.host, "-p", str(self.port)]
        if parse_json:
            cmd.append("-j")
        cmd.extend(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            raise GoBGPError(
                f"gobgp binary not found ({self.gobgp_bin!r}); install GoBGP or run via Docker"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise GoBGPError(f"GoBGP command timed out: {' '.join(args)}") from exc

        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            raise GoBGPError(msg)

        out = proc.stdout.strip()
        if parse_json:
            if not out:
                return None
            return json.loads(out)
        return out

    def get_status(self) -> dict[str, Any]:
        """Query live gobgpd global config, neighbors, unicast RIB, and FlowSpec RIB."""
        try:
            g = self._run(["global"], parse_json=True) or {}
        except GoBGPError as exc:
            return {
                "connected": False,
                "mode": "managed" if self.managed else "external",
                "endpoint": f"{self.host}:{self.port}",
                "error": str(exc),
                "global": {"asn": self.local_asn, "router_id": self.router_id, "listen_port": self.listen_port},
                "neighbors": [],
                "unicast_rib": [],
                "flowspec_rib": [],
            }

        neighbors = self.list_neighbors()
        unicast = self.list_unicast_rib()
        flowspec = self.list_flowspec_rib()
        return {
            "connected": True,
            "mode": "managed" if self.managed else "external",
            "endpoint": f"{self.host}:{self.port}",
            "global": {
                "asn": int(g.get("asn", 0)),
                "router_id": str(g.get("router_id", "")),
                "listen_port": int(g.get("listen_port", 179)),
            },
            "neighbors": neighbors,
            "unicast_rib": unicast,
            "flowspec_rib": flowspec,
        }

    def list_neighbors(self) -> list[dict[str, Any]]:
        raw = self._run(["neighbor"], parse_json=True) or []
        out: list[dict[str, Any]] = []
        for item in raw:
            conf = item.get("conf") or {}
            state = item.get("state") or {}
            st_code = int(state.get("session_state", 0))
            fams = []
            for af in item.get("afi_safis") or []:
                fam = (af.get("config") or {}).get("family") or {}
                key = (int(fam.get("afi", 0)), int(fam.get("safi", 0)))
                if key in AFI_SAFI_NAMES:
                    fams.append(AFI_SAFI_NAMES[key])
            out.append(
                {
                    "neighbor_address": str(conf.get("neighbor_address", "")),
                    "peer_asn": int(conf.get("peer_asn", 0)),
                    "local_asn": int(conf.get("local_asn", 0)),
                    "session_state": SESSION_STATES.get(st_code, str(st_code)),
                    "families": fams,
                    "description": str(conf.get("description", "")),
                }
            )
        return out

    def add_neighbor(
        self,
        neighbor_address: str,
        peer_asn: int,
        *,
        local_asn: int | None = None,
        families: list[str] | None = None,
        ebgp_multihop_ttl: int = 0,
    ) -> None:
        addr, asn, local, fams, ttl = _neighbor_parameters(
            neighbor_address, peer_asn, local_asn, families, ebgp_multihop_ttl
        )
        args = ["neighbor", "add", addr, "as", str(asn), "family", ",".join(fams)]
        if local:
            args.extend(["local-as", str(local)])
        if ttl:
            args.extend(["ebgp-multihop-ttl", str(ttl)])
        self._run(args)

    def delete_neighbor(self, neighbor_address: str) -> None:
        addr = str(_address(neighbor_address, "neighbor_address"))
        self._run(["neighbor", "del", addr])

    def _export_policies(self) -> list[dict[str, Any]]:
        current = self._run(["global", "policy", "export"], parse_json=True) or {}
        return current.get("policies", [])

    def _require_scope(self, ids: list[int]) -> None:
        if not ids:
            return
        # After a daemon restart the RIB may accept announcements before
        # export policy has been restored. Communities alone do not restrict export.
        policies = self._export_policies()
        if len(policies) == 1:
            policy = policies[0]
            suffix = "_next" if policy.get("name") == "fastacl_peer_export_next" else ""
            statements = policy.get("statements", [])
            if policy.get("name") == "fastacl_peer_export" + suffix and statements:
                deny = statements[-1]
                allowed = {s["name"] for s in statements[:-1]}
                if (deny.get("name") == "fastacl_block_scoped" + suffix
                        and deny.get("actions", {}).get("route_action") == 2
                        and all(f"fastacl_allow_{pid}{suffix}" in allowed for pid in ids)):
                    return
        raise GoBGPError("GoBGP export policy does not cover the selected peers")

    def sync_peer_export_policy(self, peers: list[dict[str, Any]]) -> None:
        """Install/refresh GoBGP global export policy enforcing per-peer scoped announcements (64999:<peer_id>)."""
        with self._lock:
            # Build in the inactive slot. Removing the live assignment first
            # would allow scoped routes to reach every peer on a failed refresh.
            active = {p["name"] for p in self._export_policies()}
            suffix = "_next" if "fastacl_peer_export" in active else ""
            policy = "fastacl_peer_export" + suffix
            if policy in active:
                raise GoBGPError("Both Spillway export policies are active")
            block = "fastacl_block_scoped" + suffix
            scoped = "fastacl_cs_scoped" + suffix
            for cmd in (
                ["policy", "del", policy],
                ["policy", "statement", "del", block],
                ["policy", "community", "del", scoped],
            ):
                try:
                    self._run(cmd)
                except GoBGPError:
                    pass

            self._run(["policy", "community", "add", scoped, PEER_SCOPE_SENTINEL])
            self._run(["policy", "statement", "add", block])
            self._run(
                [
                    "policy",
                    "statement",
                    block,
                    "add",
                    "condition",
                    "community",
                    scoped,
                    "any",
                ]
            )
            self._run(["policy", "statement", block, "add", "action", "reject"])

            stmt_names: list[str] = []
            for p in peers:
                if not p.get("enabled", True):
                    continue
                try:
                    pid = _parse_int(p.get("id"), "peer ID", 1, 65535)
                    addr = str(_address(p.get("neighbor_address"), "neighbor_address"))
                except ValidationError:
                    continue
                ns = f"fastacl_ns_{pid}{suffix}"
                cs = f"fastacl_cs_{pid}{suffix}"
                st = f"fastacl_allow_{pid}{suffix}"
                for cmd in (
                    ["policy", "statement", "del", st],
                    ["policy", "neighbor", "del", ns],
                    ["policy", "community", "del", cs],
                ):
                    try:
                        self._run(cmd)
                    except GoBGPError:
                        pass
                self._run(["policy", "neighbor", "add", ns, addr])
                self._run(["policy", "community", "add", cs, f"{PEER_SCOPE_ASN}:{pid}"])
                self._run(["policy", "statement", "add", st])
                self._run(["policy", "statement", st, "add", "condition", "neighbor", ns, "any"])
                self._run(["policy", "statement", st, "add", "condition", "community", cs, "any"])
                self._run(["policy", "statement", st, "add", "action", "accept"])
                stmt_names.append(st)

            stmt_names.append(block)
            self._run(["policy", "add", policy, *stmt_names])
            self._run(["global", "policy", "export", "set", policy, "default", "accept"])

    def list_unicast_rib(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for afi in ("ipv4", "ipv6"):
            try:
                raw = self._run(["global", "rib", "-a", afi], parse_json=True) or {}
            except GoBGPError:
                continue
            if not isinstance(raw, dict):
                continue
            for prefix, paths in raw.items():
                if not paths:
                    continue
                p0 = paths[0]
                nh = ""
                comms: list[str] = []
                for attr in p0.get("attrs") or []:
                    atype = int(attr.get("type", 0))
                    if atype in (3, 14) and attr.get("nexthop"):
                        nh = str(attr["nexthop"])
                    elif atype == 8:
                        comms = [_fmt_community(int(c)) for c in (attr.get("communities") or [])]
                user_comms, target_peer_ids = _split_scope_communities(comms)
                out.append(
                    {
                        "afi": afi,
                        "prefix": str(prefix),
                        "nexthop": nh,
                        "communities": user_comms,
                        "target_peer_ids": target_peer_ids,
                        "best": bool(p0.get("best", False)),
                        # GoBGP names the peer of a route it has learned.
                        "local": any("peer-address" not in p for p in paths),
                    }
                )
        return out

    def announce_prefix(
        self,
        prefix: str,
        *,
        nexthop: str = "192.0.2.1",
        community: str = "65001:666",
        target_peer_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        cidr, afi, nh, community, all_comms, ids = _unicast_parameters(prefix, nexthop, community, target_peer_ids)
        args = ["global", "rib", "-a", afi, "add", cidr, "nexthop", nh]
        self._require_scope(ids)
        all_comms.extend(_scope_communities_for_peers(ids))
        if all_comms:
            args.extend(["community", ",".join(all_comms)])
        self._run(args)
        return {
            "action": "announce",
            "afi": afi,
            "prefix": cidr,
            "nexthop": nh,
            "community": community,
            "target_peer_ids": ids,
        }

    def withdraw_prefix(self, prefix: str) -> dict[str, Any]:
        addr, plen, version = _normalize_prefix(prefix, "prefix")
        cidr, afi = f"{addr}/{plen}", f"ipv{version}"
        self._run(["global", "rib", "-a", afi, "del", cidr])
        return {"action": "withdraw", "afi": afi, "prefix": cidr}

    def list_flowspec_rib(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for afi, is_ip6 in (("ipv4-flowspec", False), ("ipv6-flowspec", True)):
            try:
                raw = self._run(["global", "rib", "-a", afi], parse_json=True) or {}
            except GoBGPError:
                continue
            if not isinstance(raw, dict):
                continue
            for key, paths in raw.items():
                if not paths:
                    continue
                spec = gobgp_flowspec_entry_to_rule(paths[0], is_ip6=is_ip6)
                raw_comms: list[str] = []
                for attr in paths[0].get("attrs") or []:
                    if int(attr.get("type", 0)) == 8:
                        raw_comms = [_fmt_community(int(c)) for c in (attr.get("communities") or [])]
                user_comms, target_peer_ids = _split_scope_communities(raw_comms)
                out.append(
                    {
                        "afi": afi,
                        "nlri": str(key),
                        "rule": spec.to_dict() if spec else None,
                        "communities": user_comms,
                        "target_peer_ids": target_peer_ids,
                    }
                )
        return out

    def announce_flowspec(
        self, spec: dict[str, Any], *, target_peer_ids: list[int] | None = None
    ) -> dict[str, Any]:
        afi, tokens = build_gobgp_flowspec_args(spec)
        t_ids = normalize_peer_ids(target_peer_ids if target_peer_ids is not None else spec.get("target_peer_ids"))
        self._require_scope(t_ids)
        scope_comms = _scope_communities_for_peers(t_ids)
        extra: list[str] = []
        if scope_comms:
            extra.extend(["community", ",".join(scope_comms)])
        self._run(["global", "rib", "-a", afi, "add"] + tokens + extra)
        return {
            "action": "announce",
            "afi": afi,
            "target_peer_ids": t_ids,
            "command": f"gobgp global rib -a {afi} add {' '.join(tokens + extra)}",
        }

    def withdraw_flowspec(self, spec: dict[str, Any]) -> dict[str, Any]:
        afi, tokens = build_gobgp_flowspec_args(spec)
        self._run(["global", "rib", "-a", afi, "del"] + tokens)
        return {"action": "withdraw", "afi": afi, "command": f"gobgp global rib -a {afi} del {' '.join(tokens)}"}

    def pull_flowspec_rules(self, *, order_start: int = 90) -> list[RuleSpec]:
        """Read all live RFC 8955/8956 FlowSpec routes from GoBGP RIB and return FastACL RuleSpecs."""
        rules: list[RuleSpec] = []
        order = order_start
        for afi, is_ip6 in (("ipv4-flowspec", False), ("ipv6-flowspec", True)):
            try:
                raw = self._run(["global", "rib", "-a", afi], parse_json=True) or {}
            except GoBGPError:
                continue
            if not isinstance(raw, dict):
                continue
            for _, paths in raw.items():
                if not paths:
                    continue
                spec = gobgp_flowspec_entry_to_rule(paths[0], is_ip6=is_ip6, order=order)
                if spec is not None:
                    rules.append(spec)
                    order += 1
        return rules


class MockGoBGPClient(GoBGPClient):
    """In-memory GoBGP simulator for --backend mock mode when gobgpd is not running."""

    def __init__(self, *, local_asn: int = 65001, router_id: str = "192.0.2.1") -> None:
        self.host = "127.0.0.1"
        self.port = 50051
        self.managed = False
        self.local_asn = local_asn
        self.router_id = router_id
        self.listen_port = 179
        self._lock = threading.RLock()
        self._neighbors: dict[str, dict[str, Any]] = {}
        self._unicast: dict[str, dict[str, Any]] = {}
        self._flowspec: list[dict[str, Any]] = []

    def close(self) -> None:
        return

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connected": True,
                "mode": "simulator",
                "endpoint": "mock://gobgpd:50051",
                "global": {
                    "asn": self.local_asn,
                    "router_id": self.router_id,
                    "listen_port": self.listen_port,
                },
                "neighbors": list(self._neighbors.values()),
                "unicast_rib": list(self._unicast.values()),
                "flowspec_rib": list(self._flowspec),
            }

    def list_neighbors(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._neighbors.values())

    def add_neighbor(
        self,
        neighbor_address: str,
        peer_asn: int,
        *,
        local_asn: int | None = None,
        families: list[str] | None = None,
        ebgp_multihop_ttl: int = 0,
    ) -> None:
        addr, asn, local, fams, _ = _neighbor_parameters(
            neighbor_address, peer_asn, local_asn, families, ebgp_multihop_ttl
        )
        with self._lock:
            self._neighbors[addr] = {
                "neighbor_address": addr,
                "peer_asn": asn,
                "local_asn": local or self.local_asn,
                "session_state": "ESTABLISHED",
                "families": fams,
                "description": "",
            }

    def delete_neighbor(self, neighbor_address: str) -> None:
        addr = str(_address(neighbor_address, "neighbor_address"))
        with self._lock:
            self._neighbors.pop(addr, None)

    def sync_peer_export_policy(self, peers: list[dict[str, Any]]) -> None:
        return

    def list_unicast_rib(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._unicast.values())

    def announce_prefix(
        self,
        prefix: str,
        *,
        nexthop: str = "192.0.2.1",
        community: str = "65001:666",
        target_peer_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        cidr, afi, nh, community, communities, t_ids = _unicast_parameters(prefix, nexthop, community, target_peer_ids)
        with self._lock:
            self._unicast[cidr] = {
                "afi": afi,
                "prefix": cidr,
                "nexthop": nh,
                "communities": communities,
                "target_peer_ids": t_ids,
                "best": True,
                "local": True,
            }
        return {
            "action": "announce",
            "afi": afi,
            "prefix": cidr,
            "nexthop": nh,
            "community": community,
            "target_peer_ids": t_ids,
        }

    def withdraw_prefix(self, prefix: str) -> dict[str, Any]:
        addr, plen, version = _normalize_prefix(prefix, "prefix")
        cidr, afi = f"{addr}/{plen}", f"ipv{version}"
        with self._lock:
            self._unicast.pop(cidr, None)
        return {"action": "withdraw", "afi": afi, "prefix": cidr}

    def list_flowspec_rib(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._flowspec)

    def announce_flowspec(
        self, spec: dict[str, Any], *, target_peer_ids: list[int] | None = None
    ) -> dict[str, Any]:
        afi, tokens, rule_spec = _prepare_flowspec(spec)
        t_ids = normalize_peer_ids(target_peer_ids if target_peer_ids is not None else spec.get("target_peer_ids"))
        with self._lock:
            self._flowspec = [f for f in self._flowspec if f["nlri"] != " ".join(tokens)]
            self._flowspec.append(
                {
                    "afi": afi,
                    "nlri": " ".join(tokens),
                    "rule": rule_spec.to_dict(),
                    "communities": [],
                    "target_peer_ids": t_ids,
                }
            )
        return {
            "action": "announce",
            "afi": afi,
            "target_peer_ids": t_ids,
            "command": f"gobgp global rib -a {afi} add {' '.join(tokens)}",
        }

    def withdraw_flowspec(self, spec: dict[str, Any]) -> dict[str, Any]:
        afi, tokens = build_gobgp_flowspec_args(spec)
        with self._lock:
            self._flowspec = [f for f in self._flowspec if f["nlri"] != " ".join(tokens)]
        return {"action": "withdraw", "afi": afi, "command": f"gobgp global rib -a {afi} del {' '.join(tokens)}"}

    def pull_flowspec_rules(self, *, order_start: int = 90) -> list[RuleSpec]:
        with self._lock:
            out: list[RuleSpec] = []
            for idx, entry in enumerate(self._flowspec):
                if entry.get("rule"):
                    r = dict(entry["rule"])
                    r["order"] = order_start + idx
                    out.append(RuleSpec.from_dict(r))
            return out
