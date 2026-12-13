# SPDX-License-Identifier: Apache-2.0
"""Live GoBGP integration: managed or external gobgpd control, neighbors, unicast diversion RIB, and RFC 8955/8956 FlowSpec sync."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .models import ActionSpec, MatchSpec, RuleSpec, ValidationError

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


def _scope_communities_for_peers(target_peer_ids: list[int] | None) -> list[str]:
    if not target_peer_ids:
        return []
    ids = sorted({int(pid) for pid in target_peer_ids if int(pid) > 0})
    if not ids:
        return []
    return [PEER_SCOPE_SENTINEL, *[f"{PEER_SCOPE_ASN}:{pid}" for pid in ids]]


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


def _format_gobgp_tcp_flags(val: Any) -> str | None:
    if val is None or str(val).strip() == "":
        return None
    if isinstance(val, str):
        s = val.strip().upper()
        return s if s else None
    if isinstance(val, dict):
        bits = int(val.get("value", 0))
        mask = int(val.get("mask", bits))
        letters = "".join(ch for bit, ch in TCP_FLAG_LETTERS if bits & bit)
        if not letters:
            return None
        return f"={letters}" if (mask & ~bits) else letters
    return None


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
    """Convert a single GoBGP `-j global rib -a ipv4/6-flowspec` path object into a FastACL RuleSpec."""
    nlri = entry.get("nlri") or {}
    comps = nlri.get("value") or []
    if not comps:
        return None

    m: dict[str, Any] = {"ip_version": 6 if is_ip6 else 4}
    for comp in comps:
        ctype = int(comp.get("type", 0))
        val = comp.get("value")
        if ctype == 1 and isinstance(val, dict) and val.get("prefix"):
            m["dst"] = str(val["prefix"])
        elif ctype == 2 and isinstance(val, dict) and val.get("prefix"):
            m["src"] = str(val["prefix"])
        elif ctype == 3 and isinstance(val, list) and val:
            m["proto"] = int(val[0].get("value", 0))
        elif ctype == 4 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng:
                m["either_port"] = list(rng)
        elif ctype == 5 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng:
                m["dst_port"] = list(rng)
        elif ctype == 6 and isinstance(val, list):
            rng = _parse_numeric_ops(val, 65535)
            if rng:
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
            if rng:
                m["pkt_len"] = list(rng)
        elif ctype == 11 and isinstance(val, list) and val:
            m["dscp"] = int(val[0].get("value", 0)) & 0x3F
        elif ctype == 12 and isinstance(val, list) and val:
            fl = int(val[0].get("value", 0)) & 0x0F
            if fl:
                m["fragment"] = {"flags": fl, "mask": fl}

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
                if rate_Bps <= 0:
                    action = {"type": "drop"}
                else:
                    action = {"type": "police", "rate_bps": max(8, int(rate_Bps * 8))}
            elif etype == 128 and subtype == 9:
                dscp = int(ec.get("dscp", 0)) & 0x3F
                action = {"type": "redirect", "set_dscp": dscp}

    return RuleSpec(order=order, match=MatchSpec.from_dict(m), action=ActionSpec.from_dict(action))


def build_gobgp_flowspec_args(spec: dict[str, Any]) -> tuple[str, list[str]]:
    """Build (afi_name, gobgp CLI tokens) for announcing/withdrawing a FlowSpec rule in GoBGP."""
    m = spec.get("match", spec)
    a = spec.get("action", {"type": "drop"})

    dst = m.get("dst") or m.get("destination")
    src = m.get("src") or m.get("source")
    is_ip6 = bool(m.get("is_ip6") or m.get("ip_version") == 6)
    if dst and ":" in str(dst):
        is_ip6 = True
    if src and ":" in str(src):
        is_ip6 = True

    afi = "ipv6-flowspec" if is_ip6 else "ipv4-flowspec"
    match_tokens: list[str] = ["match"]
    if dst:
        net = ipaddress.ip_network(str(dst), strict=False)
        match_tokens.extend(["destination", f"{net.network_address}/{net.prefixlen}"])
    if src:
        net = ipaddress.ip_network(str(src), strict=False)
        match_tokens.extend(["source", f"{net.network_address}/{net.prefixlen}"])

    proto = m.get("proto", m.get("protocol"))
    if proto is not None and str(proto).strip() != "":
        pnum = int(proto)
        match_tokens.extend(["protocol", PROTO_TO_GOBGP.get(pnum, str(pnum))])

    def _port_expr(val: Any) -> str:
        if isinstance(val, (list, tuple)):
            return f"={val[0]}" if val[0] == val[1] else f">={val[0]}&<={val[1]}"
        s = str(val).strip()
        if "-" in s:
            lo, hi = s.split("-", 1)
            return f">={lo.strip()}&<={hi.strip()}"
        return s

    for field, kw in (
        ("dst_port", "destination-port"),
        ("destination-port", "destination-port"),
        ("src_port", "source-port"),
        ("source-port", "source-port"),
        ("either_port", "port"),
        ("pkt_len", "packet-length"),
        ("packet-length", "packet-length"),
    ):
        v = m.get(field)
        if v is not None and str(v).strip() != "":
            match_tokens.extend([kw, _port_expr(v)])

    if m.get("icmp_type") is not None and str(m.get("icmp_type")).strip() != "":
        match_tokens.extend(["icmp-type", str(int(m["icmp_type"]))])
    if m.get("icmp_code") is not None and str(m.get("icmp_code")).strip() != "":
        match_tokens.extend(["icmp-code", str(int(m["icmp_code"]))])
    if m.get("dscp") is not None and str(m.get("dscp")).strip() != "":
        match_tokens.extend(["dscp", str(int(m["dscp"]))])
    tf = _format_gobgp_tcp_flags(m.get("tcp_flags", m.get("tcp-flags")))
    if tf:
        match_tokens.extend(["tcp-flags", tf])

    if len(match_tokens) == 1:
        raise ValidationError("FlowSpec announcement requires at least one match condition (e.g., dst, proto, port)")

    # Action tokens
    then_tokens = ["then"]
    act_type = a.get("type", "drop") if isinstance(a, dict) else str(a)
    if isinstance(a, dict) and "rate-limit" in a:
        rl = int(a["rate-limit"])
        if rl <= 0:
            then_tokens.append("discard")
        else:
            then_tokens.extend(["rate-limit", str(rl)])
    elif act_type == "police" and isinstance(a, dict) and int(a.get("rate_bps", 0)) > 0:
        then_tokens.extend(["rate-limit", str(max(1, int(a["rate_bps"]) // 8))])
    elif act_type == "redirect" and isinstance(a, dict) and a.get("set_dscp") is not None:
        then_tokens.extend(["mark", str(int(a["set_dscp"]))])
    else:
        then_tokens.append("discard")

    return afi, match_tokens + then_tokens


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
                    self._run(["global"], parse_json=True)
                    return
                except Exception:
                    time.sleep(0.1)
            raise GoBGPError(f"Timed out waiting for managed gobgpd on {self.host}:{self.port}")

    def close(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=3)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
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
        addr = str(ipaddress.ip_address(neighbor_address.strip()))
        fams = families or ["ipv4-unicast", "ipv6-unicast", "ipv4-flowspec", "ipv6-flowspec"]
        args = ["neighbor", "add", addr, "as", str(int(peer_asn)), "family", ",".join(fams)]
        if local_asn:
            args.extend(["local-as", str(int(local_asn))])
        if ebgp_multihop_ttl and ebgp_multihop_ttl > 0:
            args.extend(["ebgp-multihop-ttl", str(int(ebgp_multihop_ttl))])
        self._run(args)

    def delete_neighbor(self, neighbor_address: str) -> None:
        addr = str(ipaddress.ip_address(neighbor_address.strip()))
        self._run(["neighbor", "del", addr])

    def sync_peer_export_policy(self, peers: list[dict[str, Any]]) -> None:
        """Install/refresh GoBGP global export policy enforcing per-peer scoped announcements (64999:<peer_id>)."""
        with self._lock:
            for cmd in (
                ["global", "policy", "export", "del", "fastacl_peer_export"],
                ["policy", "del", "fastacl_peer_export"],
                ["policy", "statement", "del", "fastacl_block_scoped"],
                ["policy", "community", "del", "fastacl_cs_scoped"],
            ):
                try:
                    self._run(cmd)
                except GoBGPError:
                    pass

            self._run(["policy", "community", "add", "fastacl_cs_scoped", PEER_SCOPE_SENTINEL])
            self._run(["policy", "statement", "add", "fastacl_block_scoped"])
            self._run(
                [
                    "policy",
                    "statement",
                    "fastacl_block_scoped",
                    "add",
                    "condition",
                    "community",
                    "fastacl_cs_scoped",
                    "any",
                ]
            )
            self._run(["policy", "statement", "fastacl_block_scoped", "add", "action", "reject"])

            stmt_names: list[str] = []
            for p in peers:
                pid = int(p.get("id", 0))
                addr = str(p.get("neighbor_address", "")).strip()
                if pid <= 0 or not addr or not p.get("enabled", True):
                    continue
                try:
                    addr = str(ipaddress.ip_address(addr))
                except ValueError:
                    continue
                ns = f"fastacl_ns_{pid}"
                cs = f"fastacl_cs_{pid}"
                st = f"fastacl_allow_{pid}"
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

            stmt_names.append("fastacl_block_scoped")
            self._run(["policy", "add", "fastacl_peer_export", *stmt_names])
            self._run(["global", "policy", "export", "set", "fastacl_peer_export", "default", "accept"])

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
        net = ipaddress.ip_network(prefix.strip(), strict=False)
        cidr = f"{net.network_address}/{net.prefixlen}"
        afi = "ipv6" if net.version == 6 else "ipv4"
        nh = nexthop.strip()
        if net.version == 6 and ":" not in nh:
            nh = "::1"
        args = ["global", "rib", "-a", afi, "add", cidr, "nexthop", nh]
        all_comms: list[str] = []
        if community and community.strip():
            all_comms.extend([c.strip() for c in community.split(",") if c.strip()])
        all_comms.extend(_scope_communities_for_peers(target_peer_ids))
        if all_comms:
            args.extend(["community", ",".join(all_comms)])
        self._run(args)
        return {
            "action": "announce",
            "afi": afi,
            "prefix": cidr,
            "nexthop": nh,
            "community": community.strip(),
            "target_peer_ids": sorted({int(i) for i in (target_peer_ids or []) if int(i) > 0}),
        }

    def withdraw_prefix(self, prefix: str) -> dict[str, Any]:
        net = ipaddress.ip_network(prefix.strip(), strict=False)
        cidr = f"{net.network_address}/{net.prefixlen}"
        afi = "ipv6" if net.version == 6 else "ipv4"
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
        t_ids = target_peer_ids if target_peer_ids is not None else spec.get("target_peer_ids")
        scope_comms = _scope_communities_for_peers(t_ids)
        extra: list[str] = []
        if scope_comms:
            extra.extend(["community", ",".join(scope_comms)])
        self._run(["global", "rib", "-a", afi, "add"] + tokens + extra)
        return {
            "action": "announce",
            "afi": afi,
            "target_peer_ids": sorted({int(i) for i in (t_ids or []) if int(i) > 0}),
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
        addr = str(ipaddress.ip_address(neighbor_address.strip()))
        with self._lock:
            self._neighbors[addr] = {
                "neighbor_address": addr,
                "peer_asn": int(peer_asn),
                "local_asn": int(local_asn or self.local_asn),
                "session_state": "ESTABLISHED",
                "families": families or ["ipv4-unicast", "ipv6-unicast", "ipv4-flowspec", "ipv6-flowspec"],
                "description": "",
            }

    def delete_neighbor(self, neighbor_address: str) -> None:
        addr = str(ipaddress.ip_address(neighbor_address.strip()))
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
        net = ipaddress.ip_network(prefix.strip(), strict=False)
        cidr = f"{net.network_address}/{net.prefixlen}"
        afi = "ipv6" if net.version == 6 else "ipv4"
        t_ids = sorted({int(i) for i in (target_peer_ids or []) if int(i) > 0})
        with self._lock:
            self._unicast[cidr] = {
                "afi": afi,
                "prefix": cidr,
                "nexthop": nexthop.strip(),
                "communities": [community.strip()] if community.strip() else [],
                "target_peer_ids": t_ids,
                "best": True,
            }
        return {
            "action": "announce",
            "afi": afi,
            "prefix": cidr,
            "nexthop": nexthop.strip(),
            "community": community.strip(),
            "target_peer_ids": t_ids,
        }

    def withdraw_prefix(self, prefix: str) -> dict[str, Any]:
        net = ipaddress.ip_network(prefix.strip(), strict=False)
        cidr = f"{net.network_address}/{net.prefixlen}"
        afi = "ipv6" if net.version == 6 else "ipv4"
        with self._lock:
            self._unicast.pop(cidr, None)
        return {"action": "withdraw", "afi": afi, "prefix": cidr}

    def list_flowspec_rib(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._flowspec)

    def announce_flowspec(
        self, spec: dict[str, Any], *, target_peer_ids: list[int] | None = None
    ) -> dict[str, Any]:
        afi, tokens = build_gobgp_flowspec_args(spec)
        t_ids = sorted(
            {
                int(i)
                for i in (target_peer_ids if target_peer_ids is not None else (spec.get("target_peer_ids") or []))
                if int(i) > 0
            }
        )
        m_in = spec.get("match", spec)
        m: dict[str, Any] = {}
        if m_in.get("destination") or m_in.get("dst"):
            m["dst"] = m_in.get("destination") or m_in.get("dst")
        if m_in.get("source") or m_in.get("src"):
            m["src"] = m_in.get("source") or m_in.get("src")
        if m_in.get("protocol") is not None or m_in.get("proto") is not None:
            m["proto"] = m_in.get("protocol", m_in.get("proto"))
        if m_in.get("destination-port") is not None or m_in.get("dst_port") is not None:
            m["dst_port"] = m_in.get("destination-port", m_in.get("dst_port"))
        if m_in.get("source-port") is not None or m_in.get("src_port") is not None:
            m["src_port"] = m_in.get("source-port", m_in.get("src_port"))
        if m_in.get("port") is not None or m_in.get("either_port") is not None:
            m["either_port"] = m_in.get("port", m_in.get("either_port"))
        if m_in.get("packet-length") is not None or m_in.get("pkt_len") is not None:
            m["pkt_len"] = m_in.get("packet-length", m_in.get("pkt_len"))
        if m_in.get("dscp") is not None:
            m["dscp"] = m_in["dscp"]
        if m_in.get("tcp-flags") is not None or m_in.get("tcp_flags") is not None:
            m["tcp_flags"] = m_in.get("tcp-flags", m_in.get("tcp_flags"))

        raw_act = spec.get("action", {"type": "drop"})
        if isinstance(raw_act, dict) and "rate-limit" in raw_act:
            rate_val = int(raw_act["rate-limit"])
            act_dict: dict[str, Any] = (
                {"type": "drop"} if rate_val == 0 else {"type": "police", "rate_bps": rate_val * 8}
            )
        elif isinstance(raw_act, dict) and raw_act.get("traffic-action") == "discard":
            act_dict = {"type": "drop"}
        else:
            act_dict = raw_act if isinstance(raw_act, dict) else {"type": str(raw_act)}

        rule_spec = RuleSpec.from_dict(
            {
                "order": int(spec.get("order", 90)),
                "match": m,
                "action": act_dict,
            }
        )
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
