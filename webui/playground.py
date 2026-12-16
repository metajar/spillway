# SPDX-License-Identifier: Apache-2.0
"""Interactive Packet Playground (rule evaluator + hex highlighter) & Auto-Signature Finder."""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
from typing import Any

from .models import (
    FRAG_DF,
    FRAG_FF,
    FRAG_ISF,
    FRAG_LF,
    MATCH_DSCP,
    MATCH_DST_IPSET,
    MATCH_DST_PORT,
    MATCH_DST_PREFIX,
    MATCH_EITHER_PORT,
    MATCH_FRAGMENT,
    MATCH_ICMP_CODE,
    MATCH_ICMP_TYPE,
    MATCH_IP_ID,
    MATCH_OFFSET,
    MATCH_PKT_LEN,
    MATCH_PROTO,
    MATCH_SRC_IPSET,
    MATCH_SRC_PREFIX,
    MATCH_SRC_PORT,
    MATCH_SUBSTR,
    MATCH_TCP_FLAGS,
    MATCH_TTL,
    MATCH_VLAN,
    MAX_OFFSET_TERMS,
    MatchSpec,
    OffsetTerm,
    RuleRecord,
    RuleSpec,
    U32_MAX,
    ValidationError,
    _bounded_text,
    _check_keys,
    _parse_bool,
    _parse_int,
    format_cli_rule,
)


# 65,535-byte IPv6 payload, IPv6 header and one tagged Ethernet header.
MAX_RAW_BYTES = 65535 + 40 + 18
MAX_HEX_CHARS = MAX_RAW_BYTES * 3
MAX_SIGNATURE_SAMPLES = 256
MAX_SIGNATURE_BYTES = 1024 * 1024
MAX_TRACE_RULES = 4096
MAX_TRACE_IPSET_ENTRIES = 100_000
_PACKET_FIELDS = {
    "raw_hex", "tunnel_decap", "src_ip", "dst_ip", "proto", "src_port", "dst_port", "ttl", "ip_id",
    "dscp", "tcp_flags", "icmp_type", "icmp_code", "fragment_flags", "vlan", "payload_hex",
    "payload_text", "pkt_len",
}


def _clean_hex(text: str) -> bytes:
    text = _bounded_text(text, "packet hex", MAX_HEX_CHARS)
    # Accept whitespace and conventional byte separators, not arbitrary text.
    cleaned = re.sub(r"[ \t\r\n:-]", "", text)
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValidationError("Invalid packet hex: expected complete hexadecimal bytes") from exc
    if len(raw) > MAX_RAW_BYTES:
        raise ValidationError(f"Raw packet exceeds {MAX_RAW_BYTES} bytes")
    return raw


def _build_synthetic_packet(spec: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """Build raw L3+L4+payload bytes and parsed metadata from structured JSON fields."""
    def address_text(key: str, default: str) -> str:
        raw = spec.get(key)
        text = default if raw in (None, "") else _bounded_text(raw, key, 128).strip()
        if "%" in text:
            raise ValidationError(f"{key} must be an unscoped IP address")
        return text

    src_str = address_text("src_ip", "203.0.113.55")
    dst_str = address_text("dst_ip", "198.51.100.10")
    try:
        src_addr = ipaddress.ip_address(src_str)
        dst_addr = ipaddress.ip_address(dst_str)
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {exc}") from exc
    if src_addr.version != dst_addr.version:
        raise ValidationError("src_ip and dst_ip must have the same IP version")

    is_ip6 = src_addr.version == 6
    def number(key: str, default: int, hi: int) -> int:
        return _parse_int(spec.get(key, default), key, 0, hi)

    proto = number("proto", 17, 255)
    sport = number("src_port", 12345, 65535)
    dport = number("dst_port", 53, 65535)
    ttl = number("ttl", 64, 255)
    ip_id = number("ip_id", 0x1234, 65535)
    dscp = number("dscp", 0, 63)
    tcp_flags = number("tcp_flags", 0x02, 255)
    icmp_type = number("icmp_type", 8, 255)
    icmp_code = number("icmp_code", 0, 255)
    frag_flags = number("fragment_flags", 0, 15)
    vlan_id = number("vlan", 0, 4095) if spec.get("vlan") not in (None, "") else None
    pkt_max = 65535 + (40 if is_ip6 else 0)
    want_len = number("pkt_len", 0, pkt_max) if spec.get("pkt_len") not in (None, "") else 0

    payload_hex = spec.get("payload_hex")
    payload_text = spec.get("payload_text")
    payload = _clean_hex(payload_hex) if payload_hex is not None else b""
    if payload_text is not None:
        text = _bounded_text(payload_text, "payload_text", 65535)
        if not payload_hex:
            try:
                payload = text.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValidationError("payload_text must be valid UTF-8") from exc
    transport_len = 20 if proto == 6 else 8 if proto in (1, 17, 58) else 0
    ip_len = 40 if is_ip6 else 20
    if ip_len + transport_len + len(payload) > pkt_max:
        raise ValidationError("Synthetic payload exceeds the IP packet length limit")

    # Build L4
    if proto == 17:  # UDP
        l4 = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, 8 + len(payload), 0) + payload
        l4_hdr_len = 8
    elif proto == 6:  # TCP
        l4 = (
            struct.pack(
                "!HHIIBBHHH",
                sport & 0xFFFF,
                dport & 0xFFFF,
                0x11223344,
                0,
                0x50,
                tcp_flags,
                65535,
                0,
                0,
            )
            + payload
        )
        l4_hdr_len = 20
    elif proto in (1, 58):  # ICMP / ICMPv6
        l4 = struct.pack("!BBHI", icmp_type, icmp_code, 0, 0) + payload
        l4_hdr_len = 8
    else:
        l4 = payload
        l4_hdr_len = 0

    # Build L3
    if not is_ip6:
        tot_len = 20 + len(l4)
        if want_len > tot_len:
            pad = b"\x00" * (want_len - tot_len)
            l4 += pad
            payload += pad
            tot_len = want_len
        flags_frag = 0
        if frag_flags & FRAG_DF:
            flags_frag |= 0x4000
        if frag_flags & FRAG_FF:
            flags_frag |= 0x2000
        if frag_flags & (FRAG_ISF | FRAG_LF):
            flags_frag |= 1  # non-zero fragment offset
            if not (frag_flags & FRAG_LF):
                flags_frag |= 0x2000
        l3_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            dscp << 2,
            tot_len & 0xFFFF,
            ip_id,
            flags_frag,
            ttl,
            proto & 0xFF,
            0,
            src_addr.packed,
            dst_addr.packed,
        )
        l3_hdr_len = 20
    else:
        plen = len(l4)
        if want_len > 40 + plen:
            pad = b"\x00" * (want_len - 40 - plen)
            l4 += pad
            payload += pad
            plen = len(l4)
        vtcfl = (6 << 28) | ((dscp << 2) << 20)
        l3_hdr = struct.pack(
            "!IHBB16s16s",
            vtcfl,
            plen & 0xFFFF,
            proto & 0xFF,
            ttl,
            src_addr.packed,
            dst_addr.packed,
        )
        l3_hdr_len = 40

    raw = l3_hdr + l4
    meta = {
        "is_ip6": is_ip6,
        "src_ip": str(src_addr),
        "dst_ip": str(dst_addr),
        "proto": proto,
        "src_port": sport if proto in (6, 17) else None,
        "dst_port": dport if proto in (6, 17) else None,
        "tcp_flags": tcp_flags if proto == 6 else None,
        "icmp_type": icmp_type if proto in (1, 58) else None,
        "icmp_code": icmp_code if proto in (1, 58) else None,
        "ttl": ttl,
        "ip_id": ip_id if not is_ip6 else 0,
        "dscp": dscp,
        "vlan": vlan_id,
        "fragment_flags": frag_flags,
        "pkt_len": len(raw),
        "l3_offset": 0,
        "l4_offset": l3_hdr_len,
        "payload_offset": l3_hdr_len + l4_hdr_len,
        "l3_bytes": raw,
        "l4_bytes": l4 if not (frag_flags & FRAG_ISF) else b"",
        "payload_bytes": payload if not (frag_flags & FRAG_ISF) else b"",
    }
    return raw, meta


def parse_raw_packet(raw_hex: str, tunnel_decap: bool = False) -> tuple[bytes, dict[str, Any]]:
    """Parse raw Ethernet or IPv4/IPv6 hex into packet metadata matching fastacl_node.c."""
    raw = _clean_hex(raw_hex)
    if len(raw) < 20:
        raise ValidationError("Raw packet hex must be at least 20 bytes (IPv4 header)")

    ofs = 0
    vlan_id: int | None = None

    # Auto-detect Ethernet frame vs bare IP header
    first_nibble = raw[0] >> 4
    looks_like_eth = False
    if len(raw) >= 34:
        etype = struct.unpack("!H", raw[12:14])[0]
        if etype in (0x0800, 0x86DD, 0x8100, 0x88A8):
            looks_like_eth = True
    if looks_like_eth or first_nibble not in (4, 6):
        if len(raw) < 14:
            raise ValidationError("Truncated Ethernet frame")
        etype = struct.unpack("!H", raw[12:14])[0]
        ofs = 14
        if etype in (0x8100, 0x88A8) and len(raw) >= ofs + 4:
            tci, etype = struct.unpack("!HH", raw[ofs : ofs + 4])
            vlan_id = tci & 0x0FFF
            ofs += 4
        if etype not in (0x0800, 0x86DD):
            raise ValidationError(f"Unsupported EtherType 0x{etype:04x}; expected IPv4/IPv6")

    def _parse_l3(start: int) -> dict[str, Any]:
        buf = raw[start:]
        if len(buf) < 20:
            raise ValidationError("Truncated L3 header")
        ver = buf[0] >> 4
        if ver == 4:
            ihl = (buf[0] & 0x0F) * 4
            if ihl < 20 or len(buf) < ihl:
                raise ValidationError("Invalid IPv4 header length")
            dscp = buf[1] >> 2
            claimed_len, ip_id, ff, ttl, proto = struct.unpack("!HHHBB", buf[2:10])
            src_ip = socket.inet_ntop(socket.AF_INET, buf[12:16])
            dst_ip = socket.inet_ntop(socket.AF_INET, buf[16:20])
            df = bool(ff & 0x4000)
            mf = bool(ff & 0x2000)
            frag_off = ff & 0x1FFF
            frag_flags = 0
            if df:
                frag_flags |= FRAG_DF
            if frag_off:
                frag_flags |= FRAG_ISF
            if mf and not frag_off:
                frag_flags |= FRAG_FF
            if not mf and frag_off:
                frag_flags |= FRAG_LF
            l3_len = min(claimed_len, len(buf))
            l4_start = start + ihl
            l4_bytes = buf[ihl:l3_len] if frag_off == 0 else b""
            is_ip6 = False
        elif ver == 6:
            if len(buf) < 40:
                raise ValidationError("Truncated IPv6 header")
            vtcfl, plen, proto, ttl = struct.unpack("!IHBB", buf[:8])
            dscp = (vtcfl >> 22) & 0x3F
            src_ip = socket.inet_ntop(socket.AF_INET6, buf[8:24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, buf[24:40])
            ip_id = 0
            frag_flags = 0
            l3_len = min(40 + plen, len(buf))
            l4_start = start + 40
            l4_bytes = buf[40:l3_len]
            is_ip6 = True
        else:
            raise ValidationError(f"Unsupported IP version {ver}")

        sport = dport = tcp_flags = icmp_type = icmp_code = None
        payload_start = l4_start
        payload_bytes = b""
        if l4_bytes:
            if proto == 17 and len(l4_bytes) >= 8:
                sport, dport = struct.unpack("!HH", l4_bytes[:4])
                payload_start = l4_start + 8
                payload_bytes = l4_bytes[8:]
            elif proto == 6 and len(l4_bytes) >= 20:
                sport, dport = struct.unpack("!HH", l4_bytes[:4])
                tcp_hdr_len = (l4_bytes[12] >> 4) * 4
                tcp_flags = l4_bytes[13]
                if 20 <= tcp_hdr_len <= len(l4_bytes):
                    payload_start = l4_start + tcp_hdr_len
                    payload_bytes = l4_bytes[tcp_hdr_len:]
            elif proto in (1, 58) and len(l4_bytes) >= 2:
                icmp_type, icmp_code = l4_bytes[0], l4_bytes[1]
                if len(l4_bytes) > 8:
                    payload_start = l4_start + 8
                    payload_bytes = l4_bytes[8:]
            else:
                payload_bytes = l4_bytes

        return {
            "is_ip6": is_ip6,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "proto": proto,
            "src_port": sport,
            "dst_port": dport,
            "tcp_flags": tcp_flags,
            "icmp_type": icmp_type,
            "icmp_code": icmp_code,
            "ttl": ttl,
            "ip_id": ip_id,
            "dscp": dscp,
            "vlan": vlan_id,
            "fragment_flags": frag_flags,
            "pkt_len": l3_len,
            "l3_offset": start,
            "l4_offset": l4_start,
            "payload_offset": payload_start,
            "l3_bytes": buf[:l3_len],
            "l4_bytes": l4_bytes,
            "payload_bytes": payload_bytes,
        }

    meta = _parse_l3(ofs)
    if tunnel_decap and meta["l4_bytes"]:
        p = meta["proto"]
        l4s = meta["l4_offset"]
        l4b = meta["l4_bytes"]
        if p in (4, 41) and len(l4b) >= 20:
            meta = _parse_l3(l4s)
            meta["decap"] = "ipip"
        elif p == 47 and len(l4b) >= 4:
            fv, gproto = struct.unpack("!HH", l4b[:4])
            hlen = 4 + (4 if fv & 0x8000 else 0) + (4 if fv & 0x2000 else 0) + (4 if fv & 0x1000 else 0)
            if gproto in (0x0800, 0x86DD) and len(l4b) >= hlen + 20:
                meta = _parse_l3(l4s + hlen)
                meta["decap"] = "gre"
        elif p == 17 and meta["dst_port"] == 4789 and len(l4b) >= 8 + 8 + 14 + 20:
            iofs = l4s + 16
            ietype = struct.unpack("!H", raw[iofs + 12 : iofs + 14])[0]
            iofs += 14
            if ietype in (0x8100, 0x88A8) and len(raw) >= iofs + 4 + 20:
                iofs += 4
            meta = _parse_l3(iofs)
            meta["decap"] = "vxlan"
    return raw, meta


def _eval_offset_term(term: OffsetTerm, meta: dict[str, Any]) -> tuple[bool, dict[str, Any] | None]:
    if term.base == "l3":
        buf = meta["l3_bytes"]
        abs_base = meta["l3_offset"]
    elif term.base == "l4":
        buf = meta["l4_bytes"]
        abs_base = meta["l4_offset"]
    else:
        buf = meta["payload_bytes"]
        abs_base = meta["payload_offset"]

    total_bits = term.bit_offset + term.bit_len
    bytes_needed = (total_bits + 7) // 8
    if not buf or term.byte_offset + bytes_needed > len(buf):
        return False, None

    p = buf[term.byte_offset : term.byte_offset + bytes_needed]
    val = int.from_bytes(p, "big")
    trailing = bytes_needed * 8 - (term.bit_offset + term.bit_len)
    len_mask = (1 << term.bit_len) - 1
    extracted = (val >> trailing) & len_mask
    eff_mask = (term.mask if term.mask else len_mask) & len_mask
    ok = (extracted & eff_mask) == (term.value & eff_mask)
    span = {
        "kind": "offset",
        "base": term.base,
        "abs_start": abs_base + term.byte_offset,
        "abs_end": abs_base + term.byte_offset + bytes_needed,
        "bit_offset": term.bit_offset,
        "bit_len": term.bit_len,
        "extracted": hex(extracted),
        "expected": hex(term.value & eff_mask),
        "matched": ok,
    }
    return ok, span


def _ip_in_set(ip_str: str, set_id: int, ipset_entries: dict[int, list[str]]) -> bool:
    addr = ipaddress.ip_address(ip_str)
    for cidr in ipset_entries.get(set_id, []):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == addr.version and addr in net:
                return True
        except ValueError:
            continue
    return False


def _eval_rule_match(
    m: MatchSpec, meta: dict[str, Any], ipset_entries: dict[int, list[str]]
) -> tuple[bool, list[str], list[dict[str, Any]]]:
    """Evaluate a MatchSpec against parsed packet metadata. Returns (matched, reasons, spans)."""
    reasons: list[str] = []
    spans: list[dict[str, Any]] = []
    neg = m.negate_flags

    def _chk(flag: int, ok: bool, label: str) -> bool:
        eff = (not ok) if (neg & flag) else ok
        if not eff:
            reasons.append(f"{'!' if (neg & flag) else ''}{label} mismatch")
        return eff

    # Address family check
    has_v4_only = (
        not m.is_ip6
        and (m.dst is not None or m.src is not None or m.dst_ipset_id is not None or m.src_ipset_id is not None)
    )
    if m.is_ip6 and not meta["is_ip6"]:
        return False, ["IPv6 rule on IPv4 packet"], []
    if has_v4_only and meta["is_ip6"]:
        return False, ["IPv4 rule on IPv6 packet"], []

    pkt_src = ipaddress.ip_address(meta["src_ip"])
    pkt_dst = ipaddress.ip_address(meta["dst_ip"])

    if m.dst is not None:
        if not _chk(MATCH_DST_PREFIX, pkt_dst in ipaddress.ip_network(m.dst, strict=False), f"dst={m.dst}"):
            return False, reasons, []
    if m.src is not None:
        if not _chk(MATCH_SRC_PREFIX, pkt_src in ipaddress.ip_network(m.src, strict=False), f"src={m.src}"):
            return False, reasons, []
    if m.dst_ipset_id is not None:
        if not _chk(MATCH_DST_IPSET, _ip_in_set(meta["dst_ip"], m.dst_ipset_id, ipset_entries), f"dst_set={m.dst_ipset_id}"):
            return False, reasons, []
    if m.src_ipset_id is not None:
        if not _chk(MATCH_SRC_IPSET, _ip_in_set(meta["src_ip"], m.src_ipset_id, ipset_entries), f"src_set={m.src_ipset_id}"):
            return False, reasons, []
    if m.proto is not None:
        if not _chk(MATCH_PROTO, meta["proto"] == m.proto, f"proto={m.proto}"):
            return False, reasons, []
    if m.dst_port is not None:
        ok = meta["dst_port"] is not None and m.dst_port[0] <= meta["dst_port"] <= m.dst_port[1]
        if not _chk(MATCH_DST_PORT, ok, f"dst_port={m.dst_port}"):
            return False, reasons, []
    if m.src_port is not None:
        ok = meta["src_port"] is not None and m.src_port[0] <= meta["src_port"] <= m.src_port[1]
        if not _chk(MATCH_SRC_PORT, ok, f"src_port={m.src_port}"):
            return False, reasons, []
    if m.either_port is not None:
        sp_ok = meta["src_port"] is not None and m.either_port[0] <= meta["src_port"] <= m.either_port[1]
        dp_ok = meta["dst_port"] is not None and m.either_port[0] <= meta["dst_port"] <= m.either_port[1]
        if not _chk(MATCH_EITHER_PORT, sp_ok or dp_ok, f"either_port={m.either_port}"):
            return False, reasons, []
    if m.icmp_type is not None:
        if not _chk(MATCH_ICMP_TYPE, meta["icmp_type"] == m.icmp_type, f"icmp_type={m.icmp_type}"):
            return False, reasons, []
    if m.icmp_code is not None:
        if not _chk(MATCH_ICMP_CODE, meta["icmp_code"] == m.icmp_code, f"icmp_code={m.icmp_code}"):
            return False, reasons, []
    if m.tcp_flags is not None:
        ok = meta["tcp_flags"] is not None and ((meta["tcp_flags"] & m.tcp_flags[1]) == m.tcp_flags[0])
        if not _chk(MATCH_TCP_FLAGS, ok, "tcp_flags"):
            return False, reasons, []
    if m.pkt_len is not None:
        if not _chk(MATCH_PKT_LEN, m.pkt_len[0] <= meta["pkt_len"] <= m.pkt_len[1], f"pkt_len={m.pkt_len}"):
            return False, reasons, []
    if m.dscp is not None:
        if not _chk(MATCH_DSCP, meta["dscp"] == m.dscp, f"dscp={m.dscp}"):
            return False, reasons, []
    if m.fragment is not None:
        fmask = m.fragment[1] if m.fragment[1] else m.fragment[0]
        if not _chk(MATCH_FRAGMENT, (meta["fragment_flags"] & fmask) == m.fragment[0], "fragment"):
            return False, reasons, []
    if m.ttl is not None:
        if not _chk(MATCH_TTL, m.ttl[0] <= meta["ttl"] <= m.ttl[1], f"ttl={m.ttl}"):
            return False, reasons, []
    if m.ip_id is not None:
        ok = (not meta["is_ip6"]) and m.ip_id[0] <= meta["ip_id"] <= m.ip_id[1]
        if not _chk(MATCH_IP_ID, ok, f"ip_id={m.ip_id}"):
            return False, reasons, []
    if m.vlan is not None:
        if not _chk(MATCH_VLAN, meta["vlan"] is not None and meta["vlan"] == m.vlan, f"vlan={m.vlan}"):
            return False, reasons, []
    if m.offsets:
        all_ok = True
        for term in m.offsets:
            tok, span = _eval_offset_term(term, meta)
            if span:
                spans.append(span)
            if not tok:
                all_ok = False
        if not _chk(MATCH_OFFSET, all_ok, "offset"):
            return False, reasons, spans
    if m.substr is not None:
        needle = m.substr.encode("utf-8")
        depth = m.substr_max_depth if m.substr_max_depth > 0 else 256
        hay = meta["payload_bytes"][:depth]
        pos = hay.find(needle)
        ok = pos >= 0
        if ok:
            spans.append(
                {
                    "kind": "substr",
                    "base": "payload",
                    "abs_start": meta["payload_offset"] + pos,
                    "abs_end": meta["payload_offset"] + pos + len(needle),
                    "matched": True,
                }
            )
        if not _chk(MATCH_SUBSTR, ok, f"substr={m.substr!r}"):
            return False, reasons, spans

    return True, ["all predicates matched"], spans


def evaluate_packet(
    packet_input: dict[str, Any],
    rules: list[RuleRecord],
    ipset_entries: dict[int, list[str]],
    *,
    tunnel_decap: bool = False,
) -> dict[str, Any]:
    """Simulate a packet through the ordered FastACL ruleset and return full trace + byte highlights."""
    if not isinstance(packet_input, dict):
        raise ValidationError("Expected JSON packet specification")
    _check_keys(packet_input, _PACKET_FIELDS, "packet")
    if "tunnel_decap" in packet_input:
        tunnel_decap = _parse_bool(packet_input["tunnel_decap"], "tunnel_decap")
    raw_hex = packet_input.get("raw_hex")
    if raw_hex not in (None, ""):
        raw, meta = parse_raw_packet(raw_hex, tunnel_decap=tunnel_decap)
    else:
        raw, meta = _build_synthetic_packet(packet_input)

    trace: list[dict[str, Any]] = []
    winner: dict[str, Any] | None = None
    matched_spans: list[dict[str, Any]] = []

    ipset_work = 0
    for rank, rule in enumerate(rules, start=1):
        if rank > MAX_TRACE_RULES:
            raise ValidationError("Packet trace exceeds the rule evaluation limit")
        # Skip expired TTL rules
        if rule.action.ttl_sec > 0 and rule.stats.remaining_ttl_sec == 0:
            trace.append(
                {
                    "rank": rank,
                    "rule_index": rule.rule_index,
                    "order": rule.order,
                    "action": rule.action.type,
                    "shadow": rule.action.shadow,
                    "matched": False,
                    "reason": "expired (TTL=0)",
                }
            )
            continue

        for set_id in (rule.match.src_ipset_id, rule.match.dst_ipset_id):
            if set_id is not None:
                ipset_work += len(ipset_entries.get(set_id, ()))
        if ipset_work > MAX_TRACE_IPSET_ENTRIES:
            raise ValidationError("Packet trace exceeds the IP set evaluation limit")
        matched, reasons, spans = _eval_rule_match(rule.match, meta, ipset_entries)
        trace.append(
            {
                "rank": rank,
                "rule_index": rule.rule_index,
                "order": rule.order,
                "action": rule.action.type,
                "shadow": rule.action.shadow,
                "matched": matched,
                "reason": reasons[0] if reasons else "",
                "cli": format_cli_rule(rule.to_spec()),
            }
        )
        if matched and winner is None:
            winner = {
                "rank": rank,
                "rule_index": rule.rule_index,
                "order": rule.order,
                "action": rule.action.to_dict(),
                "cli": format_cli_rule(rule.to_spec()),
            }
            matched_spans = spans
            break

    if winner is None:
        verdict = "pass_default"
    elif winner["action"]["shadow"]:
        verdict = "shadow_pass"
    else:
        verdict = winner["action"]["type"]

    return {
        "verdict": verdict,
        "matched_rule": winner,
        "packet": {
            "hex": raw.hex(),
            "length": len(raw),
            "is_ip6": meta["is_ip6"],
            "src_ip": meta["src_ip"],
            "dst_ip": meta["dst_ip"],
            "proto": meta["proto"],
            "src_port": meta["src_port"],
            "dst_port": meta["dst_port"],
            "tcp_flags": meta["tcp_flags"],
            "ttl": meta["ttl"],
            "ip_id": meta["ip_id"],
            "dscp": meta["dscp"],
            "vlan": meta["vlan"],
            "fragment_flags": meta["fragment_flags"],
            "decap": meta.get("decap"),
            "l3_offset": meta["l3_offset"],
            "l4_offset": meta["l4_offset"],
            "payload_offset": meta["payload_offset"],
        },
        "matched_spans": matched_spans,
        "trace": trace,
    }


# ---------------------------------------------------------------------------
# Auto-Signature Finder ("Diff Attack vs Clean" -> 1-click Shadow Offset Rule)
# ---------------------------------------------------------------------------

def analyze_signature_diff(
    attack_hex_list: list[str],
    clean_hex_list: list[str] | None = None,
    *,
    base: str = "payload",
    dst_prefix: str | None = None,
    proto: int | None = None,
    dst_port: int | None = None,
    order: int = 95,
) -> dict[str, Any]:
    """Compare attack vs clean packet hex samples and synthesize invariant byte/bit offset terms."""
    if base not in ("l3", "l4", "payload"):
        raise ValidationError("base must be 'l3', 'l4', or 'payload'")
    if clean_hex_list is None:
        clean_hex_list = []
    if not isinstance(attack_hex_list, list) or not isinstance(clean_hex_list, list):
        raise ValidationError("Packet samples must be lists of hex strings")
    if len(attack_hex_list) + len(clean_hex_list) > MAX_SIGNATURE_SAMPLES:
        raise ValidationError(f"Provide at most {MAX_SIGNATURE_SAMPLES} packet samples")
    dst = MatchSpec.from_dict({"dst": dst_prefix, "proto": proto, "dst_port": dst_port})
    order = _parse_int(order, "order", 0, U32_MAX)
    total = 0

    def decode(samples: list[str]) -> list[bytes]:
        nonlocal total
        decoded = []
        for sample in samples:
            raw = _clean_hex(sample)
            if len(raw) > 65535:
                raise ValidationError("Signature samples may contain at most 65535 bytes each")
            total += len(raw)
            if total > MAX_SIGNATURE_BYTES:
                raise ValidationError("Signature sample data exceeds 1 MiB")
            if raw:
                decoded.append(raw)
        return decoded

    attacks = decode(attack_hex_list)
    if len(attacks) < 2:
        raise ValidationError("Provide at least 2 non-empty hex attack samples to find invariant bytes")
    cleans = decode(clean_hex_list)

    min_len = min(len(a) for a in attacks)
    if min_len == 0:
        raise ValidationError("Attack samples must have non-zero length")

    # For each byte offset 0..min_len-1 compute invariant bitmask across all attack samples
    byte_stats: list[dict[str, Any]] = []
    for idx in range(min_len):
        vals = [a[idx] for a in attacks]
        all_ones = 0xFF
        all_zeros = 0xFF
        for v in vals:
            all_ones &= v
            all_zeros &= (~v & 0xFF)
        inv_mask = all_ones | all_zeros
        inv_val = all_ones

        clean_matches = 0
        for c in cleans:
            if idx < len(c) and (c[idx] & inv_mask) == inv_val:
                clean_matches += 1
        fp_rate = (clean_matches / len(cleans)) if cleans else 0.0
        distinguishing = inv_mask != 0 and (not cleans or fp_rate == 0.0)
        byte_stats.append(
            {
                "offset": idx,
                "invariant_mask": inv_mask,
                "value": inv_val,
                "exact_byte": inv_mask == 0xFF,
                "distinguishing": distinguishing,
                "clean_fp_rate": round(fp_rate, 3),
            }
        )

    # Prefer exact-byte distinguishing runs if present to avoid overfitting small sample counts
    has_exact = any(s["distinguishing"] and s["exact_byte"] for s in byte_stats)
    def _use_byte(st: dict[str, Any]) -> bool:
        return st["distinguishing"] and (st["exact_byte"] if has_exact else True)

    runs: list[tuple[int, int]] = []
    i = 0
    while i < min_len:
        if _use_byte(byte_stats[i]):
            j = i
            while j < min_len and _use_byte(byte_stats[j]) and (j - i) < 8:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1

    # Rank runs by total invariant bits (most discriminating first)
    def _run_score(r: tuple[int, int]) -> int:
        return sum(bin(byte_stats[k]["invariant_mask"]).count("1") for k in range(r[0], r[1]))

    runs.sort(key=_run_score, reverse=True)
    selected = sorted(runs[:MAX_OFFSET_TERMS], key=lambda r: r[0])

    terms: list[OffsetTerm] = []
    for start, end in selected:
        nbytes = end - start
        val_int = 0
        mask_int = 0
        for k in range(start, end):
            val_int = (val_int << 8) | byte_stats[k]["value"]
            mask_int = (mask_int << 8) | byte_stats[k]["invariant_mask"]
        full_mask = (1 << (nbytes * 8)) - 1
        terms.append(
            OffsetTerm(
                base=base,
                byte_offset=start,
                bit_offset=0,
                bit_len=nbytes * 8,
                value=val_int,
                mask=0 if mask_int == full_mask else mask_int,
            )
        )

    # Verify synthesized terms against attack & clean samples
    attack_hits = 0
    clean_hits = 0
    for a in attacks:
        if all(
            (int.from_bytes(a[t.byte_offset : t.byte_offset + t.bit_len // 8], "big") & (t.mask or ((1 << t.bit_len) - 1)))
            == (t.value & (t.mask or ((1 << t.bit_len) - 1)))
            for t in terms
        ):
            attack_hits += 1
    for c in cleans:
        ok = True
        for t in terms:
            nb = t.bit_len // 8
            if t.byte_offset + nb > len(c):
                ok = False
                break
            m = t.mask or ((1 << t.bit_len) - 1)
            if (int.from_bytes(c[t.byte_offset : t.byte_offset + nb], "big") & m) != (t.value & m):
                ok = False
                break
        if ok:
            clean_hits += 1

    match_dict: dict[str, Any] = {"offsets": [t.to_dict() for t in terms]}
    match_dict.update(dst=dst.dst, proto=dst.proto, dst_port=dst.dst_port)

    suggested_spec: RuleSpec | None = None
    if terms:
        suggested_spec = RuleSpec.from_dict(
            {
                "order": order,
                "match": match_dict,
                "action": {"type": "drop", "shadow": True, "ttl_sec": 900},
            }
        )

    # Also detect longest printable exact ASCII run for optional substring matching
    best_start = best_len = run_start = run_len = 0
    for idx, st in enumerate(byte_stats):
        if st["exact_byte"] and st["distinguishing"] and 32 <= st["value"] <= 126:
            if run_len == 0:
                run_start = idx
            run_len += 1
            if run_len > best_len:
                best_start, best_len = run_start, run_len
        else:
            run_len = 0
    best_ascii = bytes(st["value"] for st in byte_stats[best_start : best_start + best_len]).decode("ascii")

    confidence = 0.0
    if terms:
        tp_rate = attack_hits / len(attacks)
        fp_pen = (clean_hits / len(cleans)) if cleans else 0.0
        bit_strength = min(1.0, sum(_run_score(r) for r in selected) / 24.0)
        confidence = round(max(0.0, tp_rate * (1.0 - fp_pen) * (0.5 + 0.5 * bit_strength)), 3)

    return {
        "attack_samples": len(attacks),
        "clean_samples": len(cleans),
        "min_length": min_len,
        "attack_hit_count": attack_hits,
        "clean_false_positives": clean_hits,
        "confidence": confidence,
        "terms": [t.to_dict() for t in terms],
        "suggested_substr": best_ascii if len(best_ascii) >= 4 else None,
        "suggested_rule": suggested_spec.to_dict() if suggested_spec else None,
        "heatmap": [
            {
                "offset": s["offset"],
                "value_hex": f"{s['value']:02x}",
                "mask_hex": f"{s['invariant_mask']:02x}",
                "status": (
                    "distinguishing"
                    if s["distinguishing"]
                    else ("invariant" if s["invariant_mask"] != 0 else "variable")
                ),
            }
            for s in byte_stats[:128]
        ],
    }
