# SPDX-License-Identifier: Apache-2.0
"""FlowSpec rule models, validation, RFC 8955/8956 precedence, CLI parser & formatter (v2.0.0)."""

from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

# Match flags matching src/plugins/fastacl/fastacl_types.h
MATCH_DST_PREFIX = 1 << 0
MATCH_SRC_PREFIX = 1 << 1
MATCH_PROTO = 1 << 2
MATCH_DST_PORT = 1 << 3
MATCH_SRC_PORT = 1 << 4
MATCH_EITHER_PORT = 1 << 5
MATCH_ICMP_TYPE = 1 << 6
MATCH_ICMP_CODE = 1 << 7
MATCH_TCP_FLAGS = 1 << 8
MATCH_PKT_LEN = 1 << 9
MATCH_DSCP = 1 << 10
MATCH_FRAGMENT = 1 << 11
MATCH_OFFSET = 1 << 12
MATCH_DST_IPSET = 1 << 13
MATCH_SRC_IPSET = 1 << 14
MATCH_IS_IP6 = 1 << 15
MATCH_TTL = 1 << 16
MATCH_IP_ID = 1 << 17
MATCH_VLAN = 1 << 18
MATCH_SUBSTR = 1 << 19

NEGATABLE_FIELDS: dict[str, int] = {
    "dst": MATCH_DST_PREFIX,
    "src": MATCH_SRC_PREFIX,
    "proto": MATCH_PROTO,
    "dst_port": MATCH_DST_PORT,
    "src_port": MATCH_SRC_PORT,
    "either_port": MATCH_EITHER_PORT,
    "icmp_type": MATCH_ICMP_TYPE,
    "icmp_code": MATCH_ICMP_CODE,
    "tcp_flags": MATCH_TCP_FLAGS,
    "pkt_len": MATCH_PKT_LEN,
    "dscp": MATCH_DSCP,
    "fragment": MATCH_FRAGMENT,
    "offsets": MATCH_OFFSET,
    "dst_ipset": MATCH_DST_IPSET,
    "src_ipset": MATCH_SRC_IPSET,
    "ttl": MATCH_TTL,
    "ip_id": MATCH_IP_ID,
    "vlan": MATCH_VLAN,
    "substr": MATCH_SUBSTR,
}

IPSET_NONE = 0xFFFFFFFF
SW_IF_NONE = 0xFFFFFFFF
SUBSTR_MAX_LEN = 32
SUBSTR_MAX_DEPTH = 2048

# Offset base anchors matching fastacl_types.h / fastacl.api
OFFSET_BASE_L3 = 0
OFFSET_BASE_L4 = 1
OFFSET_BASE_PAYLOAD = 2
MAX_OFFSET_TERMS = 4

OFFSET_BASE_NAME_TO_CODE = {
    "l3": OFFSET_BASE_L3,
    "l4": OFFSET_BASE_L4,
    "payload": OFFSET_BASE_PAYLOAD,
}
OFFSET_BASE_CODE_TO_NAME = {
    OFFSET_BASE_L3: "l3",
    OFFSET_BASE_L4: "l4",
    OFFSET_BASE_PAYLOAD: "payload",
}

# Fragment flag bits matching fastacl_types.h
FRAG_DF = 1 << 0
FRAG_ISF = 1 << 1
FRAG_FF = 1 << 2
FRAG_LF = 1 << 3

# Action enum values matching fastacl.api
ACTION_DROP = 0
ACTION_POLICE = 1
ACTION_REDIRECT = 2
ACTION_PERMIT = 3

ACTION_NAME_TO_CODE = {
    "drop": ACTION_DROP,
    "police": ACTION_POLICE,
    "rate-limit": ACTION_POLICE,
    "redirect": ACTION_REDIRECT,
    "remark": ACTION_REDIRECT,
    "permit": ACTION_PERMIT,
    "pass": ACTION_PERMIT,
    "accept": ACTION_PERMIT,
}
ACTION_CODE_TO_NAME = {
    ACTION_DROP: "drop",
    ACTION_POLICE: "police",
    ACTION_REDIRECT: "redirect",
    ACTION_PERMIT: "permit",
}

U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
MAX_IMPORT_CHARS = 1024 * 1024
MAX_IMPORT_ITEMS = 4096
MAX_CLI_LINE_CHARS = 16 * 1024


class ValidationError(ValueError):
    """Raised when a rule specification or CLI command is invalid."""


def _check_keys(data: dict[str, Any], allowed: Any, name: str) -> None:
    for key in data:
        if key not in allowed:
            raise ValidationError(f"Unknown {name} field: {str(key)[:80]!r}")


def _has_value(value: Any) -> bool:
    return value is not None and (not isinstance(value, str) or bool(value.strip()))


def _bounded_text(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise ValidationError(f"{name} must be a string of at most {limit} characters")
    return value


def _parse_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{name} must be a boolean")
    return value


def validate_outbound_url(value: Any, *, field: str = "url", allow_empty: bool = False) -> str:
    """Validate an HTTP(S) feed URL or cluster base URL without restricting private addresses."""
    url = _bounded_text(value, field, 2048)
    if allow_empty and not url:
        return ""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch == "\\" for ch in url):
        raise ValidationError(f"{field} must not contain whitespace, controls, or backslashes")
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        port = parts.port
        url.encode("utf-8")
    except ValueError as exc:
        raise ValidationError(f"Invalid {field}") from exc
    if (parts.scheme not in ("http", "https") or not hostname or parts.username is not None
            or port == 0 or parts.netloc.endswith(":")):
        raise ValidationError(f"{field} must be an HTTP(S) URL with a host and no userinfo")
    return url


def _parse_int(val: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(val, bool):
        raise ValidationError(f"{name} must be an integer between {lo} and {hi}")
    if isinstance(val, str):
        val = _bounded_text(val, name, 128).strip()
        try:
            n = int(val, 0)
        except ValueError as exc:
            raise ValidationError(f"{name} must be an integer ({val!r})") from exc
    elif isinstance(val, int):
        n = val
    else:
        raise ValidationError(f"{name} must be an integer")
    if n < lo or n > hi:
        raise ValidationError(f"{name} must be between {lo} and {hi}")
    return n


def _parse_range(val: Any, name: str, lo: int, hi: int) -> tuple[int, int]:
    if isinstance(val, str):
        s = _bounded_text(val, name, 257).strip()
        if "-" in s:
            parts = s.split("-", 1)
            a = _parse_int(parts[0], f"{name} min", lo, hi)
            b = _parse_int(parts[1], f"{name} max", lo, hi)
        else:
            a = _parse_int(s, name, lo, hi)
            b = a
    elif isinstance(val, (list, tuple)):
        if len(val) == 1:
            a = _parse_int(val[0], name, lo, hi)
            b = a
        elif len(val) == 2:
            a = _parse_int(val[0], f"{name} min", lo, hi)
            b = _parse_int(val[1], f"{name} max", lo, hi)
        else:
            raise ValidationError(f"{name} range must have 1 or 2 values")
    elif isinstance(val, dict):
        _check_keys(val, {"min", "max"}, name)
        a = _parse_int(val.get("min"), f"{name} min", lo, hi)
        b = _parse_int(val.get("max", a), f"{name} max", lo, hi)
    else:
        a = _parse_int(val, name, lo, hi)
        b = a

    if a > b:
        raise ValidationError(f"{name} min ({a}) cannot exceed max ({b})")
    return (a, b)


def _normalize_prefix(cidr: str, field_name: str) -> tuple[str, int, int]:
    """Parse CIDR or host IP; returns (normalized_network_addr, prefix_len, ip_version)."""
    s = _bounded_text(cidr, field_name, 128).strip()
    if not s or "%" in s:
        raise ValidationError(f"{field_name} must be a non-empty, unscoped IP prefix")
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError as exc:
        raise ValidationError(f"Invalid {field_name} prefix {cidr!r}: {exc}") from exc
    return (str(net.network_address), net.prefixlen, net.version)


def negate_flags_to_list(negate_flags: int) -> list[str]:
    return [name for name, bit in NEGATABLE_FIELDS.items() if negate_flags & bit]


def negate_list_to_flags(names: list[str] | tuple[str, ...] | set[str]) -> int:
    if not isinstance(names, (list, tuple, set)) or len(names) > len(NEGATABLE_FIELDS):
        raise ValidationError("negate must be a bounded list of match field names")
    flags = 0
    for item in names:
        key = _bounded_text(item, "negate field", 32).strip().lower().replace("-", "_")
        if key not in NEGATABLE_FIELDS:
            raise ValidationError(f"Unknown negatable match field: {item!r}")
        flags |= NEGATABLE_FIELDS[key]
    return flags


@dataclass(frozen=True)
class OffsetTerm:
    """Arbitrary byte/bit offset match condition (anchor + byte.bit + bit_len + value/mask)."""

    base: str = "payload"  # "l3" | "l4" | "payload"
    byte_offset: int = 0
    bit_offset: int = 0
    bit_len: int = 8
    value: int = 0
    mask: int = 0

    @property
    def base_code(self) -> int:
        return OFFSET_BASE_NAME_TO_CODE[self.base]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OffsetTerm:
        if not isinstance(data, dict):
            raise ValidationError("offset term must be an object")
        _check_keys(data, {*cls.__dataclass_fields__, "byte_len", "value_int", "mask_int"}, "offset")
        raw_base = data.get("base", "payload")
        if type(raw_base) is int:
            if raw_base not in OFFSET_BASE_CODE_TO_NAME:
                raise ValidationError("Invalid offset base code")
            base = OFFSET_BASE_CODE_TO_NAME[raw_base]
        elif isinstance(raw_base, str):
            key = _bounded_text(raw_base, "offset.base", 32).strip().lower()
            if key not in OFFSET_BASE_NAME_TO_CODE:
                raise ValidationError(f"offset base must be 'l3', 'l4', or 'payload', got {raw_base!r}")
            base = key
        else:
            raise ValidationError("offset base must be 'l3', 'l4', or 'payload'")

        byte_offset = _parse_int(data.get("byte_offset", 0), "offset.byte_offset", 0, 65535)
        bit_offset = _parse_int(data.get("bit_offset", 0), "offset.bit_offset", 0, 7)

        if "byte_len" in data and data["byte_len"] not in (None, ""):
            bit_len = _parse_int(data["byte_len"], "offset.byte_len", 1, 8) * 8
        else:
            bit_len = _parse_int(data.get("bit_len", 8), "offset.bit_len", 1, 64)

        bit_max = (1 << bit_len) - 1
        value = _parse_int(data.get("value", 0), "offset.value", 0, bit_max)
        raw_mask = data.get("mask", 0)
        mask = 0 if raw_mask in (None, "") else _parse_int(raw_mask, "offset.mask", 0, bit_max)

        return cls(
            base=base,
            byte_offset=byte_offset,
            bit_offset=bit_offset,
            bit_len=bit_len,
            value=value,
            mask=mask,
        )

    def to_dict(self) -> dict[str, Any]:
        hex_digits = max(1, (self.bit_len + 3) // 4)
        return {
            "base": self.base,
            "byte_offset": self.byte_offset,
            "bit_offset": self.bit_offset,
            "bit_len": self.bit_len,
            "value": f"0x{self.value:0{hex_digits}x}",
            "mask": f"0x{self.mask:0{hex_digits}x}" if self.mask else "",
            "value_int": self.value,
            "mask_int": self.mask,
        }

    def to_vpp_api(self) -> dict[str, Any]:
        return {
            "base": self.base_code,
            "bit_offset": self.bit_offset,
            "bit_len": self.bit_len,
            "byte_offset": self.byte_offset,
            "value": self.value,
            "mask": self.mask,
        }


@dataclass(frozen=True)
class MatchSpec:
    """Normalized RFC 8955/8956 + v2 scrubber match specification."""

    ip_version: int = 4
    dst: str | None = None
    src: str | None = None
    proto: int | None = None
    dst_port: tuple[int, int] | None = None
    src_port: tuple[int, int] | None = None
    either_port: tuple[int, int] | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    tcp_flags: tuple[int, int] | None = None
    pkt_len: tuple[int, int] | None = None
    dscp: int | None = None
    fragment: tuple[int, int] | None = None
    offsets: tuple[OffsetTerm, ...] = ()
    dst_ipset_id: int | None = None
    src_ipset_id: int | None = None
    ttl: tuple[int, int] | None = None
    ip_id: tuple[int, int] | None = None
    vlan: int | None = None
    substr: str | None = None
    substr_max_depth: int = 0
    negate_flags: int = 0

    @property
    def is_ip6(self) -> bool:
        return self.ip_version == 6

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> MatchSpec:
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValidationError("match must be an object")

        # 'dst_ipset_name'/'src_ipset_name' decorate GET /api/rules output and are ignored on input.
        _check_keys(
            data, {*cls.__dataclass_fields__, "is_ip6", "negate", "dst_ipset_name", "src_ipset_name"}, "match"
        )
        detected_ver: int | None = None
        dst_norm: str | None = None
        src_norm: str | None = None

        raw_dst = data.get("dst")
        if _has_value(raw_dst):
            addr, plen, ver = _normalize_prefix(raw_dst, "dst")
            dst_norm = f"{addr}/{plen}"
            detected_ver = ver

        raw_src = data.get("src")
        if _has_value(raw_src):
            addr, plen, ver = _normalize_prefix(raw_src, "src")
            if detected_ver is not None and ver != detected_ver:
                raise ValidationError("Cannot mix IPv4 and IPv6 prefixes in the same rule")
            src_norm = f"{addr}/{plen}"
            detected_ver = ver

        raw_ver = data.get("ip_version")
        raw_is_ip6 = data.get("is_ip6")
        if raw_is_ip6 is not None:
            _parse_bool(raw_is_ip6, "is_ip6")
        if _has_value(raw_ver):
            ver_int = _parse_int(raw_ver, "ip_version", 4, 6)
            if ver_int not in (4, 6):
                raise ValidationError("ip_version must be 4 or 6")
            if detected_ver is not None and detected_ver != ver_int:
                raise ValidationError(
                    f"Prefix family (IPv{detected_ver}) conflicts with ip_version={ver_int}"
                )
            if raw_is_ip6 is not None and raw_is_ip6 != (ver_int == 6):
                raise ValidationError("ip_version conflicts with is_ip6")
            ip_version = ver_int
        elif raw_is_ip6 is not None:
            want_v6 = raw_is_ip6
            ver_int = 6 if want_v6 else 4
            if detected_ver is not None and detected_ver != ver_int:
                raise ValidationError(
                    f"Prefix family (IPv{detected_ver}) conflicts with is_ip6={want_v6}"
                )
            ip_version = ver_int
        else:
            ip_version = detected_ver if detected_ver is not None else 4

        proto = None
        if _has_value(data.get("proto")):
            proto = _parse_int(data["proto"], "proto", 0, 255)

        dst_port = None
        if _has_value(data.get("dst_port")):
            dst_port = _parse_range(data["dst_port"], "dst_port", 0, 65535)

        src_port = None
        if _has_value(data.get("src_port")):
            src_port = _parse_range(data["src_port"], "src_port", 0, 65535)

        either_port = None
        if _has_value(data.get("either_port")):
            either_port = _parse_range(data["either_port"], "either_port", 0, 65535)

        icmp_type = None
        if _has_value(data.get("icmp_type")):
            icmp_type = _parse_int(data["icmp_type"], "icmp_type", 0, 255)

        icmp_code = None
        if _has_value(data.get("icmp_code")):
            icmp_code = _parse_int(data["icmp_code"], "icmp_code", 0, 255)

        tcp_flags = None
        raw_tf = data.get("tcp_flags")
        if raw_tf is not None and raw_tf != "":
            if isinstance(raw_tf, dict):
                _check_keys(raw_tf, {"value", "mask"}, "tcp_flags")
                val = _parse_int(raw_tf.get("value", 0), "tcp_flags.value", 0, 255)
                mask = _parse_int(raw_tf.get("mask", 0), "tcp_flags.mask", 0, 255)
                tcp_flags = (val, mask)
            elif isinstance(raw_tf, (list, tuple)) and len(raw_tf) == 2:
                val = _parse_int(raw_tf[0], "tcp_flags.value", 0, 255)
                mask = _parse_int(raw_tf[1], "tcp_flags.mask", 0, 255)
                tcp_flags = (val, mask)
            else:
                raise ValidationError("tcp_flags must be {value, mask} or [value, mask]")

        pkt_len = None
        if _has_value(data.get("pkt_len")):
            pkt_len = _parse_range(data["pkt_len"], "pkt_len", 0, 65535)

        dscp = None
        if _has_value(data.get("dscp")):
            dscp = _parse_int(data["dscp"], "dscp", 0, 63)

        fragment = None
        raw_frag = data.get("fragment")
        if raw_frag is not None and raw_frag != "":
            if isinstance(raw_frag, dict):
                _check_keys(raw_frag, {"flags", "mask"}, "fragment")
                fflags = _parse_int(raw_frag.get("flags", 0), "fragment.flags", 0, 15)
                fmask = _parse_int(raw_frag.get("mask", fflags), "fragment.mask", 0, 15)
            elif isinstance(raw_frag, (list, tuple)) and len(raw_frag) == 2:
                fflags = _parse_int(raw_frag[0], "fragment.flags", 0, 15)
                fmask = _parse_int(raw_frag[1], "fragment.mask", 0, 15)
            else:
                fflags = _parse_int(raw_frag, "fragment.flags", 0, 15)
                fmask = fflags
            if fflags == 0 and fmask == 0:
                raise ValidationError("fragment requires non-zero flags or mask")
            fragment = (fflags, fmask)

        offsets: list[OffsetTerm] = []
        raw_offsets = data.get("offsets")
        if raw_offsets is not None:
            if not isinstance(raw_offsets, list):
                raise ValidationError("offsets must be a list of offset terms")
            if len(raw_offsets) > MAX_OFFSET_TERMS:
                raise ValidationError(f"At most {MAX_OFFSET_TERMS} offset terms per rule")
            for item in raw_offsets:
                offsets.append(OffsetTerm.from_dict(item))

        dst_ipset_id = None
        if _has_value(data.get("dst_ipset_id")):
            sid = _parse_int(data["dst_ipset_id"], "dst_ipset_id", 0, U32_MAX)
            if sid != IPSET_NONE:
                dst_ipset_id = sid

        src_ipset_id = None
        if _has_value(data.get("src_ipset_id")):
            sid = _parse_int(data["src_ipset_id"], "src_ipset_id", 0, U32_MAX)
            if sid != IPSET_NONE:
                src_ipset_id = sid

        ttl = None
        if _has_value(data.get("ttl")):
            ttl = _parse_range(data["ttl"], "ttl", 0, 255)

        ip_id = None
        if _has_value(data.get("ip_id")):
            ip_id = _parse_range(data["ip_id"], "ip_id", 0, 65535)

        vlan = None
        if _has_value(data.get("vlan")):
            vlan = _parse_int(data["vlan"], "vlan", 0, 4095)

        substr = None
        raw_substr = data.get("substr")
        if raw_substr not in (None, ""):
            s_val = _bounded_text(raw_substr, "substr", SUBSTR_MAX_LEN)
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s_val):
                # Control characters cannot survive the CLI round-trip (line splitting)
                # and would let rule text smuggle extra commands into imports.
                raise ValidationError("substr must not contain control characters")
            try:
                raw_b = s_val.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValidationError("substr must be valid UTF-8") from exc
            if len(raw_b) > SUBSTR_MAX_LEN:
                raise ValidationError(f"substr must be at most {SUBSTR_MAX_LEN} bytes")
            substr = s_val

        substr_max_depth = 0
        if _has_value(data.get("substr_max_depth")):
            substr_max_depth = _parse_int(data["substr_max_depth"], "substr_max_depth", 0, SUBSTR_MAX_DEPTH)

        negate_flags = 0
        if _has_value(data.get("negate_flags")):
            negate_flags |= _parse_int(data["negate_flags"], "negate_flags", 0, U32_MAX)
        if data.get("negate") is not None:
            negate_flags |= negate_list_to_flags(data["negate"])
        known_flags = sum(NEGATABLE_FIELDS.values())
        if negate_flags & ~known_flags:
            raise ValidationError("negate_flags contains unknown bits")

        match = cls(
            ip_version=ip_version,
            dst=dst_norm,
            src=src_norm,
            proto=proto,
            dst_port=dst_port,
            src_port=src_port,
            either_port=either_port,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            tcp_flags=tcp_flags,
            pkt_len=pkt_len,
            dscp=dscp,
            fragment=fragment,
            offsets=tuple(offsets),
            dst_ipset_id=dst_ipset_id,
            src_ipset_id=src_ipset_id,
            ttl=ttl,
            ip_id=ip_id,
            vlan=vlan,
            substr=substr,
            substr_max_depth=substr_max_depth,
            negate_flags=negate_flags,
        )
        # The plugin refuses to negate a field the match does not set.
        absent = negate_flags & ~match.to_vpp_api()["flags"]
        if absent:
            raise ValidationError(f"negate names fields the match does not set: {negate_flags_to_list(absent)}")
        return match

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip_version": self.ip_version,
            "dst": self.dst,
            "src": self.src,
            "proto": self.proto,
            "dst_port": list(self.dst_port) if self.dst_port is not None else None,
            "src_port": list(self.src_port) if self.src_port is not None else None,
            "either_port": list(self.either_port) if self.either_port is not None else None,
            "icmp_type": self.icmp_type,
            "icmp_code": self.icmp_code,
            "tcp_flags": (
                {"value": self.tcp_flags[0], "mask": self.tcp_flags[1]}
                if self.tcp_flags is not None
                else None
            ),
            "pkt_len": list(self.pkt_len) if self.pkt_len is not None else None,
            "dscp": self.dscp,
            "fragment": (
                {"flags": self.fragment[0], "mask": self.fragment[1]}
                if self.fragment is not None
                else None
            ),
            "offsets": [t.to_dict() for t in self.offsets],
            "dst_ipset_id": self.dst_ipset_id,
            "src_ipset_id": self.src_ipset_id,
            "ttl": list(self.ttl) if self.ttl is not None else None,
            "ip_id": list(self.ip_id) if self.ip_id is not None else None,
            "vlan": self.vlan,
            "substr": self.substr,
            "substr_max_depth": self.substr_max_depth,
            "negate_flags": self.negate_flags,
            "negate": negate_flags_to_list(self.negate_flags),
        }

    def to_vpp_api(self) -> dict[str, Any]:
        """Convert to vl_api_fastacl_match_t dictionary for vpp_papi."""
        flags = MATCH_IS_IP6 if self.is_ip6 else 0
        dst_addr = "::" if self.is_ip6 else "0.0.0.0"
        src_addr = "::" if self.is_ip6 else "0.0.0.0"
        dplen = 0
        splen = 0

        if self.dst is not None:
            net = ipaddress.ip_network(self.dst, strict=False)
            dst_addr = str(net.network_address)
            dplen = net.prefixlen
            flags |= MATCH_DST_PREFIX

        if self.src is not None:
            net = ipaddress.ip_network(self.src, strict=False)
            src_addr = str(net.network_address)
            splen = net.prefixlen
            flags |= MATCH_SRC_PREFIX

        if self.proto is not None:
            flags |= MATCH_PROTO

        dp_min, dp_max = (0, 0)
        if self.dst_port is not None:
            dp_min, dp_max = self.dst_port
            flags |= MATCH_DST_PORT

        sp_min, sp_max = (0, 0)
        if self.src_port is not None:
            sp_min, sp_max = self.src_port
            flags |= MATCH_SRC_PORT

        ep_min, ep_max = (0, 0)
        if self.either_port is not None:
            ep_min, ep_max = self.either_port
            flags |= MATCH_EITHER_PORT

        if self.icmp_type is not None:
            flags |= MATCH_ICMP_TYPE

        if self.icmp_code is not None:
            flags |= MATCH_ICMP_CODE

        tf_val, tf_mask = (0, 0)
        if self.tcp_flags is not None:
            tf_val, tf_mask = self.tcp_flags
            flags |= MATCH_TCP_FLAGS

        pl_min, pl_max = (0, 0)
        if self.pkt_len is not None:
            pl_min, pl_max = self.pkt_len
            flags |= MATCH_PKT_LEN

        if self.dscp is not None:
            flags |= MATCH_DSCP

        fr_flags, fr_mask = (0, 0)
        if self.fragment is not None:
            fr_flags, fr_mask = self.fragment
            flags |= MATCH_FRAGMENT

        empty_term = {
            "base": OFFSET_BASE_L3,
            "bit_offset": 0,
            "bit_len": 0,
            "byte_offset": 0,
            "value": 0,
            "mask": 0,
        }
        offset_terms = [dict(empty_term) for _ in range(MAX_OFFSET_TERMS)]
        n_offset_terms = len(self.offsets)
        if n_offset_terms > 0:
            flags |= MATCH_OFFSET
            for idx, term in enumerate(self.offsets[:MAX_OFFSET_TERMS]):
                offset_terms[idx] = term.to_vpp_api()

        if self.dst_ipset_id is not None:
            flags |= MATCH_DST_IPSET
        if self.src_ipset_id is not None:
            flags |= MATCH_SRC_IPSET

        ttl_min, ttl_max = (0, 0)
        if self.ttl is not None:
            ttl_min, ttl_max = self.ttl
            flags |= MATCH_TTL

        ipid_min, ipid_max = (0, 0)
        if self.ip_id is not None:
            ipid_min, ipid_max = self.ip_id
            flags |= MATCH_IP_ID

        if self.vlan is not None:
            flags |= MATCH_VLAN

        substr_bytes = b""
        if self.substr is not None and self.substr != "":
            substr_bytes = self.substr.encode("utf-8")[:SUBSTR_MAX_LEN]
            flags |= MATCH_SUBSTR
        substr_padded = substr_bytes.ljust(SUBSTR_MAX_LEN, b"\x00")

        return {
            "flags": flags,
            "negate_flags": self.negate_flags,
            "dst_addr": dst_addr,
            "src_addr": src_addr,
            "dst_prefix_len": dplen,
            "src_prefix_len": splen,
            "proto": self.proto or 0,
            "dst_port_min": dp_min,
            "dst_port_max": dp_max,
            "src_port_min": sp_min,
            "src_port_max": sp_max,
            "either_port_min": ep_min,
            "either_port_max": ep_max,
            "icmp_type": self.icmp_type or 0,
            "icmp_code": self.icmp_code or 0,
            "tcp_flags_value": tf_val,
            "tcp_flags_mask": tf_mask,
            "pkt_len_min": pl_min,
            "pkt_len_max": pl_max,
            "dscp": self.dscp or 0,
            "fragment_flags": fr_flags,
            "fragment_mask": fr_mask,
            "n_offset_terms": n_offset_terms,
            "offset_terms": offset_terms,
            "dst_ipset_id": IPSET_NONE if self.dst_ipset_id is None else self.dst_ipset_id,
            "src_ipset_id": IPSET_NONE if self.src_ipset_id is None else self.src_ipset_id,
            "ttl_min": ttl_min,
            "ttl_max": ttl_max,
            "ip_id_min": ipid_min,
            "ip_id_max": ipid_max,
            "vlan_id": self.vlan or 0,
            "substr_len": len(substr_bytes),
            "substr_max_depth": self.substr_max_depth,
            "substr": substr_padded,
        }

    @classmethod
    def from_vpp_api(cls, m: Any) -> MatchSpec:
        """Decode a vpp_papi vl_api_fastacl_match_t object (or dict) into MatchSpec."""
        def _get(obj: Any, attr: str, default: Any = 0) -> Any:
            if isinstance(obj, dict):
                return obj.get(attr, default)
            return getattr(obj, attr, default)

        flags = int(_get(m, "flags"))
        negate_flags = int(_get(m, "negate_flags", 0))
        is_ip6 = bool(flags & MATCH_IS_IP6)
        ip_version = 6 if is_ip6 else 4

        dst = None
        if flags & MATCH_DST_PREFIX:
            addr = str(_get(m, "dst_addr"))
            plen = int(_get(m, "dst_prefix_len"))
            net = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
            dst = f"{net.network_address}/{net.prefixlen}"

        src = None
        if flags & MATCH_SRC_PREFIX:
            addr = str(_get(m, "src_addr"))
            plen = int(_get(m, "src_prefix_len"))
            net = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
            src = f"{net.network_address}/{net.prefixlen}"

        offsets: list[OffsetTerm] = []
        if flags & MATCH_OFFSET:
            n_terms = min(int(_get(m, "n_offset_terms")), MAX_OFFSET_TERMS)
            raw_terms = _get(m, "offset_terms")
            for idx in range(n_terms):
                t = raw_terms[idx]
                base_code = int(_get(t, "base"))
                offsets.append(
                    OffsetTerm(
                        base=OFFSET_BASE_CODE_TO_NAME.get(base_code, "l3"),
                        byte_offset=int(_get(t, "byte_offset")),
                        bit_offset=int(_get(t, "bit_offset")),
                        bit_len=int(_get(t, "bit_len")),
                        value=int(_get(t, "value")),
                        mask=int(_get(t, "mask")),
                    )
                )

        substr = None
        if flags & MATCH_SUBSTR:
            slen = min(int(_get(m, "substr_len", 0)), SUBSTR_MAX_LEN)
            raw_sub = _get(m, "substr", b"")
            if isinstance(raw_sub, (bytes, bytearray)):
                substr = bytes(raw_sub[:slen]).decode("utf-8", errors="replace")
            elif isinstance(raw_sub, list):
                substr = bytes(raw_sub[:slen]).decode("utf-8", errors="replace")
            else:
                substr = str(raw_sub)[:slen]

        return cls(
            ip_version=ip_version,
            dst=dst,
            src=src,
            proto=int(_get(m, "proto")) if (flags & MATCH_PROTO) else None,
            dst_port=(
                (int(_get(m, "dst_port_min")), int(_get(m, "dst_port_max")))
                if (flags & MATCH_DST_PORT)
                else None
            ),
            src_port=(
                (int(_get(m, "src_port_min")), int(_get(m, "src_port_max")))
                if (flags & MATCH_SRC_PORT)
                else None
            ),
            either_port=(
                (int(_get(m, "either_port_min")), int(_get(m, "either_port_max")))
                if (flags & MATCH_EITHER_PORT)
                else None
            ),
            icmp_type=int(_get(m, "icmp_type")) if (flags & MATCH_ICMP_TYPE) else None,
            icmp_code=int(_get(m, "icmp_code")) if (flags & MATCH_ICMP_CODE) else None,
            tcp_flags=(
                (int(_get(m, "tcp_flags_value")), int(_get(m, "tcp_flags_mask")))
                if (flags & MATCH_TCP_FLAGS)
                else None
            ),
            pkt_len=(
                (int(_get(m, "pkt_len_min")), int(_get(m, "pkt_len_max")))
                if (flags & MATCH_PKT_LEN)
                else None
            ),
            dscp=int(_get(m, "dscp")) if (flags & MATCH_DSCP) else None,
            fragment=(
                (int(_get(m, "fragment_flags")), int(_get(m, "fragment_mask")))
                if (flags & MATCH_FRAGMENT)
                else None
            ),
            offsets=tuple(offsets),
            dst_ipset_id=int(_get(m, "dst_ipset_id")) if (flags & MATCH_DST_IPSET) else None,
            src_ipset_id=int(_get(m, "src_ipset_id")) if (flags & MATCH_SRC_IPSET) else None,
            ttl=(
                (int(_get(m, "ttl_min")), int(_get(m, "ttl_max")))
                if (flags & MATCH_TTL)
                else None
            ),
            ip_id=(
                (int(_get(m, "ip_id_min")), int(_get(m, "ip_id_max")))
                if (flags & MATCH_IP_ID)
                else None
            ),
            vlan=int(_get(m, "vlan_id")) if (flags & MATCH_VLAN) else None,
            substr=substr,
            # Kept without substr too: the plugin's duplicate check compares it.
            substr_max_depth=int(_get(m, "substr_max_depth", 0)),
            negate_flags=negate_flags,
        )


@dataclass(frozen=True)
class ActionSpec:
    """Normalized rule action (v2.0.0: drop, police, redirect, permit + shadow/DSCP/TTL/per-src)."""

    type: str = "drop"
    shadow: bool = False
    set_dscp: int | None = None
    sample_ratio: int = 0
    sample_group: int = 0
    rate_pps: int = 0
    rate_bps: int = 0
    burst_packets: int = 0
    burst_bytes: int = 0
    per_src_pps: int = 0
    per_src_burst: int = 0
    redirect_sw_if_index: int | None = None
    ttl_sec: int = 0

    @property
    def type_code(self) -> int:
        return ACTION_NAME_TO_CODE[self.type]

    @classmethod
    def from_dict(cls, data: dict[str, Any] | str | None) -> ActionSpec:
        if data is None:
            raise ValidationError("action is required ('drop', 'police', 'redirect', or 'permit')")
        if isinstance(data, str):
            raw_type = _bounded_text(data, "action", 32).strip().lower()
            if raw_type not in ACTION_NAME_TO_CODE:
                raise ValidationError(f"Unsupported action {raw_type!r}")
            return cls(type=ACTION_CODE_TO_NAME[ACTION_NAME_TO_CODE[raw_type]])

        if not isinstance(data, dict):
            raise ValidationError("action must be an object or string")

        _check_keys(data, cls.__dataclass_fields__, "action")
        raw_type = data.get("type")
        if type(raw_type) is int:
            if raw_type not in ACTION_CODE_TO_NAME:
                raise ValidationError("Unsupported action code")
            action_type = ACTION_CODE_TO_NAME[raw_type]
        elif isinstance(raw_type, str):
            key = _bounded_text(raw_type, "action.type", 32).strip().lower()
            if key not in ACTION_NAME_TO_CODE:
                raise ValidationError(f"Unsupported action {raw_type!r}")
            action_type = ACTION_CODE_TO_NAME[ACTION_NAME_TO_CODE[key]]
        else:
            raise ValidationError("action.type is required")

        def _opt_int(key: str, hi: int = U32_MAX, default: int = 0) -> int:
            v = data.get(key)
            if not _has_value(v):
                return default
            return _parse_int(v, f"action.{key}", 0, hi)

        shadow = _parse_bool(data.get("shadow", False), "action.shadow")
        set_dscp = None
        if _has_value(data.get("set_dscp")):
            set_dscp = _parse_int(data["set_dscp"], "action.set_dscp", 0, 63)

        rate_pps = _opt_int("rate_pps", U64_MAX)
        rate_bps = _opt_int("rate_bps", U64_MAX)
        burst_packets = _opt_int("burst_packets", U32_MAX)
        burst_bytes = _opt_int("burst_bytes", U32_MAX)
        per_src_pps = _opt_int("per_src_pps", U32_MAX)
        per_src_burst = _opt_int("per_src_burst", U32_MAX)
        ttl_sec = _opt_int("ttl_sec", U32_MAX)

        redirect_sw_if_index = None
        raw_rif = data.get("redirect_sw_if_index")
        if _has_value(raw_rif):
            rif = _parse_int(raw_rif, "action.redirect_sw_if_index", 0, U32_MAX)
            if rif != SW_IF_NONE:
                redirect_sw_if_index = rif

        if action_type == "police" and rate_pps == 0 and rate_bps == 0 and per_src_pps == 0:
            raise ValidationError(
                "action 'police' requires at least one of rate_pps, rate_bps, or per_src_pps"
            )

        return cls(
            type=action_type,
            shadow=shadow,
            set_dscp=set_dscp,
            sample_ratio=_opt_int("sample_ratio", U32_MAX),
            sample_group=_opt_int("sample_group", U32_MAX),
            rate_pps=rate_pps,
            rate_bps=rate_bps,
            burst_packets=burst_packets,
            burst_bytes=burst_bytes,
            per_src_pps=per_src_pps,
            per_src_burst=per_src_burst,
            redirect_sw_if_index=redirect_sw_if_index,
            ttl_sec=ttl_sec,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "shadow": self.shadow,
            "set_dscp": self.set_dscp,
            "sample_ratio": self.sample_ratio,
            "sample_group": self.sample_group,
            "rate_pps": self.rate_pps,
            "rate_bps": self.rate_bps,
            "burst_packets": self.burst_packets,
            "burst_bytes": self.burst_bytes,
            "per_src_pps": self.per_src_pps,
            "per_src_burst": self.per_src_burst,
            "redirect_sw_if_index": self.redirect_sw_if_index,
            "ttl_sec": self.ttl_sec,
        }

    def to_vpp_api(self) -> dict[str, Any]:
        return {
            "type": self.type_code,
            "shadow": 1 if self.shadow else 0,
            "set_dscp_valid": 1 if self.set_dscp is not None else 0,
            "set_dscp": 0 if self.set_dscp is None else self.set_dscp,
            "sample_ratio": self.sample_ratio,
            "sample_group": self.sample_group,
            "rate_pps": self.rate_pps,
            "rate_bps": self.rate_bps,
            "burst_packets": self.burst_packets,
            "burst_bytes": self.burst_bytes,
            "per_src_pps": self.per_src_pps,
            "per_src_burst": self.per_src_burst,
            "redirect_sw_if_index": (
                SW_IF_NONE if self.redirect_sw_if_index is None else self.redirect_sw_if_index
            ),
            "ttl_sec": self.ttl_sec,
        }

    @classmethod
    def from_vpp_api(cls, a: Any) -> ActionSpec:
        def _get(obj: Any, attr: str, default: Any = 0) -> Any:
            if isinstance(obj, dict):
                return obj.get(attr, default)
            return getattr(obj, attr, default)

        raw_type = int(_get(a, "type"))
        action_name = ACTION_CODE_TO_NAME.get(raw_type, f"unknown({raw_type})")
        dscp_valid = bool(_get(a, "set_dscp_valid", 0))
        rif = int(_get(a, "redirect_sw_if_index", SW_IF_NONE))
        return cls(
            type=action_name,
            shadow=bool(_get(a, "shadow", 0)),
            set_dscp=int(_get(a, "set_dscp", 0)) if dscp_valid else None,
            sample_ratio=int(_get(a, "sample_ratio", 0)),
            sample_group=int(_get(a, "sample_group", 0)),
            rate_pps=int(_get(a, "rate_pps", 0)),
            rate_bps=int(_get(a, "rate_bps", 0)),
            burst_packets=int(_get(a, "burst_packets", 0)),
            burst_bytes=int(_get(a, "burst_bytes", 0)),
            per_src_pps=int(_get(a, "per_src_pps", 0)),
            per_src_burst=int(_get(a, "per_src_burst", 0)),
            redirect_sw_if_index=None if rif == SW_IF_NONE else rif,
            ttl_sec=int(_get(a, "ttl_sec", 0)),
        )


@dataclass(frozen=True)
class RuleSpec:
    """Desired rule specification (without runtime index or counters)."""

    order: int
    match: MatchSpec
    action: ActionSpec

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuleSpec:
        if not isinstance(data, dict):
            raise ValidationError("Rule payload must be a JSON object")
        # Response metadata is accepted for round-tripping exports, snapshots and
        # decorated GET /api/rules items: 'expires_at'/'remaining_ttl_sec' carry a
        # snapshot's TTL deadline; 'source'/'flowspec'/'rank'/'order_tie', the
        # match-level ipset names and an export's 'redirect_interface' (resolved
        # only when a whole state is applied) are output-only and ignored here.
        _check_keys(
            data,
            {
                "order", "match", "action", "cli", "rule_index", "stats",
                "expires_at", "remaining_ttl_sec", "source", "flowspec", "rank", "order_tie",
                "redirect_interface",
            },
            "rule",
        )
        order = _parse_int(data.get("order", 100), "order", 0, U32_MAX)
        match = MatchSpec.from_dict(data.get("match"))
        action = ActionSpec.from_dict(data.get("action"))
        return cls(order=order, match=match, action=action)

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "match": self.match.to_dict(),
            "action": self.action.to_dict(),
            "cli": format_cli_rule(self),
        }


@dataclass
class RuleStats:
    packet_count: int = 0
    byte_count: int = 0
    pps: float = 0.0
    l3_bps: float = 0.0
    l1_bps: float = 0.0
    sample_count: int = 0
    sample_missed: int = 0
    generation: int = 0
    remaining_ttl_sec: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "pps": self.pps,
            "l3_bps": self.l3_bps,
            "l1_bps": self.l1_bps,
            "sample_count": self.sample_count,
            "sample_missed": self.sample_missed,
            "generation": self.generation,
            "remaining_ttl_sec": self.remaining_ttl_sec,
        }


@dataclass
class RuleRecord:
    """A live rule installed in VPP (or mock backend)."""

    rule_index: int
    order: int
    match: MatchSpec
    action: ActionSpec
    stats: RuleStats = field(default_factory=RuleStats)

    def to_spec(self) -> RuleSpec:
        return RuleSpec(order=self.order, match=self.match, action=self.action)

    def matches_spec(self, spec: RuleSpec) -> bool:
        # A reused index can have the same order and match but a different action. The length
        # of a TTL may differ, but a permanent rule is not the same as one that expires.
        return (
            self.order == spec.order
            and self.match == spec.match
            and bool(self.action.ttl_sec) == bool(spec.action.ttl_sec)
            and self.action == replace(spec.action, ttl_sec=self.action.ttl_sec)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_index": self.rule_index,
            "order": self.order,
            "match": self.match.to_dict(),
            "action": self.action.to_dict(),
            "stats": self.stats.to_dict(),
            "cli": format_cli_rule(self.to_spec()),
        }


# ---------------------------------------------------------------------------
# RFC 8955 / 8956 FlowSpec canonical comparator (mirrors fastacl_flowspec.h)
# ---------------------------------------------------------------------------

def _prefix_cmp(a: str | None, b: str | None) -> int:
    if a is None and b is None:
        return 0
    if a is not None and b is None:
        return -1
    if a is None and b is not None:
        return 1
    assert a is not None and b is not None
    na = ipaddress.ip_network(a, strict=False)
    nb = ipaddress.ip_network(b, strict=False)
    common = min(na.prefixlen, nb.prefixlen)
    if common > 0:
        a_masked = int(na.network_address) >> (na.max_prefixlen - common)
        b_masked = int(nb.network_address) >> (nb.max_prefixlen - common)
        if a_masked != b_masked:
            return -1 if a_masked < b_masked else 1
    if na.prefixlen != nb.prefixlen:
        return -1 if na.prefixlen > nb.prefixlen else 1
    return 0


def _opt_u32_cmp(a: int | None, b: int | None) -> int:
    if a is None and b is None:
        return 0
    if a is not None and b is None:
        return -1
    if a is None and b is not None:
        return 1
    assert a is not None and b is not None
    return (a > b) - (a < b)


def _opt_pair_cmp(a: tuple[int, int] | None, b: tuple[int, int] | None) -> int:
    if a is None and b is None:
        return 0
    if a is not None and b is None:
        return -1
    if a is None and b is not None:
        return 1
    assert a is not None and b is not None
    c = (a[0] > b[0]) - (a[0] < b[0])
    return c if c else (a[1] > b[1]) - (a[1] < b[1])


def _offsets_cmp(a: tuple[OffsetTerm, ...], b: tuple[OffsetTerm, ...]) -> int:
    if not a and not b:
        return 0
    if a and not b:
        return -1
    if not a and b:
        return 1
    if len(a) != len(b):
        return -1 if len(a) < len(b) else 1
    for ta, tb in zip(a, b):
        for va, vb in (
            (ta.base_code, tb.base_code),
            (ta.byte_offset, tb.byte_offset),
            (ta.bit_offset, tb.bit_offset),
            (ta.bit_len, tb.bit_len),
            (ta.value, tb.value),
            (ta.mask, tb.mask),
        ):
            if va != vb:
                return -1 if va < vb else 1
    return 0


def _substr_cmp(a: MatchSpec, b: MatchSpec) -> int:
    sa, sb = a.substr, b.substr
    if sa is None and sb is None:
        return 0
    if sa is not None and sb is None:
        return -1
    if sa is None and sb is not None:
        return 1
    assert sa is not None and sb is not None
    if sa != sb:
        return -1 if sa < sb else 1
    return (a.substr_max_depth > b.substr_max_depth) - (a.substr_max_depth < b.substr_max_depth)


def flowspec_cmp(a: MatchSpec, b: MatchSpec) -> int:
    """Compare two MatchSpecs using RFC 8955/8956 canonical FlowSpec order."""
    if a.is_ip6 != b.is_ip6:
        return 1 if a.is_ip6 else -1

    for c in (
        _prefix_cmp(a.dst, b.dst),
        _prefix_cmp(a.src, b.src),
        _opt_u32_cmp(a.dst_ipset_id, b.dst_ipset_id),
        _opt_u32_cmp(a.src_ipset_id, b.src_ipset_id),
        _opt_u32_cmp(a.proto, b.proto),
        _opt_pair_cmp(a.either_port, b.either_port),
        _opt_pair_cmp(a.dst_port, b.dst_port),
        _opt_pair_cmp(a.src_port, b.src_port),
        _opt_u32_cmp(a.icmp_type, b.icmp_type),
        _opt_u32_cmp(a.icmp_code, b.icmp_code),
        _opt_pair_cmp(a.tcp_flags, b.tcp_flags),
        _opt_pair_cmp(a.pkt_len, b.pkt_len),
        _opt_u32_cmp(a.dscp, b.dscp),
        _opt_pair_cmp(a.fragment, b.fragment),
        _opt_pair_cmp(a.ttl, b.ttl),
        _opt_pair_cmp(a.ip_id, b.ip_id),
        _opt_u32_cmp(a.vlan, b.vlan),
        _offsets_cmp(a.offsets, b.offsets),
        _substr_cmp(a, b),
        (a.negate_flags > b.negate_flags) - (a.negate_flags < b.negate_flags),
    ):
        if c:
            return c
    return 0


def rule_precedence_cmp(a: RuleRecord, b: RuleRecord) -> int:
    """Compare two installed rules in exact VPP evaluation precedence."""
    if a.order != b.order:
        return -1 if a.order < b.order else 1
    c = flowspec_cmp(a.match, b.match)
    if c:
        return c
    return (a.rule_index > b.rule_index) - (a.rule_index < b.rule_index)


# ---------------------------------------------------------------------------
# VPP CLI formatter and parser
# ---------------------------------------------------------------------------

def _fmt_range(r: tuple[int, int]) -> str:
    return str(r[0]) if r[0] == r[1] else f"{r[0]}-{r[1]}"


def _cli_token(text: str) -> str:
    """Quote a free-text CLI token (substr, IP set name) so it survives shlex round-tripping."""
    return shlex.quote(text)


def format_cli_rule(rule: RuleSpec, ipset_names: dict[int, str] | None = None) -> str:
    """Format a RuleSpec into an exact VPP `fastacl rule add` CLI command."""
    parts = ["fastacl", "rule", "add", "order", str(rule.order)]
    m = rule.match
    neg = m.negate_flags

    def _add(flag: int, *tokens: str) -> None:
        if neg & flag:
            parts.append("not")
        parts.extend(tokens)

    if m.dst is not None:
        _add(MATCH_DST_PREFIX, "dst6" if m.is_ip6 else "dst", m.dst)
    if m.src is not None:
        _add(MATCH_SRC_PREFIX, "src6" if m.is_ip6 else "src", m.src)
    if m.dst_ipset_id is not None:
        sname = (ipset_names or {}).get(m.dst_ipset_id, str(m.dst_ipset_id))
        _add(MATCH_DST_IPSET, "dst-set", _cli_token(sname))
    if m.src_ipset_id is not None:
        sname = (ipset_names or {}).get(m.src_ipset_id, str(m.src_ipset_id))
        _add(MATCH_SRC_IPSET, "src-set", _cli_token(sname))
    if m.proto is not None:
        _add(MATCH_PROTO, "proto", str(m.proto))
    if m.dst_port is not None:
        _add(MATCH_DST_PORT, "dst-port", _fmt_range(m.dst_port))
    if m.src_port is not None:
        _add(MATCH_SRC_PORT, "src-port", _fmt_range(m.src_port))
    if m.either_port is not None:
        _add(MATCH_EITHER_PORT, "either-port", _fmt_range(m.either_port))
    if m.icmp_type is not None:
        _add(MATCH_ICMP_TYPE, "icmp-type", str(m.icmp_type))
    if m.icmp_code is not None:
        _add(MATCH_ICMP_CODE, "icmp-code", str(m.icmp_code))
    if m.tcp_flags is not None:
        _add(MATCH_TCP_FLAGS, "tcp-flags", "value", f"0x{m.tcp_flags[0]:02x}", "mask", f"0x{m.tcp_flags[1]:02x}")
    if m.pkt_len is not None:
        _add(MATCH_PKT_LEN, "pkt-len", _fmt_range(m.pkt_len))
    if m.dscp is not None:
        _add(MATCH_DSCP, "dscp", str(m.dscp))
    if m.ttl is not None:
        _add(MATCH_TTL, "ttl", _fmt_range(m.ttl))
    if m.ip_id is not None:
        _add(MATCH_IP_ID, "ip-id", _fmt_range(m.ip_id))
    if m.vlan is not None:
        _add(MATCH_VLAN, "vlan", str(m.vlan))
    if m.fragment is not None:
        if m.fragment[0] == m.fragment[1]:
            _add(MATCH_FRAGMENT, "fragment", f"0x{m.fragment[0]:x}")
        else:
            _add(MATCH_FRAGMENT, "fragment", "flags", f"0x{m.fragment[0]:x}", "mask", f"0x{m.fragment[1]:x}")
    for idx, t in enumerate(m.offsets):
        hex_digits = max(1, (t.bit_len + 3) // 4)
        pos = f"{t.byte_offset}.{t.bit_offset}" if t.bit_offset else str(t.byte_offset)
        toks = ["offset", t.base, pos]
        if t.bit_offset == 0 and (t.bit_len % 8) == 0:
            toks.extend(["bytes", str(t.bit_len // 8)])
        else:
            toks.extend(["bits", str(t.bit_len)])
        toks.extend(["value", f"0x{t.value:0{hex_digits}x}"])
        if t.mask:
            toks.extend(["mask", f"0x{t.mask:0{hex_digits}x}"])
        if idx == 0 and (neg & MATCH_OFFSET):
            parts.append("not")
        parts.extend(toks)
    if m.substr is not None:
        toks = ["substr", _cli_token(m.substr)]
        if m.substr_max_depth > 0:
            toks.extend(["depth", str(m.substr_max_depth)])
        _add(MATCH_SUBSTR, *toks)

    a = rule.action
    parts.extend(["action", a.type])
    if a.shadow:
        parts.append("shadow")
    if a.rate_pps > 0:
        parts.extend(["rate-pps", str(a.rate_pps)])
    if a.rate_bps > 0:
        parts.extend(["rate-bps", str(a.rate_bps)])
    if a.burst_packets > 0:
        parts.extend(["burst-pkts", str(a.burst_packets)])
    if a.burst_bytes > 0:
        parts.extend(["burst-bytes", str(a.burst_bytes)])
    if a.per_src_pps > 0:
        parts.extend(["per-src-pps", str(a.per_src_pps)])
    if a.per_src_burst > 0:
        parts.extend(["per-src-burst", str(a.per_src_burst)])
    if a.set_dscp is not None:
        parts.extend(["set-dscp", str(a.set_dscp)])
    if a.redirect_sw_if_index is not None:
        parts.extend(["redirect-if", str(a.redirect_sw_if_index)])
    if a.ttl_sec > 0:
        parts.extend(["ttl-sec", str(a.ttl_sec)])
    if a.sample_ratio > 0:
        parts.extend(["sample", str(a.sample_ratio)])
        if a.sample_group > 0:
            parts.extend(["group", str(a.sample_group)])
    return " ".join(parts)


def parse_cli_rule(line: str, ipset_by_name: dict[str, int] | None = None) -> RuleSpec:
    """Parse a VPP `fastacl rule add ...` CLI line into a validated RuleSpec."""
    text = _bounded_text(line, "CLI rule", MAX_CLI_LINE_CHARS).strip()
    if not text:
        raise ValidationError("Empty CLI command")

    try:
        tokens = shlex.split(text, comments=True)
    except ValueError as exc:
        raise ValidationError(f"Malformed CLI syntax: {exc}") from exc

    if len(tokens) >= 3 and tokens[0:3] == ["fastacl", "rule", "add"]:
        tokens = tokens[3:]
    elif len(tokens) >= 2 and tokens[0:2] == ["rule", "add"]:
        tokens = tokens[2:]

    if len(tokens) < 2 or tokens[0] != "order":
        raise ValidationError("Expected 'order <N>' at the start of the rule")

    order = _parse_int(tokens[1], "order", 0, U32_MAX)
    i = 2

    match_data: dict[str, Any] = {}
    negate_flags = 0
    action_data: dict[str, Any] = {}
    action_type: str | None = None

    def _need(count: int, kw: str) -> list[str]:
        if i + count > len(tokens):
            raise ValidationError(f"Missing argument(s) after '{kw}'")
        return tokens[i : i + count]

    def _resolve_ipset(tok: str) -> int:
        if ipset_by_name and tok in ipset_by_name:
            return ipset_by_name[tok]
        if tok.isascii() and tok.isdecimal():
            _bounded_text(tok, "IP set ID", 128)
            return _parse_int(tok.lstrip("0") or "0", "IP set ID", 0, U32_MAX)
        raise ValidationError(f"Unknown IP set {tok!r}")

    while i < len(tokens):
        neg = False
        if tokens[i] == "not":
            neg = True
            i += 1
            if i >= len(tokens):
                raise ValidationError("'not' must precede a match predicate")

        kw = tokens[i]
        i += 1
        if kw == "dst":
            (val,) = _need(1, kw)
            i += 1
            addr, plen, ver = _normalize_prefix(val, "dst")
            if ver != 4:
                raise ValidationError(f"'dst' requires an IPv4 prefix (use 'dst6' for IPv6): {val}")
            match_data["dst"] = f"{addr}/{plen}"
            match_data["ip_version"] = 4
            if neg:
                negate_flags |= MATCH_DST_PREFIX
        elif kw == "dst6":
            (val,) = _need(1, kw)
            i += 1
            addr, plen, ver = _normalize_prefix(val, "dst6")
            if ver != 6:
                raise ValidationError(f"'dst6' requires an IPv6 prefix: {val}")
            match_data["dst"] = f"{addr}/{plen}"
            match_data["ip_version"] = 6
            if neg:
                negate_flags |= MATCH_DST_PREFIX
        elif kw == "src":
            (val,) = _need(1, kw)
            i += 1
            addr, plen, ver = _normalize_prefix(val, "src")
            if ver != 4:
                raise ValidationError(f"'src' requires an IPv4 prefix (use 'src6' for IPv6): {val}")
            match_data["src"] = f"{addr}/{plen}"
            if match_data.get("ip_version") == 6:
                raise ValidationError("Cannot mix IPv4 and IPv6 prefixes in the same rule")
            match_data["ip_version"] = 4
            if neg:
                negate_flags |= MATCH_SRC_PREFIX
        elif kw == "src6":
            (val,) = _need(1, kw)
            i += 1
            addr, plen, ver = _normalize_prefix(val, "src6")
            if ver != 6:
                raise ValidationError(f"'src6' requires an IPv6 prefix: {val}")
            match_data["src"] = f"{addr}/{plen}"
            if match_data.get("ip_version") == 4:
                raise ValidationError("Cannot mix IPv4 and IPv6 prefixes in the same rule")
            match_data["ip_version"] = 6
            if neg:
                negate_flags |= MATCH_SRC_PREFIX
        elif kw == "dst-set":
            (val,) = _need(1, kw)
            i += 1
            match_data["dst_ipset_id"] = _resolve_ipset(val)
            if neg:
                negate_flags |= MATCH_DST_IPSET
        elif kw == "src-set":
            (val,) = _need(1, kw)
            i += 1
            match_data["src_ipset_id"] = _resolve_ipset(val)
            if neg:
                negate_flags |= MATCH_SRC_IPSET
        elif kw == "proto":
            (val,) = _need(1, kw)
            i += 1
            match_data["proto"] = val
            if neg:
                negate_flags |= MATCH_PROTO
        elif kw == "dst-port":
            (val,) = _need(1, kw)
            i += 1
            match_data["dst_port"] = val
            if neg:
                negate_flags |= MATCH_DST_PORT
        elif kw == "src-port":
            (val,) = _need(1, kw)
            i += 1
            match_data["src_port"] = val
            if neg:
                negate_flags |= MATCH_SRC_PORT
        elif kw == "either-port":
            (val,) = _need(1, kw)
            i += 1
            match_data["either_port"] = val
            if neg:
                negate_flags |= MATCH_EITHER_PORT
        elif kw == "icmp-type":
            (val,) = _need(1, kw)
            i += 1
            match_data["icmp_type"] = val
            if neg:
                negate_flags |= MATCH_ICMP_TYPE
        elif kw == "icmp-code":
            (val,) = _need(1, kw)
            i += 1
            match_data["icmp_code"] = val
            if neg:
                negate_flags |= MATCH_ICMP_CODE
        elif kw == "tcp-flags":
            args = _need(4, kw)
            i += 4
            if args[0] != "value" or args[2] != "mask":
                raise ValidationError("Expected 'tcp-flags value <num> mask <num>'")
            match_data["tcp_flags"] = {"value": args[1], "mask": args[3]}
            if neg:
                negate_flags |= MATCH_TCP_FLAGS
        elif kw == "pkt-len":
            (val,) = _need(1, kw)
            i += 1
            match_data["pkt_len"] = val
            if neg:
                negate_flags |= MATCH_PKT_LEN
        elif kw == "dscp":
            (val,) = _need(1, kw)
            i += 1
            match_data["dscp"] = val
            if neg:
                negate_flags |= MATCH_DSCP
        elif kw == "ttl":
            (val,) = _need(1, kw)
            i += 1
            match_data["ttl"] = val
            if neg:
                negate_flags |= MATCH_TTL
        elif kw == "ip-id":
            (val,) = _need(1, kw)
            i += 1
            match_data["ip_id"] = val
            if neg:
                negate_flags |= MATCH_IP_ID
        elif kw == "vlan":
            (val,) = _need(1, kw)
            i += 1
            match_data["vlan"] = val
            if neg:
                negate_flags |= MATCH_VLAN
        elif kw == "substr":
            (val,) = _need(1, kw)
            i += 1
            match_data["substr"] = val
            if i + 1 < len(tokens) and tokens[i] == "depth":
                match_data["substr_max_depth"] = tokens[i + 1]
                i += 2
            if neg:
                negate_flags |= MATCH_SUBSTR
        elif kw == "fragment":
            if i < len(tokens) and tokens[i] == "flags":
                args = _need(4, "fragment")
                i += 4
                if args[0] != "flags" or args[2] != "mask":
                    raise ValidationError("Expected 'fragment flags <num> mask <num>'")
                match_data["fragment"] = {"flags": args[1], "mask": args[3]}
            else:
                (val,) = _need(1, kw)
                i += 1
                match_data["fragment"] = val
            if neg:
                negate_flags |= MATCH_FRAGMENT
        elif kw == "offset":
            args = _need(6, "offset")
            i += 6
            base_tok, pos_tok, unit_tok, len_tok, val_kw, val_tok = args
            if val_kw != "value":
                raise ValidationError(
                    "Expected 'offset <l3|l4|payload> <byte>[.<bit>] {bits|bytes} <N> value <hex> [mask <hex>]'"
                )
            if "." in pos_tok:
                b_str, bit_str = pos_tok.split(".", 1)
            else:
                b_str, bit_str = pos_tok, "0"
            if unit_tok == "bits":
                term_dict: dict[str, Any] = {
                    "base": base_tok,
                    "byte_offset": b_str,
                    "bit_offset": bit_str,
                    "bit_len": len_tok,
                    "value": val_tok,
                    "mask": 0,
                }
            elif unit_tok == "bytes":
                term_dict = {
                    "base": base_tok,
                    "byte_offset": b_str,
                    "bit_offset": bit_str,
                    "byte_len": len_tok,
                    "value": val_tok,
                    "mask": 0,
                }
            else:
                raise ValidationError(f"Expected 'bits' or 'bytes' in offset clause, got {unit_tok!r}")
            if i + 1 < len(tokens) and tokens[i] == "mask":
                term_dict["mask"] = tokens[i + 1]
                i += 2
            match_data.setdefault("offsets", []).append(term_dict)
            if neg:
                negate_flags |= MATCH_OFFSET
        elif neg:
            raise ValidationError(f"'not' cannot negate '{kw}'")
        elif kw == "action":
            (val,) = _need(1, kw)
            i += 1
            action_type = val
        elif kw == "shadow":
            action_data["shadow"] = True
        elif kw == "rate-pps":
            (val,) = _need(1, kw)
            i += 1
            action_data["rate_pps"] = val
        elif kw == "rate-bps":
            (val,) = _need(1, kw)
            i += 1
            action_data["rate_bps"] = val
        elif kw == "burst-pkts":
            (val,) = _need(1, kw)
            i += 1
            action_data["burst_packets"] = val
        elif kw == "burst-bytes":
            (val,) = _need(1, kw)
            i += 1
            action_data["burst_bytes"] = val
        elif kw == "per-src-pps":
            (val,) = _need(1, kw)
            i += 1
            action_data["per_src_pps"] = val
        elif kw == "per-src-burst":
            (val,) = _need(1, kw)
            i += 1
            action_data["per_src_burst"] = val
        elif kw == "set-dscp":
            (val,) = _need(1, kw)
            i += 1
            action_data["set_dscp"] = val
        elif kw == "redirect-if":
            (val,) = _need(1, kw)
            i += 1
            action_data["redirect_sw_if_index"] = val
        elif kw == "ttl-sec":
            (val,) = _need(1, kw)
            i += 1
            action_data["ttl_sec"] = val
        elif kw == "sample":
            (val,) = _need(1, kw)
            i += 1
            action_data["sample_ratio"] = _parse_int(val, "sample ratio", 1, U32_MAX)
            if i < len(tokens) and tokens[i] == "group":
                i += 1
                (gval,) = _need(1, "group")
                i += 1
                action_data["sample_group"] = _parse_int(gval, "sample group", 0, U32_MAX)
        else:
            raise ValidationError(f"Unknown CLI token {kw!r}")

    if action_type is None:
        raise ValidationError("Action is required: 'action drop|police|redirect|permit'")

    if negate_flags:
        match_data["negate_flags"] = negate_flags
    action_data["type"] = action_type

    match = MatchSpec.from_dict(match_data)
    action = ActionSpec.from_dict(action_data)
    return RuleSpec(order=order, match=match, action=action)


def parse_cli_script(
    script: str, ipset_by_name: dict[str, int] | None = None
) -> tuple[list[RuleSpec], list[dict[str, Any]]]:
    """Parse multi-line CLI rules (ignoring blank lines and # comments)."""
    rules: list[RuleSpec] = []
    errors: list[dict[str, Any]] = []
    for lineno, raw in enumerate(_bounded_text(script, "CLI script", MAX_IMPORT_CHARS).splitlines(), start=1):
        cleaned = raw.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if len(rules) + len(errors) >= MAX_IMPORT_ITEMS:
            raise ValidationError(f"CLI script may contain at most {MAX_IMPORT_ITEMS} rules")
        try:
            rules.append(parse_cli_rule(cleaned, ipset_by_name=ipset_by_name))
        except ValidationError as exc:
            errors.append({"line": lineno, "text": raw.strip(), "error": str(exc)})
    return rules, errors


def expand_cidr_list(
    cidrs_text: str,
    *,
    direction: str = "src",
    order_start: int = 100,
    order_step: int = 0,
    action: dict[str, Any] | str = "drop",
    extra_match: dict[str, Any] | None = None,
) -> tuple[list[RuleSpec], list[dict[str, Any]]]:
    """Build a list of RuleSpecs from a newline/comma-separated list of IPv4/IPv6 CIDRs."""
    if direction not in ("src", "dst"):
        raise ValidationError("direction must be 'src' or 'dst'")
    order_cur = _parse_int(order_start, "order_start", 0, U32_MAX)
    step = _parse_int(order_step, "order_step", 0, 100000)
    action_spec = ActionSpec.from_dict(action)
    if extra_match is not None and not isinstance(extra_match, dict):
        raise ValidationError("match must be an object")
    base_match = dict(extra_match or {})
    base_match.pop("dst", None)
    base_match.pop("src", None)
    base_match.pop("ip_version", None)

    rules: list[RuleSpec] = []
    errors: list[dict[str, Any]] = []
    for lineno, raw in enumerate(_bounded_text(cidrs_text, "CIDR list", MAX_IMPORT_CHARS).splitlines(), start=1):
        cleaned = re.sub(r"#.*$", "", raw).strip()
        if not cleaned:
            continue
        for token in re.split(r"[\s,;]+", cleaned):
            if not token:
                continue
            if len(rules) + len(errors) >= MAX_IMPORT_ITEMS:
                raise ValidationError(f"CIDR list may contain at most {MAX_IMPORT_ITEMS} prefixes")
            try:
                addr, plen, ver = _normalize_prefix(token, direction)
                m_dict = dict(base_match)
                m_dict[direction] = f"{addr}/{plen}"
                m_dict["ip_version"] = ver
                match_spec = MatchSpec.from_dict(m_dict)
                rules.append(RuleSpec(order=order_cur, match=match_spec, action=action_spec))
                order_cur = min(U32_MAX, order_cur + step)
            except ValidationError as exc:
                errors.append({"line": lineno, "text": token, "error": str(exc)})
    return rules, errors


# ---------------------------------------------------------------------------
# Built-in DDoS mitigation & operational rule templates
# ---------------------------------------------------------------------------

RULE_TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "dns-amp",
        "name": "DNS Amplification (UDP/53)",
        "category": "Amplification",
        "description": "Drop reflected DNS responses (UDP src-port 53) above standard query size.",
        "rule": {
            "order": 100,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.0/24",
                "proto": 17,
                "src_port": [53, 53],
                "pkt_len": [512, 65535],
            },
            "action": {"type": "drop"},
        },
    },
    {
        "id": "ntp-amp",
        "name": "NTP Monlist Amplification (UDP/123)",
        "category": "Amplification",
        "description": "Drop high-volume NTP reflection packets from UDP source port 123.",
        "rule": {
            "order": 100,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.0/24",
                "proto": 17,
                "src_port": [123, 123],
                "pkt_len": [200, 65535],
            },
            "action": {"type": "drop"},
        },
    },
    {
        "id": "memcached-amp",
        "name": "Memcached Reflection (UDP/11211)",
        "category": "Amplification",
        "description": "Drop all UDP traffic on Memcached port 11211 (either src or dst).",
        "rule": {
            "order": 90,
            "match": {"ip_version": 4, "proto": 17, "either_port": [11211, 11211]},
            "action": {"type": "drop"},
        },
    },
    {
        "id": "udp-per-src-police",
        "name": "Per-Source-IP UDP Flood Policer",
        "category": "Rate Limiting",
        "description": "Fair-share per-source rate limit (250 pps, 500 burst) without dropping clean users.",
        "rule": {
            "order": 95,
            "match": {"ip_version": 4, "dst": "198.51.100.0/24", "proto": 17},
            "action": {"type": "police", "per_src_pps": 250, "per_src_burst": 500},
        },
    },
    {
        "id": "icmp-policer",
        "name": "ICMP Aggregate Rate Policer (500 pps)",
        "category": "Rate Limiting",
        "description": "Cap ICMP echo requests to 500 pps / 1000 pkt burst instead of hard-blocking ping.",
        "rule": {
            "order": 130,
            "match": {"ip_version": 4, "dst": "198.51.100.0/24", "proto": 1, "icmp_type": 8},
            "action": {"type": "police", "rate_pps": 500, "burst_packets": 1000},
        },
    },
    {
        "id": "syn-flood",
        "name": "TCP SYN Flood (Auto-Expire 15m)",
        "category": "TCP",
        "description": "Drop TCP SYN-only packets to HTTPS with a 900s automatic TTL expiry.",
        "rule": {
            "order": 110,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.10/32",
                "proto": 6,
                "dst_port": [443, 443],
                "tcp_flags": {"value": 0x02, "mask": 0x12},
            },
            "action": {"type": "drop", "ttl_sec": 900},
        },
    },
    {
        "id": "rst-flood",
        "name": "TCP RST Flood",
        "category": "TCP",
        "description": "Drop TCP packets carrying the RST flag (value 0x04, mask 0x04).",
        "rule": {
            "order": 120,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.0/24",
                "proto": 6,
                "tcp_flags": {"value": 0x04, "mask": 0x04},
            },
            "action": {"type": "drop"},
        },
    },
    {
        "id": "ip-frag-flood",
        "name": "Non-First IP Fragment Flood",
        "category": "Fragmentation",
        "description": "Drop non-initial IP fragments (ISF set, FF unset: flags 0x02, mask 0x06).",
        "rule": {
            "order": 80,
            "match": {"ip_version": 4, "dst": "198.51.100.0/24", "fragment": {"flags": 0x02, "mask": 0x06}},
            "action": {"type": "drop"},
        },
    },
    {
        "id": "malformed-packets",
        "name": "Malformed and Impossible Packets",
        "category": "Malformed",
        "description": "Drop invalid TCP flags, truncated TCP/UDP headers, port 0 and loopback or multicast "
                       "sources, for all destinations. Also drops fragments of datagrams above 63 KB.",
        "rules": [
            {"order": 60 + i, "match": match, "action": {"type": "drop"}}
            for i, match in enumerate([
                {"src": "127.0.0.0/8"},
                {"src": "224.0.0.0/3"},
                {"src": "ff00::/8"},
                {"src": "::1/128"},
                # Later fragments carry no L4 header: they are short, and read as port 0.
                {"dst": "0.0.0.0/0", "proto": 6, "pkt_len": [0, 39], "fragment": {"flags": 0, "mask": 2}},
                {"dst": "0.0.0.0/0", "proto": 17, "pkt_len": [0, 27], "fragment": {"flags": 0, "mask": 2}},
                {"ip_version": 6, "proto": 6, "pkt_len": [0, 59], "fragment": {"flags": 0, "mask": 2}},
                {"ip_version": 6, "proto": 17, "pkt_len": [0, 47], "fragment": {"flags": 0, "mask": 2}},
                {"proto": 6, "tcp_flags": {"value": 0x00, "mask": 0x16}},  # none of SYN, RST, ACK
                {"proto": 6, "tcp_flags": {"value": 0x03, "mask": 0x03}},  # SYN+FIN
                {"proto": 6, "tcp_flags": {"value": 0x06, "mask": 0x06}},  # SYN+RST
                # A TCP data offset below 5 words is shorter than the TCP header.
                {"proto": 6, "offsets": [{"base": "l4", "byte_offset": 12, "bit_len": 4, "value": 0, "mask": 0xC}]},
                {"proto": 6, "offsets": [{"base": "l4", "byte_offset": 12, "bit_len": 4, "value": 4}]},
                {"proto": 6, "either_port": 0, "fragment": {"flags": 0, "mask": 2}},
                {"proto": 17, "dst_port": 0, "fragment": {"flags": 0, "mask": 2}},
                # A UDP length below 8 is shorter than the UDP header.
                {"proto": 17, "offsets": [{"base": "l4", "byte_offset": 4, "bit_len": 16, "value": 0, "mask": 0xFFF8}]},
                # Fragment offset near 64 KB: reassembly would overflow (ping of death).
                {"dst": "0.0.0.0/0", "offsets": [
                    {"base": "l3", "byte_offset": 6, "bit_offset": 3, "bit_len": 13, "value": 0x1F00, "mask": 0x1F00},
                ]},
            ])
        ],
    },
    {
        "id": "low-ttl-spoof",
        "name": "Spoofed Low-TTL / Fixed IP-ID Filter",
        "category": "Botnet Fingerprint",
        "description": "Drop packets with anomalous TTL (1-8) indicative of local/spoofed flood tools.",
        "rule": {
            "order": 115,
            "match": {"ip_version": 4, "dst": "198.51.100.0/24", "ttl": [1, 8]},
            "action": {"type": "drop", "shadow": True},
        },
    },
    {
        "id": "dscp-remark-scavenger",
        "name": "DSCP Remark to Scavenger (CS1 / DSCP 8)",
        "category": "Traffic Engineering",
        "description": "Remark suspicious bulk UDP flows to DSCP 8 for downstream QoS deprioritization.",
        "rule": {
            "order": 125,
            "match": {"ip_version": 4, "dst": "198.51.100.0/24", "proto": 17, "pkt_len": [1200, 65535]},
            "action": {"type": "redirect", "set_dscp": 8},
        },
    },
    {
        "id": "allow-only-https",
        "name": "Allow-Only HTTPS via Negation (!dst-port 443)",
        "category": "Policy",
        "description": "Drop all TCP traffic to a web VIP EXCEPT destination port 443 using negation.",
        "rule": {
            "order": 135,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.10/32",
                "proto": 6,
                "dst_port": [443, 443],
                "negate": ["dst_port"],
            },
            "action": {"type": "drop", "shadow": True},
        },
    },
    {
        "id": "vip-allowlist",
        "name": "VIP / Management Allowlist (Permit)",
        "category": "Policy",
        "description": "High-precedence permit rule (order 10) to exempt trusted sources from broader drops.",
        "rule": {
            "order": 10,
            "match": {"ip_version": 4, "src": "203.0.113.0/24", "dst": "198.51.100.0/24"},
            "action": {"type": "permit"},
        },
    },
    {
        "id": "psample-tap",
        "name": "Permit + psample Traffic Tap",
        "category": "Observability",
        "description": "Permit matching traffic while sampling 1 in 1000 packets to Linux psample group 1.",
        "rule": {
            "order": 50,
            "match": {"ip_version": 4, "dst": "198.51.100.0/24", "proto": 17},
            "action": {"type": "permit", "sample_ratio": 1000, "sample_group": 1},
        },
    },
    {
        "id": "ntp-monlist-sig",
        "name": "NTP Monlist Payload Signature (Byte Offset)",
        "category": "Payload Offset",
        "description": "Drop NTP mode-7 monlist requests matching 4-byte payload signature 0x1700032a/0x07ffffff at payload+0.",
        "rule": {
            "order": 95,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.0/24",
                "proto": 17,
                "dst_port": [123, 123],
                "offsets": [
                    {
                        "base": "payload",
                        "byte_offset": 0,
                        "bit_offset": 0,
                        "bit_len": 32,
                        "value": "0x1700032a",
                        "mask": "0x07ffffff",
                    }
                ],
            },
            "action": {"type": "drop"},
        },
    },
    {
        "id": "dns-qr-bit-flood",
        "name": "DNS Response Flood (Bit Offset QR=1)",
        "category": "Payload Offset",
        "description": "Drop unsolicited DNS responses by matching the 1-bit QR flag at payload byte 2, bit 0.",
        "rule": {
            "order": 96,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.0/24",
                "proto": 17,
                "src_port": [53, 53],
                "offsets": [
                    {
                        "base": "payload",
                        "byte_offset": 2,
                        "bit_offset": 0,
                        "bit_len": 1,
                        "value": "0x1",
                        "mask": "0x1",
                    }
                ],
            },
            "action": {"type": "drop"},
        },
    },
    {
        "id": "ipv6-flow-label",
        "name": "IPv6 20-bit Flow Label Filter (Cross-Byte Bit Offset)",
        "category": "Payload Offset",
        "description": "Match an exact 20-bit IPv6 Flow Label at L3 byte 1, bit 4 (spanning 3 header bytes).",
        "rule": {
            "order": 145,
            "match": {
                "ip_version": 6,
                "dst": "2001:db8:2::/64",
                "offsets": [
                    {
                        "base": "l3",
                        "byte_offset": 1,
                        "bit_offset": 4,
                        "bit_len": 20,
                        "value": "0xabcde",
                        "mask": "",
                    }
                ],
            },
            "action": {"type": "drop"},
        },
    },
    {
        "id": "payload-substr-sig",
        "name": "Botnet Payload Substring Match (Shadow)",
        "category": "Payload Offset",
        "description": "Bounded payload scan (first 256B) for HTTP/UDP botnet markers in shadow dry-run mode.",
        "rule": {
            "order": 97,
            "match": {
                "ip_version": 4,
                "dst": "198.51.100.0/24",
                "proto": 17,
                "substr": "FLOODBOT",
                "substr_max_depth": 256,
            },
            "action": {"type": "drop", "shadow": True},
        },
    },
]
