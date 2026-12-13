# SPDX-License-Identifier: Apache-2.0
"""IPv6 RFC 8956 match-type and dual-stack scoping tests across TupleMerge & plain TSS."""

from __future__ import annotations

from scapy.all import (
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IP,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    Raw,
    TCP,
    UDP,
)

from vpp_harness import (
    ACTION_DROP,
    FRAG_FF,
    FRAG_ISF,
    FRAG_LF,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def _udp6(
    src: str = "2001:db8:aaaa::1",
    dst: str = "2001:db8:bbbb::1",
    sport: int = 12345,
    dport: int = 80,
    payload: bytes = b"hello6",
    **ip6_kw,
):
    return IPv6(src=src, dst=dst, hlim=64, **ip6_kw) / UDP(sport=sport, dport=dport) / Raw(payload)


def _tcp6(
    src: str = "2001:db8:aaaa::1",
    dst: str = "2001:db8:bbbb::1",
    sport: int = 12345,
    dport: int = 80,
    flags: str | int = "S",
    payload: bytes = b"hello6",
    **ip6_kw,
):
    return IPv6(src=src, dst=dst, hlim=64, **ip6_kw) / TCP(sport=sport, dport=dport, flags=flags) / Raw(payload)


def test_ipv6_dst_prefix_compact_key(vpp: VPPInstance):
    # dst6-only uses compact 16B bihash key
    assert vpp.add_rule(
        10,
        make_api_match(dst="2001:db8:abcd::/48"),
        make_api_action(ACTION_DROP),
    ) == 0

    assert "16B" in vpp.cli("show fastacl tuples")

    pkts = [
        _udp6(dst="2001:db8:abcd::1"),
        _udp6(dst="2001:db8:abcd:ffff::1"),
        _udp6(dst="2001:db8:abce::1"),
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IPv6].dst for p in out] == ["2001:db8:abce::1"]


def test_ipv6_src_dst_proto_wide_key(vpp: VPPInstance):
    # dst6 + src6 + proto uses wide 40B bihash key
    assert vpp.add_rule(
        10,
        make_api_match(dst="2001:db8:bbbb::/64", src="2001:db8:aaaa::/64", proto=17),
        make_api_action(ACTION_DROP),
    ) == 0

    assert "40B" in vpp.cli("show fastacl tuples")

    pkts = [
        _udp6(src="2001:db8:aaaa::1", dst="2001:db8:bbbb::1"),  # drop
        _udp6(src="2001:db8:9999::1", dst="2001:db8:bbbb::1"),  # pass (src)
        _udp6(src="2001:db8:aaaa::1", dst="2001:db8:cccc::1"),  # pass (dst)
        _tcp6(src="2001:db8:aaaa::1", dst="2001:db8:bbbb::1"),  # pass (proto)
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 3
    assert [p[IPv6].nh for p in out] == [17, 17, 6]


def test_ipv6_ports_and_tcp_flags(vpp: VPPInstance):
    assert vpp.add_rule(
        10,
        make_api_match(
            dst="2001:db8:bbbb::/48",
            proto=6,
            dst_port=(80, 443),
            tcp_flags=(0x02, 0x12),  # SYN without ACK
        ),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _tcp6(dport=80, flags="S", fl=1),    # drop
        _tcp6(dport=443, flags="S", fl=2),   # drop
        _tcp6(dport=443, flags="SA", fl=3),  # pass (ACK set)
        _tcp6(dport=8080, flags="S", fl=4),  # pass (port out of range)
        _udp6(dport=80, fl=5),               # pass (UDP)
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IPv6].fl for p in out] == [3, 4, 5]


def test_ipv6_icmpv6_type_and_code(vpp: VPPInstance):
    # ICMPv6 Echo Request is proto 58, type 128, code 0
    assert vpp.add_rule(
        10,
        make_api_match(dst="2001:db8:bbbb::/48", proto=58, icmp_type=128, icmp_code=0),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        IPv6(src="2001:db8:aaaa::1", dst="2001:db8:bbbb::1", hlim=64, fl=1) / ICMPv6EchoRequest(data=b"ping"),  # drop
        IPv6(src="2001:db8:aaaa::1", dst="2001:db8:bbbb::1", hlim=64, fl=2) / ICMPv6EchoReply(data=b"pong"),    # pass
        _udp6(fl=3),                                                                                              # pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IPv6].fl for p in out] == [2, 3]


def test_ipv6_pkt_len_and_dscp(vpp: VPPInstance):
    # IPv6 header (40) + UDP header (8) = 48 bytes overhead
    assert vpp.add_rule(
        10,
        make_api_match(dst="2001:db8:bbbb::/48", pkt_len=(100, 120), dscp=46),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _udp6(tc=(46 << 2) | 0, payload=b"a" * (100 - 48), fl=1),  # len=100, dscp=46 -> drop
        _udp6(tc=(46 << 2) | 3, payload=b"a" * (120 - 48), fl=2),  # len=120, dscp=46+ECN -> drop
        _udp6(tc=(46 << 2) | 0, payload=b"a" * (99 - 48), fl=3),   # len=99 -> pass
        _udp6(tc=(46 << 2) | 0, payload=b"a" * (121 - 48), fl=4),  # len=121 -> pass
        _udp6(tc=(10 << 2) | 0, payload=b"a" * (110 - 48), fl=5),  # dscp=10 -> pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IPv6].fl for p in out] == [3, 4, 5]


def test_ipv6_extension_headers_and_fragments(vpp: VPPInstance):
    # 1) Drop UDP/53 even when preceded by Hop-by-Hop + DestOpt extension headers
    assert vpp.add_rule(
        10,
        make_api_match(dst="2001:db8:e1::/48", proto=17, dst_port=53),
        make_api_action(ACTION_DROP),
    ) == 0
    # 2) Drop IPv6 non-first fragments (ISF) to 2001:db8:f1::/48
    assert vpp.add_rule(
        20,
        make_api_match(dst="2001:db8:f1::/48", fragment=FRAG_ISF),
        make_api_action(ACTION_DROP),
    ) == 0
    # 3) Drop IPv6 first fragments (FF) to 2001:db8:f2::/48
    assert vpp.add_rule(
        30,
        make_api_match(dst="2001:db8:f2::/48", fragment=FRAG_FF),
        make_api_action(ACTION_DROP),
    ) == 0
    # 4) Drop IPv6 last fragments (LF) to 2001:db8:f3::/48
    assert vpp.add_rule(
        40,
        make_api_match(dst="2001:db8:f3::/48", fragment=FRAG_LF),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        # Extension headers before UDP/53 -> drop
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:e1::1", hlim=64, fl=1)
            / IPv6ExtHdrHopByHop()
            / IPv6ExtHdrDestOpt()
            / UDP(sport=1111, dport=53)
            / Raw(b"dns")
        ),
        # Extension headers before UDP/80 -> pass
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:e1::1", hlim=64, fl=2)
            / IPv6ExtHdrHopByHop()
            / UDP(sport=1111, dport=80)
            / Raw(b"http")
        ),
        # First frag to f1 -> FF only -> pass
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:f1::1", hlim=64, fl=3)
            / IPv6ExtHdrFragment(offset=0, m=1, id=100)
            / UDP(sport=1111, dport=80)
            / Raw(b"part1part1")
        ),
        # Middle frag to f1 -> ISF -> drop
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:f1::1", hlim=64, fl=4)
            / IPv6ExtHdrFragment(offset=4, m=1, nh=17, id=100)
            / Raw(b"part2part2part2part2")
        ),
        # First frag to f2 -> FF -> drop
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:f2::1", hlim=64, fl=5)
            / IPv6ExtHdrFragment(offset=0, m=1, id=101)
            / UDP(sport=1111, dport=80)
            / Raw(b"part1part1")
        ),
        # Last frag to f3 -> ISF|LF -> drop
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:f3::1", hlim=64, fl=6)
            / IPv6ExtHdrFragment(offset=8, m=0, nh=17, id=102)
            / Raw(b"lastpart")
        ),
        # Middle frag to f3 -> ISF (not LF) -> pass
        (
            IPv6(src="2001:db8:aaaa::1", dst="2001:db8:f3::1", hlim=64, fl=7)
            / IPv6ExtHdrFragment(offset=4, m=1, nh=17, id=102)
            / Raw(b"midpart12345678")
        ),
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IPv6].fl for p in out] == [2, 3, 7]


def test_dual_stack_family_agnostic_and_scoped_rules(vpp: VPPInstance):
    # Family-agnostic rule (no dst/src address): must drop BOTH IPv4 and IPv6 UDP/53!
    assert vpp.add_rule(
        10,
        make_api_match(proto=17, dst_port=53),
        make_api_action(ACTION_DROP),
    ) == 0
    # IPv4-only rule: must NOT touch IPv6
    assert vpp.add_rule(
        20,
        make_api_match(dst="10.99.0.0/16"),
        make_api_action(ACTION_DROP),
    ) == 0
    # IPv6-only rule: must NOT touch IPv4
    assert vpp.add_rule(
        30,
        make_api_match(dst="2001:db8:dead::/48"),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        IP(src="198.18.0.1", dst="10.1.0.1", ttl=64, id=1) / UDP(sport=1000, dport=53) / Raw(b"v4dns"),     # drop (agnostic)
        _udp6(dst="2001:db8:1111::1", dport=53, fl=2),                                                       # drop (agnostic)
        IP(src="198.18.0.1", dst="10.1.0.1", ttl=64, id=3) / UDP(sport=1000, dport=80) / Raw(b"v4http"),    # pass
        _udp6(dst="2001:db8:1111::1", dport=80, fl=4),                                                       # pass
        IP(src="198.18.0.1", dst="10.99.1.1", ttl=64, id=5) / UDP(sport=1000, dport=80) / Raw(b"v4drop"),   # drop (v4 rule)
        _udp6(dst="2001:db8:dead::1", dport=80, fl=6),                                                       # drop (v6 rule)
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 2
    assert any(IP in p and p[IP].id == 3 for p in out)
    assert any(IPv6 in p and p[IPv6].fl == 4 for p in out)
