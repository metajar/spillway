# SPDX-License-Identifier: Apache-2.0
"""IPv4 RFC 8955 match-type tests (all 12 match components) across TupleMerge & plain TSS."""

from __future__ import annotations

from scapy.all import GRE, ICMP, IP, Raw, TCP, UDP

from vpp_harness import (
    ACTION_DROP,
    FRAG_DF,
    FRAG_FF,
    FRAG_ISF,
    FRAG_LF,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def _udp4(src: str = "198.18.0.1", dst: str = "10.0.0.1", sport: int = 12345, dport: int = 80,
          payload: bytes = b"hello", **ip_kw):
    return IP(src=src, dst=dst, ttl=64, **ip_kw) / UDP(sport=sport, dport=dport) / Raw(payload)


def _tcp4(src: str = "198.18.0.1", dst: str = "10.0.0.1", sport: int = 12345, dport: int = 80,
          flags: str | int = "S", payload: bytes = b"hello", **ip_kw):
    return IP(src=src, dst=dst, ttl=64, **ip_kw) / TCP(sport=sport, dport=dport, flags=flags) / Raw(payload)


def test_no_rules_passes_all_traffic(vpp: VPPInstance):
    pkts = [
        _udp4(dst="10.0.0.1", dport=53),
        _tcp4(dst="10.0.0.2", dport=443),
        IP(src="198.18.0.1", dst="10.0.0.3", ttl=64) / ICMP(type=8, code=0),
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 3

    c = vpp.get_counters()
    assert c.total_processed == 3
    assert c.total_dropped == 0


def test_ipv4_dst_prefix(vpp: VPPInstance):
    assert vpp.add_rule(10, make_api_match(dst="10.20.0.0/16"), make_api_action(ACTION_DROP)) == 0

    pkts = [
        _udp4(dst="10.20.0.1"),       # drop
        _udp4(dst="10.20.255.254"),   # drop
        _udp4(dst="10.21.0.1"),       # pass
        _udp4(dst="10.19.255.255"),   # pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].dst for p in out] == ["10.21.0.1", "10.19.255.255"]


def test_ipv4_src_and_dst_prefixes_wide_key(vpp: VPPInstance):
    # src + dst + proto forces the wide 24-byte IPv4 bihash key
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.30.1.0/24", src="198.18.5.0/24", proto=17),
        make_api_action(ACTION_DROP),
    ) == 0

    tuples_out = vpp.cli("show fastacl tuples")
    assert "24B" in tuples_out

    pkts = [
        _udp4(src="198.18.5.42", dst="10.30.1.9"),    # drop (all match)
        _udp4(src="198.18.6.42", dst="10.30.1.9"),    # pass (wrong src)
        _udp4(src="198.18.5.42", dst="10.30.2.9"),    # pass (wrong dst)
        _tcp4(src="198.18.5.42", dst="10.30.1.9"),    # pass (wrong proto)
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 3
    assert [p[IP].src for p in out] == ["198.18.6.42", "198.18.5.42", "198.18.5.42"]
    assert [p[IP].proto for p in out] == [17, 17, 6]


def test_ipv4_protocol_gre_and_udp(vpp: VPPInstance):
    assert vpp.add_rule(10, make_api_match(dst="10.0.0.0/24", proto=47), make_api_action(ACTION_DROP)) == 0

    pkts = [
        IP(src="198.18.0.1", dst="10.0.0.1", ttl=64) / GRE() / Raw(b"gre-payload"),  # drop
        _udp4(dst="10.0.0.1"),                                                        # pass
        _tcp4(dst="10.0.0.1"),                                                        # pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].proto for p in out] == [17, 6]


def test_ipv4_dst_port_exact_and_range(vpp: VPPInstance):
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", proto=17, dst_port=(8000, 8010)),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _udp4(dport=7999),  # pass
        _udp4(dport=8000),  # drop
        _udp4(dport=8005),  # drop
        _udp4(dport=8010),  # drop
        _udp4(dport=8011),  # pass
        IP(src="198.18.0.1", dst="10.0.0.1", ttl=64) / ICMP(type=8, code=0),  # pass (non-TCP/UDP)
    ]
    out = vpp.send_and_capture(pkts)
    udp_dports = [p[UDP].dport for p in out if UDP in p]
    assert udp_dports == [7999, 8011]
    assert sum(1 for p in out if ICMP in p) == 1


def test_ipv4_src_port_range(vpp: VPPInstance):
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", proto=17, src_port=(120, 123)),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _udp4(sport=119, dport=5000),  # pass
        _udp4(sport=120, dport=5000),  # drop
        _udp4(sport=123, dport=5000),  # drop
        _udp4(sport=124, dport=5000),  # pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[UDP].sport for p in out] == [119, 124]


def test_ipv4_either_port(vpp: VPPInstance):
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", either_port=(5000, 5002)),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _udp4(sport=5000, dport=1234),  # drop (sport matches)
        _udp4(sport=1234, dport=5001),  # drop (dport matches)
        _tcp4(sport=5002, dport=443),   # drop (sport matches TCP)
        _udp4(sport=4999, dport=5003),  # pass (neither)
        IP(src="198.18.0.1", dst="10.0.0.1", ttl=64) / ICMP(type=8, code=0),  # pass (ICMP)
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 2
    assert any(UDP in p and p[UDP].sport == 4999 for p in out)
    assert any(ICMP in p for p in out)


def test_ipv4_icmp_type_and_code(vpp: VPPInstance):
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", proto=1, icmp_type=3, icmp_code=3),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        IP(src="198.18.0.1", dst="10.0.0.1", ttl=64, id=1) / ICMP(type=3, code=3),  # drop
        IP(src="198.18.0.1", dst="10.0.0.1", ttl=64, id=2) / ICMP(type=3, code=1),  # pass (diff code)
        IP(src="198.18.0.1", dst="10.0.0.1", ttl=64, id=3) / ICMP(type=8, code=0),  # pass (diff type)
        _udp4(dst="10.0.0.1", id=4),                                                 # pass (non-ICMP)
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [2, 3, 4]


def test_ipv4_tcp_flags_value_and_mask(vpp: VPPInstance):
    # Match SYN set and ACK clear: value=0x02, mask=0x12 (SYN=0x02, ACK=0x10)
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", proto=6, tcp_flags=(0x02, 0x12)),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _tcp4(flags="S", id=1),    # drop (SYN=1, ACK=0)
        _tcp4(flags="SF", id=2),   # drop (SYN=1, ACK=0, FIN ignored by mask)
        _tcp4(flags="SA", id=3),   # pass (SYN=1, ACK=1)
        _tcp4(flags="A", id=4),    # pass (SYN=0, ACK=1)
        _tcp4(flags="", id=5),     # pass (NULL)
        _udp4(id=6),               # pass (not TCP)
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [3, 4, 5, 6]


def test_ipv4_pkt_len_boundaries(vpp: VPPInstance):
    # IPv4 header (20) + UDP header (8) = 28 bytes overhead
    # Match IP total length in [100, 120]
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", pkt_len=(100, 120)),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _udp4(payload=b"a" * (99 - 28), id=99),    # len=99  -> pass
        _udp4(payload=b"a" * (100 - 28), id=100),  # len=100 -> drop
        _udp4(payload=b"a" * (110 - 28), id=110),  # len=110 -> drop
        _udp4(payload=b"a" * (120 - 28), id=120),  # len=120 -> drop
        _udp4(payload=b"a" * (121 - 28), id=121),  # len=121 -> pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [99, 121]


def test_ipv4_dscp_ignores_ecn_bits(vpp: VPPInstance):
    # DSCP 46 (EF): TOS byte = (46 << 2) | ECN
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", dscp=46),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        _udp4(tos=(46 << 2) | 0, id=1),  # drop (DSCP=46, ECN=0)
        _udp4(tos=(46 << 2) | 3, id=2),  # drop (DSCP=46, ECN=CE)
        _udp4(tos=(45 << 2) | 0, id=3),  # pass (DSCP=45)
        _udp4(tos=0, id=4),              # pass (DSCP=0)
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [3, 4]


def test_ipv4_fragment_flags(vpp: VPPInstance):
    # 1) Drop non-first fragments (ISF = 0x02)
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", fragment=FRAG_ISF),
        make_api_action(ACTION_DROP),
    ) == 0
    # 2) Drop first fragments (FF = 0x04) specifically to 10.0.1.0/24
    assert vpp.add_rule(
        20,
        make_api_match(dst="10.0.1.0/24", fragment=FRAG_FF),
        make_api_action(ACTION_DROP),
    ) == 0
    # 3) Drop packets with DF set (DF = 0x01) specifically to 10.0.2.0/24
    assert vpp.add_rule(
        30,
        make_api_match(dst="10.0.2.0/24", fragment=FRAG_DF),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        # Normal unfragmented packet -> pass
        _udp4(dst="10.0.0.1", flags=0, frag=0, id=1),
        # First fragment (MF=1, frag=0) to 10.0.0.1 -> FF only, NOT ISF -> pass
        _udp4(dst="10.0.0.1", flags="MF", frag=0, id=2),
        # Middle fragment (MF=1, frag=4) to 10.0.0.1 -> ISF -> drop
        IP(src="198.18.0.1", dst="10.0.0.1", proto=17, ttl=64, flags="MF", frag=4, id=3) / Raw(b"x" * 32),
        # Last fragment (MF=0, frag=8) to 10.0.0.1 -> ISF|LF -> drop
        IP(src="198.18.0.1", dst="10.0.0.1", proto=17, ttl=64, flags=0, frag=8, id=4) / Raw(b"y" * 32),
        # First fragment to 10.0.1.1 -> FF -> drop
        _udp4(dst="10.0.1.1", flags="MF", frag=0, id=5),
        # Unfragmented DF packet to 10.0.2.1 -> DF -> drop
        _udp4(dst="10.0.2.1", flags="DF", frag=0, id=6),
        # Unfragmented non-DF packet to 10.0.2.1 -> pass
        _udp4(dst="10.0.2.1", flags=0, frag=0, id=7),
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [1, 2, 7]


def test_ipv4_fragment_last_and_negated_mask(vpp: VPPInstance):
    # Match ONLY last fragment (LF = 0x08)
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.10.0/24", fragment=FRAG_LF),
        make_api_action(ACTION_DROP),
    ) == 0
    # Match unfragmented packets with mask (fragment_flags=0, fragment_mask=ISF|FF)
    assert vpp.add_rule(
        20,
        make_api_match(dst="10.0.20.0/24", fragment=(0, FRAG_ISF | FRAG_FF)),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        # To 10.0.10.1: middle frag (ISF only) passes, last frag (ISF|LF) drops
        IP(src="198.18.0.1", dst="10.0.10.1", proto=17, ttl=64, flags="MF", frag=4, id=1) / Raw(b"a" * 32),
        IP(src="198.18.0.1", dst="10.0.10.1", proto=17, ttl=64, flags=0, frag=8, id=2) / Raw(b"b" * 32),
        # To 10.0.20.1: unfragmented drops, first frag passes
        _udp4(dst="10.0.20.1", flags=0, frag=0, id=3),
        _udp4(dst="10.0.20.1", flags="MF", frag=0, id=4),
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [1, 4]


def test_ipv4_non_first_fragment_does_not_match_port_rule(vpp: VPPInstance):
    # A non-first fragment whose payload happens to start with bytes matching port 53
    # must NOT match a dst-port 53 rule because L4 header is absent on frag_off != 0.
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.0.0.0/24", proto=17, dst_port=53),
        make_api_action(ACTION_DROP),
    ) == 0

    fake_udp_bytes = (12345).to_bytes(2, "big") + (53).to_bytes(2, "big") + b"\x00\x10\x00\x00" + b"abcd1234"
    pkts = [
        _udp4(dst="10.0.0.1", dport=53, id=1),  # real UDP/53 -> drop
        IP(src="198.18.0.1", dst="10.0.0.1", proto=17, ttl=64, flags=0, frag=4, id=2) / Raw(fake_udp_bytes),  # pass
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [2]


def test_exact_udp_matches_across_4096_rules(vpp: VPPInstance):
    def destination(i):
        return f"10.20.{i // 256}.{i % 256}"

    for start in range(0, 4096, 32):
        batch = [
            dict(order=i + 1, action=make_api_action(ACTION_DROP),
                 match=make_api_match(dst=destination(i) + "/32", src="198.18.0.1/32",
                                      proto=17, src_port=12345, dst_port=49871))
            for i in range(start, start + 32)
        ]
        reply = vpp.api.fastacl_rule_add_batch(count=len(batch), rules=batch)
        assert reply.retval == 0 and reply.n_added == len(batch)

    for start in range(0, 4096, 128):
        destinations = [destination(i) for i in range(start, start + 128)]
        packets = [_udp4(dst=dst, dport=port) for dst in destinations for port in (49871, 49872)]
        out = vpp.send_and_capture(packets)
        assert [(p[IP].dst, p[UDP].dport) for p in out] == [(dst, 49872) for dst in destinations]

    counters = vpp.get_counters()
    assert counters.total_processed == 8192
    assert counters.total_dropped == 4096
