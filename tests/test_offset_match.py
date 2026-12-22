# SPDX-License-Identifier: Apache-2.0
"""Integration tests for arbitrary byte and bit offset matching (L3, L4, payload)."""

from __future__ import annotations

from scapy.all import ICMP, IP, IPv6, Raw, TCP, UDP

from vpp_harness import (
    ACTION_DROP,
    MATCH_OFFSET,
    OFFSET_BASE_L3,
    OFFSET_BASE_L4,
    OFFSET_BASE_PAYLOAD,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def test_udp_payload_byte_offset_with_mask_and_64bit(vpp: VPPInstance):
    # NTP monlist signature: payload+0, 4 bytes, value 0x1700032a mask 0x07ffffff (version-masked)
    m_ntp = make_api_match(
        dst="10.70.0.1/32",
        proto=17,
        dst_port=123,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 0,
                "bit_len": 32,
                "value": 0x1700032A,
                "mask": 0x07FFFFFF,
            }
        ],
    )
    assert vpp.add_rule(10, m_ntp, make_api_action(ACTION_DROP)) == 0

    # 8-byte exact payload signature (Memcached UDP header 0x0000000000010000)
    m_mc = make_api_match(
        dst="10.70.0.2/32",
        proto=17,
        dst_port=11211,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 0,
                "bit_len": 64,
                "value": 0x0000000000010000,
                "mask": 0,
            }
        ],
    )
    assert vpp.add_rule(20, m_mc, make_api_action(ACTION_DROP)) == 0

    # Matching NTP (different upper 5 bits -> masked out!) vs non-matching NTP
    ntp_hit1 = IP(src="198.18.0.1", dst="10.70.0.1", ttl=64) / UDP(sport=5000, dport=123) / Raw(b"\x17\x00\x03\x2a\x00\x00")
    ntp_hit2 = IP(src="198.18.0.1", dst="10.70.0.1", ttl=64) / UDP(sport=5000, dport=123) / Raw(b"\x97\x00\x03\x2a\x00\x00")
    ntp_miss = IP(src="198.18.0.1", dst="10.70.0.1", ttl=64) / UDP(sport=5000, dport=123) / Raw(b"\x17\x00\x03\x2b\x00\x00")
    ntp_short = IP(src="198.18.0.1", dst="10.70.0.1", ttl=64) / UDP(sport=5000, dport=123) / Raw(b"\x17\x00")

    mc_hit = IP(src="198.18.0.1", dst="10.70.0.2", ttl=64) / UDP(sport=5000, dport=11211) / Raw(b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n")
    mc_miss = IP(src="198.18.0.1", dst="10.70.0.2", ttl=64) / UDP(sport=5000, dport=11211) / Raw(b"\x00\x00\x00\x00\x00\x02\x00\x00stats\r\n")

    passed = vpp.send_and_capture([ntp_hit1, ntp_hit2, ntp_miss, ntp_short, mc_hit, mc_miss])
    assert len(passed) == 3  # ntp_miss, ntp_short (bounds-safe non-match), mc_miss


def test_sub_byte_and_cross_byte_bit_offsets(vpp: VPPInstance):
    # 1. DNS QR bit = payload byte 2, bit 0 (MSB), 1 bit == 1 (drop responses, pass queries)
    m_dns_qr = make_api_match(
        dst="10.71.0.1/32",
        proto=17,
        dst_port=53,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 2,
                "bit_offset": 0,
                "bit_len": 1,
                "value": 1,
                "mask": 1,
            }
        ],
    )
    assert vpp.add_rule(10, m_dns_qr, make_api_action(ACTION_DROP)) == 0

    dns_resp = IP(src="198.18.0.1", dst="10.71.0.1", ttl=64) / UDP(sport=53, dport=53) / Raw(b"\x12\x34\x81\x80\x00\x01")
    dns_qry = IP(src="198.18.0.1", dst="10.71.0.1", ttl=64) / UDP(sport=53, dport=53) / Raw(b"\x12\x34\x01\x00\x00\x01")
    assert len(vpp.send_and_capture([dns_resp, dns_qry])) == 1

    # 2. IPv6 20-bit Flow Label at L3 byte 1, bit 4 (crosses 3 bytes: low 4b of b1 + b2 + b3)
    m_v6_fl = make_api_match(
        dst="2001:db8:cafe::/48",
        offsets=[
            {
                "base": OFFSET_BASE_L3,
                "byte_offset": 1,
                "bit_offset": 4,
                "bit_len": 20,
                "value": 0xABCDE,
                "mask": 0,
            }
        ],
    )
    assert vpp.add_rule(20, m_v6_fl, make_api_action(ACTION_DROP)) == 0

    v6_hit = IPv6(src="2001:db8:dead::1", dst="2001:db8:cafe::1", fl=0xABCDE, hlim=64) / UDP(sport=1000, dport=80) / Raw(b"x")
    v6_miss = IPv6(src="2001:db8:dead::1", dst="2001:db8:cafe::1", fl=0x12345, hlim=64) / UDP(sport=1000, dport=80) / Raw(b"x")
    assert len(vpp.send_and_capture([v6_hit, v6_miss])) == 1

    # 3. 64-bit value starting at bit_offset=3 (spans 9 bytes cleanly with no UB)
    # Build 9 bytes where bits [3..66] equal 0xCAFEBABEDEADBEEF:
    # (0xCAFEBABEDEADBEEF << 5) in 72 bits (9 bytes) -> top 3 bits 0, bottom 5 bits 0
    val64 = 0xCAFEBABEDEADBEEF
    nine_bytes_hit = (val64 << 5).to_bytes(9, "big")
    nine_bytes_miss = ((val64 ^ 1) << 5).to_bytes(9, "big")
    m_9b = make_api_match(
        dst="10.71.0.2/32",
        proto=17,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 3,
                "bit_len": 64,
                "value": val64,
                "mask": 0,
            }
        ],
    )
    assert vpp.add_rule(30, m_9b, make_api_action(ACTION_DROP)) == 0

    p9_hit = IP(src="198.18.0.1", dst="10.71.0.2", ttl=64) / UDP(sport=1000, dport=9000) / Raw(nine_bytes_hit)
    p9_miss = IP(src="198.18.0.1", dst="10.71.0.2", ttl=64) / UDP(sport=1000, dport=9000) / Raw(nine_bytes_miss)
    p9_short = IP(src="198.18.0.1", dst="10.71.0.2", ttl=64) / UDP(sport=1000, dport=9000) / Raw(nine_bytes_hit[:8])
    assert len(vpp.send_and_capture([p9_hit, p9_miss, p9_short])) == 2


def test_tcp_payload_with_options_icmp_l4_and_multi_term_and(vpp: VPPInstance):
    # TCP payload anchor must skip variable TCP options (e.g. MSS + NOP + Timestamp -> 32B TCP hdr)
    m_tcp = make_api_match(
        dst="10.72.0.1/32",
        proto=6,
        dst_port=80,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 0,
                "bit_len": 32,
                "value": int.from_bytes(b"GET ", "big"),
                "mask": 0,
            },
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 4,
                "bit_offset": 0,
                "bit_len": 32,
                "value": int.from_bytes(b"/bad", "big"),
                "mask": 0,
            },
        ],
    )
    assert vpp.add_rule(10, m_tcp, make_api_action(ACTION_DROP)) == 0

    tcp_opts = [("MSS", 1460), ("NOP", None), ("NOP", None), ("Timestamp", (12345, 0))]
    tcp_hit = IP(src="198.18.0.1", dst="10.72.0.1", ttl=64) / TCP(sport=44444, dport=80, flags="PA", options=tcp_opts) / Raw(b"GET /bad HTTP/1.1\r\n")
    tcp_partial = IP(src="198.18.0.1", dst="10.72.0.1", ttl=64) / TCP(sport=44444, dport=80, flags="PA", options=tcp_opts) / Raw(b"GET /ok! HTTP/1.1\r\n")
    assert len(vpp.send_and_capture([tcp_hit, tcp_partial])) == 1

    # L4 anchor & ICMP payload anchor
    m_icmp = make_api_match(
        dst="10.72.0.2/32",
        proto=1,
        offsets=[
            {
                "base": OFFSET_BASE_L4,
                "byte_offset": 4,
                "bit_offset": 0,
                "bit_len": 16,
                "value": 0x1337,  # ICMP Echo ID at L4+4
                "mask": 0,
            },
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 0,
                "bit_len": 32,
                "value": int.from_bytes(b"PING", "big"),
                "mask": 0,
            },
        ],
    )
    assert vpp.add_rule(20, m_icmp, make_api_action(ACTION_DROP)) == 0

    icmp_hit = IP(src="198.18.0.1", dst="10.72.0.2", ttl=64) / ICMP(type=8, code=0, id=0x1337, seq=1) / Raw(b"PING-attack")
    icmp_wrong_id = IP(src="198.18.0.1", dst="10.72.0.2", ttl=64) / ICMP(type=8, code=0, id=0x1338, seq=1) / Raw(b"PING-attack")
    assert len(vpp.send_and_capture([icmp_hit, icmp_wrong_id])) == 1


def test_offset_cli_and_api_validation(vpp_default: VPPInstance):
    vpp = vpp_default

    # CLI syntax with bits and bytes (verified via show + full API dump)
    vpp.cli(
        "fastacl rule add order 10 dst 10.73.0.1/32 proto 17 dst-port 53 "
        "offset payload 2.0 bits 1 value 1 "
        "offset payload 0 bytes 2 value 0x1234 mask 0xffff action drop"
    )
    out = vpp.cli("show fastacl rules")
    assert "off=payload+2.0/1b=0x1" in out

    # Single byte-aligned offset shows cleanly within Match Extra column
    vpp.cli(
        "fastacl rule add order 11 dst 10.73.0.10/32 "
        "offset payload 0 bytes 2 value 0x1234 mask 0xffff action drop"
    )
    out2 = vpp.cli("show fastacl rules")
    assert "off=payload+0/2B=0x1234/0xffff" in out2

    # Dump via binary API and verify exact roundtrip
    rules = {r.order: r for r in vpp.dump_rules()}
    assert set(rules.keys()) == {10, 11}
    m = rules[10].match
    assert (m.flags & MATCH_OFFSET) != 0
    assert m.n_offset_terms == 2
    assert m.offset_terms[0].base == OFFSET_BASE_PAYLOAD
    assert m.offset_terms[0].byte_offset == 2
    assert m.offset_terms[0].bit_offset == 0
    assert m.offset_terms[0].bit_len == 1
    assert m.offset_terms[0].value == 1
    assert m.offset_terms[1].byte_offset == 0
    assert m.offset_terms[1].bit_len == 16
    assert m.offset_terms[1].value == 0x1234
    assert m.offset_terms[1].mask == 0xFFFF

    # Validation rejections via binary API
    bad_bit_off = make_api_match(
        dst="10.73.0.2/32",
        offsets=[{"base": OFFSET_BASE_L3, "byte_offset": 0, "bit_offset": 8, "bit_len": 8, "value": 1, "mask": 0}],
    )
    assert vpp.add_rule(20, bad_bit_off, make_api_action(ACTION_DROP)) != 0

    bad_bit_len = make_api_match(
        dst="10.73.0.3/32",
        offsets=[{"base": OFFSET_BASE_L3, "byte_offset": 0, "bit_offset": 0, "bit_len": 65, "value": 1, "mask": 0}],
    )
    assert vpp.add_rule(21, bad_bit_len, make_api_action(ACTION_DROP)) != 0

    bad_base = make_api_match(
        dst="10.73.0.4/32",
        offsets=[{"base": 9, "byte_offset": 0, "bit_offset": 0, "bit_len": 8, "value": 1, "mask": 0}],
    )
    assert vpp.add_rule(22, bad_base, make_api_action(ACTION_DROP)) != 0

    # Zero terms with MATCH_OFFSET flag set must be rejected
    bad_zero = make_api_match(dst="10.73.0.5/32", extra_flags=MATCH_OFFSET)
    assert vpp.add_rule(23, bad_zero, make_api_action(ACTION_DROP)) != 0

    # CLI must reject a 5th offset term (max 4 per rule)
    rv, _ = vpp.cli_raw(
        "fastacl rule add order 24 dst 10.73.0.6/32 "
        "offset payload 0 bytes 1 value 1 "
        "offset payload 1 bytes 1 value 2 "
        "offset payload 2 bytes 1 value 3 "
        "offset payload 3 bytes 1 value 4 "
        "offset payload 4 bytes 1 value 5 action drop"
    )
    assert rv != 0


def test_offset_l2_bridge_fragments_max_terms_and_precedence(vpp: VPPInstance):
    # 1. L2 bridged IPv4 payload offset match (pg2 -> pg3)
    m_l2 = make_api_match(
        dst="10.74.0.1/32",
        proto=17,
        dst_port=5353,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 0,
                "bit_len": 32,
                "value": 0xDEADBEEF,
                "mask": 0,
            }
        ],
    )
    assert vpp.add_rule(10, m_l2, make_api_action(ACTION_DROP)) == 0

    l2_hit = IP(src="198.18.0.1", dst="10.74.0.1", ttl=64) / UDP(sport=5353, dport=5353) / Raw(b"\xde\xad\xbe\xefhi")
    l2_miss = IP(src="198.18.0.1", dst="10.74.0.1", ttl=64) / UDP(sport=5353, dport=5353) / Raw(b"\xde\xad\xbe\xeehi")
    assert len(vpp.send_and_capture([l2_hit, l2_miss], mode="l2")) == 1

    # 2. Non-first IPv4 fragment: payload/l4 offset must safely NOT match; L3 offset MUST match
    m_frag_payload = make_api_match(
        dst="10.74.0.2/32",
        proto=17,
        offsets=[
            {
                "base": OFFSET_BASE_PAYLOAD,
                "byte_offset": 0,
                "bit_offset": 0,
                "bit_len": 16,
                "value": 0xAAAA,
                "mask": 0,
            }
        ],
    )
    assert vpp.add_rule(20, m_frag_payload, make_api_action(ACTION_DROP)) == 0

    non_first_frag = IP(src="198.18.0.1", dst="10.74.0.2", proto=17, frag=10, ttl=64) / Raw(b"\xaa\xaa" * 10)
    assert len(vpp.send_and_capture([non_first_frag])) == 1

    # 3. Four ANDed offset terms (max capacity = 4) + duplicate/distinct offset rule coexistence
    four_terms = [
        {"base": OFFSET_BASE_PAYLOAD, "byte_offset": 0, "bit_offset": 0, "bit_len": 8, "value": 0xAA, "mask": 0},
        {"base": OFFSET_BASE_PAYLOAD, "byte_offset": 1, "bit_offset": 0, "bit_len": 8, "value": 0xBB, "mask": 0},
        {"base": OFFSET_BASE_PAYLOAD, "byte_offset": 2, "bit_offset": 0, "bit_len": 8, "value": 0xCC, "mask": 0},
        {"base": OFFSET_BASE_PAYLOAD, "byte_offset": 3, "bit_offset": 4, "bit_len": 4, "value": 0x0D, "mask": 0},
    ]
    m_4 = make_api_match(dst="10.74.0.3/32", proto=17, dst_port=9999, offsets=four_terms)
    assert vpp.add_rule(30, m_4, make_api_action(ACTION_DROP)) == 0
    # Exact duplicate (same order + same 4 offset terms) rejected
    assert vpp.add_rule(30, m_4, make_api_action(ACTION_DROP)) != 0
    # Same order + same IP/port but different offset value MUST be accepted (distinct rule!)
    four_terms_alt = list(four_terms[:-1]) + [
        {"base": OFFSET_BASE_PAYLOAD, "byte_offset": 3, "bit_offset": 4, "bit_len": 4, "value": 0x0E, "mask": 0}
    ]
    m_4_alt = make_api_match(dst="10.74.0.3/32", proto=17, dst_port=9999, offsets=four_terms_alt)
    assert vpp.add_rule(30, m_4_alt, make_api_action(ACTION_DROP)) == 0

    p4_hit1 = IP(src="198.18.0.1", dst="10.74.0.3", ttl=64) / UDP(sport=1000, dport=9999) / Raw(b"\xaa\xbb\xcc\x0d")
    p4_hit2 = IP(src="198.18.0.1", dst="10.74.0.3", ttl=64) / UDP(sport=1000, dport=9999) / Raw(b"\xaa\xbb\xcc\xfe")
    p4_miss = IP(src="198.18.0.1", dst="10.74.0.3", ttl=64) / UDP(sport=1000, dport=9999) / Raw(b"\xaa\xbb\xcc\x0f")
    assert len(vpp.send_and_capture([p4_hit1, p4_hit2, p4_miss])) == 1


def test_every_payload_bit_alignment_and_width(vpp: VPPInstance):
    prefix = b"offset-check"
    for bit in range(8):
        packets, expected = [], []
        for width in range(1, 65):
            port = 10000 + bit * 64 + width
            value = 0xB49AF12E7C058D63 & ((1 << width) - 1)
            term = dict(base=OFFSET_BASE_PAYLOAD, byte_offset=len(prefix), bit_offset=bit,
                        bit_len=width, value=value, mask=0)
            match = make_api_match(proto=17, dst_port=port, offsets=[term])
            assert vpp.add_rule(port, match, make_api_action(ACTION_DROP)) == 0
            nbytes = (bit + width + 7) // 8
            shift = nbytes * 8 - bit - width
            hit = (value << shift).to_bytes(nbytes, "big")
            miss = ((value ^ 1) << shift).to_bytes(nbytes, "big")
            for case, data in enumerate((hit, miss, hit[:-1])):
                packet = IP(src="198.18.0.1", dst="10.71.0.2", id=case) / UDP(dport=port) / Raw(prefix + data)
                packets.append(packet)
                if case:
                    expected.append((port, case))
        passed = vpp.send_and_capture(packets)
        assert [(p[UDP].dport, p[IP].id) for p in passed] == expected, bit

    counters = vpp.get_counters()
    assert counters.total_processed == 1536
    assert counters.total_dropped == 512
