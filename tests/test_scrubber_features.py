# SPDX-License-Identifier: Apache-2.0
"""Integration tests for Spillway v2.0.0 scrubber features on live VPP."""

from __future__ import annotations

import time

import pytest
from scapy.all import (
    DNS,
    DNSQR,
    Dot1Q,
    Ether,
    GRE,
    IP,
    IPv6,
    Raw,
    TCP,
    UDP,
    VXLAN,
    wrpcap,
)

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    ACTION_POLICE,
    ACTION_REDIRECT,
    IPSET_NONE,
    L2_DST_MAC,
    L2_SRC_MAC,
    MATCH_DST_PORT,
    MATCH_SRC_IPSET,
    MATCH_SRC_PREFIX,
    VPPInstance,
    L3_SRC_MAC,
    make_api_action,
    make_api_match,
)


def _create_ipset(vpp: VPPInstance, name: str, is_ip6: bool = False) -> int:
    r = vpp.api.fastacl_ipset_create(name=name, is_ip6=is_ip6)
    assert r.retval == 0
    return r.set_id


def _add_ipset_prefix(vpp: VPPInstance, set_id: int, prefix: str, is_add: bool = True) -> None:
    r = vpp.api.fastacl_ipset_entry_add_del(set_id=set_id, is_add=is_add, prefix=prefix)
    assert r.retval == 0


def test_policing_pps_bps_and_per_source_rate_limit(vpp: VPPInstance) -> None:
    """Verify per-rule PPS/BPS policing and per-source-IP dynamic rate limiting."""
    # 1. Per-rule PPS policer: burst 3 packets, slow refill (1 pps)
    m = make_api_match(dst="10.20.0.1/32", proto=17, dst_port=5000)
    a = make_api_action(ACTION_POLICE, rate_pps=1, burst_packets=3)
    assert vpp.add_rule(10, m, a) == 0

    pkts = [IP(src="10.1.0.1", dst="10.20.0.1") / UDP(sport=10000 + i, dport=5000) / Raw(b"x" * 20) for i in range(10)]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 3

    c = vpp.get_counters()
    assert c.total_policed == 7
    assert c.total_dropped == 7

    # 2. Per-source-IP rate limit: 2 pkts burst per source IP; attacker A floods, clean B passes
    vpp.reset_fastacl()
    m2 = make_api_match(dst="10.20.0.2/32", proto=17, dst_port=5001)
    a2 = make_api_action(ACTION_POLICE, per_src_pps=1, per_src_burst=2)
    assert vpp.add_rule(10, m2, a2) == 0

    flood = [IP(src="10.9.9.1", dst="10.20.0.2") / UDP(sport=20000 + i, dport=5001) / Raw(b"A" * 20) for i in range(8)]
    clean = [IP(src="10.9.9.2", dst="10.20.0.2") / UDP(sport=30000 + i, dport=5001) / Raw(b"B" * 20) for i in range(2)]
    out2 = vpp.send_and_capture(flood + clean)
    src_counts: dict[str, int] = {}
    for p in out2:
        src_counts[p[IP].src] = src_counts.get(p[IP].src, 0) + 1
    assert src_counts.get("10.9.9.1", 0) == 2
    assert src_counts.get("10.9.9.2", 0) == 2
    c2 = vpp.get_counters()
    assert c2.total_per_src_rl == 6

    # 3. Per-rule BPS policer: burst 200 bytes -> 2 small (~80B) packets pass, rest policed
    vpp.reset_fastacl()
    m3 = make_api_match(dst="10.20.0.3/32", proto=17)
    a3 = make_api_action(ACTION_POLICE, rate_bps=800, burst_bytes=200)
    assert vpp.add_rule(10, m3, a3) == 0

    bpkts = [IP(src="10.1.0.1", dst="10.20.0.3") / UDP(sport=40000 + i, dport=5002) / Raw(b"Z" * 52) for i in range(6)]
    out3 = vpp.send_and_capture(bpkts)
    assert 1 <= len(out3) <= 3
    assert vpp.get_counters().total_policed == 6 - len(out3)


def test_shadow_mode_dscp_remark_and_interface_redirect(vpp: VPPInstance) -> None:
    """Verify shadow dry-run counting, DSCP remarking (IPv4 & IPv6), and interface redirect."""
    # 1. Shadow DROP rule counts without dropping
    m_shd = make_api_match(dst="10.30.0.1/32", proto=17, dst_port=9999)
    a_shd = make_api_action(ACTION_DROP, shadow=True)
    assert vpp.add_rule(10, m_shd, a_shd) == 0

    pkt = IP(src="10.1.1.1", dst="10.30.0.1") / UDP(sport=1234, dport=9999) / Raw(b"shadow-test")
    out = vpp.send_and_capture([pkt])
    assert len(out) == 1
    c = vpp.get_counters()
    assert c.total_shadow == 1
    assert c.total_dropped == 0
    rules = vpp.dump_rules()
    assert len(rules) == 1 and rules[0].packet_count == 1 and rules[0].action.shadow == 1

    # 2. DSCP remarking (IPv4 & IPv6)
    vpp.reset_fastacl()
    m_dscp4 = make_api_match(dst="10.30.0.2/32", proto=17)
    a_dscp4 = make_api_action(ACTION_REDIRECT, set_dscp=46)
    assert vpp.add_rule(10, m_dscp4, a_dscp4) == 0

    m_dscp6 = make_api_match(dst="2001:db8:cafe::2/128", proto=17)
    a_dscp6 = make_api_action(ACTION_PERMIT, set_dscp=34)
    assert vpp.add_rule(10, m_dscp6, a_dscp6) == 0

    p4 = IP(src="10.1.1.1", dst="10.30.0.2", tos=0x02) / UDP(sport=1111, dport=2222) / Raw(b"dscp4")
    p6 = IPv6(src="2001:db8:1::9", dst="2001:db8:cafe::2", tc=0x01) / UDP(sport=1111, dport=2222) / Raw(b"dscp6")
    out_dscp = vpp.send_and_capture([p4, p6])
    assert len(out_dscp) == 2
    out4 = [p for p in out_dscp if IP in p][0]
    out6 = [p for p in out_dscp if IPv6 in p][0]
    # DSCP=46 -> top 6 bits = 46<<2 = 0xb8, ECN preserved (0x02) -> tos=0xba
    assert (out4[IP].tos >> 2) == 46
    assert (out4[IP].tos & 0x03) == 0x02
    assert (out6[IPv6].tc >> 2) == 34
    assert vpp.get_counters().total_redirected == 1

    # 3. Interface redirect: packet matching dst 10.30.0.9 redirected out pg3 instead of pg1
    vpp.reset_fastacl()
    assert vpp.pg3 is not None
    m_red = make_api_match(dst="10.30.0.9/32", proto=17)
    a_red = make_api_action(ACTION_REDIRECT, redirect_sw_if_index=vpp.pg3.sw_if_index, set_dscp=26)
    assert vpp.add_rule(10, m_red, a_red) == 0

    p_redir = IP(src="10.1.1.1", dst="10.30.0.9") / UDP(sport=5000, dport=6000) / Raw(b"divert")
    captured_pg3 = vpp.send_and_capture([p_redir], mode="l3", capture_if=vpp.pg3.name, filter_mac=False)
    assert len(captured_pg3) == 1
    assert IP in captured_pg3[0] and captured_pg3[0][IP].dst == "10.30.0.9"
    assert (captured_pg3[0][IP].tos >> 2) == 26
    assert vpp.get_counters().total_redirected == 1


def _wait_for_rule_orders(vpp: VPPInstance, orders: set[int]) -> list:
    deadline = time.monotonic() + 3
    while True:
        rules = vpp.dump_rules()
        if {r.order for r in rules} == orders:
            return rules
        assert time.monotonic() < deadline, f"Expected rule orders {orders}, got {[r.order for r in rules]}"
        time.sleep(0.05)


def test_rule_ttl_auto_expiry(vpp: VPPInstance) -> None:
    """Verify rule with ttl_sec drops initially and auto-expires in the dataplane."""
    m = make_api_match(dst="10.40.0.1/32", proto=17, dst_port=7777)
    a = make_api_action(ACTION_DROP, ttl_sec=1)
    assert vpp.add_rule(10, m, a) == 0

    rules = vpp.dump_rules()
    assert len(rules) == 1
    assert rules[0].action.ttl_sec == 1
    assert rules[0].remaining_ttl_sec >= 1

    pkt = IP(src="10.1.1.1", dst="10.40.0.1") / UDP(sport=1234, dport=7777) / Raw(b"ttl-check")
    assert len(vpp.send_and_capture([pkt])) == 0

    _wait_for_rule_orders(vpp, set())
    assert len(vpp.send_and_capture([pkt])) == 1


def test_rule_ttl_reaps_and_reuses_slot(vpp: VPPInstance) -> None:
    perm_match = make_api_match(dst="10.40.0.2/32")
    ttl_match = make_api_match(dst="10.40.0.3/32")
    assert vpp.add_rule(10, perm_match, make_api_action(ACTION_DROP)) == 0
    pkt = IP(src="10.1.1.1", dst="10.40.0.2") / UDP(sport=1234, dport=7777) / Raw(b"permanent")
    assert not vpp.send_and_capture([pkt])

    assert vpp.add_rule(20, ttl_match, make_api_action(ACTION_DROP, ttl_sec=1)) == 0
    before = {r.order: r for r in vpp.dump_rules()}
    assert before[10].packet_count == 1
    assert before[10].byte_count > 0
    assert "10.40.0.3/32" in vpp.cli("show fastacl rules")

    (permanent,) = _wait_for_rule_orders(vpp, {10})
    shown = vpp.cli("show fastacl rules")
    assert "10.40.0.3/32" not in shown
    assert "10.40.0.2/32" in shown
    assert permanent.rule_index == before[10].rule_index
    assert permanent.packet_count == before[10].packet_count
    assert permanent.byte_count == before[10].byte_count

    assert vpp.add_rule(30, ttl_match, make_api_action(ACTION_DROP)) == 0
    after = {r.order: r for r in vpp.dump_rules()}
    assert after[30].rule_index == before[20].rule_index


def test_rule_ttl_mass_expiry(vpp: VPPInstance) -> None:
    rules = [
        dict(order=i, match=make_api_match(dst="10.40.0.4/32"), action=make_api_action(ACTION_DROP, ttl_sec=1))
        for i in range(50)
    ]
    reply = vpp.api.fastacl_rule_add_batch(count=len(rules), rules=rules)
    assert reply.retval == 0 and reply.n_added == len(rules)
    assert len(vpp.dump_rules()) == len(rules)
    _wait_for_rule_orders(vpp, set())


def test_rule_ttl_reaps_with_workers() -> None:
    inst = VPPInstance(workers=2)
    inst.start()
    try:
        assert "vpp_wk_1" in inst.cli("show threads")
        pkt = IP(src="10.1.1.1", dst="10.40.0.5") / UDP(sport=1234, dport=7777) / Raw(b"worker")
        pcap = inst.tmpdir / "ttl-worker.pcap"
        wrpcap(str(pcap), [inst.wrap_l3(pkt)])
        inst.cli(
            f"packet-generator new {{ name ttl-worker worker 1 rate 1000 limit 10000 "
            f"interface pg0 node ethernet-input pcap {pcap} }}"
        )
        assert inst.add_rule(10, make_api_match(dst="10.40.0.5/32"), make_api_action(ACTION_DROP, ttl_sec=1)) == 0
        inst.cli("packet-generator enable-stream ttl-worker")

        _wait_for_rule_orders(inst, set())
        reaped = inst.get_counters()
        assert reaped.total_dropped > 0
        deadline = time.monotonic() + 1
        while True:
            counters = inst.get_counters()
            assert counters.total_dropped == reaped.total_dropped
            if counters.total_processed > reaped.total_processed:
                break
            assert time.monotonic() < deadline, "No traffic passed after reaping"
            time.sleep(0.05)
    finally:
        inst.stop()


def test_named_ipsets_ipv4_ipv6_and_negation(vpp: VPPInstance) -> None:
    """Verify IPv4/IPv6 named IP sets, delete-in-use protection, and match negation."""
    s4 = _create_ipset(vpp, "bad-v4", is_ip6=False)
    _add_ipset_prefix(vpp, s4, "203.0.113.0/24")
    _add_ipset_prefix(vpp, s4, "198.18.5.5/32")

    s6 = _create_ipset(vpp, "bad-v6", is_ip6=True)
    _add_ipset_prefix(vpp, s6, "2001:db8:bad::/48")

    # Dump check
    sets = {s.name: s for s in vpp.api.fastacl_ipset_dump()}
    assert sets["bad-v4"].n_entries == 2 and not sets["bad-v4"].is_ip6
    assert sets["bad-v6"].n_entries == 1 and sets["bad-v6"].is_ip6

    assert vpp.add_rule(10, make_api_match(src_ipset_id=s4), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(10, make_api_match(src_ipset_id=s6), make_api_action(ACTION_DROP)) == 0

    # Delete-in-use must fail
    assert vpp.api.fastacl_ipset_del(set_id=s4).retval != 0

    pkts = [
        IP(src="203.0.113.42", dst="10.50.0.1") / UDP(sport=1000, dport=80) / Raw(b"drop1"),
        IP(src="198.18.5.5", dst="10.50.0.1") / UDP(sport=1001, dport=80) / Raw(b"drop2"),
        IP(src="198.18.5.6", dst="10.50.0.1") / UDP(sport=1002, dport=80) / Raw(b"pass1"),
        IPv6(src="2001:db8:bad::1", dst="2001:db8:cafe::1") / UDP(sport=1003, dport=80) / Raw(b"drop6"),
        IPv6(src="2001:db8:1234::1", dst="2001:db8:cafe::1") / UDP(sport=1004, dport=80) / Raw(b"pass6"),
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 2
    assert any(IP in p and p[IP].src == "198.18.5.6" for p in out)
    assert any(IPv6 in p and p[IPv6].src == "2001:db8:1234::1" for p in out)

    # Remove entry from IP set -> traffic now passes
    _add_ipset_prefix(vpp, s4, "198.18.5.5/32", is_add=False)
    out_after = vpp.send_and_capture([pkts[1]])
    assert len(out_after) == 1

    # Negation: drop TCP to 10.50.0.2 if NOT dst-port 443 AND NOT src 10.99.0.0/16
    vpp.reset_fastacl()
    trusted = _create_ipset(vpp, "trusted-v4", is_ip6=False)
    _add_ipset_prefix(vpp, trusted, "10.88.0.0/16")

    m_neg = make_api_match(
        dst="10.50.0.2/32",
        src="10.99.0.0/16",
        proto=6,
        dst_port=443,
        negate_flags=MATCH_SRC_PREFIX | MATCH_DST_PORT,
    )
    assert vpp.add_rule(10, m_neg, make_api_action(ACTION_DROP)) == 0

    # Also test negated IP set: drop UDP to 10.50.0.3 unless src in trusted-v4
    m_neg_set = make_api_match(
        dst="10.50.0.3/32",
        src_ipset_id=trusted,
        proto=17,
        negate_flags=MATCH_SRC_IPSET,
    )
    assert vpp.add_rule(20, m_neg_set, make_api_action(ACTION_DROP)) == 0

    neg_pkts = [
        IP(src="10.1.1.1", dst="10.50.0.2") / TCP(sport=1000, dport=80, flags="S"),     # dropped (!src & !443)
        IP(src="10.1.1.1", dst="10.50.0.2") / TCP(sport=1001, dport=443, flags="S"),    # passed (port 443)
        IP(src="10.99.1.1", dst="10.50.0.2") / TCP(sport=1002, dport=80, flags="S"),    # passed (src in 10.99/16)
        IP(src="10.1.1.1", dst="10.50.0.3") / UDP(sport=1003, dport=53) / Raw(b"x"),    # dropped (not in trusted)
        IP(src="10.88.1.5", dst="10.50.0.3") / UDP(sport=1004, dport=53) / Raw(b"x"),   # passed (in trusted)
    ]
    out_neg = vpp.send_and_capture(neg_pkts)
    assert len(out_neg) == 3
    sports = {p[TCP].sport if TCP in p else p[UDP].sport for p in out_neg}
    assert sports == {1001, 1002, 1004}


def test_ttl_ipid_vlan_and_substr_matchers(vpp: VPPInstance) -> None:
    """Verify TTL range, IP-ID range, 802.1Q VLAN ID (L2), and bounded payload substring matching."""
    assert vpp.add_rule(10, make_api_match(dst="10.60.0.1/32", ttl=(1, 10)), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(10, make_api_match(dst="10.60.0.2/32", ip_id=(0x1234, 0x1235)), make_api_action(ACTION_DROP)) == 0
    assert (
        vpp.add_rule(
            10,
            make_api_match(dst="10.60.0.3/32", proto=17, substr=b"EVILBOT", substr_max_depth=64),
            make_api_action(ACTION_DROP),
        )
        == 0
    )

    pkts = [
        IP(src="10.1.1.1", dst="10.60.0.1", ttl=5) / UDP(sport=1001, dport=80) / Raw(b"a"),   # drop TTL
        IP(src="10.1.1.1", dst="10.60.0.1", ttl=64) / UDP(sport=1002, dport=80) / Raw(b"a"),  # pass TTL
        IP(src="10.1.1.1", dst="10.60.0.2", id=0x1234) / UDP(sport=1003, dport=80) / Raw(b"a"),  # drop IP-ID
        IP(src="10.1.1.1", dst="10.60.0.2", id=0x9999) / UDP(sport=1004, dport=80) / Raw(b"a"),  # pass IP-ID
        IP(src="10.1.1.1", dst="10.60.0.3") / UDP(sport=1005, dport=80) / Raw(b"A" * 20 + b"EVILBOT" + b"B" * 10),  # drop substr
        IP(src="10.1.1.1", dst="10.60.0.3") / UDP(sport=1006, dport=80) / Raw(b"A" * 70 + b"EVILBOT"),  # pass (past max_depth=64)
        IP(src="10.1.1.1", dst="10.60.0.3") / UDP(sport=1007, dport=80) / Raw(b"GOODUSER"),  # pass
    ]
    out = vpp.send_and_capture(pkts)
    assert {p[UDP].sport for p in out} == {1002, 1004, 1006, 1007}

    # VLAN 802.1Q match in L2 bridge mode
    vpp.reset_fastacl()
    assert vpp.add_rule(10, make_api_match(vlan=100, proto=17), make_api_action(ACTION_DROP)) == 0
    l2_pkts = [
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / Dot1Q(vlan=100) / IP(src="10.1.1.1", dst="10.60.0.9") / UDP(sport=2001, dport=80),
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / Dot1Q(vlan=200) / IP(src="10.1.1.1", dst="10.60.0.9") / UDP(sport=2002, dport=80),
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / IP(src="10.1.1.1", dst="10.60.0.9") / UDP(sport=2003, dport=80),
    ]
    out_l2 = vpp.send_and_capture(l2_pkts, mode="l2")
    assert {p[UDP].sport for p in out_l2} == {2002, 2003}


def test_tunnel_decap_ipip_gre_vxlan(vpp: VPPInstance) -> None:
    """Verify IPIP, GRE, and VXLAN tunnel peeling inspects inner headers when enabled."""
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.77.77.77/32", proto=17, dst_port=53),
        make_api_action(ACTION_DROP),
    ) == 0

    inner_bad = IP(src="198.51.100.99", dst="10.77.77.77") / UDP(sport=4444, dport=53) / Raw(b"attack")
    inner_good = IP(src="198.51.100.99", dst="10.77.77.78") / UDP(sport=4445, dport=53) / Raw(b"benign")

    ipip_bad = IP(src="10.1.1.1", dst="10.2.2.2") / inner_bad
    gre_bad = IP(src="10.1.1.1", dst="10.2.2.2") / GRE() / inner_bad
    assert vpp.pg0 is not None
    vxlan_bad = (
        Ether(src=L3_SRC_MAC, dst=vpp.pg0.mac)
        / IP(src="10.1.1.1", dst="10.2.2.2")
        / UDP(sport=55555, dport=4789)
        / VXLAN(vni=42)
        / Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / inner_bad
    )
    gre_good = IP(src="10.1.1.1", dst="10.2.2.2") / GRE() / inner_good

    # With tunnel_decap OFF, outer packets don't match inner rule -> all 4 pass
    assert len(vpp.send_and_capture([ipip_bad, gre_bad, vxlan_bad, gre_good])) == 4

    # Enable tunnel_decap -> all 3 tunneled bad packets dropped, gre_good passes
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=False,
        dns_tc_enabled=False,
        udp_knock_enabled=False,
        tunnel_decap_enabled=True,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0
    cfg = vpp.api.fastacl_scrub_config_get()
    assert cfg.tunnel_decap_enabled is True

    out = vpp.send_and_capture([ipip_bad, gre_bad, vxlan_bad, gre_good])
    assert len(out) == 1
    assert GRE in out[0]


def test_active_scrubbing_syn_cookie_dns_tc_and_udp_knock(vpp: VPPInstance) -> None:
    """Verify stateless TCP SYN cookie + verified cache, DNS TC=1 challenge, and UDP knock."""
    assert vpp.pg0 is not None

    # 1. TCP SYN Cookie challenge + verified source cache
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=True,
        dns_tc_enabled=False,
        udp_knock_enabled=False,
        tunnel_decap_enabled=False,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0

    syn_pkt = IP(src="10.11.22.33", dst="10.80.0.1") / TCP(sport=40000, dport=443, flags="S", seq=1000)
    # Capture challenge SYN-ACK reflected back on pg0
    replies = vpp.send_and_capture([syn_pkt], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(replies) == 1
    synack = replies[0]
    assert IP in synack and TCP in synack
    assert synack[IP].src == "10.80.0.1" and synack[IP].dst == "10.11.22.33"
    assert synack[TCP].sport == 443 and synack[TCP].dport == 40000
    assert (synack[TCP].flags & 0x12) == 0x12  # SYN+ACK
    assert synack[TCP].ack == 1001
    cookie_seq = synack[TCP].seq
    assert vpp.get_counters().syn_challenges_sent == 1

    # Bogus ACK (wrong cookie) -> dropped, syn_cookies_failed increments
    bad_ack = IP(src="10.11.22.33", dst="10.80.0.1") / TCP(sport=40000, dport=443, flags="A", seq=1001, ack=cookie_seq + 99)
    assert len(vpp.send_and_capture([bad_ack])) == 0
    assert vpp.get_counters().syn_cookies_failed == 1

    # Valid ACK (cookie_seq + 1) -> returns Auth-RST on pg0 and marks src verified
    good_ack = IP(src="10.11.22.33", dst="10.80.0.1") / TCP(sport=40000, dport=443, flags="A", seq=1001, ack=cookie_seq + 1)
    rst_replies = vpp.send_and_capture([good_ack], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(rst_replies) == 1
    assert (rst_replies[0][TCP].flags & 0x04) == 0x04  # RST
    assert vpp.get_counters().syn_cookies_passed == 1

    # Subsequent fresh SYN from now-verified source passes straight through to pg1!
    syn2 = IP(src="10.11.22.33", dst="10.80.0.1") / TCP(sport=40001, dport=443, flags="S", seq=2000)
    passed = vpp.send_and_capture([syn2])
    assert len(passed) == 1
    assert passed[0][TCP].sport == 40001

    # 2. DNS TC=1 Truncated Challenge
    vpp.reset_fastacl()
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=False,
        dns_tc_enabled=True,
        udp_knock_enabled=False,
        tunnel_decap_enabled=False,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0

    dns_q = IP(src="10.12.0.5", dst="10.80.0.53") / UDP(sport=51234, dport=53) / DNS(id=0xBEEF, rd=1, qd=DNSQR(qname="example.com"))
    dns_replies = vpp.send_and_capture([dns_q], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(dns_replies) == 1
    rep = dns_replies[0]
    assert IP in rep and UDP in rep and DNS in rep
    assert rep[IP].src == "10.80.0.53" and rep[IP].dst == "10.12.0.5"
    assert rep[UDP].sport == 53 and rep[UDP].dport == 51234
    assert rep[DNS].id == 0xBEEF
    assert rep[DNS].qr == 1 and rep[DNS].tc == 1
    assert vpp.get_counters().dns_tc_sent == 1

    # 3. UDP First-Packet Drop / Knock Verification
    vpp.reset_fastacl()
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=False,
        dns_tc_enabled=False,
        udp_knock_enabled=True,
        tunnel_decap_enabled=False,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0

    u1 = IP(src="10.13.0.7", dst="10.80.0.99") / UDP(sport=33333, dport=27015) / Raw(b"hello1")
    u2 = IP(src="10.13.0.7", dst="10.80.0.99") / UDP(sport=33333, dport=27015) / Raw(b"hello2")
    u3 = IP(src="10.13.0.7", dst="10.80.0.99") / UDP(sport=33333, dport=27015) / Raw(b"hello3")

    # 1st packet dropped as knock challenge; 2nd verifies and passes; 3rd passes from cache
    assert len(vpp.send_and_capture([u1])) == 0
    assert len(vpp.send_and_capture([u2])) == 1
    assert len(vpp.send_and_capture([u3])) == 1
    c = vpp.get_counters()
    assert c.udp_knock_dropped == 1
    assert c.udp_knock_verified == 1


def test_cli_scrubber_commands(vpp_default: VPPInstance) -> None:
    """Verify CLI round-trip for ipsets, scrub config, negation, shadow, and police rules."""
    vpp = vpp_default
    out = vpp.cli("fastacl ipset create cli-set")
    assert "created" in out
    out = vpp.cli("fastacl ipset entry add cli-set 10.90.0.0/24")
    assert "updated" in out
    out = vpp.cli("show fastacl ipsets")
    assert "cli-set" in out

    out = vpp.cli(
        "fastacl rule add order 10 not src-set cli-set proto 17 ttl 1-16 "
        "substr BADSTR depth 128 action police rate-pps 100 burst-pkts 10 shadow ttl-sec 60"
    )
    assert "added" in out

    out = vpp.cli("show fastacl rules")
    assert "!@cli-set" in out
    assert "police(S)" in out

    out = vpp.cli("fastacl scrub syn-cookie on tunnel-decap on verified-ttl 120")
    assert "syn-cookie=on" in out and "tunnel-decap=on" in out
