# SPDX-License-Identifier: Apache-2.0
"""Comprehensive Binary API (vpp_papi), CLI, counters, statseg, trace, and psample tests."""

from __future__ import annotations

import pytest
from scapy.all import IP, IPv6, Raw, TCP, UDP

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    FRAG_DF,
    FRAG_ISF,
    MATCH_DST_PORT,
    MATCH_DST_PREFIX,
    MATCH_DSCP,
    MATCH_FRAGMENT,
    MATCH_IS_IP6,
    MATCH_PKT_LEN,
    MATCH_PROTO,
    MATCH_SRC_PORT,
    MATCH_SRC_PREFIX,
    MATCH_TCP_FLAGS,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def test_api_interface_enable_disable_and_validation(vpp_default: VPPInstance):
    vpp = vpp_default
    assert vpp.pg0 is not None

    # Idempotent enable
    assert vpp.api.fastacl_interface_enable_disable(
        sw_if_index=vpp.pg0.sw_if_index, enable_disable=True
    ).retval == 0

    # Disable and verify packets are no longer filtered on pg0
    assert vpp.add_rule(10, make_api_match(dst="10.1.2.3/32"), make_api_action(ACTION_DROP)) == 0
    pkt = IP(src="198.18.0.1", dst="10.1.2.3", ttl=64) / UDP(sport=1000, dport=80) / Raw(b"hi")

    assert len(vpp.send_and_capture([pkt])) == 0

    assert vpp.api.fastacl_interface_enable_disable(
        sw_if_index=vpp.pg0.sw_if_index, enable_disable=False
    ).retval == 0
    # Idempotent disable
    assert vpp.api.fastacl_interface_enable_disable(
        sw_if_index=vpp.pg0.sw_if_index, enable_disable=False
    ).retval == 0
    assert "pg0" not in vpp.cli("show fastacl interface")
    assert len(vpp.send_and_capture([pkt])) == 1

    # Re-enable
    assert vpp.api.fastacl_interface_enable_disable(
        sw_if_index=vpp.pg0.sw_if_index, enable_disable=True
    ).retval == 0
    assert "pg0" in vpp.cli("show fastacl interface")
    assert len(vpp.send_and_capture([pkt])) == 0

    # Invalid sw_if_index must return error
    r = vpp.api.fastacl_interface_enable_disable(sw_if_index=99999, enable_disable=True)
    assert r.retval != 0


def test_api_rule_add_dump_roundtrip_and_validation(vpp_default: VPPInstance):
    vpp = vpp_default

    # Full IPv4 rule roundtrip
    m4 = make_api_match(
        dst="10.2.3.0/24",
        src="198.18.4.0/24",
        proto=6,
        dst_port=(80, 443),
        src_port=(1024, 65535),
        tcp_flags=(0x02, 0x12),
        pkt_len=(64, 1500),
        dscp=46,
        fragment=(FRAG_DF, FRAG_DF | FRAG_ISF),
    )
    a4 = make_api_action(ACTION_PERMIT, sample_ratio=100, sample_group=7)
    assert vpp.add_rule(42, m4, a4) == 0

    # Full IPv6 rule roundtrip
    m6 = make_api_match(
        dst="2001:db8:cafe::/48",
        src="2001:db8:beef::/64",
        proto=17,
        dst_port=53,
    )
    a6 = make_api_action(ACTION_DROP, sample_ratio=10, sample_group=3)
    assert vpp.add_rule(99, m6, a6) == 0

    rules = {r.order: r for r in vpp.dump_rules()}
    assert set(rules.keys()) == {42, 99}

    r4 = rules[42]
    expected_flags4 = (
        MATCH_DST_PREFIX
        | MATCH_SRC_PREFIX
        | MATCH_PROTO
        | MATCH_DST_PORT
        | MATCH_SRC_PORT
        | MATCH_TCP_FLAGS
        | MATCH_PKT_LEN
        | MATCH_DSCP
        | MATCH_FRAGMENT
    )
    assert r4.match.flags == expected_flags4
    assert str(r4.match.dst_addr) == "10.2.3.0"
    assert r4.match.dst_prefix_len == 24
    assert str(r4.match.src_addr) == "198.18.4.0"
    assert r4.match.src_prefix_len == 24
    assert r4.match.proto == 6
    assert (r4.match.dst_port_min, r4.match.dst_port_max) == (80, 443)
    assert (r4.match.src_port_min, r4.match.src_port_max) == (1024, 65535)
    assert (r4.match.tcp_flags_value, r4.match.tcp_flags_mask) == (0x02, 0x12)
    assert (r4.match.pkt_len_min, r4.match.pkt_len_max) == (64, 1500)
    assert r4.match.dscp == 46
    assert (r4.match.fragment_flags, r4.match.fragment_mask) == (FRAG_DF, FRAG_DF | FRAG_ISF)
    assert r4.action.type == ACTION_PERMIT
    assert r4.action.sample_ratio == 100
    assert r4.action.sample_group == 7
    assert r4.generation >= 1

    r6 = rules[99]
    assert r6.match.flags == (
        MATCH_IS_IP6 | MATCH_DST_PREFIX | MATCH_SRC_PREFIX | MATCH_PROTO | MATCH_DST_PORT
    )
    assert str(r6.match.dst_addr) == "2001:db8:cafe::"
    assert r6.match.dst_prefix_len == 48
    assert str(r6.match.src_addr) == "2001:db8:beef::"
    assert r6.match.src_prefix_len == 64
    assert r6.action.type == ACTION_DROP
    assert r6.action.sample_ratio == 10
    assert r6.action.sample_group == 3

    # Duplicate rule (same order + match) must be rejected
    assert vpp.add_rule(42, m4, a4) != 0

    # Validation failures:
    # 1) Invalid action type (1 is neither DROP=0 nor PERMIT=3)
    assert vpp.add_rule(50, make_api_match(dst="10.0.0.1/32"), make_api_action(1)) != 0
    # 2) IPv4 prefix length > 32
    assert vpp.add_rule(
        50, make_api_match(dst="10.0.0.0/24", dst_prefix_len=33), make_api_action(ACTION_DROP)
    ) != 0
    # 3) IPv6 prefix length > 128
    assert vpp.add_rule(
        50,
        make_api_match(dst="2001:db8::/64", dst_prefix_len=129),
        make_api_action(ACTION_DROP),
    ) != 0
    # 4) Fragment flag set with both fragment_flags=0 and fragment_mask=0
    assert vpp.add_rule(
        50,
        make_api_match(dst="10.0.0.0/24", fragment=(0, 0)),
        make_api_action(ACTION_DROP),
    ) != 0


def test_api_rule_add_batch(vpp_default: VPPInstance):
    vpp = vpp_default

    batch = [
        {
            "order": 100 + i,
            "match": make_api_match(dst=f"10.200.{i}.0/24", proto=17, dst_port=53),
            "action": make_api_action(ACTION_DROP),
        }
        for i in range(20)
    ]
    r = vpp.api.fastacl_rule_add_batch(count=len(batch), rules=batch)
    assert r.retval == 0
    assert r.n_added == 20
    assert len(vpp.dump_rules()) == 20

    # Re-sending batch with 2 duplicates + 2 new rules -> adds only the 2 new rules
    mixed = batch[:2] + [
        {
            "order": 200 + j,
            "match": make_api_match(dst=f"10.201.{j}.0/24"),
            "action": make_api_action(ACTION_DROP),
        }
        for j in range(2)
    ]
    r2 = vpp.api.fastacl_rule_add_batch(count=len(mixed), rules=mixed)
    assert r2.retval == 0
    assert r2.n_added == 2
    assert len(vpp.dump_rules()) == 22

    # Batch containing an invalid rule must fail atomically (n_added == 0)
    bad_batch = [
        {
            "order": 300,
            "match": make_api_match(dst="10.202.0.0/24"),
            "action": make_api_action(ACTION_DROP),
        },
        {
            "order": 301,
            "match": make_api_match(dst="10.202.1.0/24"),
            "action": make_api_action(99),  # invalid action
        },
    ]
    r3 = vpp.api.fastacl_rule_add_batch(count=len(bad_batch), rules=bad_batch)
    assert r3.retval != 0
    assert r3.n_added == 0
    assert len(vpp.dump_rules()) == 22

    # Verify batch-installed rules work on the data plane
    out = vpp.send_and_capture([
        IP(src="198.18.0.1", dst="10.200.5.1", ttl=64, id=1) / UDP(sport=1000, dport=53) / Raw(b"drop"),
        IP(src="198.18.0.1", dst="10.200.5.1", ttl=64, id=2) / UDP(sport=1000, dport=80) / Raw(b"pass"),
    ])
    assert [p[IP].id for p in out] == [2]


def test_api_rule_del_and_generation_counter(vpp_default: VPPInstance):
    vpp = vpp_default
    assert vpp.stats is not None

    assert vpp.add_rule(10, make_api_match(dst="10.1.0.0/24"), make_api_action(ACTION_DROP)) == 0
    r0 = vpp.dump_rules()[0]
    idx = r0.rule_index
    gen1 = r0.generation
    assert gen1 >= 1

    # Delete rule -> generation bumps; deleting again returns error
    assert vpp.api.fastacl_rule_del(rule_index=idx).retval == 0
    assert vpp.api.fastacl_rule_del(rule_index=idx).retval != 0

    # Re-add into freed pool slot -> generation must be > gen1 (bumped on del and re-add)
    assert vpp.add_rule(20, make_api_match(dst="10.2.0.0/24"), make_api_action(ACTION_DROP)) == 0
    r1 = vpp.dump_rules()[0]
    assert r1.rule_index == idx
    assert r1.generation == gen1 + 2

    # Verify statseg /fastacl/rule/gen reflects the same generation
    gen_stat = vpp.stats["/fastacl/rule/gen"][0][idx]
    assert gen_stat == r1.generation


def test_counters_per_rule_stats_toggle_and_statseg(vpp_default: VPPInstance):
    vpp = vpp_default
    assert vpp.stats is not None

    assert vpp.add_rule(10, make_api_match(dst="10.5.0.0/24"), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(20, make_api_match(dst="10.6.0.0/24"), make_api_action(ACTION_PERMIT)) == 0

    pkts = [
        IP(src="198.18.0.1", dst="10.5.0.1", ttl=64) / UDP(sport=1000, dport=80) / Raw(b"a" * 20),
        IP(src="198.18.0.1", dst="10.5.0.2", ttl=64) / UDP(sport=1000, dport=80) / Raw(b"a" * 20),
        IP(src="198.18.0.1", dst="10.6.0.1", ttl=64) / UDP(sport=1000, dport=80) / Raw(b"b" * 30),
        IP(src="198.18.0.1", dst="10.7.0.1", ttl=64) / UDP(sport=1000, dport=80) / Raw(b"c" * 40),
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 2

    c = vpp.get_counters()
    assert c.total_processed == 4
    assert c.total_dropped == 2
    assert c.n_hit_rules == 2
    assert c.total_bytes_processed > c.total_bytes_dropped > 0

    rules = {r.order: r for r in vpp.dump_rules()}
    assert rules[10].packet_count == 2
    assert rules[20].packet_count == 1
    assert rules[10].byte_count == c.total_bytes_dropped

    # Statseg /fastacl/rule matches per-rule counters
    stat_rule = vpp.stats["/fastacl/rule"][0]
    assert stat_rule[rules[10].rule_index]["packets"] == 2
    assert stat_rule[rules[20].rule_index]["packets"] == 1

    # Clear counters
    assert vpp.api.fastacl_counters_clear().retval == 0
    c2 = vpp.get_counters()
    assert c2.total_processed == 0
    assert c2.total_dropped == 0
    assert c2.n_hit_rules == 0
    for r in vpp.dump_rules():
        assert r.packet_count == 0
        assert r.byte_count == 0

    # Disable per-rule stats -> filtering & aggregate counters still work, per-rule counters stay 0
    assert vpp.api.fastacl_rule_stats_set(enable=False).retval == 0
    assert "disabled" in vpp.cli("fastacl per-rule-stats")
    out2 = vpp.send_and_capture(pkts[:2])
    assert len(out2) == 0

    c3 = vpp.get_counters()
    assert c3.total_processed == 2
    assert c3.total_dropped == 2
    assert c3.n_hit_rules == 0
    for r in vpp.dump_rules():
        assert r.packet_count == 0

    # Re-enable per-rule stats -> per-rule counters resume
    assert vpp.api.fastacl_rule_stats_set(enable=True).retval == 0
    assert "enabled" in vpp.cli("fastacl per-rule-stats")
    assert len(vpp.send_and_capture(pkts[:1])) == 0
    rules_after = {r.order: r for r in vpp.dump_rules()}
    assert rules_after[10].packet_count == 1


def test_cli_commands_error_handling_and_trace(vpp_default: VPPInstance):
    vpp = vpp_default

    # Omitting action MUST fail (never defaults to drop)
    rv, out = vpp.cli_raw("fastacl rule add order 10 dst 10.0.0.0/24 sample 10")
    assert rv != 0
    assert "action is required" in out

    # sample 0 MUST fail
    rv, out = vpp.cli_raw("fastacl rule add order 10 dst 10.0.0.0/24 action permit sample 0")
    assert rv != 0
    assert "sample ratio" in out

    # Invalid prefix len MUST fail
    rv, _ = vpp.cli_raw("fastacl rule add order 10 dst 10.0.0.0/33 action drop")
    assert rv != 0
    rv, _ = vpp.cli_raw("fastacl rule add order 10 dst6 2001:db8::/129 action drop")
    assert rv != 0

    # Permit aliases: permit / pass / accept
    vpp.cli("fastacl rule add order 10 dst 10.1.0.1/32 action permit sample 10 group 2")
    vpp.cli("fastacl rule add order 11 dst 10.1.0.2/32 action pass")
    vpp.cli("fastacl rule add order 12 dst 10.1.0.3/32 action accept")
    vpp.cli(
        "fastacl rule add order 20 dst 10.1.0.0/24 proto 6 dst-port 80-443 "
        "tcp-flags value 0x02 mask 0x02 pkt-len 40-1500 dscp 10 action drop"
    )
    vpp.cli("fastacl rule add order 30 dst6 2001:db8:99::/48 proto 17 either-port 53 action drop")

    # Duplicate via CLI must fail
    rv, out = vpp.cli_raw("fastacl rule add order 11 dst 10.1.0.2/32 action drop")
    assert rv != 0
    assert "duplicate" in out

    # Check show commands produce expected formatted output
    rules_out = vpp.cli("show fastacl rules")
    assert "10.1.0.1/32" in rules_out
    assert "2001:db8:99::/48" in rules_out
    assert "permit" in rules_out
    assert "drop" in rules_out

    sampling_out = vpp.cli("show fastacl sampling")
    assert "psample: disabled" in sampling_out
    assert "1:10" in sampling_out

    agg_out = vpp.cli("show fastacl aggregate-counters")
    assert "Processed:" in agg_out
    assert "Dropped:" in agg_out

    # Send packets with VPP trace enabled and verify format_fastacl_trace output
    pkts = [
        IP(src="198.18.0.1", dst="10.1.0.1", ttl=64) / TCP(sport=1000, dport=80, flags="S"),  # match permit
        IP(src="198.18.0.1", dst="10.1.0.9", tos=(10 << 2), ttl=64) / TCP(sport=1000, dport=80, flags="S"),  # match drop
        IP(src="198.18.0.1", dst="10.99.99.99", ttl=64) / UDP(sport=1000, dport=80),  # no match
    ]
    out_pkts = vpp.send_and_capture(pkts, trace=True)
    assert len(out_pkts) == 2

    trace_out = vpp.cli("show trace")
    assert "fastacl: rule" in trace_out
    assert "action permit" in trace_out
    assert "action drop" in trace_out
    assert "fastacl: no match" in trace_out

    # CLI clear counters and rule del all
    assert "counters cleared" in vpp.cli("clear fastacl counters")
    assert "all rules deleted" in vpp.cli("fastacl rule del all")
    assert "no rules configured" in vpp.cli("show fastacl rules")


def test_psample_enable_disable_and_sampling(vpp_default: VPPInstance):
    """Test psample enable/disable; if kernel psample netlink family is present, also verify
    exact 1-in-N sampling before drop."""
    vpp = vpp_default

    assert vpp.add_rule(
        10,
        make_api_match(dst="10.42.0.0/24"),
        make_api_action(ACTION_DROP, sample_ratio=2, sample_group=42),
    ) == 0

    r = vpp.api.fastacl_psample_enable(enable=True)
    if r.retval != 0:
        # Kernel psample module not loaded in this environment: verify graceful CLI & API error.
        rv, cli_out = vpp.cli_raw("fastacl psample enable")
        assert rv != 0
        assert "psample" in cli_out.lower()
        assert vpp.api.fastacl_psample_enable(enable=False).retval == 0
        return

    # Kernel psample module IS loaded: verify exact 1-in-2 sampling before drop!
    assert "psample: enabled" in vpp.cli("show fastacl sampling")
    pkts = [
        IP(src="198.18.0.1", dst="10.42.0.1", ttl=64, id=i) / UDP(sport=1000, dport=80) / Raw(b"smp")
        for i in range(10)
    ]
    out = vpp.send_and_capture(pkts)
    assert len(out) == 0  # all 10 dropped

    details = vpp.dump_rules()[0]
    assert details.packet_count == 10
    # Exact 1-in-2 ratio: 5 samples attempted (either sampled or send-failed if no listener)
    assert details.sample_count + details.sample_missed == 5

    assert vpp.api.fastacl_psample_enable(enable=False).retval == 0
    assert "psample: disabled" in vpp.cli("show fastacl sampling")
