# SPDX-License-Identifier: Apache-2.0
"""Rule precedence, permit vs drop actions, hash chains, and TupleMerge splitting tests."""

from __future__ import annotations

import re

from scapy.all import IP, Raw, UDP

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def _udp4(dst: str, sport: int = 12345, dport: int = 80, src: str = "198.18.0.1", pid: int = 0):
    return IP(src=src, dst=dst, ttl=64, id=pid) / UDP(sport=sport, dport=dport) / Raw(b"data")


def test_order_precedence_permit_over_drop_and_vice_versa(vpp: VPPInstance):
    # order 10 permit /32 beats order 20 drop /24
    assert vpp.add_rule(10, make_api_match(dst="10.1.0.5/32"), make_api_action(ACTION_PERMIT)) == 0
    assert vpp.add_rule(20, make_api_match(dst="10.1.0.0/24"), make_api_action(ACTION_DROP)) == 0

    # order 10 drop /24 beats order 20 permit /32
    assert vpp.add_rule(10, make_api_match(dst="10.2.0.0/24"), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(20, make_api_match(dst="10.2.0.5/32"), make_api_action(ACTION_PERMIT)) == 0

    pkts = [
        _udp4("10.1.0.5", pid=1),  # permit (order 10 wins)
        _udp4("10.1.0.6", pid=2),  # drop   (order 20 matches)
        _udp4("10.2.0.5", pid=3),  # drop   (order 10 wins)
        _udp4("10.3.0.1", pid=4),  # pass   (no match)
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [1, 4]

    # Verify per-rule counters reflect the winning rule only (not shadowed rules!)
    by_dst = {(str(r.match.dst_addr), r.match.dst_prefix_len): r for r in vpp.dump_rules()}
    assert by_dst[("10.1.0.5", 32)].packet_count == 1
    assert by_dst[("10.1.0.0", 24)].packet_count == 1
    assert by_dst[("10.2.0.0", 24)].packet_count == 1
    assert by_dst[("10.2.0.5", 32)].packet_count == 0


def test_same_order_rfc8955_specificity_precedence(vpp: VPPInstance):
    # All at order 10: RFC 8955 §5.1 component-wise precedence
    # 1) Longer prefix (/32) outranks shorter prefix (/24)
    assert vpp.add_rule(10, make_api_match(dst="10.10.0.0/24"), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(10, make_api_match(dst="10.10.0.42/32"), make_api_action(ACTION_PERMIT)) == 0

    # 2) Presence of extra component (dst-port) outranks absence on same prefix/proto (same hash key -> chain!)
    assert vpp.add_rule(10, make_api_match(dst="10.20.0.0/24", proto=17), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.20.0.0/24", proto=17, dst_port=443),
        make_api_action(ACTION_PERMIT),
    ) == 0

    pkts = [
        _udp4("10.10.0.42", dport=80, pid=1),   # permit (/32 wins over /24)
        _udp4("10.10.0.43", dport=80, pid=2),   # drop   (/24)
        _udp4("10.20.0.1", dport=443, pid=3),   # permit (dst-port present wins over absent)
        _udp4("10.20.0.1", dport=80, pid=4),    # drop   (proto=17 only)
    ]
    out = vpp.send_and_capture(pkts)
    assert [p[IP].id for p in out] == [1, 3]


def test_chain_creation_deletion_and_collapse(vpp: VPPInstance):
    # Three rules with identical bihash key (dst 10.50.0.0/24, proto 17) but different dst-ports / orders
    assert vpp.add_rule(
        10, make_api_match(dst="10.50.0.0/24", proto=17, dst_port=53), make_api_action(ACTION_PERMIT)
    ) == 0
    assert vpp.add_rule(
        20, make_api_match(dst="10.50.0.0/24", proto=17, dst_port=(50, 60)), make_api_action(ACTION_DROP)
    ) == 0
    assert vpp.add_rule(
        30, make_api_match(dst="10.50.0.0/24", proto=17), make_api_action(ACTION_PERMIT)
    ) == 0

    tuples = vpp.cli("show fastacl tuples")
    assert "tuples: 1" in tuples
    # Should have 1 chain of depth 3
    assert re.search(r"\b3\s+1\s+3\s+3\b", tuples), f"unexpected tuples table:\n{tuples}"

    # Verify initial behavior: port 53 permitted (order 10), port 55 dropped (order 20), port 80 permitted (order 30)
    out = vpp.send_and_capture([
        _udp4("10.50.0.1", dport=53, pid=1),
        _udp4("10.50.0.1", dport=55, pid=2),
        _udp4("10.50.0.1", dport=80, pid=3),
    ])
    assert [p[IP].id for p in out] == [1, 3]

    # Delete order 10 (permit port 53) -> now order 20 drops port 53 too!
    rules_by_order = {r.order: r.rule_index for r in vpp.dump_rules()}
    assert vpp.api.fastacl_rule_del(rule_index=rules_by_order[10]).retval == 0

    out = vpp.send_and_capture([
        _udp4("10.50.0.1", dport=53, pid=1),
        _udp4("10.50.0.1", dport=80, pid=2),
    ])
    assert [p[IP].id for p in out] == [2]

    # Delete order 20 -> chain collapses to single rule (order 30 permit), chains == 0
    assert vpp.api.fastacl_rule_del(rule_index=rules_by_order[20]).retval == 0
    tuples = vpp.cli("show fastacl tuples")
    assert re.search(r"\b1\s+0\s+0\s+0\b", tuples), f"expected collapsed chain:\n{tuples}"

    # Delete last rule -> tuple freed completely
    assert vpp.api.fastacl_rule_del(rule_index=rules_by_order[30]).retval == 0
    assert "tuples: 0" in vpp.cli("show fastacl tuples")


def test_tuple_merge_merging_and_chain_split_over_threshold(vpp_default: VPPInstance):
    """Add >16 rules (FASTACL_TM_SPLIT_THRESHOLD=16) colliding into one relaxed TupleMerge tuple
    to exercise tuple merging AND chain splitting, verifying every rule matches accurately."""
    vpp = vpp_default
    assert "tuple-merge: on" in vpp.cli("show fastacl tuples")

    # 24 /32 drop rules inside 10.60.0.0/26 (all share relaxed /26 key -> forces chain split > 16)
    # Plus 6 /30 permit rules at lower order for specific ranges
    for i in range(24):
        ip = f"10.60.0.{i + 1}/32"
        assert vpp.add_rule(20, make_api_match(dst=ip), make_api_action(ACTION_DROP)) == 0

    # Permit 10.60.0.0/30 (covers .1, .2, .3) at higher precedence (order 10)
    assert vpp.add_rule(10, make_api_match(dst="10.60.0.0/30"), make_api_action(ACTION_PERMIT)) == 0

    # Also add rules with diverse prefix lengths (/24, /25, /26, /27, /28, /29, /30, /32)
    # that TupleMerge merges into far fewer tuples than 8
    for idx, plen in enumerate([24, 25, 26, 27, 28, 29, 30, 32]):
        assert vpp.add_rule(
            30,
            make_api_match(dst=f"10.70.{idx}.0/{plen}"),
            make_api_action(ACTION_DROP),
        ) == 0

    tuples_out = vpp.cli("show fastacl tuples")
    m = re.search(r"tuples:\s+(\d+)", tuples_out)
    assert m is not None
    n_tuples = int(m.group(1))
    # Plain TSS would create 8 tuples for the 8 distinct prefix lengths; TupleMerge should use fewer.
    assert 1 <= n_tuples < 8, f"expected TupleMerge to consolidate tuples, got:\n{tuples_out}"

    # Verify every single IP in 10.60.0.1..30 has the exact expected verdict:
    # .1..3 -> PERMIT (order 10 /30 beats order 20 /32)
    # .4..24 -> DROP  (order 20 /32)
    # .25..30 -> PASS (no rule)
    pkts = [_udp4(f"10.60.0.{i}", pid=i) for i in range(1, 31)]
    out = vpp.send_and_capture(pkts)
    passed_ids = [p[IP].id for p in out]
    expected_ids = [1, 2, 3] + list(range(25, 31))
    assert passed_ids == expected_ids

    # Verify the diverse-prefix 10.70.x.0 rules too
    pkts2 = [
        _udp4("10.70.0.200", pid=100),  # /24 -> drop
        _udp4("10.70.1.100", pid=101),  # /25 -> drop
        _udp4("10.70.1.200", pid=102),  # outside /25 -> pass
        _udp4("10.70.7.0", pid=103),    # /32 -> drop
        _udp4("10.70.7.1", pid=104),    # outside /32 -> pass
    ]
    out2 = vpp.send_and_capture(pkts2)
    assert [p[IP].id for p in out2] == [102, 104]
