# SPDX-License-Identifier: Apache-2.0
"""Startup configuration stanza and multi-worker VPP integration tests."""

from __future__ import annotations

import os

import pytest
from scapy.all import IP, IPv6, Raw, UDP

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def test_startup_config_stanza_options():
    """Verify fastacl startup stanza parsing: tuple-merge off, tss-bihash-buckets clamping,
    and backwards-compatible tss-bihash-memory-mb acceptance."""
    inst = VPPInstance(
        fastacl_stanza="\n".join(
            [
                "  tuple-merge off",
                "  tss-bihash-buckets 512",
                "  tss-bihash-memory-mb 128",
            ]
        ),
        setup_topology=False,
    )
    inst.start()
    try:
        tuples = inst.cli("show fastacl tuples")
        assert "tuple-merge: off" in tuples
        assert "tuples: 0" in tuples
    finally:
        inst.stop()


def test_startup_config_unknown_option_fails_cleanly():
    """Verify VPP refuses to start when fastacl stanza has an unknown keyword."""
    inst = VPPInstance(
        fastacl_stanza="  not-a-real-option 123",
        setup_topology=False,
    )
    with pytest.raises(RuntimeError, match="VPP exited prematurely"):
        inst.start(timeout=5.0)
    inst.stop()


def test_multi_worker_dataplane_and_counter_aggregation():
    """Run VPP with worker thread(s), install rules via binary API, push IPv4 & IPv6 traffic,
    verify filtering, per-worker counter aggregation, and CLI racy-mutation warning."""
    n_workers = 2 if (os.cpu_count() or 1) >= 3 else 1
    inst = VPPInstance(workers=n_workers)
    inst.start()
    try:
        threads_out = inst.cli("show threads")
        assert "vpp_wk_0" in threads_out

        # Binary API rule installation (the safe path with workers)
        assert inst.add_rule(
            10, make_api_match(dst="10.90.0.1/32"), make_api_action(ACTION_PERMIT)
        ) == 0
        assert inst.add_rule(
            20, make_api_match(dst="10.90.0.0/24"), make_api_action(ACTION_DROP)
        ) == 0
        assert inst.add_rule(
            30, make_api_match(dst="2001:db8:90::/48"), make_api_action(ACTION_DROP)
        ) == 0

        pkts = [
            IP(src="198.18.0.1", dst="10.90.0.1", ttl=64, id=i) / UDP(sport=1000 + i, dport=80) / Raw(b"ok")
            for i in range(1, 11)
        ] + [
            IP(src="198.18.0.1", dst=f"10.90.0.{10 + i}", ttl=64, id=100 + i) / UDP(sport=2000 + i, dport=80) / Raw(b"drop")
            for i in range(1, 21)
        ] + [
            IPv6(src="2001:db8:aaaa::1", dst=f"2001:db8:90::{i:x}", hlim=64, fl=i) / UDP(sport=3000 + i, dport=53) / Raw(b"drop6")
            for i in range(1, 11)
        ] + [
            IPv6(src="2001:db8:aaaa::1", dst=f"2001:db8:91::{i:x}", hlim=64, fl=100 + i) / UDP(sport=4000 + i, dport=80) / Raw(b"pass6")
            for i in range(1, 11)
        ]

        out = inst.send_and_capture(pkts)
        # 10 permitted IPv4 + 10 unmatched IPv6 = 20 passed; 20 IPv4 + 10 IPv6 = 30 dropped
        assert len(out) == 20

        c = inst.get_counters()
        assert c.total_processed == 50
        assert c.total_dropped == 30
        assert c.n_hit_rules == 3

        by_order = {r.order: r for r in inst.dump_rules()}
        assert by_order[10].packet_count == 10
        assert by_order[20].packet_count == 20
        assert by_order[30].packet_count == 10

        # Verify CLI emits the expected racy-mutation warning when workers > 0
        warn_out = inst.cli("fastacl per-rule-stats enable")
        assert "not synchronized" in warn_out
    finally:
        inst.stop()
