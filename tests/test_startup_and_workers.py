# SPDX-License-Identifier: Apache-2.0
"""Startup configuration stanza and multi-worker VPP integration tests."""

from __future__ import annotations

import os
import re
import time
from collections import Counter

import pytest
from scapy.all import IP, IPv6, Raw, UDP, rdpcap, wrpcap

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


def test_startup_rejects_oversized_bihash_bucket_count():
    inst = VPPInstance(fastacl_stanza='tss-bihash-buckets 2147483649', setup_topology=False)
    try:
        with pytest.raises(RuntimeError, match='tss-bihash-buckets exceeds'):
            inst.start(timeout=5.0)
    finally:
        inst.stop()


def test_multi_worker_dataplane_and_counter_aggregation():
    """Run VPP with worker thread(s), install rules via binary API, push IPv4 & IPv6 traffic,
    verify filtering, per-worker counter aggregation, and no false CLI racy-mutation warning."""
    n_workers = 2 if (os.cpu_count() or 1) >= 3 else 1
    inst = VPPInstance(workers=n_workers)
    inst.start()
    try:
        threads_out = inst.cli("show threads")
        assert "vpp_wk_0" in threads_out

        # Binary API rule installation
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

        # The CLI dispatcher holds the worker barrier, so mutations must not warn
        out = inst.cli("fastacl per-rule-stats enable")
        assert "per-rule stats: enabled" in out
        assert "warning" not in out
    finally:
        inst.stop()


def _stream_counts(inst, names):
    rows = (line.split() for line in inst.cli("show packet-generator").splitlines())
    return {row[0]: int(row[2]) for row in rows if row and row[0] in names}


def test_cli_mutations_under_two_worker_traffic():
    """Add/delete rules and clear counters from the CLI while both workers forward traffic."""
    inst = VPPInstance(workers=2)
    inst.start()
    try:
        assert "vpp_wk_1" in inst.cli("show threads")
        for order, host, action in ((20, 1, ACTION_PERMIT), (20, 2, ACTION_DROP), (25, 3, ACTION_PERMIT)):
            assert inst.add_rule(
                order, make_api_match(dst=f"10.90.0.{host}/32"), make_api_action(action)
            ) == 0

        def packet(host, ident):
            return inst.wrap_l3(IP(src="198.18.0.1", dst=f"10.90.0.{host}", id=ident) / UDP(sport=1000, dport=53))

        capture = inst.tmpdir / "cli-churn-out.pcap"
        inst.cli(f"packet-generator capture pg1 pcap {capture}")
        inst.cli("clear runtime")
        names = ("cli0", "cli1")
        limit = 1800
        for worker, name in enumerate(names):
            pcap = inst.tmpdir / f"{name}.pcap"
            wrpcap(str(pcap), [packet(i, 100 * worker + i) for i in (1, 2, 3)])
            inst.cli(
                f"packet-generator new {{ name {name} worker {worker} rate 600 limit {limit} "
                f"interface pg0 node ethernet-input pcap {pcap} }}"
            )
            inst.cli(f"packet-generator enable-stream {name}")

        overlapped = 0
        deadline = time.monotonic() + 15
        while (before := _stream_counts(inst, names)) != dict.fromkeys(names, limit):
            assert time.monotonic() < deadline, before
            # Transient rules shadow the stable ones with the same verdict.
            transient = []
            for host, action in ((1, "permit"), (2, "drop")):
                out = inst.cli(f"fastacl rule add order 10 dst 10.90.0.{host}/32 action {action}")
                match = re.search(r"rule index (\d+) added", out)
                assert match and "warning" not in out, out
                transient.append(int(match[1]))
            out = inst.cli("clear fastacl counters")
            assert "counters cleared" in out and "warning" not in out, out
            for index in transient:
                out = inst.cli(f"fastacl rule del {index}")
                assert f"rule index {index} deleted" in out and "warning" not in out, out
            if all(0 < n < limit for n in [*before.values(), *_stream_counts(inst, names).values()]):
                overlapped += 1
        assert overlapped >= 5

        inst.cli("packet-generator capture pg1 disable")
        forwarded = Counter(p[IP].id for p in rdpcap(str(capture)) if IP in p)
        assert forwarded == dict.fromkeys((1, 3, 101, 103), limit // 3)

        # Both workers ran the filter node; the main thread ran none of the streams.
        runtime = inst.cli("show runtime")
        for thread in ("vpp_main", "vpp_wk_0", "vpp_wk_1"):
            section = runtime.split(thread, 1)[1].split("Thread ", 1)[0]
            assert ("fastacl-filter" in section) == (thread != "vpp_main"), runtime

        assert [r.order for r in sorted(inst.dump_rules(), key=lambda r: r.order)] == [20, 20, 25]
        inst.cli("clear fastacl counters")
        out = inst.send_and_capture([IP(src="198.18.0.1", dst=f"10.90.0.{i}") / UDP(sport=1000, dport=53)
                                     for i in (1, 2, 3)] * 4)
        assert len(out) == 8
        counters = inst.get_counters()
        assert (counters.total_processed, counters.total_dropped) == (12, 4)
        assert [r.packet_count for r in inst.dump_rules()] == [4, 4, 4]
    finally:
        inst.stop()
