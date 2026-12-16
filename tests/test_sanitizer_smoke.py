# SPDX-License-Identifier: Apache-2.0
"""Sanitizer build smoke tests.

Only active when FASTACL_SANITIZE=1 selects the ASan+UBSan plugin build
(tests/entrypoint.sh passes -DFASTACL_SANITIZE=ON to CMake and keeps the env
var exported for vpp_harness.py).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from scapy.all import IP, UDP, Raw

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    SANITIZER_RUN,
    VPPInstance,
    make_api_action,
    make_api_match,
)

pytestmark = pytest.mark.skipif(not SANITIZER_RUN, reason="FASTACL_SANITIZE=1 not set")


def _proc_maps(inst: VPPInstance) -> str:
    assert inst.proc is not None
    return Path(f"/proc/{inst.proc.pid}/maps").read_text(encoding="utf-8")


def test_sanitized_vpp_runs_with_asan_and_traffic():
    """With the sanitizer build selected, the VPP process actually runs under
    ASan (libasan, libubsan and the SVM base shim are mapped), the sanitized
    plugin loads, traffic flows through it, and no sanitizer report appears
    in the VPP log."""
    inst = VPPInstance()
    inst.start()
    try:
        assert inst.proc is not None and inst.proc.poll() is None

        maps = _proc_maps(inst)
        assert "libasan" in maps, "libasan is not preloaded into the VPP process"
        assert "libubsan" in maps, "UBSan runtime not loaded; is the plugin ASan/UBSan-built?"
        assert "svm_shim" in maps, "SVM base-address interposition shim is not preloaded"
        assert "fastacl_plugin.so" in maps

        assert (
            inst.add_rule(
                10, make_api_match(dst="10.90.0.1/32"), make_api_action(ACTION_PERMIT)
            )
            == 0
        )
        assert (
            inst.add_rule(
                20, make_api_match(dst="10.90.8.0/24"), make_api_action(ACTION_DROP)
            )
            == 0
        )

        pkts = [
            IP(src="203.0.113.1", dst="10.90.0.1", ttl=64) / UDP(sport=1000 + i, dport=53) / Raw(b"pass")
            for i in range(5)
        ] + [
            IP(src="203.0.113.1", dst=f"10.90.8.{10 + i}", ttl=64) / UDP(sport=2000 + i, dport=53) / Raw(b"drop")
            for i in range(5)
        ]
        out = inst.send_and_capture(pkts)
        assert len(out) == 5

        c = inst.get_counters()
        assert c.total_processed == 10
        assert c.total_dropped == 5

        inst.check_sanitizer_reports()
    finally:
        inst.stop()
