# SPDX-License-Identifier: Apache-2.0
"""The VPP main heap must stay walkable after TTL mass expiry.

50 TTL rules are added in one batch and reaped by the fastacl-rule-reaper
process; then `show memory main-heap` (a full dlmalloc walk) must finish.

On VPP 25.10 with the plugin built with FASTACL_SANITIZE=1 this failed: the
25.10 vlib header vlib_process_finish_switch_stack() passes
&vm->asan_stack_save to __sanitizer_finish_switch_fiber(), so when the
reaper (plugin code, compiled with CLIB_SANITIZE_ADDR) resumes after
vlib_process_suspend(), ASan installs vm+0x560 (inside the VPP main heap) as
the thread's fake stack. Every later fake-stack frame
(detect_stack_use_after_return) then increments heap metadata; after 50
reaped rules a chunk head is bumped from 0x33 to 0x65 and the walk spins
forever on a zero-sized chunk. Normal builds and 26.06 are not affected.

The walk runs under a watchdog so a hang fails this test instead of the
whole suite.
"""

from __future__ import annotations

import threading
import time

from vpp_harness import ACTION_DROP, VPPInstance, make_api_action, make_api_match

N_RULES = 50
WALK_TIMEOUT = 20.0


def _walk_main_heap(vpp: VPPInstance) -> str:
    result: dict[str, object] = {}

    def run() -> None:
        try:
            r = vpp.api.cli_inband(cmd="show memory main-heap", _timeout=WALK_TIMEOUT + 60)
            result["out"] = r.reply
        except Exception as e:  # surfaced below
            result["err"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(WALK_TIMEOUT)
    if t.is_alive():
        assert vpp.proc is not None
        vpp.proc.kill()
        raise AssertionError(f"main-heap walk did not finish within {WALK_TIMEOUT}s (heap metadata damaged?)")
    if "err" in result:
        raise result["err"]  # type: ignore[misc]
    return str(result["out"])


def test_main_heap_walk_after_ttl_mass_expiry() -> None:
    inst = VPPInstance()
    inst.start()
    try:
        _walk_main_heap(inst)
        rules = [
            dict(order=i, match=make_api_match(dst="10.40.0.4/32"), action=make_api_action(ACTION_DROP, ttl_sec=1))
            for i in range(N_RULES)
        ]
        reply = inst.api.fastacl_rule_add_batch(count=len(rules), rules=rules)
        assert reply.retval == 0 and reply.n_added == N_RULES

        deadline = time.monotonic() + 5
        while inst.dump_rules():
            assert time.monotonic() < deadline, "TTL rules were not reaped"
            time.sleep(0.05)

        out = _walk_main_heap(inst)
        assert "used" in out
    finally:
        if inst.proc is not None and inst.proc.poll() is not None:
            # Killed by the watchdog: nothing left to shut down.
            inst.proc = None
        inst.stop()
