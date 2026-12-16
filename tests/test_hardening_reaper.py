# SPDX-License-Identifier: Apache-2.0
"""The TTL reaper stops the workers once per sweep, not once per expired rule."""

from __future__ import annotations

import re
import time

from scapy.all import IP, UDP

from vpp_harness import ACTION_DROP, ACTION_POLICE, VPPInstance, make_api_action, make_api_match

N_RULES = 50
TTL_SEC = 3


def test_reaper_takes_one_barrier_per_sweep():
    vpp = VPPInstance(workers=2)
    vpp.start()
    try:
        # VPP logs "bar-trace-<caller>-#n" for each barrier that really stops the
        # workers, and "bar-syncrec-<caller>" for a nested (no-op) one.
        vpp.cli('event-logger trace barrier')
        action = make_api_action(ACTION_DROP, ttl_sec=TTL_SEC)
        rules = [dict(order=10, match=make_api_match(dst=f'10.90.0.{i}/32'), action=action)
                 for i in range(N_RULES)]
        # One batch, so that every rule expires in the same reaper sweep.
        reply = vpp.api.fastacl_rule_add_batch(count=len(rules), rules=rules)
        assert reply.retval == 0 and reply.n_added == N_RULES
        vpp.cli('event-logger clear')

        # Stay off the API until the sweep is over: every call takes a barrier.
        time.sleep(TTL_SEC + 2.5)
        log = vpp.cli('show event-logger all')
        assert not vpp.dump_rules()

        callers = re.findall(r'bar-trace-(fastacl_\w+)-#', log)
        # A batch that straddles a sweep boundary may be reaped in two sweeps.
        assert 1 <= len(callers) <= 2, (len(callers), sorted(set(callers)))
    finally:
        vpp.stop()


def test_reaped_rule_slot_has_fresh_per_source_bucket(vpp_default: VPPInstance):
    """The sweep flushes the per-source buckets, so a rule that reuses a reaped
    slot starts with a full one."""
    vpp = vpp_default
    burst = 100
    plain = dict(order=20, match=make_api_match(dst='10.90.0.2/32'))
    police = dict(order=10, match=make_api_match(dst='10.90.0.1/32'))
    police_action = dict(action_type=ACTION_POLICE, per_src_pps=1, per_src_burst=burst)
    packets = [IP(src='198.18.0.1', dst='10.90.0.1', id=i) / UDP(dport=53) for i in range(1, burst + 1)]

    # The policing rule comes first so that the sweep sees it before a rule
    # that needs no flush.
    assert vpp.add_rule(**police, action=make_api_action(**police_action, ttl_sec=TTL_SEC)) == 0
    assert vpp.add_rule(**plain, action=make_api_action(ACTION_DROP, ttl_sec=TTL_SEC)) == 0
    old = next(r.rule_index for r in vpp.dump_rules() if r.order == police['order'])
    assert len(vpp.send_and_capture(packets)) == burst  # the bucket is now empty

    deadline = time.monotonic() + TTL_SEC + 5
    while vpp.dump_rules():
        assert time.monotonic() < deadline, 'rules were not reaped'
        time.sleep(0.2)

    # Freed slots are reused last first: add the filler, then the policer.
    assert vpp.add_rule(**plain, action=make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(**police, action=make_api_action(**police_action)) == 0
    assert next(r.rule_index for r in vpp.dump_rules() if r.order == police['order']) == old
    # An inherited bucket would hold only the few tokens refilled since.
    assert len(vpp.send_and_capture(packets)) == burst
