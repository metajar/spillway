# SPDX-License-Identifier: Apache-2.0
"""Duplicates and read-back are judged on the match as the plugin stores it."""

from __future__ import annotations

import ipaddress
import itertools
from types import SimpleNamespace

import pytest

from test_coverage_backend import FakeVppApi, _vpp_rule_record
from webui.backend import DuplicateRuleError, IncompleteBatchError, MockBackend, VPPBackend
from webui.models import MATCH_DST_IPSET, MATCH_IS_IP6, MATCH_SRC_IPSET, RuleSpec

V4_SET, V6_SET = 0, 1

SPECS = {
    "v6-src-set": {"src_ipset_id": V6_SET},
    "v6-dst-set": {"dst_ipset_id": V6_SET, "proto": 17},
    "depth-without-substr": {"proto": 6, "substr_max_depth": 100},
}


def _plugin_like_vpp(max_rules: int | None = None) -> VPPBackend:
    """VPP that aligns IS_IP6 with a referenced IPv6 set, then compares the whole stored match;
    past ``max_rules`` it refuses a rule for room (TABLE_TOO_BIG)."""
    api = FakeVppApi()
    dumped: list = []
    indices = itertools.count()
    api.fastacl_rule_dump = lambda **_: list(dumped)
    api.fastacl_ipset_dump = lambda **_: [
        SimpleNamespace(set_id=sid, name=name, is_ip6=sid == V6_SET, n_entries=0)
        for sid, name in ((V4_SET, "v4bl"), (V6_SET, "v6bl"))
    ]

    def as_stored(match):
        # An absent address is zeroed memory in VPP, whichever family spelled it.
        return {k: int(ipaddress.ip_address(v)) if k.endswith("_addr") else v for k, v in match.items()}

    def add(order, match, action):
        match = dict(match)
        for flag, key in ((MATCH_DST_IPSET, "dst_ipset_id"), (MATCH_SRC_IPSET, "src_ipset_id")):
            if match["flags"] & flag and match[key] == V6_SET:
                match["flags"] |= MATCH_IS_IP6
        if any(r.order == order and as_stored(r.match) == as_stored(match) for r in dumped):
            return False
        if max_rules is not None and len(dumped) >= max_rules:
            return None
        dumped.append(_vpp_rule_record(next(indices), match, action, order))
        return True

    def delete(rule_index):
        if not any(r.rule_index == rule_index for r in dumped):
            return SimpleNamespace(retval=-2)
        dumped[:] = [r for r in dumped if r.rule_index != rule_index]
        return SimpleNamespace(retval=0)

    def add_batch(rules, **_):
        # Like the plugin: it goes on past a refused entry, counts what it added, and answers
        # TABLE_TOO_BIG if any entry was refused for room.
        added = [add(**e) for e in rules]
        return SimpleNamespace(retval=-99 if None in added else 0, n_added=added.count(True))

    api.fastacl_rule_add = lambda **kw: SimpleNamespace(retval={True: 0, False: -81, None: -99}[add(**kw)])
    api.fastacl_rule_add_batch = add_batch
    api.fastacl_rule_del = lambda **kw: delete(kw["rule_index"])
    return VPPBackend(vpp_client=SimpleNamespace(api=api))


def _mock() -> MockBackend:
    backend = MockBackend(demo=False)
    assert backend.create_ipset("v4bl")["set_id"] == V4_SET
    assert backend.create_ipset("v6bl", is_ip6=True)["set_id"] == V6_SET
    return backend


def _spec(order: int, match: dict) -> RuleSpec:
    return RuleSpec.from_dict({"order": order, "match": match, "action": {"type": "drop"}})


@pytest.fixture(params=[_plugin_like_vpp, _mock], ids=["vpp", "mock"])
def backend(request):
    return request.param()


@pytest.mark.parametrize("match", SPECS.values(), ids=SPECS)
def test_batch_reimport_skips_the_live_rule(backend, match):
    first = [_spec(10, match), _spec(20, {"src_ipset_id": V4_SET})]
    assert backend.add_rules_batch(first) == {"requested": 2, "added": 2, "skipped_duplicates": 0}

    res = backend.add_rules_batch([*first, _spec(30, {"dst": "192.0.2.0/24"})])

    assert res == {"requested": 3, "added": 1, "skipped_duplicates": 2}


@pytest.mark.parametrize("match", SPECS.values(), ids=SPECS)
def test_single_add_reads_the_rule_back_and_refuses_it_twice(backend, match):
    rec = backend.add_rule(_spec(10, match))

    assert rec.order == 10
    with pytest.raises(DuplicateRuleError):
        backend.add_rule(_spec(10, match))
    assert len(backend.list_rules()) == 1


def test_both_spellings_of_a_v6_set_rule_are_one_rule(backend):
    res = backend.add_rules_batch([_spec(10, {"src_ipset_id": V6_SET}),
                                   _spec(10, {"src_ipset_id": V6_SET, "ip_version": 6})])

    assert res == {"requested": 2, "added": 1, "skipped_duplicates": 1}


def test_depth_without_substr_still_tells_rules_apart(backend):
    """The plugin compares the depth even without substr, so these are two rules."""
    backend.add_rules_batch([_spec(10, {"proto": 6, "substr_max_depth": 100})])

    res = backend.add_rules_batch([_spec(10, {"proto": 6})])

    assert res == {"requested": 1, "added": 1, "skipped_duplicates": 0}


@pytest.mark.parametrize("change", [{}, {"order": 20}], ids=["action", "order"])
def test_update_of_a_v6_set_rule_reads_it_back(backend, change):
    """PUT without ip_version: the rule is read back as stored."""
    rec = backend.add_rule(_spec(10, {"src_ipset_id": V6_SET}))
    new = RuleSpec.from_dict({"order": 10, "match": {"src_ipset_id": V6_SET},
                              "action": {"type": "drop", "shadow": True}, **change})

    updated = backend.update_rule(rec.rule_index, new)

    assert (updated.order, updated.action.shadow) == (new.order, True)
    assert [(r.order, r.action.shadow) for r in backend.list_rules()] == [(new.order, True)]


@pytest.mark.parametrize("count", [3, 600], ids=["one-chunk", "second-chunk"])
def test_batch_over_capacity_installs_nothing(count):
    """VPP refuses part of a batch for room: the request installs none of it, in any chunk."""
    backend = _plugin_like_vpp(max_rules=count - 1)
    backend.add_rules_batch([_spec(1, {"dst": "192.0.2.0/24"})])
    before = [(r.rule_index, r.order) for r in backend.list_rules()]

    with pytest.raises(IncompleteBatchError, match="rule table is full"):
        backend.add_rules_batch([_spec(10 + i, {"proto": 6}) for i in range(count)])

    assert [(r.rule_index, r.order) for r in backend.list_rules()] == before


def test_single_add_and_update_on_a_full_table_say_so():
    """A single add or update VPP refuses for room gets the batch's message, and changes
    nothing."""
    backend = _plugin_like_vpp(max_rules=1)
    rec = backend.add_rule(_spec(10, {"proto": 6}))

    with pytest.raises(IncompleteBatchError, match="rule table is full"):
        backend.add_rule(_spec(20, {"proto": 17}))
    with pytest.raises(IncompleteBatchError, match="rule table is full"):
        backend.update_rule(rec.rule_index, _spec(30, {"proto": 6}))  # hitless: adds first

    assert [(r.rule_index, r.order) for r in backend.list_rules()] == [(rec.rule_index, 10)]

