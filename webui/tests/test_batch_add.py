# SPDX-License-Identifier: Apache-2.0
"""A rule batch VPP did not fully install fails and leaves no rule behind."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import test_recovery_e2e
import test_recovery_quarantine
from test_coverage_backend import FakeVppApi, _vpp_rule_record
from test_recovery_quarantine import _add, _orders
from webui.backend import IncompleteBatchError, VPPBackend
from webui.models import RuleSpec

recovery_server = test_recovery_e2e.recovery_server
picky = test_recovery_quarantine.picky


def _spec(order: int, dst: str) -> RuleSpec:
    return RuleSpec.from_dict({"order": order, "match": {"dst": dst}, "action": {"type": "drop"}})


def _fake_vpp() -> tuple[VPPBackend, SimpleNamespace]:
    """VPP that installs a batch; set ``vpp.refuse_last`` / ``vpp.retval`` to make it refuse the last rule."""
    vpp = SimpleNamespace(refuse_last=False, retval=0)
    api = FakeVppApi()
    dumped: list = []
    api.fastacl_rule_dump = lambda **_: list(dumped)

    def add_batch(**kwargs):
        taken = kwargs["rules"][:-1] if vpp.refuse_last else kwargs["rules"]
        added = 0
        for entry in taken:
            if any(r.order == entry["order"] and r.match == entry["match"] for r in dumped):
                continue  # the plugin refuses a duplicate
            dumped.append(_vpp_rule_record(len(dumped) + 100, entry["match"], entry["action"], entry["order"]))
            added += 1
        return SimpleNamespace(retval=vpp.retval, n_added=added)

    def del_rule(**kwargs):
        dumped[:] = [r for r in dumped if r.rule_index != kwargs["rule_index"]]
        return SimpleNamespace(retval=0)

    api.fastacl_rule_add_batch = add_batch
    api.fastacl_rule_del = del_rule
    return VPPBackend(vpp_client=SimpleNamespace(api=api)), vpp


@pytest.mark.parametrize("retval", [0, -12], ids=["short-count", "retval"])
def test_incomplete_batch_fails_and_is_rolled_back(retval):
    backend, vpp = _fake_vpp()
    backend.add_rules_batch([_spec(5, "198.51.100.0/24")])
    vpp.refuse_last, vpp.retval = True, retval
    before = [(r.order, r.match.dst) for r in backend.list_rules()]

    with pytest.raises(IncompleteBatchError, match="no rule was changed"):
        backend.add_rules_batch([_spec(10, "192.0.2.0/24"), _spec(20, "203.0.113.0/24")])

    assert [(r.order, r.match.dst) for r in backend.list_rules()] == before


def test_short_batch_error_names_the_counts():
    backend, vpp = _fake_vpp()
    vpp.refuse_last = True
    with pytest.raises(IncompleteBatchError, match="VPP installed 1 of 2 new rules"):
        backend.add_rules_batch([_spec(10, "192.0.2.0/24"), _spec(20, "203.0.113.0/24")])


def test_duplicates_are_still_skipped_not_failed():
    backend, _ = _fake_vpp()
    backend.add_rules_batch([_spec(10, "192.0.2.0/24")])

    res = backend.add_rules_batch([_spec(10, "192.0.2.0/24"), _spec(20, "203.0.113.0/24"),
                                   _spec(20, "203.0.113.0/24")])

    assert res == {"requested": 3, "added": 1, "skipped_duplicates": 2}


def test_batch_route_reports_an_incomplete_batch_and_keeps_desired_state(picky, monkeypatch):
    client, backend, _server, store = picky
    _add(client, 5, {"dst": "198.51.100.0/24"})
    saved = store.load_kv("desired_state")

    def short(specs):
        for spec in specs[:-1]:
            backend._raw_add_rule(spec)
        return len(specs) - 1

    monkeypatch.setattr(backend, "_raw_add_batch", short)
    rules = [{"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}},
             {"order": 20, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}}]

    status, body, _ = client.request("POST", "/api/rules/batch", {"rules": rules})

    assert status == 502, body
    assert body["error"] == "VPP installed 1 of 2 new rules; no rule was changed"
    assert _orders(client) == [5]
    assert store.load_kv("desired_state") == saved
