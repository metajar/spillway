# SPDX-License-Identifier: Apache-2.0
"""FlowSpec links and offload records follow their rule when a restore changes rule indices."""

from __future__ import annotations

import json
import re
import sqlite3

import pytest
from test_desired_state import Api, RestartableBackend

from webui.__main__ import _restore_saved_state
from webui.backend import BackendError, MockBackend
from webui.models import RuleRecord, RuleSpec
from webui.storage import ControlPlaneStore

FLOWSPEC = {"order": 85, "match": {"dst": "198.51.100.50/32", "proto": 17}, "action": {"type": "drop"}}
HOW = ["restart", "start", "snapshot", "cluster"]


@pytest.fixture()
def api():
    instance = Api()
    yield instance
    instance.close()


def rules(api) -> dict[int, dict]:
    return {r["order"]: r for r in api.ok("GET", "/api/rules")["rules"]}


def announce(api, **extra) -> int:
    body = {**FLOWSPEC, **extra, "install_local": True}
    (index,) = api.ok("POST", "/api/bgp/flowspec/announce", body)["local_ingest"]["rule_indices"]
    return index


def rib(api) -> int:
    return len(api.gobgp.list_flowspec_rib())


def restore(api, how: str) -> None:
    """Put the same rules back the given way; VPP numbers them in precedence order."""
    if how == "restart":
        api.restart_and_recover()
    elif how == "start":
        api.backend.__dict__.update(RestartableBackend(demo=False, simulate_traffic=False).__dict__)
        assert _restore_saved_state(api.backend, api.store) is not None
    elif how == "snapshot":
        snapshot = api.ok("POST", "/api/snapshots", {"name": "base"})["snapshot"]["id"]
        api.backend.delete_all_rules()
        api.backend._next_index = 0
        api.ok("POST", f"/api/snapshots/{snapshot}/restore")
    else:
        state = api.backend.export_state()
        api.backend.delete_all_rules()
        api.backend._next_index = 0
        api.ok("POST", "/api/cluster/receive", {"state": state})


def shifted(api, how: str) -> None:
    """The FlowSpec rule moves from index 1 to 2, and an operator's rule from 0 to 1."""
    api.add_rule(50, "203.0.113.0/24")
    assert announce(api) == 1
    api.add_rule(10)
    api.ok("POST", "/api/offload/0/promote", {})
    restore(api, how)
    assert {order: r["rule_index"] for order, r in rules(api).items()} == {10: 0, 50: 1, 85: 2}


@pytest.mark.parametrize("how", HOW)
def test_withdraw_removes_the_rule_at_its_new_index(api, how):
    shifted(api, how)
    result = api.ok("POST", "/api/bgp/flowspec/withdraw", FLOWSPEC)
    assert result["removed_local_rules"] == [2] and result["skipped_local_rules"] == []
    assert sorted(rules(api)) == [10, 50]
    assert rib(api) == 0 and api.store.list_flowspec_links() == {}


@pytest.mark.parametrize("bulk", [False, True])
@pytest.mark.parametrize("how", HOW)
def test_deleting_the_rule_at_the_old_index_withdraws_nothing(api, how, bulk):
    def delete(index: int) -> int:
        if bulk:
            return api.ok("POST", "/api/rules/bulk-delete", {"rule_indices": [index]})["flowspec_withdrawn"]
        return api.ok("DELETE", f"/api/rules/{index}")["flowspec_withdrawn"]

    shifted(api, how)
    assert not delete(1)
    assert rib(api) == 1
    assert delete(2)
    assert rib(api) == 0 and sorted(rules(api)) == [10]
    assert api.store.list_hw_offloads() == []


@pytest.mark.parametrize("how", HOW)
def test_badge_and_offload_record_are_shown_on_their_rule(api, how):
    shifted(api, how)
    for _ in range(2):
        assert {o: r["source"] for o, r in rules(api).items()} == {10: "manual", 50: "manual", 85: "flowspec"}
        listed = {r["order"]: r for r in api.ok("GET", "/api/offload")["rules"]}
        assert {o: r["status"] for o, r in listed.items()} == {10: "software", 50: "requested", 85: "software"}
        assert listed[50]["offload_info"]["rule_index"] == 1
        restore(api, how)
    api.ok("POST", "/api/offload/1/demote")
    assert api.store.list_hw_offloads() == []


@pytest.mark.parametrize("how", HOW)
def test_link_without_a_rule_acts_on_no_other_rule_and_can_be_withdrawn(api, how):
    api.add_rule(50, "203.0.113.0/24")
    announce(api)
    api.add_rule(10)
    # Gone without the web UI, as when its TTL ends.
    api.backend.delete_rule(1)
    api.server.persist_desired_state()
    restore(api, how)
    assert {o: (r["rule_index"], r["source"]) for o, r in rules(api).items()} == {
        10: (0, "manual"), 50: (1, "manual")}
    assert not api.ok("DELETE", "/api/rules/1")["flowspec_withdrawn"]
    assert rib(api) == 1
    result = api.ok("POST", "/api/bgp/flowspec/withdraw", FLOWSPEC)
    assert result["removed_local_rules"] == [] and len(result["skipped_local_rules"]) == 1
    assert rib(api) == 0 and api.store.list_flowspec_links() == {} and sorted(rules(api)) == [10]


@pytest.mark.parametrize("change", [{"ttl_sec": 900}, {"type": "permit"}])
def test_link_does_not_take_over_an_operators_rule(api, change):
    api.add_rule(50, "203.0.113.0/24")
    api.backend.delete_rule(announce(api))
    api.ok("POST", "/api/rules", {**FLOWSPEC, "action": {"type": "drop", **change}})
    assert rules(api)[85]["source"] == "manual"
    result = api.ok("POST", "/api/bgp/flowspec/withdraw", FLOWSPEC)
    assert result["removed_local_rules"] == [] and sorted(rules(api)) == [50, 85]


@pytest.mark.parametrize("withdraw", [False, True])
def test_permanent_rule_at_an_expired_rules_index_is_the_operators(api, withdraw):
    index = announce(api, action={"type": "drop", "ttl_sec": 60})
    api.backend.delete_rule(index)
    api.backend._next_index = index  # VPP uses freed indices again
    assert api.ok("POST", "/api/rules", FLOWSPEC)["rule"]["rule_index"] == index
    assert rules(api)[85]["source"] == "manual"
    if withdraw:
        assert api.ok("POST", "/api/bgp/flowspec/withdraw", FLOWSPEC)["removed_local_rules"] == []
        assert sorted(rules(api)) == [85]
    else:
        assert not api.ok("DELETE", f"/api/rules/{index}")["flowspec_withdrawn"]
        assert rib(api) == 1


@pytest.mark.parametrize("how", [None, *HOW])
def test_locally_edited_rule_stays_linked(api, how):
    """Deleting it withdraws the announcement; withdrawing does not delete it."""
    api.add_rule(50, "203.0.113.0/24")
    edited = {**FLOWSPEC, "match": {"dst": "198.51.100.51/32", "proto": 17}}
    api.ok("PUT", f"/api/rules/{announce(api)}", edited)
    api.add_rule(10)
    api.add_rule(11)
    if how:
        restore(api, how)
    rule = rules(api)[85]
    assert rule["source"] == "flowspec"
    assert api.ok("DELETE", f"/api/rules/{rule['rule_index']}")["flowspec_withdrawn"]
    assert rib(api) == 0


@pytest.mark.parametrize("how", ["restart", "start"])
def test_link_follows_a_rule_whose_ip_set_got_another_id(api, how):
    api.add_ipset("removed")
    sid = api.add_ipset("kept")
    api.add_rule(90, "203.0.113.0/24")
    api.ok("POST", "/api/bgp/flowspec/ingest", {
        "order": 85, "match": {"src_ipset_id": sid, "proto": 17}, "action": {"type": "drop"}})
    api.ok("DELETE", "/api/ipsets/0")
    restore(api, how)
    rule = rules(api)[85]
    assert rule["match"]["src_ipset_id"] != sid
    assert rule["source"] == "flowspec" and rules(api)[90]["source"] == "manual"


def test_second_local_edit_keeps_the_link(api):
    index = announce(api)
    for host in (51, 52):
        edited = {**FLOWSPEC, "match": {"dst": f"198.51.100.{host}/32", "proto": 17}}
        index = api.ok("PUT", f"/api/rules/{index}", edited)["rule"]["rule_index"]
    assert rules(api)[85]["source"] == "flowspec"
    assert api.ok("DELETE", f"/api/rules/{index}")["flowspec_withdrawn"]


def test_link_returns_with_its_quarantined_rule(api, monkeypatch):
    api.add_rule(50, "203.0.113.0/24")
    announce(api)
    add = api.backend._raw_add_rule
    refused = [True]

    def refuse(spec):
        if refused[0] and spec.order == 85:
            raise BackendError("refused")
        add(spec)

    snapshot = api.ok("POST", "/api/snapshots", {"name": "base"})["snapshot"]["id"]
    api.backend.delete_all_rules()
    monkeypatch.setattr(api.backend, "_raw_add_rule", refuse)
    assert api.ok("POST", f"/api/snapshots/{snapshot}/restore")["quarantined"] == 1
    assert sorted(rules(api)) == [50]
    refused[0] = False
    assert api.ok("POST", "/api/recovery/quarantine/retry")["restored"] == 1
    assert rules(api)[85]["source"] == "flowspec"


def test_link_follows_its_rule_after_a_rolled_back_change(api, monkeypatch):
    """No rule of the snapshot can be installed, so the previous rules are added again."""
    api.add_rule(7, "192.0.2.0/24")
    snapshot = api.ok("POST", "/api/snapshots", {"name": "refused"})["snapshot"]["id"]
    api.ok("DELETE", "/api/rules/0")
    api.add_rule(50, "203.0.113.0/24")
    index = announce(api)
    add = api.backend._raw_add_rule

    def refuse(spec):
        if spec.order == 7:
            raise BackendError("refused")
        return add(spec)

    monkeypatch.setattr(api.backend, "_raw_add_rule", refuse)
    assert api.call("POST", f"/api/snapshots/{snapshot}/restore")[0] == 502
    new = rules(api)[85]["rule_index"]
    assert new != index
    assert api.ok("POST", "/api/bgp/flowspec/withdraw", FLOWSPEC)["removed_local_rules"] == [new]
    assert sorted(rules(api)) == [50] and rib(api) == 0


@pytest.mark.parametrize("bulk", [False, True])
def test_delete_leaves_links_alone_if_rules_cannot_be_listed(api, monkeypatch, bulk):
    index = announce(api)
    list_rules = api.backend.list_rules

    def fail_once():
        monkeypatch.setattr(api.backend, "list_rules", list_rules)
        raise BackendError("no answer")

    monkeypatch.setattr(api.backend, "list_rules", fail_once)
    if bulk:
        result = api.ok("POST", "/api/rules/bulk-delete", {"rule_indices": [index]})
    else:
        result = api.ok("DELETE", f"/api/rules/{index}")
    assert not result["flowspec_withdrawn"]
    assert rules(api) == {} and rib(api) == 1
    api.ok("POST", "/api/bgp/flowspec/withdraw", FLOWSPEC)
    assert rib(api) == 0 and api.store.list_flowspec_links() == {}


def test_failed_correction_does_not_fail_the_restore(api, monkeypatch):
    def fail(*_):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(api.store, "move_linked_rules", fail)
    shifted(api, "snapshot")
    assert {o: r["source"] for o, r in rules(api).items()} == {10: "manual", 50: "manual", 85: "manual"}
    assert not api.ok("DELETE", "/api/rules/1")["flowspec_withdrawn"] and rib(api) == 1


@pytest.mark.parametrize("path", ["/api/rules", "/api/offload"])
def test_reading_lists_the_rules_once(api, monkeypatch, path):
    shifted(api, "restart")
    calls = []
    list_rules = api.backend.list_rules
    monkeypatch.setattr(api.backend, "list_rules", lambda: calls.append(1) or list_rules())
    api.ok("GET", path)
    assert len(calls) == 1


def test_two_rules_that_fit_equally_are_not_chosen_between(caplog):
    from webui.intelligence import _find_rules

    spec = RuleSpec.from_dict(FLOWSPEC)
    live = [RuleRecord(rule_index=i, order=spec.order, match=spec.match, action=spec.action) for i in (3, 4)]
    assert _find_rules([(9, spec, True)], live) == [None]
    assert "[3, 4] fit a saved rule equally" in caplog.text
    assert _find_rules([(4, spec, True)], live) == [live[1]]
    # One rule is never given to two saved ones; the one holding its index keeps it.
    assert _find_rules([(9, spec, True), (3, spec, True)], live[:1]) == [None, live[0]]


# ---------------------------------------------------------------------------
# Databases of other releases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("stale", [False, True])
def test_database_without_saved_rules(tmp_path, stale):
    """Rows of earlier releases: a link has its local rule, an offload request only its CLI text."""
    path = tmp_path / "old.sqlite"
    store = ControlPlaneStore(path)
    link = RuleSpec.from_dict(FLOWSPEC)
    other = RuleSpec.from_dict({"order": 50, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}})
    store.link_flowspec_rule(1, link.to_dict())
    store.set_hw_offload(0, 1, "test flow add ip4 dst-ip 203.0.113.0/24 drop")
    with store.transaction():
        for table in ("flowspec_rule_links", "hw_offload_rules"):
            (sql,), = store._conn.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,))
            rows = [tuple(r)[:-1] for r in store._conn.execute(f"SELECT * FROM {table}")]
            store._conn.execute(f"DROP TABLE {table}")
            store._conn.execute(re.sub(r",\s*rule_spec_json TEXT", "", sql))
            store._conn.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(rows[0]))})", rows)
    store.close()

    store = ControlPlaneStore(path)
    backend = MockBackend()
    try:
        for spec in ([RuleSpec.from_dict({**FLOWSPEC, "order": 10})] if stale else []) + [other, link]:
            backend.add_rule(spec)
        store.save_kv("desired_state", backend.export_state())
        _restore_saved_state(backend, store)
        orders = {r.rule_index: r.order for r in backend.list_rules()}
        assert [orders[i] for i in store.list_flowspec_links()] == [85]
        assert [orders.get(o["rule_index"]) for o in store.list_hw_offloads()] == [None if stale else 50]
        assert all("rule_spec_json" not in o for o in store.list_hw_offloads())
    finally:
        store.close()
        backend.close()


def test_row_rewritten_by_the_previous_release_is_not_read_with_the_old_rule():
    """That release replaces a link without knowing the column with the saved rule."""
    store = ControlPlaneStore(":memory:")
    try:
        store.link_flowspec_rule(1, RuleSpec.from_dict(FLOWSPEC).to_dict())
        new = RuleSpec.from_dict({**FLOWSPEC, "order": 99}).to_dict()
        store._conn.execute("UPDATE flowspec_rule_links SET spec_json=?, created_at=created_at+1", (json.dumps(new),))
        assert store.list_linked_rules("flowspec_rule_links")[0]["rule"] == new
    finally:
        store.close()
