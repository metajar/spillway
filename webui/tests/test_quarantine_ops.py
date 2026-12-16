# SPDX-License-Identifier: Apache-2.0
"""Operators can read and remove quarantined rules; persistence restore keeps them."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import test_recovery_e2e
import test_recovery_quarantine
from test_recovery_e2e import HttpClient
from test_recovery_quarantine import IFACE, REFUSED_DST, _add, _engine, _orders, _renumber
from webui.__main__ import _restore_saved_state
from webui.models import NEGATABLE_FIELDS, ActionSpec, MatchSpec, OffsetTerm, RuleSpec
from webui.server import quarantine_rules

recovery_server = test_recovery_e2e.recovery_server
picky = test_recovery_quarantine.picky

DISCARD = "/api/recovery/quarantine/"


def _quarantine(client, backend, server, match: dict | None = None) -> dict:
    """Rule 10 stays live, rule 20 is refused by the recovery."""
    _add(client, 10, {"dst": "203.0.113.0/24"})
    _add(client, 20, {"dst": REFUSED_DST, **(match or {})})
    backend.restart()
    backend.refuse = True
    server.recover_backend()
    entry, = _engine(client)["recovery_quarantine"]
    return entry


def _audit_details(store, action: str) -> dict:
    return next(row["details"] for row in store.list_audit() if row["action"] == action)


def test_persistence_restore_brings_back_a_rule_which_can_now_be_installed(picky):
    client, backend, server, store = picky
    _quarantine(client, backend, server)
    backend.refuse = False

    status, body, _ = client.request("POST", "/api/persistence/restore", {})

    assert status == 200, body
    assert _orders(client) == [10, 20]
    assert _engine(client)["recovery_quarantine"] == []
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [10, 20]


def test_persistence_restore_keeps_a_rule_which_is_still_refused(picky):
    client, backend, server, _store = picky
    entry = _quarantine(client, backend, server)

    status, body, _ = client.request("POST", "/api/persistence/restore", {})

    assert status == 200, body
    assert _orders(client) == [10]
    assert [e["id"] for e in _engine(client)["recovery_quarantine"]] == [entry["id"]]


def test_persistence_restore_clears_the_resolved_recovery_error(picky):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)
    store.save_kv("recovery_unreadable_state", {"state": store.load_kv("desired_state"), "error": "old", "at": 0})
    server.startup_restore_failed("old")

    assert client.request("POST", "/api/persistence/restore", {})[0] == 200

    assert store.load_kv("recovery_unreadable_state") is None
    engine = _engine(client)
    assert engine["last_recovery_error"] is None
    assert [e["id"] for e in engine["recovery_quarantine"]] == [entry["id"]]


def test_failed_persistence_restore_keeps_the_recovery_error(picky):
    client, _backend, server, store = picky
    store.save_kv("desired_state", {"ipsets": [{"name": ""}], "rules": []})
    store.save_kv("recovery_unreadable_state", {"state": {}, "error": "old", "at": 0})
    server.startup_restore_failed("old")

    assert client.request("POST", "/api/persistence/restore", {})[0] == 400

    assert store.load_kv("recovery_unreadable_state")
    assert _engine(client)["last_recovery_error"] == "old"


@pytest.mark.parametrize("action", ["rule.delete_all", "snapshot.restore", "cluster.receive"])
def test_replacing_the_rule_set_audits_what_it_discards(picky, action):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)
    replacement = {"rules": [{"order": 30, "match": {}, "action": {"type": "drop"}}]}
    if action == "rule.delete_all":
        method, path, body = "DELETE", "/api/rules", None
    elif action == "snapshot.restore":
        snapshot = store.create_snapshot("s", "admin", replacement)
        method, path, body = "POST", f"/api/snapshots/{snapshot['id']}/restore", {}
    else:
        method, path, body = "POST", "/api/cluster/receive", {"state": replacement}

    status, reply, _ = client.request(method, path, body)

    assert status == 200, reply
    discarded = _audit_details(store, action)["quarantine_discarded"]
    assert discarded["count"] == 1
    rule, = discarded["rules"]
    assert (rule["id"], rule["order"], rule["match"]["dst"]) == (entry["id"], 20, REFUSED_DST)


def test_discarded_rule_is_not_reinstalled(picky):
    client, backend, server, store = picky
    _add(client, 10, {"dst": "192.0.2.0/24"}, {"type": "redirect", "redirect_sw_if_index": 2})
    backend.restart()
    _renumber(backend, IFACE, None)
    server.recover_backend()
    entry, = _engine(client)["recovery_quarantine"]

    status, body, _ = client.request("DELETE", DISCARD + entry["id"])

    assert (status, body) == (200, {"discarded": entry["id"]})
    assert _audit_details(store, "recovery.quarantine.discard")["order"] == 10
    backend.restart()  # an interface of that name exists again
    server.recover_backend()
    assert _orders(client) == []
    assert _engine(client)["recovery_quarantine"] == []


def test_rule_discarded_after_a_startup_quarantine_is_not_reinstalled(picky):
    client, backend, server, store = picky
    _add(client, 10, {"dst": REFUSED_DST})
    backend.restart()
    backend.refuse = True
    _restore_saved_state(backend, store)
    entry, = _engine(client)["recovery_quarantine"]

    assert client.request("DELETE", DISCARD + entry["id"])[0] == 200

    backend.refuse = False
    server.recover_backend()
    assert _orders(client) == []


@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_only_an_admin_may_discard(picky, role):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)
    token = store.create_api_token(role, role, "test")["token"]
    anonymous = HttpClient("http://{}:{}".format(*server.server_address))

    status = anonymous.request("DELETE", DISCARD + entry["id"], headers={"Authorization": f"Bearer {token}"})[0]

    assert status == 403
    assert _engine(client)["recovery_quarantine"]


def test_discarding_an_unknown_entry_is_404(picky):
    client, backend, server, _store = picky
    _quarantine(client, backend, server)

    status, body, _ = client.request("DELETE", DISCARD + "missing")

    assert status == 404 and body["error"] == "Quarantine entry missing not found"
    assert len(_engine(client)["recovery_quarantine"]) == 1


def test_engine_shows_set_names_instead_of_stale_ids(picky):
    client, backend, server, _store = picky
    status, ipset, _ = client.request("POST", "/api/ipsets", {"name": "bl", "entries": ["192.0.2.0/24"]})
    assert status == 201, ipset

    entry = _quarantine(client, backend, server, {"src_ipset_id": ipset["ipset"]["set_id"]})

    assert set(entry) >= {"id", "rule", "ipsets", "error", "at"}
    assert entry["ipsets"] == {"src_ipset_id": "bl"}
    assert entry["rule"]["match"]["src_ipset_id"] is None


def test_entry_saved_without_an_id_gets_a_lasting_one(picky):
    client, _backend, _server, store = picky
    rule = {"order": 10, "match": {}, "action": {"type": "drop"}}
    store.save_kv("recovery_quarantine", [{"rule": rule, "error": "old"}])

    entry, = _engine(client)["recovery_quarantine"]

    assert store.load_kv("recovery_quarantine")[0]["id"] == entry["id"]
    assert client.request("DELETE", DISCARD + entry["id"])[0] == 200
    assert _engine(client)["recovery_quarantine"] == []


@pytest.mark.parametrize("rule", [{"order": 1, "match": "x"}, {"order": 1}, "x"])
def test_malformed_quarantined_rule_can_be_read_and_discarded(picky, rule):
    client, _backend, _server, store = picky
    for _ in range(2):
        quarantine_rules(store, [{"rule": rule, "ipsets": {}, "error": "bad", "at": 0}])

    entry, = _engine(client)["recovery_quarantine"]

    assert entry["rule"] == rule
    assert client.request("DELETE", DISCARD + entry["id"])[0] == 200
    assert _engine(client)["recovery_quarantine"] == []


def _previous_release_state() -> dict:
    """Three drop rules the previous release accepted, as its snapshot holds them: plain (10),
    a tab in substr (20), and (30) an offset value wider than its default 8-bit length."""
    path = Path(__file__).parent / "data" / "legacy_unrestorable_snapshot.json"
    return json.loads(json.loads(path.read_text())["state_json"])


@pytest.mark.parametrize("route", ["snapshot", "persistence"])
def test_restore_quarantines_rules_current_validation_refuses(picky, route):
    client, _backend, _server, store = picky
    state = _previous_release_state()
    if route == "snapshot":
        snapshot = store.create_snapshot("old", "admin", state)
        path, action = f"/api/snapshots/{snapshot['id']}/restore", "snapshot.restore"
    else:
        store.save_kv("desired_state", state)
        path, action = "/api/persistence/restore", "persistence.restore"

    status, body, _ = client.request("POST", path, {})

    assert status == 200, body
    assert (body["restored_rules"], body["quarantined"]) == (1, 2)
    assert _orders(client) == [10]
    entries = _engine(client)["recovery_quarantine"]
    assert [(e["rule"]["order"], e.get("permanent")) for e in entries] == [(20, True), (30, True)]
    assert "control characters" in entries[0]["error"]
    assert _audit_details(store, action)["quarantined"] == 2
    # Saved without them, and the quarantine is their copy: a restart restores and keeps the same.
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [10]
    assert [e["rule"] for e in store.load_kv("recovery_quarantine")] == copy.deepcopy(state["rules"][1:])


def test_snapshot_restore_replaces_the_old_quarantine_with_its_own(picky):
    client, backend, server, store = picky
    _quarantine(client, backend, server)
    backend.refuse = False
    snapshot = store.create_snapshot("old", "admin", _previous_release_state())

    status, body, _ = client.request("POST", f"/api/snapshots/{snapshot['id']}/restore", {})

    assert status == 200, body
    assert _audit_details(store, "snapshot.restore")["quarantine_discarded"]["count"] == 1
    assert [e["rule"]["order"] for e in _engine(client)["recovery_quarantine"]] == [20, 30]


def test_restore_still_refuses_a_malformed_state(picky):
    client, _backend, _server, store = picky
    snapshot = store.create_snapshot("bad", "admin", {"ipsets": [{"name": ""}], "rules": []})

    status, body, _ = client.request("POST", f"/api/snapshots/{snapshot['id']}/restore", {})

    assert status == 400, body
    assert _engine(client)["recovery_quarantine"] == []


def test_snapshot_of_a_rule_kept_live_restores(picky):
    """After an upgrade kept such a rule live, its own snapshot restores and leaves it live."""
    client, backend, _server, store = picky
    backend._raw_add_rule(RuleSpec(20, MatchSpec(proto=6, substr="GET /x\tHTTP"), ActionSpec("drop")))
    _add(client, 10, {"dst": "203.0.113.0/24"})
    status, body, _ = client.request("POST", "/api/snapshots", {"name": "live"})
    assert status == 201, body
    before = [(r.order, r.rule_index) for r in backend.list_rules()]

    status, body, _ = client.request("POST", f"/api/snapshots/{body['snapshot']['id']}/restore", {})

    assert status == 200, body
    assert [k["order"] for k in body["kept_live"]] == [20]
    assert body["quarantined"] == 0
    assert [(r.order, r.rule_index) for r in backend.list_rules()] == before
    assert any(row["action"] == "recovery.kept_live" for row in store.list_audit())



def test_upgrade_keeps_live_a_refused_rule_saved_without_its_depth(picky):
    """An earlier release saved a depth without substr as 0; the rule VPP holds still has
    it: it stays live instead of being deleted."""
    _client, backend, _server, store = picky
    wide = OffsetTerm(base="l4", byte_offset=2, bit_len=8, value=2, mask=0xFFFF)
    backend._raw_add_rule(RuleSpec(31, MatchSpec(proto=6, offsets=(wide,), substr_max_depth=100),
                                   ActionSpec("drop")))
    before = [(r.order, r.rule_index) for r in backend.list_rules()]
    state = backend.export_state()
    state["rules"][0]["match"]["substr_max_depth"] = 0
    store.save_kv("desired_state", state)

    res = _restore_saved_state(backend, store)

    assert [k["order"] for k in res["kept_live"]] == [31]
    assert [(r.order, r.rule_index) for r in backend.list_rules()] == before
    assert not store.load_kv("recovery_quarantine")


def test_snapshot_restore_vpp_refuses_entirely_keeps_the_previous_rules(picky):
    """Nothing of the snapshot installs: the restore fails and the live rules stay.
    A partial restore quarantines the rest."""
    client, backend, _server, store = picky
    refused = {"order": 20, "match": {"dst": REFUSED_DST}, "action": {"type": "drop"}}
    snapshot = store.create_snapshot("refused", "admin", {"rules": [refused]})
    _add(client, 10, {"dst": "203.0.113.0/24"})
    backend.refuse = True

    status, body, _ = client.request("POST", f"/api/snapshots/{snapshot['id']}/restore", {})

    assert status == 502, body
    assert _orders(client) == [10]
    assert _engine(client)["recovery_quarantine"] == []
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [10]
    assert not any(row["action"] == "snapshot.restore" for row in store.list_audit())

    plain = {"order": 30, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}}
    snapshot = store.create_snapshot("partial", "admin", {"rules": [plain, refused]})
    status, body, _ = client.request("POST", f"/api/snapshots/{snapshot['id']}/restore", {})

    assert status == 200, body
    assert (body["restored_rules"], body["quarantined"]) == (1, 1)
    assert _orders(client) == [30]


def test_failed_change_rolls_back_rules_that_differ_only_in_a_depth_without_substr(picky):
    """VPP tells these two apart, so rollback must too."""
    client, backend, _server, _store = picky
    # The depth-100 rule as an earlier release's JSON API installed it.
    backend._raw_add_rule(RuleSpec(40, MatchSpec(dst="203.0.113.0/24", proto=6, substr_max_depth=100),
                                   ActionSpec("drop")))
    _add(client, 40, {"dst": "203.0.113.0/24", "proto": 6})
    before = sorted((r.rule_index, r.match.substr_max_depth) for r in backend.list_rules())
    assert sorted(depth for _, depth in before) == [0, 100]

    status, body, _ = client.request("POST", "/api/ipsets", {"name": "typo",
                                                               "entries": ["10.1.0.0/16", "10.0.0.0/33"]})

    assert status == 400, body
    assert sorted((r.rule_index, r.match.substr_max_depth) for r in backend.list_rules()) == before
    assert _engine(client)["recovery_quarantine"] == []
    status, body, _ = client.request("GET", "/api/ipsets")
    assert status == 200, body
    assert [s["name"] for s in body["ipsets"]] == []


def test_snapshot_restore_validation_refuses_entirely_keeps_the_previous_rules(picky):
    """As when VPP refuses them all."""
    client, _backend, _server, store = picky
    state = _previous_release_state()
    state["rules"] = state["rules"][1:]  # only the two current validation refuses
    snapshot = store.create_snapshot("unusable", "admin", state)
    _add(client, 50, {"dst": "203.0.113.0/24"})

    status, body, _ = client.request("POST", f"/api/snapshots/{snapshot['id']}/restore", {})

    assert status == 502, body
    assert _orders(client) == [50]
    assert _engine(client)["recovery_quarantine"] == []
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [50]


def test_failed_change_rolls_back_a_live_rule_negating_a_field_it_does_not_set(picky):
    """The hardened plugin and current validation refuse that negation; a rule an earlier
    plugin accepted stays live through a rollback."""
    client, backend, _server, _store = picky
    backend._raw_add_rule(RuleSpec(40, MatchSpec(proto=17, negate_flags=NEGATABLE_FIELDS["dst"]),
                                   ActionSpec("drop")))
    before = [(r.order, r.rule_index, r.match) for r in backend.list_rules()]

    status, body, _ = client.request("POST", "/api/ipsets", {"name": "typo",
                                                               "entries": ["10.1.0.0/16", "10.0.0.0/33"]})

    assert status == 400, body
    assert [(r.order, r.rule_index, r.match) for r in backend.list_rules()] == before
    assert _engine(client)["recovery_quarantine"] == []


def test_an_upstream_failure_logs_its_reason(picky, caplog):
    """The answer stays generic; the log says why."""
    client, backend, _server, _store = picky
    backend.refuse = True

    with caplog.at_level("WARNING", logger="webui.server"):
        status, body, _ = client.request("POST", "/api/rules", {"order": 20, "match": {"dst": REFUSED_DST},
                                                                "action": {"type": "drop"}})

    assert (status, body) == (502, {"error": "Upstream operation failed"})
    assert "fastacl_rule_add failed with retval=-1" in caplog.text
