# SPDX-License-Identifier: Apache-2.0
"""Quarantined rules stay visible and audited, and are not lost or silently left out."""

from __future__ import annotations

import sqlite3

import pytest

import test_recovery_e2e
import test_recovery_quarantine
from test_recovery_e2e import HttpClient
from test_recovery_quarantine import BAD_SETS, REFUSED_DST, _add, _engine, _orders
from webui.__main__ import _restore_saved_state
from webui.server import quarantine_rules

recovery_server = test_recovery_e2e.recovery_server
picky = test_recovery_quarantine.picky

RETRY = "/api/recovery/quarantine/retry"
RECOVERY = "/api/recovery"
UNREADABLE = "/api/recovery/unreadable"
DROP = {"type": "drop"}


def _quarantine(client, backend, server) -> dict:
    """Rule 10 stays live, rule 20 is refused by the recovery."""
    _add(client, 10, {"dst": "203.0.113.0/24"})
    _add(client, 20, {"dst": REFUSED_DST})
    backend.restart()
    backend.refuse = True
    server.recover_backend()
    entry, = _engine(client)["recovery_quarantine"]
    return entry


def _rows(store, action: str) -> list[dict]:
    return [row for row in store.list_audit() if row["action"] == action]


def _saved_orders(store) -> list[int]:
    return [r["order"] for r in store.load_kv("desired_state")["rules"]]


def _as_role(server, store, role: str, method: str, path: str) -> int:
    token = store.create_api_token(role, role, "test")["token"]
    client = HttpClient("http://{}:{}".format(*server.server_address))
    return client.request(method, path, headers={"Authorization": f"Bearer {token}"})[0]


def _break_saves(monkeypatch, store, *keys: str) -> None:
    save_kv = store.save_kv

    def fail(key, value):
        if not keys or key in keys:
            raise sqlite3.OperationalError("database or disk is full")
        save_kv(key, value)

    monkeypatch.setattr(store, "save_kv", fail)


def test_cluster_sync_is_refused_while_rules_are_quarantined(picky, monkeypatch):
    client, backend, server, store = picky
    pushed = []
    monkeypatch.setattr("webui.server.push_cluster_state",
                        lambda node, payload: pushed.append(node) or {"node": node["name"], "ok": True, "status": "ok"})
    status, body, _ = client.request("POST", "/api/cluster/nodes", {"name": "peer", "url": "http://192.0.2.1:8080"})
    assert status == 201, body
    entry = _quarantine(client, backend, server)

    status, body, _ = client.request("POST", "/api/cluster/sync", {})

    assert status == 409, body
    assert body["quarantined"] == 1
    assert body["error"] == "1 rules are quarantined on this node; retry or discard them first"
    assert pushed == []
    row, = _rows(store, "cluster.sync.refused")
    assert (row["actor"], row["details"]) == ("admin", {"quarantined": 1})

    assert client.request("DELETE", f"/api/recovery/quarantine/{entry['id']}")[0] == 200
    assert client.request("POST", "/api/cluster/sync", {})[0] == 200
    assert len(pushed) == 1


def test_recovery_audits_a_newly_quarantined_rule(picky):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)

    row, = _rows(store, "recovery.quarantine.add")
    assert (row["actor"], row["role"], row["target"]) == ("system", "system", f"quarantine#{entry['id']}")
    assert (row["details"]["order"], row["details"]["match"]["dst"]) == (20, REFUSED_DST)
    assert "retval=-1" in row["details"]["error"]


def test_startup_audits_a_rejected_rule_only_the_first_time(picky):
    client, backend, _server, store = picky
    _add(client, 20, {"dst": REFUSED_DST})
    backend.restart()
    backend.refuse = True

    saved = store.load_kv("desired_state")
    _restore_saved_state(backend, store)
    store.save_kv("desired_state", saved)  # as if the save after the quarantine had failed
    _restore_saved_state(backend, store)

    assert len(_engine(client)["recovery_quarantine"]) == 1
    assert len(_rows(store, "recovery.quarantine.add")) == 1


def test_retry_route_restores_and_persists_the_rule(picky):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)

    status, body, _ = client.request("POST", RETRY, {})
    assert (status, body) == (200, {"restored": 0, "dropped": 0, "pending": 1})

    backend.refuse = False
    status, body, _ = client.request("POST", RETRY, {})

    assert (status, body) == (200, {"restored": 1, "dropped": 0, "pending": 0})
    assert _orders(client) == [10, 20]
    assert _saved_orders(store) == [10, 20]
    row, = _rows(store, "recovery.quarantine.restored")
    assert (row["actor"], row["target"]) == ("admin", f"quarantine#{entry['id']}")
    assert _rows(store, "recovery.quarantine.retry")[0]["details"] == body


def test_retry_audits_the_entries_it_drops(picky):
    client, backend, server, store = picky
    _quarantine(client, backend, server)
    expired = {"order": 30, "match": {}, "action": {"type": "drop", "ttl_sec": 60}, "expires_at": 1}
    quarantine_rules(store, [{"rule": expired, "ipsets": {}, "error": "refused", "at": 0}])
    _add(client, 20, {"dst": REFUSED_DST.replace("/24", "/25")})
    backend.refuse = False
    _add(client, 20, {"dst": REFUSED_DST}, {"type": "permit"})

    status, body, _ = client.request("POST", RETRY, {})

    assert (status, body) == (200, {"restored": 0, "dropped": 2, "pending": 0})
    reasons = {r["details"]["order"]: r["details"]["reason"] for r in _rows(store, "recovery.quarantine.dropped")}
    assert reasons == {20: "superseded", 30: "expired"}


def test_recovery_audits_a_rule_it_drops(picky):
    client, backend, server, store = picky
    expired = {"order": 30, "match": {}, "action": {"type": "drop", "ttl_sec": 60}, "expires_at": 1}
    quarantine_rules(store, [{"rule": expired, "ipsets": {}, "error": "refused", "at": 0}])

    server.recover_backend()

    row, = _rows(store, "recovery.quarantine.dropped")
    assert (row["actor"], row["details"]["reason"]) == ("system", "expired")


def test_retry_counts_permanent_entries_as_pending(picky):
    client, _backend, _server, store = picky
    quarantine_rules(store, [{"rule": "x", "ipsets": {}, "error": "bad", "at": 0, "permanent": True}])

    status, body, _ = client.request("POST", RETRY, {})

    assert (status, body) == (200, {"restored": 0, "dropped": 0, "pending": 1})


def test_rules_are_kept_while_the_quarantine_cannot_be_saved(picky, monkeypatch):
    client, backend, server, store = picky
    with monkeypatch.context() as broken:
        _add(client, 10, {"dst": "203.0.113.0/24"})
        _add(client, 20, {"dst": REFUSED_DST})
        backend.restart()
        backend.refuse = True
        _break_saves(broken, store, "recovery_quarantine")

        server.recover_backend()

        entry, = _engine(client)["recovery_quarantine"]
        assert entry["rule"]["order"] == 20
        assert client.request("GET", RECOVERY)[1]["quarantine"] == [entry]
        _add(client, 30, {"dst": "192.0.2.0/24"})  # mutations still work
        # The saved state keeps the rule until the quarantine holds it.
        assert _saved_orders(store) == [10, 20]
        assert _engine(client)["desired_state_dirty"] is True

    _add(client, 40, {"dst": "192.0.2.128/25"})

    assert [e["id"] for e in store.load_kv("recovery_quarantine")] == [entry["id"]]
    assert _saved_orders(store) == [10, 30, 40]
    assert len(_rows(store, "recovery.quarantine.add")) == 1


def test_recovery_on_a_full_disk_keeps_the_refused_rule(picky, monkeypatch):
    client, backend, server, store = picky
    _add(client, 10, {"dst": "203.0.113.0/24"})
    _add(client, 20, {"dst": REFUSED_DST})
    backend.restart()
    backend.refuse = True
    with monkeypatch.context() as broken:
        _break_saves(broken, store)

        server.recover_backend()

        assert [e["rule"]["order"] for e in _engine(client)["recovery_quarantine"]] == [20]
        assert _saved_orders(store) == [10, 20]

    server._flush_desired_state()

    assert [e["rule"]["order"] for e in store.load_kv("recovery_quarantine")] == [20]
    assert _saved_orders(store) == [10]
    assert len(_rows(store, "recovery.quarantine.add")) == 1


def test_automation_cycle_saves_a_held_quarantine(picky, monkeypatch):
    client, backend, server, store = picky
    with monkeypatch.context() as broken:
        _break_saves(broken, store, "recovery_quarantine")
        entry = _quarantine(client, backend, server)

    server._flush_desired_state()

    assert [e["id"] for e in store.load_kv("recovery_quarantine")] == [entry["id"]]


def test_startup_hands_an_unsaved_quarantine_to_the_server(picky, monkeypatch):
    client, backend, server, store = picky
    with monkeypatch.context() as broken:
        _add(client, 20, {"dst": REFUSED_DST})
        backend.restart()
        backend.refuse = True
        _break_saves(broken, store, "recovery_quarantine")

        _restore_saved_state(backend, store)

        assert [e["rule"]["order"] for e in _engine(client)["recovery_quarantine"]] == [20]

    server._flush_desired_state()

    assert [e["rule"]["order"] for e in store.load_kv("recovery_quarantine")] == [20]


def test_discarding_a_held_entry_does_not_bring_it_back(picky, monkeypatch):
    client, backend, server, store = picky
    with monkeypatch.context() as broken:
        _break_saves(broken, store, "recovery_quarantine")
        entry = _quarantine(client, backend, server)

    assert client.request("DELETE", f"/api/recovery/quarantine/{entry['id']}")[0] == 200
    server._flush_desired_state()

    assert _engine(client)["recovery_quarantine"] == []
    assert store.load_kv("recovery_quarantine") == []


def test_replacing_the_rule_set_discards_a_held_quarantine(picky, monkeypatch):
    client, backend, server, store = picky
    with monkeypatch.context() as broken:
        _break_saves(broken, store, "recovery_quarantine")
        _quarantine(client, backend, server)

        assert client.request("DELETE", "/api/rules")[0] == 200

    server._flush_desired_state()
    assert _engine(client)["recovery_quarantine"] == []


def test_recovery_route_shows_the_unreadable_state(picky):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)
    status, body, _ = client.request("GET", RECOVERY)
    assert (status, body) == (200, {"quarantine": [entry], "unreadable": None, "last_recovery_error": None,
                                    "interfaces": [], "engine_switches": []})
    assert client.request("GET", UNREADABLE)[0] == 404
    state = {"rules": [{"order": 10, "match": {}, "action": DROP}]}
    store.save_kv("recovery_unreadable_state", {"state": state, "error": "bad", "at": 5})

    # Summarised where the UI polls; the whole record on its own route.
    assert client.request("GET", RECOVERY)[1]["unreadable"] == {"error": "bad", "at": 5, "rules": 1}
    assert client.request("GET", UNREADABLE)[1] == {"state": state, "error": "bad", "at": 5}
    assert _as_role(server, store, "viewer", "GET", RECOVERY) == 200
    assert _as_role(server, store, "viewer", "GET", UNREADABLE) == 200


@pytest.mark.parametrize("state, rules", [({"rules": [{}, {}]}, 2), ({"rules": 3}, 0), ("x", 0)])
def test_admin_discards_the_unreadable_state(picky, state, rules):
    client, _backend, server, store = picky
    store.save_kv("recovery_unreadable_state", {"state": state, "error": "bad", "at": 5})
    server.startup_restore_failed("bad")
    assert _as_role(server, store, "operator", "DELETE", UNREADABLE) == 403

    status, body, _ = client.request("DELETE", UNREADABLE)

    assert (status, body) == (200, {"discarded": True})
    assert _engine(client)["last_recovery_error"] is None
    assert _engine(client)["recovery_unreadable"] is None
    row, = _rows(store, "recovery.unreadable.discard")
    assert row["details"] == {"error": "bad", "at": 5, "rules": rules}
    assert client.request("DELETE", UNREADABLE)[0] == 404


def test_discarding_the_unreadable_state_keeps_a_later_error(picky):
    client, _backend, server, store = picky
    store.save_kv("recovery_unreadable_state", {"state": {}, "error": "old", "at": 5})
    server.startup_restore_failed("newer")

    assert client.request("DELETE", UNREADABLE)[0] == 200

    assert _engine(client)["last_recovery_error"] == "newer"


def test_snapshot_reports_the_rules_it_leaves_out(picky):
    client, backend, server, store = picky
    status, body, _ = client.request("POST", "/api/snapshots", {"name": "clean"})
    assert status == 201 and "quarantine_excluded" not in body
    _quarantine(client, backend, server)

    status, body, _ = client.request("POST", "/api/snapshots", {"name": "partial"})

    assert status == 201, body
    assert body["quarantine_excluded"] == 1
    row = next(r for r in _rows(store, "snapshot.create") if r["target"] == "partial")
    assert row["details"]["quarantine_excluded"] == 1


def test_recovery_route_answers_while_the_backend_is_down(picky):
    client, backend, server, store = picky
    entry = _quarantine(client, backend, server)
    server.startup_restore_failed("old")
    backend.restart()
    backend.socket_up = False
    backend.fenced = True

    status, body, _ = client.request("GET", RECOVERY)

    assert (status, body) == (200, {"quarantine": [entry], "unreadable": None, "last_recovery_error": "old",
                                    "interfaces": [], "engine_switches": []})
    # Asked last: the 503 starts a recovery, which replaces the error.
    assert client.request("GET", "/api/engine")[0] == 503


def test_startup_saves_the_state_without_the_quarantined_rule(picky):
    client, backend, _server, store = picky
    _add(client, 20, {"dst": REFUSED_DST})
    backend.restart()
    backend.refuse = True

    _restore_saved_state(backend, store)

    assert _saved_orders(store) == []
    assert [e["rule"]["order"] for e in store.load_kv("recovery_quarantine")] == [20]


def test_persistence_restore_keeps_an_unreadable_state_it_did_not_restore(picky):
    client, _backend, server, store = picky
    _add(client, 99, {"dst": "203.0.113.0/24"})
    old = {"state": {"rules": [{"order": 10, "match": {}, "action": DROP}]}, "error": "bad", "at": 5}
    store.save_kv("recovery_unreadable_state", old)
    server.startup_restore_failed("bad")

    assert client.request("POST", "/api/persistence/restore", {})[0] == 200

    assert store.load_kv("recovery_unreadable_state") == old
    assert _engine(client)["last_recovery_error"] == "bad"
    row, = _rows(store, "persistence.restore")
    assert "unreadable_discarded" not in row["details"]


@pytest.mark.parametrize("action", ["rule.delete_all", "snapshot.restore", "cluster.receive"])
def test_replacing_the_rule_set_audits_the_unreadable_state_it_discards(picky, action):
    client, _backend, _server, store = picky
    store.save_kv("recovery_unreadable_state", {"state": {"rules": [{}, {}]}, "error": "bad", "at": 5})
    replacement = {"rules": [{"order": 30, "match": {}, "action": DROP}]}
    if action == "rule.delete_all":
        method, path, body = "DELETE", "/api/rules", None
    elif action == "snapshot.restore":
        snapshot = store.create_snapshot("s", "admin", replacement)
        method, path, body = "POST", f"/api/snapshots/{snapshot['id']}/restore", {}
    else:
        method, path, body = "POST", "/api/cluster/receive", {"state": replacement}

    status, reply, _ = client.request(method, path, body)

    assert status == 200, reply
    row, = _rows(store, action)
    assert row["details"]["unreadable_discarded"] == {"error": "bad", "at": 5, "rules": 2}
    assert store.load_kv("recovery_unreadable_state") is None


def test_cluster_sync_is_refused_while_a_state_could_not_be_applied(picky, monkeypatch):
    client, _backend, _server, store = picky
    pushed = []
    monkeypatch.setattr("webui.server.push_cluster_state",
                        lambda node, payload: pushed.append(node) or {"node": node["name"], "ok": True, "status": "ok"})
    status, body, _ = client.request("POST", "/api/cluster/nodes", {"name": "peer", "url": "http://192.0.2.1:8080"})
    assert status == 201, body
    # Startup could not apply the saved state: this node has no rules, and a sync would wipe the peers'.
    store.save_kv("recovery_unreadable_state", {"state": {"ipsets": BAD_SETS, "rules": []}, "error": "bad", "at": 5})

    status, body, _ = client.request("POST", "/api/cluster/sync", {})

    assert status == 409, body
    assert (body["quarantined"], body["unreadable"]) == (0, True)
    assert pushed == []
    row, = _rows(store, "cluster.sync.refused")
    assert row["details"] == {"quarantined": 0, "unreadable": True}

    assert client.request("DELETE", UNREADABLE)[0] == 200
    assert client.request("POST", "/api/cluster/sync", {})[0] == 200
    assert len(pushed) == 1


def test_unreadable_state_is_kept_while_the_store_cannot_save_it(picky, monkeypatch):
    client, backend, server, store = picky
    state = {"ipsets": BAD_SETS, "rules": [{"order": 10, "match": {}, "action": DROP}]}
    store.save_kv("desired_state", state)
    backend.fenced = True
    with monkeypatch.context() as broken:
        _break_saves(broken, store, "recovery_unreadable_state")

        server.recover_backend()  # does not raise

        body = client.request("GET", RECOVERY)[1]
        assert client.request("GET", UNREADABLE)[1]["state"] == state
        assert body["last_recovery_error"] == body["unreadable"]["error"]
        _add(client, 30, {"dst": "192.0.2.0/24"})  # mutations still work
        # Not saved over while the copy is held only in memory.
        assert store.load_kv("desired_state") == state

    _add(client, 40, {"dst": "192.0.2.128/25"})

    assert store.load_kv("recovery_unreadable_state")["state"] == state
    assert _saved_orders(store) == [30, 40]


def test_persistence_restore_audits_the_unreadable_state_it_resolves(picky):
    client, _backend, _server, store = picky
    _add(client, 99, {"dst": "203.0.113.0/24"})
    store.save_kv("recovery_unreadable_state", {"state": store.load_kv("desired_state"), "error": "bad", "at": 5})

    assert client.request("POST", "/api/persistence/restore", {})[0] == 200

    assert store.load_kv("recovery_unreadable_state") is None
    row, = _rows(store, "persistence.restore")
    assert row["details"]["unreadable_discarded"] == {"error": "bad", "at": 5, "rules": 1}
