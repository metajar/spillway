# SPDX-License-Identifier: Apache-2.0
"""Regression tests for control-plane failure boundaries without HTTP."""
from __future__ import annotations

import ipaddress
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from webui import backend as backend_module
from webui.backend import BackendError, MockBackend, RecoveryRequiredError, VPPBackend
from webui.gobgp import GoBGPError
from webui.intelligence import (
    apply_threat_feed, evaluate_vip_anomalies, ingest_bgp_flowspec_json, resolve_incident_and_withdraw,
    sync_flowspec_from_gobgp,
)
from webui.models import IPSET_NONE, RuleSpec
from webui.storage import ControlPlaneStore


@pytest.fixture
def store(tmp_path):
    with_db = ControlPlaneStore(tmp_path / "control.sqlite")
    try:
        yield with_db
    finally:
        with_db.close()


def rule(order=10, *, set_id=None, ttl=0):
    match = {"dst": "192.0.2.0/24"}
    if set_id is not None:
        match["dst_ipset_id"] = set_id
    return RuleSpec.from_dict({"order": order, "match": match, "action": {"type": "drop", "ttl_sec": ttl}})


def specs(backend):
    return [r.to_spec() for r in backend.list_rules()]


def test_mock_restart_reconciles_only_drift(monkeypatch):
    before = MockBackend()
    first = before.add_rule(rule(10))
    before.add_rule(rule(20))
    desired = before.export_state()

    def die_after_add(_index):
        assert specs(before) == [rule(10), rule(20), rule(99)]
        error = getattr(backend_module, "RecoveryRequiredError", BackendError)
        raise error("simulated backend process loss")

    monkeypatch.setattr(before, "_raw_del_rule", die_after_add)
    with pytest.raises(BackendError, match="process loss"):
        before.update_rule(first.rule_index, rule(99))

    after = MockBackend()
    after.add_rule(rule(10))
    retained = after.add_rule(rule(20))
    after.delete_rule(after.list_rules()[0].rule_index)
    after.add_rule(rule(99))
    after.reconcile(desired, after.list_rules())
    assert specs(after) == [rule(10), rule(20)]
    assert after.list_rules()[1].rule_index == retained.rule_index
    monkeypatch.setattr(after, "_raw_add_rule", lambda _: pytest.fail("no-op must not rewrite rules"))
    after.reconcile(desired)


def test_restore_rolls_back_membership_rules_and_scrub(monkeypatch):
    backend = MockBackend()
    set_id = backend.create_ipset("old")["set_id"]
    backend.ipset_entry_add_del(set_id, "192.0.2.0/24")
    backend.add_rule(rule(set_id=set_id))
    before = backend.export_state()
    setter = backend.set_scrub_config

    def fail_after_write(cfg):
        result = setter(cfg)
        if cfg.get("dns_tc_enabled"):
            raise BackendError("scrub write interrupted")
        return result

    monkeypatch.setattr(backend, "set_scrub_config", fail_after_write)
    with pytest.raises(BackendError, match="interrupted"):
        backend.restore_state({"ipsets": [{"name": "old", "entries": ["203.0.113.0/24"]},
                                         {"name": "new", "entries": ["198.51.100.0/24"]}],
                               "rules": [rule(30).to_dict()], "scrub": {"dns_tc_enabled": True}})
    assert backend.export_state() == before


def test_snapshot_rebinds_rule_and_scrub_ipset_ids():
    source = MockBackend()
    dead_id = source.create_ipset("removed")["set_id"]
    sid = source.create_ipset("real")["set_id"]
    source.delete_ipset(dead_id)
    source.add_rule(rule(set_id=sid))
    source.set_scrub_config({"syn_dst_ipset_id": sid})
    dest = MockBackend()
    dest.create_ipset("spare")
    wrong = dest.create_ipset("wrong")["set_id"]
    dest.restore_state(source.export_state())
    real = next(s["set_id"] for s in dest.list_ipsets() if s["name"] == "real")
    assert real != wrong and real != sid
    assert dest.list_rules()[0].match.dst_ipset_id == real
    assert dest.get_scrub_config()["syn_dst_ipset_id"] == real


@pytest.mark.parametrize("operation", ["update", "reorder", "batch"])
def test_rule_mutation_rolls_back_after_first_write(monkeypatch, operation):
    backend = MockBackend()
    rec = backend.add_rule(rule())
    if operation == "batch":
        with pytest.raises(Exception, match="Unknown dst_ipset_id"):
            backend.add_rules_batch([rule(20), rule(30, set_id=123)])
    else:
        delete = backend._raw_del_rule

        def fail_old(index):
            if index == rec.rule_index:
                raise BackendError("delete rejected")
            delete(index)

        monkeypatch.setattr(backend, "_raw_del_rule", fail_old)
        with pytest.raises(BackendError, match="delete rejected"):
            if operation == "update":
                backend.update_rule(rec.rule_index, rule(20))
            else:
                backend.reorder_rules(assignments=[(rec.rule_index, 20)])
    assert specs(backend) == [rule()]


def test_mock_ttl_expiry_even_without_simulated_traffic(monkeypatch):
    monkeypatch.setattr("webui.backend.time.monotonic", lambda: 10)
    backend = MockBackend()
    backend.add_rule(rule(ttl=2))
    monkeypatch.setattr("webui.backend.time.monotonic", lambda: 13)
    assert not backend.list_rules()


def test_recovery_does_not_revive_expired_rules(monkeypatch):
    now = [100]
    monkeypatch.setattr("webui.backend.time.time", lambda: now[0])
    monkeypatch.setattr("webui.backend.time.monotonic", lambda: now[0])
    backend = MockBackend()
    backend.add_rule(rule(10, ttl=10))
    backend.add_rule(rule(20))
    now[0] += 5
    desired = backend.export_state()
    now[0] += 3
    recovered = MockBackend()
    recovered.restore_state(desired)
    assert recovered.list_rules()[0].stats.remaining_ttl_sec == 2
    now[0] += 3
    restarted = MockBackend()
    restarted.restore_state(desired)
    assert specs(restarted) == [rule(20)]


def test_sqlite_transaction_isolated_and_nested(store):
    store.save_kv("n", 0)

    def increment(_):
        with store.transaction():
            value = store.load_kv("n")
            with pytest.raises(ValueError):
                with store.transaction():
                    store.save_kv("n", -1)
                    raise ValueError("rollback inner only")
            assert store.load_kv("n") == value
            store.save_kv("n", value + 1)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(increment, range(30)))
    assert store.load_kv("n") == 30
    with pytest.raises(ValueError):
        with store.transaction():
            store.save_kv("n", -1)
            raise ValueError("rollback outer")
    assert store.load_kv("n") == 30


def test_migration_serializes_old_schema_openers(tmp_path):
    path = tmp_path / "old.sqlite"
    # incidents DDL from webui/storage.py at a310f4d (initial release).
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT, vip_id INTEGER, vip_name TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high', status TEXT NOT NULL DEFAULT 'active',
                trigger_metric TEXT NOT NULL, peak_pps REAL NOT NULL DEFAULT 0,
                peak_bps REAL NOT NULL DEFAULT 0, mitigation_summary TEXT NOT NULL DEFAULT '',
                auto_rule_indices_json TEXT NOT NULL DEFAULT '[]', started_at REAL NOT NULL, resolved_at REAL
            );
            INSERT INTO incidents (vip_name, trigger_metric, started_at) VALUES ('old', 'pps', 1);
        """)

    def open_old(_):
        db = ControlPlaneStore(path)
        try:
            assert db.get_incident(1)["auto_rule_spec"] is None
            assert db._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(open_old, range(4)))


def test_wal_switch_waits_for_conflicting_writer(tmp_path, monkeypatch):
    path = tmp_path / "old.sqlite"
    ControlPlaneStore(path).close()
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=DELETE").fetchone()
    # Skip the migration so only the journal-mode switch meets the writer.
    monkeypatch.setattr(ControlPlaneStore, "_init_schema", lambda self: None)
    reader = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    reader.execute("BEGIN IMMEDIATE")
    timer = threading.Timer(0.3, reader.close)
    timer.start()
    try:
        store = ControlPlaneStore(path)
        try:
            assert store._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        finally:
            store.close()
    finally:
        timer.join()


def test_corrupt_database_fails_without_replacing_file(tmp_path):
    path = tmp_path / "corrupt.sqlite"
    content = b"not sqlite data" * 64
    path.write_bytes(content)
    with pytest.raises(sqlite3.DatabaseError, match="not a database"):
        ControlPlaneStore(path)
    assert path.read_bytes() == content


def test_locked_store_does_not_commit_failed_write_after_unlock(store):
    external = sqlite3.connect(store.db_path)
    try:
        external.execute("BEGIN IMMEDIATE")
        store._conn.execute("PRAGMA busy_timeout=10")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            store.save_kv("failed", True)
        external.rollback()
        store.save_kv("ok", True)
        assert store.load_kv("ok") is True
        assert store.load_kv("failed") is None
    finally:
        external.close()


def test_failed_commit_leaves_no_pending_write(store):
    # A reader holding SHARED blocks only the commit (rollback-journal mode),
    # which is where execute-then-commit left writes pending on the connection.
    store._conn.execute("PRAGMA journal_mode=DELETE")
    store._conn.execute("PRAGMA busy_timeout=50")
    external = sqlite3.connect(store.db_path)
    try:
        external.execute("BEGIN")
        external.execute("SELECT count(*) FROM kv_state").fetchone()
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            store.save_kv("failed", True)
        external.rollback()
        store.save_kv("ok", True)
        assert store.load_kv("ok") is True
        assert store.load_kv("failed") is None
    finally:
        external.close()


def test_feed_store_error_compensates_successful_backend_update(monkeypatch, store):
    backend = MockBackend()
    feed = store.upsert_feed({"name": "deny", "ipset_name": "deny"})
    apply_threat_feed(feed, ["192.0.2.0/24"], backend, store)
    state = backend.export_state()

    def fail(*_):
        raise sqlite3.OperationalError("feed status write failed")

    monkeypatch.setattr(store, "update_feed_sync", fail)
    with pytest.raises(sqlite3.OperationalError, match="status write failed"):
        apply_threat_feed(feed, ["198.51.100.0/24"], backend, store)
    assert backend.export_state() == state
    assert store.list_ipset_entries("deny") == ["192.0.2.0/24"]


def test_feed_failure_keeps_previous_prefixes_and_sync_status(store):
    backend = MockBackend()
    feed = store.upsert_feed({"name": "deny", "ipset_name": "deny"})
    apply_threat_feed(feed, ["192.0.2.0/24"], backend, store)
    previous = store.get_feed(feed["id"])
    with pytest.raises(Exception, match="Invalid CIDR"):
        apply_threat_feed(feed, ["198.51.100.0/24", "invalid"], backend, store)
    assert backend.list_ipsets()[0]["entries"] == ["192.0.2.0/24"]
    assert store.list_ipset_entries("deny") == ["192.0.2.0/24"]
    assert store.get_feed(feed["id"]) == previous


def attack(backend, store, **kwargs):
    return evaluate_vip_anomalies(backend, store, simulated_telemetry={"vip": {"pps": 99}}, **kwargs)


def vip(store, **kwargs):
    return store.upsert_vip({"name": "vip", "cidr": "192.0.2.1/32", "pps_threshold": 1,
                             "auto_mitigate": True, **kwargs})


def test_incident_insert_failure_leaves_no_orphans(monkeypatch, store):
    backend = MockBackend()
    row = vip(store)

    def fail(**_):
        raise sqlite3.OperationalError("injected store failure")

    monkeypatch.setattr(store, "create_incident", fail)
    with pytest.raises(sqlite3.OperationalError):
        attack(backend, store)
    assert not backend.list_rules()
    assert not backend.get_scrub_config()["syn_cookie_enabled"]
    assert store.get_vip(row["id"])["status"] == "normal"


def test_resolve_backend_failure_keeps_incident_retryable(monkeypatch, store):
    backend = MockBackend()
    vip(store)
    incident, = attack(backend, store)["new_incidents"]
    delete = backend.delete_rule_if_matches

    def fail(*_):
        raise BackendError("unavailable")

    monkeypatch.setattr(backend, "delete_rule_if_matches", fail)
    with pytest.raises(BackendError, match="unavailable"):
        resolve_incident_and_withdraw(incident["id"], backend, store)
    assert store.get_incident(incident["id"])["status"] == "active"
    assert backend.get_scrub_config()["syn_cookie_enabled"]
    monkeypatch.setattr(backend, "delete_rule_if_matches", delete)
    resolve_incident_and_withdraw(incident["id"], backend, store)
    assert not backend.list_rules()


def test_active_incident_outside_recent_history_is_not_duplicated(store):
    backend = MockBackend()
    vip(store)
    incident, = attack(backend, store)["new_incidents"]
    for _ in range(100):
        row = store.create_incident(None, "history", "high", "pps", 2, 3, "")
        store.resolve_incident(row["id"])
    result = attack(backend, store)
    assert not result["new_incidents"]
    assert result["active_incidents"] == [incident]


def test_shared_vip_policer_survives_first_resolution(store):
    backend = MockBackend()
    row = vip(store)
    store.upsert_vip({**row, "name": "second"})
    result = evaluate_vip_anomalies(backend, store, simulated_telemetry={"vip": {"pps": 99}, "second": {"pps": 99}})
    first, second = result["new_incidents"]
    installed, = backend.list_rules()
    resolve_incident_and_withdraw(first["id"], backend, store)
    assert [r.rule_index for r in backend.list_rules()] == [installed.rule_index]
    resolve_incident_and_withdraw(second["id"], backend, store)
    assert not backend.list_rules()


def test_active_mitigation_rearms_after_ttl_when_still_over_threshold(monkeypatch, store):
    now = [100]
    monkeypatch.setattr("webui.backend.time.monotonic", lambda: now[0])
    backend = MockBackend()
    vip(store)
    inc, = attack(backend, store)["new_incidents"]
    assert len(backend.list_rules()) == 1
    now[0] += 901
    # A below-threshold sample does not create a new incident or rearm mitigation.
    assert not evaluate_vip_anomalies(backend, store)["new_incidents"]
    assert not backend.list_rules()
    assert not attack(backend, store)["new_incidents"]
    restored, = backend.list_rules()
    assert store.get_incident(inc["id"])["auto_rule_indices"] == [restored.rule_index]
    resolve_incident_and_withdraw(inc["id"], backend, store)
    assert not backend.list_rules()


def test_resolved_incident_cannot_withdraw_a_later_diversion(store):
    backend = MockBackend()
    vip(store, bgp_divert_enabled=True)
    prefixes = set()
    gobgp = SimpleNamespace(announce_prefix=lambda prefix, **_: prefixes.add(prefix),
                            withdraw_prefix=prefixes.remove)
    first, = attack(backend, store, gobgp=gobgp)["new_incidents"]
    resolve_incident_and_withdraw(first["id"], backend, store, gobgp=gobgp)
    second, = attack(backend, store, gobgp=gobgp)["new_incidents"]
    resolve_incident_and_withdraw(first["id"], backend, store, gobgp=gobgp)
    assert prefixes == {"192.0.2.1/32"}
    assert store.get_incident(second["id"])["status"] == "active"


def test_diversion_reapplies_after_daemon_restart_and_withdraws_original_vip(store):
    backend = MockBackend()
    row = vip(store, bgp_divert_enabled=True)
    store.upsert_bgp_peer({"name": "peer"})
    live = set()
    gobgp = SimpleNamespace(announce_prefix=lambda prefix, **_: live.add(prefix),
                            withdraw_prefix=live.remove,
                            list_unicast_rib=lambda: [{"prefix": prefix} for prefix in live])
    inc, = attack(backend, store, gobgp=gobgp)["new_incidents"]
    live.clear()
    attack(backend, store, gobgp=gobgp)
    assert live == {row["cidr"]}
    store.upsert_vip({**row, "cidr": "198.51.100.10/32"})
    live.add("198.51.100.10/32")  # independently announced
    resolve_incident_and_withdraw(inc["id"], backend, store, gobgp=gobgp)
    assert live == {"198.51.100.10/32"}


def test_gobgp_failure_is_not_recorded_as_announced_and_retries(store):
    backend = MockBackend()
    row = vip(store, bgp_divert_enabled=True)
    peer = store.upsert_bgp_peer({"name": "peer"})
    calls = []

    def announce(prefix, **_):
        calls.append(prefix)
        if len(calls) == 1:
            raise GoBGPError("gobgpd down")

    gobgp = SimpleNamespace(announce_prefix=announce)
    attack(backend, store, gobgp=gobgp)
    assert store.get_bgp_peer(peer["id"])["announced_prefixes"] == []
    result = attack(backend, store, gobgp=gobgp)
    assert result["new_incidents"] == []
    assert calls == [row["cidr"], row["cidr"]]
    assert store.get_bgp_peer(peer["id"])["announced_prefixes"] == [row["cidr"]]


@pytest.mark.parametrize("method", ["ingest", "rib"])
def test_flowspec_link_failure_rolls_back_rules_and_links(monkeypatch, store, method):
    backend = MockBackend()
    link = store.link_flowspec_rule

    def fail_second(index, *args, **kwargs):
        if index == 1:
            raise sqlite3.OperationalError("link write failed")
        return link(index, *args, **kwargs)

    monkeypatch.setattr(store, "link_flowspec_rule", fail_second)
    bodies = [rule(100).to_dict(), {**rule(101).to_dict(), "match": {"dst": "198.51.100.0/24"}}]
    with pytest.raises(sqlite3.OperationalError, match="link write failed"):
        if method == "ingest":
            ingest_bgp_flowspec_json({"rules": bodies}, backend, store=store)
        else:
            gobgp = SimpleNamespace(list_flowspec_rib=lambda: [{"rule": r} for r in bodies])
            sync_flowspec_from_gobgp(backend, gobgp, store=store)
    assert not backend.list_rules()
    assert store.list_flowspec_links() == {}


def test_failed_gobgp_withdraw_does_not_reallocate_local_rule(store):
    backend = MockBackend()
    vip(store, bgp_divert_enabled=True)
    gobgp = SimpleNamespace(announce_prefix=lambda *_, **__: None)
    incident, = attack(backend, store, gobgp=gobgp)["new_incidents"]
    before, = backend.list_rules()

    def down(_):
        raise GoBGPError("gobgpd down")

    gobgp.withdraw_prefix = down
    with pytest.raises(GoBGPError, match="gobgpd down"):
        resolve_incident_and_withdraw(incident["id"], backend, store, gobgp=gobgp)
    after, = backend.list_rules()
    assert after.rule_index == before.rule_index
    assert store.get_incident(incident["id"])["status"] == "active"
    gobgp.withdraw_prefix = lambda _: None
    resolve_incident_and_withdraw(incident["id"], backend, store, gobgp=gobgp)
    assert not backend.list_rules()


def test_flowspec_ingest_does_not_adopt_an_operator_rule(store):
    backend = MockBackend()
    record = backend.add_rule(rule(100))
    result = ingest_bgp_flowspec_json({"match": {"dst": "192.0.2.0/24"}}, backend, store=store)
    assert result["skipped_duplicates"] == 1
    assert store.get_flowspec_link(record.rule_index) is None
    assert specs(backend) == [rule(100)]


def test_lost_vpp_reply_does_not_replay_mutation(monkeypatch):
    calls = []
    desired = MockBackend().export_state()

    def lost(**_):
        calls.append("write")
        raise BrokenPipeError("stale socket")

    client = SimpleNamespace(api=SimpleNamespace(fastacl_rule_add=lost))
    backend = VPPBackend(vpp_client=client)
    with pytest.raises(BackendError):
        backend._raw_add_rule(rule())
    with pytest.raises(BackendError):
        backend._raw_add_rule(rule())
    assert calls == ["write"]
    seen = []
    monkeypatch.setattr(backend, "_apply_state", lambda state, **_: seen.append(state))
    backend.reconnect_and_reconcile(desired, vpp_client=SimpleNamespace(api=SimpleNamespace()))
    assert seen == [desired]


def test_reconnect_without_desired_state_reconnects_only(monkeypatch):
    seen = []
    backend = VPPBackend(vpp_client=SimpleNamespace(api=SimpleNamespace()))
    monkeypatch.setattr(backend, "_apply_state", lambda state, **_: seen.append(state))
    res = backend.reconnect_and_reconcile(None, vpp_client=SimpleNamespace(api=SimpleNamespace()))
    assert seen == []
    assert res == {"restored_rules": 0, "restored_ipsets": 0}
    assert not backend.recovery_required


def test_resolve_clears_its_diversion_intent(store):
    backend = MockBackend()
    vip(store, bgp_divert_enabled=True)
    gobgp = SimpleNamespace(announce_prefix=lambda *_, **__: None, withdraw_prefix=lambda _: None)
    incident, = attack(backend, store, gobgp=gobgp)["new_incidents"]
    key = f"incident_diversion:{incident['id']}"
    assert store.load_kv(key) is not None
    resolve_incident_and_withdraw(incident["id"], backend, store, gobgp=gobgp)
    assert store.load_kv(key) is None


def test_apply_desired_state_mirrors_entries_in_store(store):
    backend = MockBackend()
    sid = backend.create_ipset("block")["set_id"]
    backend.ipset_entry_add_del(sid, "192.0.2.0/24")
    backend.add_rule(rule(set_id=sid))
    state = backend.export_state()
    target = MockBackend()
    from webui.intelligence import apply_desired_state
    apply_desired_state(state, target, store)
    assert store.list_ipset_entries("block") == ["192.0.2.0/24"]
    assert specs(target) == [rule(set_id=next(s["set_id"] for s in target.list_ipsets() if s["name"] == "block"))]
    store.add_ipset_entry("block", "198.51.100.0/24")  # drift from an interrupted older restore
    apply_desired_state(state, target, store)
    assert store.list_ipset_entries("block") == ["192.0.2.0/24"]


# ---------------------------------------------------------------------------
# Drift between the committed store view and live (undumpable) IP sets
# ---------------------------------------------------------------------------

class _UndumpableEntriesBackend(MockBackend):
    """Simulates VPP: IP set entries cannot be listed, only counted."""

    def _ipset_entries(self, info):
        return None


def _live_set(backend, name):
    return next(s for s in backend.list_ipsets() if s["name"] == name)


def test_feed_sync_succeeds_with_unrelated_drifted_set(store):
    backend = _UndumpableEntriesBackend()
    feed = store.upsert_feed({"name": "deny", "ipset_name": "deny"})
    # An unrelated set drifted: live has two entries, the store's list one.
    sid = backend.create_ipset("other")["set_id"]
    backend.ipset_entry_add_del(sid, "192.0.2.0/24")
    backend.ipset_entry_add_del(sid, "203.0.113.0/24")
    store.add_ipset_entry("other", "192.0.2.0/24")

    res = apply_threat_feed(feed, ["198.51.100.0/24"], backend, store)

    assert res["synced_count"] == 1
    assert _live_set(backend, "deny")["entries"] == ["198.51.100.0/24"]
    assert store.list_ipset_entries("deny") == ["198.51.100.0/24"]
    assert _live_set(backend, "other")["n_entries"] == 2  # untouched, still drifted
    assert store.list_ipset_entries("other") == ["192.0.2.0/24"]


def test_feed_sync_heals_drifted_target_set(store):
    backend = _UndumpableEntriesBackend()
    feed = store.upsert_feed({"name": "deny", "ipset_name": "deny"})
    set_id = backend.create_ipset("deny")["set_id"]
    backend.ipset_entry_add_del(set_id, "192.0.2.0/24")   # live: two entries
    backend.ipset_entry_add_del(set_id, "203.0.113.0/24")
    store.add_ipset_entry("deny", "192.0.2.0/24")        # store: one -> drifted

    apply_threat_feed(feed, ["198.51.100.0/24"], backend, store)

    deny = _live_set(backend, "deny")
    assert deny["n_entries"] == 1
    assert deny["entries"] == ["198.51.100.0/24"]
    assert store.list_ipset_entries("deny") == ["198.51.100.0/24"]


def test_feed_sync_failure_rolls_back_drifted_set_to_store_entries(monkeypatch, store):
    backend = _UndumpableEntriesBackend()
    feed = store.upsert_feed({"name": "deny", "ipset_name": "deny"})
    set_id = backend.create_ipset("deny")["set_id"]
    backend.ipset_entry_add_del(set_id, "192.0.2.0/24")   # live drifted vs the store
    backend.ipset_entry_add_del(set_id, "203.0.113.0/24")
    store.add_ipset_entry("deny", "192.0.2.0/24")

    def fail(*_):
        raise sqlite3.OperationalError("sync status write failed")

    monkeypatch.setattr(store, "update_feed_sync", fail)
    with pytest.raises(sqlite3.OperationalError, match="status write failed"):
        apply_threat_feed(feed, ["198.51.100.0/24"], backend, store)

    assert _live_set(backend, "deny")["entries"] == ["192.0.2.0/24"]
    assert store.list_ipset_entries("deny") == ["192.0.2.0/24"]


def test_reconcile_heals_drifted_ipset_entries():
    backend = _UndumpableEntriesBackend()
    set_id = backend.create_ipset("block")["set_id"]
    backend.ipset_entry_add_del(set_id, "192.0.2.0/24")
    backend.ipset_entry_add_del(set_id, "203.0.113.0/24")  # live drift: extra entry
    backend.add_rule(rule(set_id=set_id))
    desired = {
        "ipsets": [{"name": "block", "set_id": set_id, "is_ip6": False, "entries": ["192.0.2.0/24"]}],
        "rules": [rule(set_id=set_id).to_dict()],
        "scrub": {},
    }

    backend.restore_state(desired)

    assert _live_set(backend, "block")["entries"] == ["192.0.2.0/24"]
    assert specs(backend) == [rule(set_id=set_id)]


class _FakeVppApi:
    """Minimal live-VPP double for recovery: IP sets by count, entries undumpable."""

    def __init__(self):
        self.next_id = 0
        self.ipsets = {}

    def fastacl_ipset_dump(self):
        return [
            SimpleNamespace(set_id=sid, name=i["name"], is_ip6=i["is_ip6"], n_entries=len(i["entries"]))
            for sid, i in self.ipsets.items()
        ]

    def fastacl_ipset_create(self, name, is_ip6):
        sid = self.next_id
        self.next_id += 1
        self.ipsets[sid] = {"name": name, "is_ip6": bool(is_ip6), "entries": set()}
        return SimpleNamespace(retval=0, set_id=sid)

    def fastacl_ipset_clear(self, set_id):
        self.ipsets[set_id]["entries"].clear()
        return SimpleNamespace(retval=0)

    def fastacl_ipset_entry_add_del(self, set_id, is_add, prefix):
        entries = self.ipsets[set_id]["entries"]
        (entries.add if is_add else entries.discard)(str(ipaddress.ip_network(prefix, strict=False)))
        return SimpleNamespace(retval=0)

    def fastacl_ipset_del(self, set_id):
        del self.ipsets[set_id]
        return SimpleNamespace(retval=0)

    def fastacl_rule_dump(self):
        return []

    def fastacl_scrub_config_get(self):
        return SimpleNamespace(
            retval=0, syn_cookie_enabled=0, dns_tc_enabled=0, udp_knock_enabled=0, tunnel_decap_enabled=0,
            verified_ttl_sec=300, syn_dst_ipset_id=IPSET_NONE, dns_dst_ipset_id=IPSET_NONE,
            udp_knock_dst_ipset_id=IPSET_NONE, udp_knock_window_ms=5000,
        )


def test_reconnect_and_reconcile_heals_drifted_ipset():
    fake = _FakeVppApi()
    fake.ipsets[0] = {"name": "block", "is_ip6": False, "entries": {"192.0.2.0/24", "203.0.113.0/24"}}
    fake.next_id = 1
    backend = VPPBackend(vpp_client=SimpleNamespace(api=fake))
    desired = {
        "ipsets": [{"name": "block", "set_id": 0, "is_ip6": False, "entries": ["192.0.2.0/24"]}],
        "rules": [],
        "scrub": {},
    }

    backend.reconnect_and_reconcile(desired, vpp_client=SimpleNamespace(api=fake))

    assert fake.ipsets[0]["entries"] == {"192.0.2.0/24"}
    assert not backend.recovery_required


A, B, FOREIGN = "10.1.0.0/16", "10.2.0.0/16", "10.9.0.0/16"


def _drifted(kind):
    """A backend with sets "block" and "other": each lists A, and another client added FOREIGN."""
    if kind == "mock":
        backend = _UndumpableEntriesBackend()
        live = backend._ipsets
    else:
        fake = _FakeVppApi()
        backend = VPPBackend(vpp_client=SimpleNamespace(api=fake))
        live = fake.ipsets
    for name in ("block", "other"):
        sid = backend.create_ipset(name)["set_id"]
        backend.ipset_entry_add_del(sid, A)
        live[sid]["entries"].add(FOREIGN)
    return backend, live


def _entries(live):
    return {s["name"]: s["entries"] for s in live.values()}


COMMITTED = {"block": [A], "other": [A]}


@pytest.mark.parametrize("kind", ["mock", "vpp"])
def test_rollback_leaves_sets_it_did_not_write(kind):
    backend, live = _drifted(kind)

    with pytest.raises(BackendError, match="later step"):
        with backend.configuration_transaction(ipset_entries_map=COMMITTED):
            backend.ipset_entry_add_del(backend.create_ipset("new")["set_id"], B)
            raise BackendError("later step failed")

    assert _entries(live) == {"block": {A, FOREIGN}, "other": {A, FOREIGN}}


def test_rollback_leaves_an_untouched_set_whose_count_matches():
    """After a web UI restart nothing is known of a set but its count."""
    fake = _FakeVppApi()
    fake.ipsets[0] = {"name": "block", "is_ip6": False, "entries": {FOREIGN}}
    fake.next_id = 1
    backend = VPPBackend(vpp_client=SimpleNamespace(api=fake))

    with pytest.raises(BackendError, match="later step"):
        with backend.configuration_transaction(ipset_entries_map={"block": [A]}):
            backend.create_ipset("new")
            raise BackendError("later step failed")

    assert _entries(fake.ipsets) == {"block": {FOREIGN}}


def test_rollback_leaves_an_untouched_set_changed_meanwhile():
    """The set was listable when the transaction began, and its count is listable again after."""
    backend, live = _drifted("vpp")
    live[0]["entries"].discard(FOREIGN)

    with pytest.raises(BackendError, match="later step"):
        with backend.configuration_transaction(ipset_entries_map=COMMITTED):
            live[0]["entries"].clear()
            raise BackendError("later step failed")

    assert _entries(live)["block"] == set()


def _recreate(backend):
    backend.delete_ipset(0)
    backend.ipset_entry_add_del(backend.create_ipset("block")["set_id"], B)


@pytest.mark.parametrize("kind", ["mock", "vpp"])
@pytest.mark.parametrize("change", [
    lambda b: b.ipset_entry_add_del(0, B),
    lambda b: b.ipset_entry_add_del(0, A, is_add=False),
    lambda b: b.clear_ipset(0),
    lambda b: b.delete_ipset(0),
    _recreate,
], ids=["add", "del", "clear", "delete", "recreate"])
def test_rollback_restores_a_drifted_set_it_wrote(kind, change):
    backend, live = _drifted(kind)

    with pytest.raises(BackendError, match="later step"):
        with backend.configuration_transaction(ipset_entries_map=COMMITTED):
            change(backend)
            raise BackendError("later step failed")

    assert _entries(live) == {"block": {A}, "other": {A, FOREIGN}}


def test_rollback_rebinds_rules_to_a_recreated_set_beside_an_untouched_one():
    backend, live = _drifted("mock")
    backend.add_rule(rule(10, set_id=0))
    backend.add_rule(rule(20, set_id=1))
    backend.set_scrub_config({"syn_dst_ipset_id": 0, "dns_dst_ipset_id": 1})

    with pytest.raises(BackendError, match="later step"):
        with backend.configuration_transaction(ipset_entries_map=COMMITTED):
            backend.set_scrub_config({"syn_dst_ipset_id": None})
            backend.delete_all_rules()
            backend.delete_ipset(0)
            raise BackendError("later step failed")

    block = _live_set(backend, "block")["set_id"]
    assert block != 0
    assert specs(backend) == [rule(10, set_id=block), rule(20, set_id=1)]
    scrub = backend.get_scrub_config()
    assert (scrub["syn_dst_ipset_id"], scrub["dns_dst_ipset_id"]) == (block, 1)
    assert _entries(live) == {"block": {A}, "other": {A, FOREIGN}}


@pytest.mark.parametrize("kind", ["mock", "vpp"])
def test_nested_rollbacks_each_restore_the_sets_they_cover(kind):
    backend, live = _drifted(kind)

    with pytest.raises(BackendError, match="outer step"):
        with backend.configuration_transaction(ipset_entries_map=COMMITTED):
            with backend.configuration_transaction(ipset_entries_map=COMMITTED):
                backend.ipset_entry_add_del(0, B)
            with pytest.raises(BackendError, match="inner step"):
                with backend.configuration_transaction(ipset_entries_map=COMMITTED):
                    backend.create_ipset("new")
                    raise BackendError("inner step failed")
            # The inner transaction did not write "block"; the outer one did.
            assert _entries(live) == {"block": {A, B, FOREIGN}, "other": {A, FOREIGN}}
            raise BackendError("outer step failed")

    assert _entries(live) == {"block": {A}, "other": {A, FOREIGN}}


@pytest.mark.parametrize("failure, entries", [
    ("refused", {A, FOREIGN}),      # VPP answered that it changed nothing
    ("unencodable", {A, FOREIGN}),  # vpp_papi sent nothing
    ("unreadable", {A}),            # sent and applied, but the reply could not be read
])
def test_rollback_after_a_failed_entry_write(monkeypatch, failure, entries):
    backend, live = _drifted("vpp")
    api = backend._vpp.api
    write = api.fastacl_ipset_entry_add_del

    def fail_once(**kwargs):
        monkeypatch.setattr(api, "fastacl_ipset_entry_add_del", write)
        if failure == "refused":
            return SimpleNamespace(retval=-7)
        if failure == "unencodable":
            raise ValueError("cannot pack")
        write(**kwargs)
        raise RuntimeError("cannot decode the reply")

    monkeypatch.setattr(api, "fastacl_ipset_entry_add_del", fail_once)
    with pytest.raises((BackendError, ValueError, RuntimeError)) as caught:
        with backend.configuration_transaction(ipset_entries_map=COMMITTED):
            backend.ipset_entry_add_del(0, B)

    assert not isinstance(caught.value, RecoveryRequiredError)
    assert _entries(live) == {"block": entries, "other": {A, FOREIGN}}


# ---------------------------------------------------------------------------
# A set keeps the entries it is to keep while its contents are replaced
# ---------------------------------------------------------------------------

C = "10.3.0.0/16"


class _WatchedVppApi(_FakeVppApi):
    """Records the writes to IP sets, and the entries of the first set after each of them."""

    def __init__(self, *entries):
        super().__init__()
        self.ipsets[0] = {"name": "deny", "is_ip6": False, "entries": set(entries)}
        self.next_id = 1
        self.forget()

    def forget(self):
        self.writes, self.seen, self.fail_at = [], [], None

    def _done(self, *write):
        self.writes.append(write)
        self.seen.append(set(self.ipsets[0]["entries"]))
        return SimpleNamespace(retval=0)

    def fastacl_ipset_clear(self, set_id):
        super().fastacl_ipset_clear(set_id)
        return self._done("clear")

    def fastacl_ipset_entry_add_del(self, set_id, is_add, prefix):
        if len(self.writes) == self.fail_at:
            self.fail_at = None
            return SimpleNamespace(retval=-1)
        super().fastacl_ipset_entry_add_del(set_id, is_add, prefix)
        return self._done("add" if is_add else "del", prefix)


def _after_a_restart(fake):
    """The backend of a web UI started while VPP ran on: it knows only how many entries a set has."""
    fake.forget()
    return VPPBackend(vpp_client=SimpleNamespace(api=fake))


def _watched_feed(store, *entries, live=None):
    fake = _WatchedVppApi(*(entries if live is None else live))
    store.replace_ipset_entries("deny", list(entries))
    return fake, store.upsert_feed({"name": "deny", "ipset_name": "deny"})


def test_feed_sync_after_a_restart_never_lets_a_listed_source_through(store):
    fake, feed = _watched_feed(store, A, B)
    backend = _after_a_restart(fake)

    apply_threat_feed(feed, [A, B], backend, store)
    assert fake.seen and all(seen == {A, B} for seen in fake.seen)

    fake.forget()
    apply_threat_feed(feed, [A, B], backend, store)
    assert fake.writes == []
    apply_threat_feed(feed, [B, C], backend, store)
    assert fake.writes == [("add", C), ("del", A)]


def test_feed_sync_of_a_changed_feed_after_a_restart_adds_before_it_removes(store):
    fake, feed = _watched_feed(store, A, B)

    apply_threat_feed(feed, [B, C], _after_a_restart(fake), store)

    assert fake.writes == [("add", B), ("add", C), ("del", A)]
    assert fake.ipsets[0]["entries"] == {B, C} and store.list_ipset_entries("deny") == [B, C]


def test_feed_sync_into_a_set_empty_at_the_restart_remembers_its_entries(store):
    fake, feed = _watched_feed(store)
    backend = _after_a_restart(fake)
    apply_threat_feed(feed, [A, B], backend, store)
    fake.forget()
    apply_threat_feed(feed, [A, C], backend, store)
    assert fake.writes == [("add", C), ("del", B)]


def test_feed_sync_clears_a_set_only_once_for_entries_of_another_program(store):
    fake, feed = _watched_feed(store, A, live=(A, FOREIGN))
    backend = _after_a_restart(fake)
    apply_threat_feed(feed, [A, B], backend, store)
    assert fake.ipsets[0]["entries"] == {A, B}
    assert fake.writes.count(("clear",)) == 1
    fake.forget()
    apply_threat_feed(feed, [A, B], backend, store)
    assert fake.writes == []


@pytest.mark.parametrize("step", range(4))
def test_feed_sync_that_fails_after_a_restart_keeps_the_old_entries(store, step):
    fake, feed = _watched_feed(store, A, B, C)
    backend = _after_a_restart(fake)
    fake.fail_at = step  # adds B, FOREIGN, then removes A, C

    with pytest.raises(BackendError, match="rv=-1") as caught:
        apply_threat_feed(feed, [B, FOREIGN], backend, store)

    assert not isinstance(caught.value, RecoveryRequiredError)
    assert fake.ipsets[0]["entries"] == {A, B, C} and store.list_ipset_entries("deny") == [A, B, C]
    assert ("clear",) not in fake.writes and all(B in seen for seen in fake.seen)


def test_feed_sync_the_store_refuses_keeps_the_old_entries(monkeypatch, store):
    fake, feed = _watched_feed(store, A, B)
    backend = _after_a_restart(fake)

    def fail(*_):
        raise sqlite3.OperationalError("sync status write failed")

    monkeypatch.setattr(store, "update_feed_sync", fail)
    with pytest.raises(sqlite3.OperationalError, match="status write failed"):
        apply_threat_feed(feed, [B, C], backend, store)

    assert fake.ipsets[0]["entries"] == {A, B}
    assert ("clear",) not in fake.writes and all(B in seen for seen in fake.seen)


def test_a_failed_change_after_a_restart_takes_back_only_what_it_wrote():
    fake = _WatchedVppApi(A, B)
    backend = _after_a_restart(fake)

    with pytest.raises(BackendError, match="later step"):
        with backend.configuration_transaction(ipset_entries_map={"deny": [A, B]}):
            with backend.configuration_transaction(ipset_entries_map={"deny": [A, B]}):
                backend.ipset_entry_add_del(0, C)
            raise BackendError("later step failed")

    assert fake.ipsets[0]["entries"] == {A, B}
    assert all({A, B} <= seen for seen in fake.seen)


@pytest.mark.parametrize("stored", [[A], [A, "nonsense"]])
def test_a_restore_over_a_set_of_another_size_keeps_the_entries_it_shares(stored):
    fake = _WatchedVppApi(A, B)
    state = {"ipsets": [{"name": "deny", "set_id": 0, "entries": [A, B, C]}], "rules": []}
    _after_a_restart(fake).restore_state(state, ipset_entries_map={"deny": stored})
    assert fake.ipsets[0]["entries"] == {A, B, C}
    assert all({A, B} <= seen for seen in fake.seen)


def test_a_recovery_from_a_lost_connection_keeps_the_entries_vpp_still_has():
    fake = _WatchedVppApi(A, B)
    backend = _after_a_restart(fake)
    state = {"ipsets": [{"name": "deny", "set_id": 0, "entries": [A, B]}], "rules": []}
    backend.reconnect_and_reconcile(state, vpp_client=SimpleNamespace(api=fake))
    assert fake.seen and all(seen == {A, B} for seen in fake.seen)


def test_entries_matched_only_by_number_are_not_taken_for_known(store):
    """A restore may go by the number, but the next sync still finds another program's entry."""
    fake, feed = _watched_feed(store, A, B, live=(A, FOREIGN))
    backend = _after_a_restart(fake)
    state = {"ipsets": [{"name": "deny", "set_id": 0, "entries": [A, B]}], "rules": []}
    backend.restore_state(state, ipset_entries_map={"deny": [A, B]})
    apply_threat_feed(feed, [A, B], backend, store)
    assert fake.ipsets[0]["entries"] == {A, B}


def test_snapshot_round_trips_ttl_and_ipset_rules():
    source = MockBackend()
    sid = source.create_ipset("block")["set_id"]
    source.ipset_entry_add_del(sid, "192.0.2.0/24")
    source.add_rule(rule(set_id=sid))
    source.add_rule(rule(20, ttl=600))
    state = source.export_state()
    # The snapshot carries a TTL deadline per rule; unknown-key rejection in
    # RuleSpec.from_dict must not break restoring it (or the IP set reference).
    assert any("expires_at" in r for r in state["rules"])

    dest = MockBackend()
    dest.create_ipset("spare")  # shift live IP set IDs vs the snapshot
    dest.restore_state(state)

    rules = {r.order: r for r in dest.list_rules()}
    dest_sid = next(s["set_id"] for s in dest.list_ipsets() if s["name"] == "block")
    assert rules[10].match.dst_ipset_id == dest_sid
    assert 0 < rules[20].stats.remaining_ttl_sec <= 600
    block = next(s for s in dest.list_ipsets() if s["name"] == "block")
    assert block["entries"] == ["192.0.2.0/24"]
