# SPDX-License-Identifier: Apache-2.0
"""Tests for the Web UI's periodic control-plane automation."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from webui import storage
from webui.__main__ import build_parser
from webui.auth import AuthManager
from webui.backend import MockBackend
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore


@pytest.fixture
def automation_components():
    store = ControlPlaneStore(":memory:")
    backend = MockBackend(demo=False, simulate_traffic=False)
    auth = AuthManager("admin", "s3cret-pass", secret_key="unit-test-secret")
    try:
        yield {"store": store, "backend": backend, "auth": auth}
    finally:
        backend.close()
        store.close()


def _add_feed(store, name, **settings):
    return store.upsert_feed(
        {"name": name, "ipset_name": name, "inline_cidrs": "203.0.113.40/32", **settings}
    )["id"]


def test_automation_evaluates_live_counters_and_syncs_only_due_feeds(automation_components, monkeypatch):
    store = automation_components["store"]
    backend = automation_components["backend"]
    get_counters = backend.get_counters
    monkeypatch.setattr(backend, "get_counters", lambda: {**get_counters(), "total_pps": 1000})
    vip = store.upsert_vip(
        {
            "name": "vip-web", "cidr": "198.51.100.10/32", "pps_threshold": 100,
            "auto_mitigate": True, "syn_cookie_on_attack": True,
        }
    )
    due = _add_feed(store, "never-synced")
    expired = _add_feed(store, "expired", interval_sec=60)
    fresh = _add_feed(store, "fresh", interval_sec=3600)
    disabled = _add_feed(store, "disabled", enabled=False)
    old_time = time.time() - 120
    with monkeypatch.context() as patch:
        patch.setattr(storage, "time", SimpleNamespace(time=lambda: old_time))
        store.update_feed_sync(expired, "ok", 1)
    store.update_feed_sync(fresh, "ok", 1)
    fresh_sync = store.get_feed(fresh)["last_sync_at"]

    # Observe completion after audit and desired state are already written.
    synced = threading.Event()
    record_audit = store.record_audit

    def audit(actor, role, action, target, details=None):
        result = record_audit(actor, role, action, target, details)
        if action == "feed.sync" and target == "never-synced":
            synced.set()
        return result

    monkeypatch.setattr(store, "record_audit", audit)
    with FastACLWebServer(("127.0.0.1", 0), automation_interval=0.05, **automation_components):
        assert synced.wait(2), "periodic feed sync did not complete"

    incidents = store.list_incidents()
    assert len(incidents) == 1
    assert incidents[0]["vip_id"] == vip["id"] and incidents[0]["status"] == "active"
    assert incidents[0]["peak_pps"] == 1000
    assert incidents[0]["auto_rule_indices"]
    assert backend.get_scrub_config()["syn_cookie_enabled"] is True
    assert store.get_feed(due)["last_sync_at"] >= fresh_sync
    assert store.get_feed(expired)["last_sync_at"] > old_time
    assert store.get_feed(fresh)["last_sync_at"] == fresh_sync
    assert store.get_feed(disabled)["last_sync_at"] is None
    expected_ipsets = {name: ["203.0.113.40/32"] for name in ("never-synced", "expired")}
    assert {s["name"]: s["entries"] for s in backend.list_ipsets()} == expected_ipsets
    assert {s["name"]: s["entries"] for s in store.load_kv("desired_state")["ipsets"]} == expected_ipsets
    assert {(row["actor"], row["action"]) for row in store.list_audit()} == {
        ("system", "anomaly.triggered"), ("system", "feed.sync"),
    }


def test_automation_recovers_from_cycle_and_feed_errors(automation_components, monkeypatch, caplog):
    store = automation_components["store"]
    good_feed = _add_feed(store, "good")
    # Newer IDs come first, so this feed raises before the good feed syncs.
    _add_feed(store, "bad", url="file:///unused", inline_cidrs="")
    synced = threading.Event()
    list_feeds = store.list_feeds
    sync_status = store.update_feed_sync

    def fail_first_cycle():
        monkeypatch.setattr(store, "list_feeds", list_feeds)
        raise RuntimeError("unexpected cycle failure")

    def mark_synced(feed_id, status, count):
        sync_status(feed_id, status, count)
        if feed_id == good_feed:
            synced.set()

    monkeypatch.setattr(store, "list_feeds", fail_first_cycle)
    monkeypatch.setattr(store, "update_feed_sync", mark_synced)
    with FastACLWebServer(("127.0.0.1", 0), automation_interval=0.05, **automation_components) as server:
        assert synced.wait(2), "worker did not recover to sync the good feed"
        assert server._automation_thread.is_alive()
    assert not server._automation_thread.is_alive()
    assert "Automation cycle failed (RuntimeError)" in caplog.text
    assert "failed (ValidationError)" in caplog.text


@pytest.mark.parametrize("use_shutdown", [True, False])
def test_automation_shutdown_wakes_and_joins_worker(automation_components, use_shutdown):
    with FastACLWebServer(("127.0.0.1", 0), automation_interval=60, **automation_components) as server:
        worker = server._automation_thread
        assert worker.is_alive()
        start = time.monotonic()
        if use_shutdown:
            http_thread = server.start_background()
            server.shutdown()
            http_thread.join(timeout=1)
            assert not http_thread.is_alive()
        else:
            server.server_close()
        assert time.monotonic() - start < 1
        assert not worker.is_alive()


def test_zero_automation_interval_starts_no_worker(automation_components):
    with FastACLWebServer(("127.0.0.1", 0), automation_interval=0, **automation_components) as server:
        assert server._automation_thread is None


def test_automation_interval_cli_default_env_and_override(monkeypatch):
    monkeypatch.delenv("FASTACL_UI_AUTOMATION_INTERVAL", raising=False)
    assert build_parser().parse_args([]).automation_interval == 10
    monkeypatch.setenv("FASTACL_UI_AUTOMATION_INTERVAL", "0.5")
    parser = build_parser()
    assert parser.parse_args([]).automation_interval == 0.5
    assert parser.parse_args(["--automation-interval", "0"]).automation_interval == 0
