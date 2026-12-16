# SPDX-License-Identifier: Apache-2.0
"""Tests for restoring the scrub modes enabled by incident automation."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from webui.backend import MockBackend
from webui.intelligence import evaluate_vip_anomalies, resolve_incident_and_withdraw
from webui.storage import ControlPlaneStore


@pytest.fixture
def control_plane():
    store = ControlPlaneStore(":memory:")
    backend = MockBackend(demo=False, simulate_traffic=False)
    try:
        yield backend, store
    finally:
        backend.close()
        store.close()


def _attack(backend, store, host=10, **settings):
    name = f"vip-{host}"
    store.upsert_vip({
        "name": name,
        "cidr": f"198.51.100.{host}/32",
        "pps_threshold": 100,
        "auto_mitigate": True,
        **settings,
    })
    result = evaluate_vip_anomalies(backend, store, simulated_telemetry={name: {"pps": 1000}})
    incident, = result["new_incidents"]
    return incident


@pytest.mark.parametrize("mode", ["syn_cookie", "dns_tc", "udp_knock"])
def test_resolve_disables_scrub_enabled_by_incident(control_plane, mode):
    backend, store = control_plane
    key = f"{mode}_enabled"
    assert backend.get_scrub_config()[key] is False
    incident = _attack(backend, store, **{"syn_cookie_on_attack": False, f"{mode}_on_attack": True})
    assert backend.get_scrub_config()[key] is True

    result = resolve_incident_and_withdraw(incident["id"], backend, store)

    assert backend.get_scrub_config()[key] is False
    assert incident["auto_scrub_modes"] == [key]
    assert result["incident"]["status"] == "resolved"
    assert result["reverted_scrub"] == [key]
    assert result["kept_scrub"] == []


def test_operator_enabled_scrub_is_never_written(control_plane):
    backend, store = control_plane
    backend.set_scrub_config({"syn_cookie_enabled": True})

    with patch.object(backend, "set_scrub_config", wraps=backend.set_scrub_config) as set_scrub:
        incident = _attack(backend, store)
        result = resolve_incident_and_withdraw(incident["id"], backend, store)
        set_scrub.assert_not_called()

    assert backend.get_scrub_config()["syn_cookie_enabled"] is True
    assert incident["auto_scrub_modes"] == []
    assert result["reverted_scrub"] == []
    assert result["kept_scrub"] == []


def test_resolve_transfers_scrub_to_another_active_incident(control_plane):
    backend, store = control_plane
    first = _attack(backend, store, host=10)
    second = _attack(backend, store, host=11)

    # Active incidents must be considered even when outside the recent history limit.
    for _ in range(200):
        old = store.create_incident(None, "old", "high", "pps", 1000, 0, "")
        store.resolve_incident(old["id"])

    with patch.object(backend, "set_scrub_config", wraps=backend.set_scrub_config) as set_scrub:
        first_result = resolve_incident_and_withdraw(first["id"], backend, store)
        set_scrub.assert_not_called()
    assert backend.get_scrub_config()["syn_cookie_enabled"] is True
    assert first["auto_scrub_modes"] == ["syn_cookie_enabled"]
    assert second["auto_scrub_modes"] == []
    assert store.get_incident(second["id"])["auto_scrub_modes"] == ["syn_cookie_enabled"]
    assert first_result["reverted_scrub"] == []
    assert first_result["kept_scrub"] == ["syn_cookie_enabled"]

    second_result = resolve_incident_and_withdraw(second["id"], backend, store)
    assert backend.get_scrub_config()["syn_cookie_enabled"] is False
    assert second_result["reverted_scrub"] == ["syn_cookie_enabled"]
    assert second_result["kept_scrub"] == []

    backend.set_scrub_config({"syn_cookie_enabled": True})
    repeated = resolve_incident_and_withdraw(first["id"], backend, store)
    assert repeated["reverted_scrub"] == []
    assert backend.get_scrub_config()["syn_cookie_enabled"] is True


def test_resolve_keeps_only_modes_requested_by_other_auto_mitigating_vips(control_plane):
    backend, store = control_plane
    first = _attack(backend, store, udp_knock_on_attack=True)
    second = _attack(backend, store, host=11, syn_cookie_on_attack=False, udp_knock_on_attack=True)
    alert_only = _attack(backend, store, host=12, auto_mitigate=False)

    result = resolve_incident_and_withdraw(first["id"], backend, store)

    assert result["reverted_scrub"] == ["syn_cookie_enabled"]
    assert result["kept_scrub"] == ["udp_knock_enabled"]
    assert store.get_incident(second["id"])["auto_scrub_modes"] == ["udp_knock_enabled"]
    assert store.get_incident(alert_only["id"])["auto_scrub_modes"] == []
    scrub = backend.get_scrub_config()
    assert scrub["syn_cookie_enabled"] is False
    assert scrub["udp_knock_enabled"] is True


def test_resolve_reverts_only_the_mode_automation_enabled(control_plane):
    backend, store = control_plane
    backend.set_scrub_config({"dns_tc_enabled": True})

    with patch.object(backend, "set_scrub_config", wraps=backend.set_scrub_config) as set_scrub:
        incident = _attack(backend, store, dns_tc_on_attack=True)
        set_scrub.assert_called_once_with({"syn_cookie_enabled": True})

    assert store.list_incidents()[0]["auto_scrub_modes"] == ["syn_cookie_enabled"]
    assert backend.get_scrub_config()["syn_cookie_enabled"] is True
    result = resolve_incident_and_withdraw(incident["id"], backend, store)

    scrub = backend.get_scrub_config()
    assert scrub["syn_cookie_enabled"] is False
    assert scrub["dns_tc_enabled"] is True
    assert result["reverted_scrub"] == ["syn_cookie_enabled"]
    assert result["kept_scrub"] == []


def test_legacy_incident_migrates_without_scrub_ownership(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript("""
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vip_id INTEGER,
                vip_name TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high',
                status TEXT NOT NULL DEFAULT 'active',
                trigger_metric TEXT NOT NULL,
                peak_pps REAL NOT NULL DEFAULT 0,
                peak_bps REAL NOT NULL DEFAULT 0,
                mitigation_summary TEXT NOT NULL DEFAULT '',
                auto_rule_indices_json TEXT NOT NULL DEFAULT '[]',
                started_at REAL NOT NULL,
                resolved_at REAL
            );
            INSERT INTO incidents (vip_name, trigger_metric, started_at)
            VALUES ('legacy-vip', 'pps', 1);
        """)
    finally:
        conn.close()

    store = ControlPlaneStore(str(db_path))
    backend = MockBackend(demo=False, simulate_traffic=False)
    try:
        backend.set_scrub_config({"syn_cookie_enabled": True})
        assert store.get_incident(1)["auto_scrub_modes"] == []
        assert store.list_incidents()[0]["auto_scrub_modes"] == []
        result = resolve_incident_and_withdraw(1, backend, store)
        assert result["incident"]["status"] == "resolved"
        assert result["reverted_scrub"] == []
        assert result["kept_scrub"] == []
        assert backend.get_scrub_config()["syn_cookie_enabled"] is True
    finally:
        backend.close()
        store.close()
