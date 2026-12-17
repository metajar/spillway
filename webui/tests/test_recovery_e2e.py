# SPDX-License-Identifier: Apache-2.0
"""End-to-end recovery & failure-handling tests for the Web UI HTTP server (mock backend).

The mock backend cannot lose its socket, so these tests drive a MockBackend
wrapped to fence exactly like VPPBackend: once the "socket" is lost every API
call raises RecoveryRequiredError, and reconnect_and_reconcile() is the only
way back. Everything above that (503 mapping, background recovery, desired
state re-push, orphan removal, automation survival) is the real server code.
"""

from __future__ import annotations

import http.cookiejar
import json
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import webui.__main__ as webui_main
from webui.auth import AuthManager
from webui.backend import MockBackend, RecoveryRequiredError
from webui.models import RuleSpec
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore


# ---------------------------------------------------------------------------
# HTTP test helper
# ---------------------------------------------------------------------------

class HttpClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))

    def request(
        self,
        method: str,
        path: str,
        body: object | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, object, dict[str, str]]:
        hdrs = dict(headers or {})
        if method in {"POST", "PUT", "DELETE"}:
            hdrs.setdefault("Origin", self.base_url)
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, method=method, headers=hdrs
        )
        try:
            with self.opener.open(req) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                parsed = json.loads(raw.decode("utf-8")) if "json" in ctype else raw.decode("utf-8")
                return resp.status, parsed, dict(resp.headers.items())
        except urllib.error.HTTPError as err:
            raw = err.read()
            ctype = err.headers.get("Content-Type", "")
            parsed = json.loads(raw.decode("utf-8")) if "json" in ctype else raw.decode("utf-8")
            return err.code, parsed, dict(err.headers.items())


def _wait_until(predicate, timeout: float = 10.0, message: str = "condition") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {message}")


# ---------------------------------------------------------------------------
# Mock backend that fences like VPPBackend
# ---------------------------------------------------------------------------

def _gated(fn):
    def wrapper(self, *args, **kwargs):
        if self.fenced or not self.socket_up:
            self.fenced = True
            raise RecoveryRequiredError("VPP API connection lost; operation outcome is unknown")
        return fn(self, *args, **kwargs)

    return wrapper


class SocketLossBackend(MockBackend):
    """MockBackend whose API "socket" can die and come back.

    socket_up=False simulates a down VPP: every API call fails and fences the
    backend (like VPPBackend._api_call invalidating its client).
    reconnect_and_reconcile() reconnects only when the socket is back and then
    re-pushes the committed desired state.
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.socket_up = True
        self.fenced = False
        self.reconnects = 0

    @property
    def recovery_required(self) -> bool:
        return self.fenced

    _raw_dump_rules = _gated(MockBackend._raw_dump_rules)
    _raw_add_rule = _gated(MockBackend._raw_add_rule)
    _raw_add_batch = _gated(MockBackend._raw_add_batch)
    _raw_del_rule = _gated(MockBackend._raw_del_rule)
    _raw_del_all_rules = _gated(MockBackend._raw_del_all_rules)
    get_counters = _gated(MockBackend.get_counters)
    get_engine_status = _gated(MockBackend.get_engine_status)
    list_ipsets = _gated(MockBackend.list_ipsets)
    create_ipset = _gated(MockBackend.create_ipset)
    delete_ipset = _gated(MockBackend.delete_ipset)
    clear_ipset = _gated(MockBackend.clear_ipset)
    ipset_entry_add_del = _gated(MockBackend.ipset_entry_add_del)
    get_scrub_config = _gated(MockBackend.get_scrub_config)
    set_scrub_config = _gated(MockBackend.set_scrub_config)

    def reconnect_and_reconcile(self, desired: dict | None = None, *, vpp_client=None) -> dict:
        if not self.socket_up:
            self.fenced = True
            raise RecoveryRequiredError("Could not connect to VPP API socket")
        self.fenced = False
        self.reconnects += 1
        if desired is None:
            return {"restored_rules": 0, "restored_ipsets": 0}
        return self.reconcile(desired)


@pytest.fixture()
def recovery_server():
    backend = SocketLossBackend(demo=False, simulate_traffic=False)
    auth = AuthManager("admin", "s3cret-pass", secret_key="unit-test-secret")
    store = ControlPlaneStore(":memory:")
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth, store=store)
    server.start_background()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}", backend, server, store
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def _login(client: HttpClient) -> None:
    st, _, _ = client.request("POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})
    assert st == 200


def _snapshot_with_ipset() -> dict:
    src = MockBackend(demo=False, simulate_traffic=False)
    try:
        sid = src.create_ipset("bl")["set_id"]
        src.ipset_entry_add_del(sid, "192.0.2.0/24")
        src.add_rule(RuleSpec.from_dict({"order": 10, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}}))
        return src.export_state()
    finally:
        src.close()


def _rules_via_api(client: HttpClient) -> list[dict]:
    st, body, _ = client.request("GET", "/api/rules")
    assert st == 200, body
    return body["rules"]


# ---------------------------------------------------------------------------
# Mid-POST socket loss -> 503 -> background recovery
# ---------------------------------------------------------------------------

def test_mid_post_socket_loss_returns_503_then_recovers(recovery_server, monkeypatch):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)

    st, added, _ = client.request(
        "POST", "/api/rules",
        {"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}},
    )
    assert st == 201, added
    rid = added["rule"]["rule_index"]
    desired = store.load_kv("desired_state")
    assert desired and len(desired["rules"]) == 1

    # The socket dies after the replacement rule is installed but before the
    # old one is removed: the outcome is unknown, the update must not be
    # replayed, and the request must answer 503.
    real_del = MockBackend._raw_del_rule
    calls = {"n": 0}

    def lose_socket_once(index):
        calls["n"] += 1
        if calls["n"] == 1:
            backend.socket_up = False
            backend.fenced = True
            raise RecoveryRequiredError("simulated socket loss mid-update")
        return real_del(backend, index)

    monkeypatch.setattr(backend, "_raw_del_rule", lose_socket_once)
    st, err, _ = client.request(
        "PUT", f"/api/rules/{rid}",
        {"order": 20, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}},
    )
    monkeypatch.undo()
    assert st == 503, err
    assert "recover" in str(err).lower()

    # Fenced while VPP is down: further requests keep failing with 503.
    assert backend.recovery_required
    st, _, _ = client.request("GET", "/api/rules")
    assert st == 503

    # VPP comes back; the next request re-triggers recovery, which re-pushes
    # the committed desired state (no orphan from the half-applied update).
    backend.socket_up = True
    expected = [(10, "192.0.2.0/24")]
    deadline = time.monotonic() + 10
    last = None
    while time.monotonic() < deadline:
        st, body, _ = client.request("GET", "/api/rules")
        last = (st, body)
        if st == 200 and [(r["order"], r["match"]["dst"]) for r in body["rules"]] == expected:
            break
        time.sleep(0.02)
    assert st == 200 and [(r["order"], r["match"]["dst"]) for r in body["rules"]] == expected, last
    assert not backend.recovery_required
    assert backend.reconnects >= 1

    # The very next request succeeds and is persisted.
    st, added2, _ = client.request(
        "POST", "/api/rules",
        {"order": 30, "match": {"dst": "198.51.100.0/24"}, "action": {"type": "drop"}},
    )
    assert st == 201, added2
    rules = _rules_via_api(client)
    assert [r["order"] for r in rules] == [10, 30]
    desired = store.load_kv("desired_state")
    assert [r["order"] for r in desired["rules"]] == [10, 30]
    assert len(desired["ipsets"]) == len(backend.list_ipsets())


# ---------------------------------------------------------------------------
# Persistence / cluster / snapshot restores mirror the store's IP set entries
# ---------------------------------------------------------------------------

def test_persistence_restore_heals_stale_store_ipset_entries(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)

    st, res, _ = client.request("POST", "/api/ipsets", {"name": "bl", "entries": ["192.0.2.0/24"]})
    assert st == 201, res
    # Simulate a node whose store entries went stale (e.g. left behind by an
    # older release that restored only the backend).
    store.clear_ipset_entries("bl")

    st, res, _ = client.request("POST", "/api/persistence/restore")
    assert st == 200, res
    assert res["restored_rules"] == 0 and res["restored_ipsets"] == 1
    assert store.list_ipset_entries("bl") == ["192.0.2.0/24"]
    st, ipsets, _ = client.request("GET", "/api/ipsets")
    assert st == 200 and ipsets["ipsets"][0]["entries"] == ["192.0.2.0/24"]


def test_cluster_receive_mirrors_received_state_into_store(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    state = _snapshot_with_ipset()

    st, res, _ = client.request("POST", "/api/cluster/receive", {"state": state})
    assert st == 200, res
    assert res["restored_rules"] == 1 and res["restored_ipsets"] == 1
    assert [(r.order, r.match.dst) for r in backend.list_rules()] == [(10, "203.0.113.0/24")]
    assert store.list_ipset_entries("bl") == ["192.0.2.0/24"]
    st, ipsets, _ = client.request("GET", "/api/ipsets")
    assert st == 200 and ipsets["ipsets"][0]["entries"] == ["192.0.2.0/24"]
    # The received state also became the persisted desired state.
    assert store.load_kv("desired_state")["rules"] == state["rules"]


def test_snapshot_restore_mirrors_store_entries_without_partial_writes(recovery_server, monkeypatch):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)

    st, res, _ = client.request(
        "POST", "/api/ipsets", {"name": "bl", "entries": ["192.0.2.0/24", "198.51.100.0/24"]}
    )
    assert st == 201, res
    sid = res["ipset"]["set_id"]
    st, snap, _ = client.request("POST", "/api/snapshots", {"name": "baseline"})
    assert st == 201, snap
    snap_id = snap["snapshot"]["id"]

    # Wipe live state so the restore actually re-applies everything.
    st, _, _ = client.request("DELETE", f"/api/ipsets/{sid}")
    assert st == 200
    assert store.list_ipset_entries("bl") == []

    # A store failure mid-mirror must not leave a half-written entry table
    # behind (the old per-entry loop ran outside any transaction).
    real_add = ControlPlaneStore.add_ipset_entry
    calls = {"n": 0}

    def flaky_add(self, name, prefix):
        calls["n"] += 1
        if calls["n"] == 2:
            raise sqlite3.OperationalError("injected partial mirror failure")
        return real_add(self, name, prefix)

    monkeypatch.setattr(ControlPlaneStore, "add_ipset_entry", flaky_add)
    st, res, _ = client.request("POST", f"/api/snapshots/{snap_id}/restore")
    monkeypatch.undo()
    assert st == 200, res
    assert res["restored_ipsets"] == 1
    assert store.list_ipset_entries("bl") == ["192.0.2.0/24", "198.51.100.0/24"]
    st, ipsets, _ = client.request("GET", "/api/ipsets")
    assert st == 200 and ipsets["ipsets"][0]["entries"] == ["192.0.2.0/24", "198.51.100.0/24"]


# ---------------------------------------------------------------------------
# Automation worker survives a backend outage
# ---------------------------------------------------------------------------

def test_automation_worker_survives_backend_outage_and_recovers(tmp_path, caplog):
    store = ControlPlaneStore(tmp_path / "cp.sqlite")
    backend = SocketLossBackend(demo=False, simulate_traffic=False)
    auth = AuthManager("admin", "s3cret-pass", secret_key="unit-test-secret")
    feed = store.upsert_feed(
        {"name": "inline", "ipset_name": "inline", "inline_cidrs": "203.0.113.40/32"}
    )
    fid = feed["id"]
    # VPP is down before the worker's first cycle.
    backend.socket_up = False
    backend.fenced = True
    server = FastACLWebServer(
        ("127.0.0.1", 0), backend=backend, auth=auth, store=store, automation_interval=0.05
    )
    try:
        worker = server._automation_thread
        assert worker is not None and worker.is_alive()
        # Several cycles fail while the backend is down: no crash loop, the
        # worker keeps running and the feed is never marked synced.
        _wait_until(lambda: "Backend recovery failed" in caplog.text, message="failed recovery attempt")
        assert worker.is_alive()
        assert store.get_feed(fid)["last_sync_at"] is None

        # The backend returns; the worker's own recovery trigger re-pushes the
        # desired state and the next cycle syncs the feed.
        backend.socket_up = True
        _wait_until(
            lambda: store.get_feed(fid)["last_sync_at"] is not None,
            timeout=15,
            message="feed sync after backend recovery",
        )
        assert worker.is_alive()
        assert not backend.recovery_required
        assert store.get_feed(fid)["last_status"] == "ok"
        assert store.get_feed(fid)["last_count"] == 1
        # No orphan rules or sets: live state equals the persisted desired state.
        assert backend.list_rules() == []
        assert backend.list_ipsets()[0]["entries"] == ["203.0.113.40/32"]
        assert store.list_ipset_entries("inline") == ["203.0.113.40/32"]
    finally:
        server.server_close()
        store.close()


# ---------------------------------------------------------------------------
# Startup reconcile (__main__)
# ---------------------------------------------------------------------------

def test_startup_restore_reconciles_drift_and_mirrors_store_entries(tmp_path):
    store = ControlPlaneStore(tmp_path / "cp.sqlite")
    source = MockBackend(demo=False, simulate_traffic=False)
    drifted = MockBackend(demo=False, simulate_traffic=False)
    try:
        sid = source.create_ipset("feedset")["set_id"]
        source.ipset_entry_add_del(sid, "198.51.100.0/24")
        source.add_rule(
            RuleSpec.from_dict({"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}})
        )
        source.add_rule(
            RuleSpec.from_dict({"order": 20, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}})
        )
        store.save_kv("desired_state", source.export_state())
        # Stale store entries, as an older release could leave behind.
        store.clear_ipset_entries("feedset")

        # Non-empty, drifted backend: one desired rule present, one missing,
        # one orphan installed out-of-band.
        kept = drifted.add_rule(
            RuleSpec.from_dict({"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}})
        )
        drifted.add_rule(
            RuleSpec.from_dict({"order": 30, "match": {"dst": "198.18.0.0/15"}, "action": {"type": "drop"}})
        )

        res = webui_main._restore_saved_state(drifted, store)

        assert res["restored_rules"] == 2 and res["restored_ipsets"] == 1
        rules = drifted.list_rules()
        assert [(r.order, r.match.dst) for r in rules] == [(10, "192.0.2.0/24"), (20, "203.0.113.0/24")]
        # The matching rule was left alone (index and counters preserved).
        assert rules[0].rule_index == kept.rule_index
        sets = drifted.list_ipsets()
        assert [s["name"] for s in sets] == ["feedset"]
        assert sets[0]["entries"] == ["198.51.100.0/24"]
        assert store.list_ipset_entries("feedset") == ["198.51.100.0/24"]
    finally:
        source.close()
        drifted.close()
        store.close()


def test_startup_restore_without_saved_state_leaves_backend_alone(tmp_path):
    store = ControlPlaneStore(tmp_path / "cp.sqlite")
    backend = MockBackend(demo=False, simulate_traffic=False)
    try:
        orphan = backend.add_rule(
            RuleSpec.from_dict({"order": 50, "match": {"dst": "198.18.0.0/15"}, "action": {"type": "drop"}})
        )
        assert webui_main._restore_saved_state(backend, store) is None
        # Fresh install: out-of-band rules are not wiped by startup.
        assert [r.rule_index for r in backend.list_rules()] == [orphan.rule_index]
    finally:
        backend.close()
        store.close()


# ---------------------------------------------------------------------------
# VPP connect retry loop (__main__)
# ---------------------------------------------------------------------------

def test_vpp_connect_retries_while_socket_not_ready(monkeypatch, capsys):
    calls = {"n": 0}

    class FlakyVPP:
        def __init__(self, *, api_socket, api_json):
            calls["n"] += 1
            if calls["n"] < 3:
                raise RecoveryRequiredError("Could not connect to VPP API socket")

    monkeypatch.setattr(webui_main, "VPPBackend", FlakyVPP)
    monkeypatch.setattr(webui_main, "VPP_CONNECT_ATTEMPTS", 10)
    monkeypatch.setattr(webui_main, "VPP_CONNECT_RETRY_DELAY", 0.0)

    backend = webui_main._connect_vpp_backend("/run/vpp/api.sock", None)
    assert backend is not None
    assert calls["n"] == 3
    err = capsys.readouterr().err
    assert "not ready (attempt 1/10)" in err
    assert "not ready (attempt 2/10)" in err


def test_vpp_connect_gives_up_after_final_attempt(monkeypatch):
    class DeadVPP:
        def __init__(self, *, api_socket, api_json):
            raise RecoveryRequiredError("Could not connect to VPP API socket")

    monkeypatch.setattr(webui_main, "VPPBackend", DeadVPP)
    monkeypatch.setattr(webui_main, "VPP_CONNECT_ATTEMPTS", 3)
    monkeypatch.setattr(webui_main, "VPP_CONNECT_RETRY_DELAY", 0.0)

    with pytest.raises(RecoveryRequiredError, match="Could not connect"):
        webui_main._connect_vpp_backend("/run/vpp/api.sock", None)


def test_vpp_connect_does_not_retry_permanent_errors(monkeypatch):
    from webui.backend import BackendError

    class BrokenInstall:
        def __init__(self, *, api_socket, api_json):
            raise BackendError("python3-vpp-api (vpp_papi) is not installed")

    monkeypatch.setattr(webui_main, "VPPBackend", BrokenInstall)
    monkeypatch.setattr(webui_main, "VPP_CONNECT_ATTEMPTS", 5)
    monkeypatch.setattr(webui_main, "VPP_CONNECT_RETRY_DELAY", 0.0)

    with pytest.raises(BackendError, match="vpp_papi"):
        webui_main._connect_vpp_backend("/run/vpp/api.sock", None)


# ---------------------------------------------------------------------------
# Server-side input validation (400, not 500, for garbage)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "body",
    [
        {"prefix": "203.0.113.0/24", "peer_id": "abc"},
        {"prefix": "203.0.113.0/24", "peer_id": 70000},
        {"prefix": "203.0.113.0/24", "target_peer_ids": [None]},
        {"prefix": "203.0.113.0/24", "target_peer_ids": "3"},
        {"prefix": "203.0.113.0/24", "target_peer_ids": ["x"]},
        {"prefix": "203.0.113.0/24", "target_peer_ids": [0, 5]},
    ],
)
def test_bgp_divert_rejects_non_numeric_peer_ids(recovery_server, body):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request("POST", "/api/bgp/divert", body)
    assert st == 400, err


def test_bgp_divert_accepts_valid_peer_ids(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, res, _ = client.request(
        "POST",
        "/api/bgp/divert",
        {"prefix": "203.0.113.0/24", "peer_id": "0", "target_peer_ids": [3, "5"], "action": "announce"},
    )
    assert st == 200, res
    assert res["result"]["target_peer_ids"] == [3, 5]


VALID_FLOWSPEC = {
    "match": {"dst": "198.51.100.10/32", "proto": 17, "dst_port": 53},
    "action": {"type": "drop"},
}


@pytest.mark.parametrize(
    "targets",
    [["x"], [None], [0], "3"],
)
def test_flowspec_announce_rejects_non_numeric_peer_ids(recovery_server, targets):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request("POST", "/api/bgp/flowspec/announce", {**VALID_FLOWSPEC, "target_peer_ids": targets})
    assert st == 400, err


ATTACK_SAMPLES = ["1700032a0001000041414141", "1700032a0002000042424242", "1700032a0003000043434343"]


@pytest.mark.parametrize(
    "field, value",
    [("proto", "abc"), ("dst_port", "xyz"), ("order", "abc")],
)
def test_signatures_analyze_rejects_non_numeric_filters(recovery_server, field, value):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    body = {"attack_samples": ATTACK_SAMPLES, "base": "payload", "dst": "198.51.100.0/24"}
    body[field] = value
    st, err, _ = client.request("POST", "/api/signatures/analyze", body)
    assert st == 400, err


def test_signatures_analyze_accepts_numeric_string_filters(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, res, _ = client.request(
        "POST",
        "/api/signatures/analyze",
        {
            "attack_samples": ATTACK_SAMPLES,
            "base": "payload",
            "dst": "198.51.100.0/24",
            "proto": "17",
            "dst_port": "123",
            "order": "95",
        },
    )
    assert st == 200, res
    assert res["suggested_rule"]["action"]["shadow"] is True


def test_playground_rejects_non_boolean_tunnel_decap(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    packet = {
        "src_ip": "10.1.2.3",
        "dst_ip": "198.51.100.10",
        "proto": 17,
        "src_port": 40000,
        "dst_port": 123,
    }
    # The string "false" is not a boolean: it must not be coerced to True.
    st, err, _ = client.request("POST", "/api/playground/test", {**packet, "tunnel_decap": "false"})
    assert st == 400, err
    st, res, _ = client.request("POST", "/api/playground/test", {**packet, "tunnel_decap": False})
    assert st == 200, res


@pytest.mark.parametrize(
    "url",
    ["ftp://example.invalid/feed", "http://user:pass@example.invalid/feed", "file:///etc/passwd"],
)
def test_feeds_rejects_non_http_urls(recovery_server, url):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request("POST", "/api/feeds", {"name": "bad", "ipset_name": "s", "url": url})
    assert st == 400, err
    assert store.list_feeds() == []


def test_feeds_rejects_non_numeric_interval(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request(
        "POST", "/api/feeds", {"name": "bad", "ipset_name": "s", "interval_sec": "hourly"}
    )
    assert st == 400, err
    assert store.list_feeds() == []


def test_cluster_nodes_rejects_non_http_urls(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request("POST", "/api/cluster/nodes", {"name": "n", "url": "gopher://example.invalid"})
    assert st == 400, err
    assert store.list_cluster_nodes() == []


def test_cluster_nodes_rejects_query_or_fragment_urls(recovery_server):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    for url in ("http://127.0.0.1:9/x?y=1", "http://127.0.0.1:9/x#frag"):
        st, err, _ = client.request("POST", "/api/cluster/nodes", {"name": "n", "url": url})
        assert st == 400, err
        assert "query" in str(err) or "fragment" in str(err)
    assert store.list_cluster_nodes() == []


@pytest.mark.parametrize(
    "path", ["/api/rules/parse-cli", "/api/rules/import-cli"],
)
def test_cli_script_must_be_a_string(recovery_server, path):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request("POST", path, {"script": 12345})
    assert st == 400, err
    assert "script must be a string" in str(err)
    st, err, _ = client.request("POST", path, {"script": ["fastacl rule add order 10 dst 192.0.2.0/24 action drop"]})
    assert st == 400, err
    assert "script must be a string" in str(err)
    # The key being absent keeps the documented "" default.
    st, res, _ = client.request("POST", "/api/rules/parse-cli", {})
    assert st == 200 and res["valid_count"] == 0


@pytest.mark.parametrize(
    "path", ["/api/rules/preview-cidrs", "/api/rules/import-cidrs"],
)
def test_cidr_bulk_input_must_be_a_string(recovery_server, path):
    base_url, backend, server, store = recovery_server
    client = HttpClient(base_url)
    _login(client)
    st, err, _ = client.request("POST", path, {"cidrs": 12345})
    assert st == 400, err
    assert "cidrs must be a string" in str(err)
    st, err, _ = client.request("POST", path, {"cidrs": {"a": 1}})
    assert st == 400, err
    assert "cidrs must be a string" in str(err)


# ---------------------------------------------------------------------------
# Startup reconcile failures must not keep the server from starting
# ---------------------------------------------------------------------------

def test_startup_restore_failure_is_reported_without_raising(tmp_path, capsys):
    store = ControlPlaneStore(tmp_path / "cp.sqlite")
    backend = MockBackend(demo=False, simulate_traffic=False)
    try:
        # Saved by an older release: a set entry the current validation rejects.
        store.save_kv(
            "desired_state",
            {
                "version": 2,
                "ipsets": [{"name": "bad", "entries": ["not-a-prefix"]}],
                "rules": [{"order": 10, "match": {}, "action": {"type": "drop"}}],
                "scrub": {},
            },
        )
        live = backend.add_rule(
            RuleSpec.from_dict({"order": 40, "match": {"dst": "198.18.0.0/15"}, "action": {"type": "drop"}})
        )

        assert webui_main._restore_saved_state(backend, store) is None

        err = capsys.readouterr().err
        assert "startup reconcile" in err
        assert "ValidationError" in err
        # Live state is untouched (beyond what the reconcile transaction compensated).
        assert [r.rule_index for r in backend.list_rules()] == [live.rule_index]
    finally:
        backend.close()
        store.close()


def test_startup_restore_leaves_backend_fenced_on_transport_failure(tmp_path, capsys, monkeypatch):
    store = ControlPlaneStore(tmp_path / "cp.sqlite")
    backend = MockBackend(demo=False, simulate_traffic=False)
    try:
        store.save_kv(
            "desired_state",
            {
                "version": 2,
                "ipsets": [],
                "rules": [{"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}}],
                "scrub": {},
            },
        )
        fenced = {"flag": False}

        def fence_and_raise(*args, **kwargs):
            fenced["flag"] = True
            raise RecoveryRequiredError("VPP unavailable")

        monkeypatch.setattr(backend, "reconcile", fence_and_raise)
        assert webui_main._restore_saved_state(backend, store) is None
        assert fenced["flag"]
        err = capsys.readouterr().err
        assert "startup reconcile" in err and "RecoveryRequiredError" in err
    finally:
        backend.close()
        store.close()


def test_health_probe_triggers_recovery_without_operator_request(recovery_server):
    base_url, backend, _, _ = recovery_server
    client = HttpClient(base_url)
    backend.fenced = True
    assert client.request("GET", "/api/health")[:2] == (503, {"ok": False})
    _wait_until(lambda: client.request("GET", "/api/health")[0] == 200)
    assert backend.reconnects == 1
