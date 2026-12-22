# SPDX-License-Identifier: Apache-2.0
"""Coverage sweep (unit K): route-level behaviour for handlers whose success or
error branches no other unit's tests reach: engine psample, IP set item routes,
BGP peer CRUD + live sync, single-rule PUT/DELETE with FlowSpec withdrawal,
RBAC user/token and VIP/snapshot/cluster-node deletions, CIDR import errors,
reorder modes, static/SPA fallbacks, collection reads, persistence, GoBGP
failure tolerance and raw-hex playground evaluation.
"""

from __future__ import annotations

import base64
import http.client
import http.cookiejar
import json
import socket
import urllib.request
from pathlib import Path

import pytest

from webui.auth import AuthManager
from webui.backend import MockBackend
from webui.gobgp import GoBGPError
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore


class Client:
    """Cookie-aware HTTP client bound to one webui server instance."""

    def __init__(self, server: FastACLWebServer, token: str) -> None:
        self.server = server
        self.token = token
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, method: str, path: str, body: object | None = None,
                *, token: str | None = ...) -> tuple[int, object]:
        effective = self.token if token is ... else token
        headers = {"Authorization": f"Bearer {effective}"} if effective else {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if method in ("POST", "PUT", "DELETE"):
            headers.setdefault("Origin", f"http://127.0.0.1:{self.server.server_address[1]}")
        req = urllib.request.Request(f"http://127.0.0.1:{self.server.server_address[1]}{path}",
                                     data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=10) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as err:
            raw = err.read()
            ctype = err.headers.get("Content-Type", "")
            if "json" in ctype and raw:
                return err.code, json.loads(raw)
            return err.code, raw.decode("utf-8", errors="replace")


@pytest.fixture(scope="module")
def client():
    store = ControlPlaneStore(":memory:")
    server = FastACLWebServer(
        ("127.0.0.1", 0),
        backend=MockBackend(demo=False, simulate_traffic=False),
        auth=AuthManager("admin", "routes-pass", secret_key="routes-coverage"),
        store=store,
    )
    token = store.create_api_token("routes", "admin", "admin")["token"]
    server.start_background()
    try:
        yield Client(server, token)
    finally:
        server.shutdown()
        server.server_close()
        store.close()


# ---------------------------------------------------------------------------
# Engine: psample switch
# ---------------------------------------------------------------------------

def test_engine_psample_toggle_and_validation(client):
    status, body = client.request("POST", "/api/engine/psample", {"enable": True})
    assert (status, body) == (200, {"psample_enabled": True})
    status, engine = client.request("GET", "/api/engine")
    assert status == 200
    assert engine["psample_enabled"] is True and engine["psample_group_id"] == 1

    status, body = client.request("POST", "/api/engine/psample", {"enable": False})
    assert (status, body) == (200, {"psample_enabled": False})
    status, engine = client.request("GET", "/api/engine")
    assert engine["psample_enabled"] is False and engine["psample_group_id"] == 0

    assert client.request("POST", "/api/engine/psample", {})[0] == 400


# ---------------------------------------------------------------------------
# IP set collection and item routes
# ---------------------------------------------------------------------------

def test_ipset_routes_crud_with_store_tracking(client):
    status, body = client.request("POST", "/api/ipsets",
                                  {"name": "block", "entries": ["198.51.100.0/24", "192.0.2.0/24"]})
    assert status == 201
    ipset = body["ipset"]
    sid = ipset["set_id"]
    assert ipset["entries"] == ["192.0.2.0/24", "198.51.100.0/24"]
    assert ipset["n_entries"] == 2

    status, body = client.request("POST", f"/api/ipsets/{sid}/entries",
                                  {"prefix": "203.0.113.5/32,203.0.113.6/32"})
    assert (status, body) == (200, {"set_id": sid, "updated": 2})
    status, listed = client.request("GET", "/api/ipsets")
    live = next(s for s in listed["ipsets"] if s["set_id"] == sid)
    assert "203.0.113.5/32" in live["entries"] and live["n_entries"] == 4

    status, body = client.request("POST", f"/api/ipsets/{sid}/entries",
                                  {"prefixes": ["192.0.2.0/24"], "is_add": False})
    assert status == 200
    status, listed = client.request("GET", "/api/ipsets")
    live = next(s for s in listed["ipsets"] if s["set_id"] == sid)
    assert "192.0.2.0/24" not in live["entries"] and live["n_entries"] == 3

    # Validation and not-found error branches.
    assert client.request("POST", f"/api/ipsets/{sid}/entries", {})[0] == 400
    assert client.request("POST", "/api/ipsets/9999/entries", {"prefix": "10.0.0.1"})[0] == 404
    assert client.request("POST", "/api/ipsets", {"name": "no-entries-but-ok"})[0] == 201

    status, body = client.request("POST", f"/api/ipsets/{sid}/clear", None)
    assert (status, body) == (200, {"cleared": sid})
    status, listed = client.request("GET", "/api/ipsets")
    live = next(s for s in listed["ipsets"] if s["set_id"] == sid)
    assert live["entries"] == [] and live["n_entries"] == 0

    status, body = client.request("DELETE", f"/api/ipsets/{sid}", None)
    assert (status, body) == (200, {"deleted": sid})
    status, listed = client.request("GET", "/api/ipsets")
    assert all(s["set_id"] != sid for s in listed["ipsets"])
    assert client.request("DELETE", f"/api/ipsets/{sid}", None)[0] == 404


def test_ipsets_listing_fills_entries_from_store_when_backend_omits_them(client, monkeypatch):
    store = client.server.store
    status, body = client.request("POST", "/api/ipsets", {"name": "vpp-tracked"})
    assert status == 201
    sid = body["ipset"]["set_id"]
    store.add_ipset_entry("vpp-tracked", "192.0.2.0/24")

    real_list = client.server.backend.list_ipsets

    def without_entries():
        return [{k: v for k, v in s.items() if k != "entries"} for s in real_list()]

    monkeypatch.setattr(client.server.backend, "list_ipsets", without_entries)
    status, listed = client.request("GET", "/api/ipsets")
    assert status == 200
    vpp_set = next(s for s in listed["ipsets"] if s["name"] == "vpp-tracked")
    assert vpp_set["entries"] == ["192.0.2.0/24"]
    client.request("DELETE", f"/api/ipsets/{sid}", None)



# ---------------------------------------------------------------------------
# BGP peers: CRUD with live sync state
# ---------------------------------------------------------------------------

def test_bgp_peer_routes_crud_and_live_state(client):
    gobgp = client.server.gobgp
    status, body = client.request("POST", "/api/bgp/peers",
                                  {"name": "upstream", "neighbor_address": "192.0.2.9:179",
                                   "peer_asn": 65002, "enabled": True})
    assert status == 201
    peer = body["peer"]
    pid = peer["id"]
    assert body["live_synced"] is True and body["live_error"] is None
    assert peer["neighbor_address"] == "192.0.2.9" and peer["enabled"] is True
    assert "192.0.2.9" in [n["neighbor_address"] for n in gobgp.list_neighbors()]

    status, listed = client.request("GET", "/api/bgp/peers")
    live = next(p for p in listed["peers"] if p["id"] == pid)
    assert live["session_state"] == "ESTABLISHED" and live["live"] is True

    # host:port form is normalized; a bad address and missing name are 400s.
    status, body = client.request("POST", "/api/bgp/peers",
                                  {"name": "v6-peer", "neighbor_address": "2001:db8::2",
                                   "peer_asn": 65003, "enabled": True})
    assert status == 201 and body["peer"]["neighbor_address"] == "2001:db8::2"
    assert client.request("POST", "/api/bgp/peers", {"name": "bad", "neighbor_address": "not-an-ip"})[0] == 400
    assert client.request("POST", "/api/bgp/peers", {"neighbor_address": "192.0.2.9"})[0] == 400

    # A disabled peer is stored but not synced to the daemon.
    status, body = client.request("POST", "/api/bgp/peers",
                                  {"name": "disabled-peer", "neighbor_address": "198.51.100.7",
                                   "peer_asn": 65004, "enabled": False})
    assert status == 201 and body["live_synced"] is False
    status, listed = client.request("GET", "/api/bgp/peers")
    offline = next(p for p in listed["peers"] if p["name"] == "disabled-peer")
    assert offline["session_state"] == "OFFLINE" and offline["live"] is False

    status, body = client.request("DELETE", f"/api/bgp/peers/{pid}", None)
    assert (status, body) == (200, {"deleted": pid})
    assert store_peer(client, pid) is None
    assert "192.0.2.9" not in [n["neighbor_address"] for n in gobgp.list_neighbors()]
    assert client.request("DELETE", f"/api/bgp/peers/{pid}", None)[0] == 404


def store_peer(client, pid):
    return next((p for p in client.server.store.list_bgp_peers() if p["id"] == pid), None)


# ---------------------------------------------------------------------------
# Single rule item routes incl. FlowSpec link withdrawal
# ---------------------------------------------------------------------------

RULE = {"order": 100, "match": {"dst": "192.0.2.0/24", "proto": 6, "dst_port": 443},
        "action": {"type": "drop"}}


def test_rule_item_put_and_delete(client):
    status, body = client.request("POST", "/api/rules", RULE)
    assert status == 201
    ri = body["rule"]["rule_index"]

    status, body = client.request("PUT", f"/api/rules/{ri}",
                                  {**RULE, "action": {"type": "permit"}})
    assert status == 200
    assert body["rule"]["action"]["type"] == "permit"
    ri = body["rule"]["rule_index"]  # hitless update may renumber the index

    status, body = client.request("DELETE", f"/api/rules/{ri}", None)
    assert (status, body) == (200, {"deleted": ri, "flowspec_withdrawn": False})
    assert all(r["rule_index"] != ri for r in client.request("GET", "/api/rules")[1]["rules"])


def test_rule_delete_withdraws_linked_flowspec(client):
    status, body = client.request(
        "POST", "/api/bgp/flowspec/announce",
        {"match": {"destination": "198.51.100.0/24", "destination-port": 53},
         "action": {"rate-limit": 128}, "install_local": True},
    )
    assert status == 201
    ri = body["local_ingest"]["rule_indices"][0]
    gobgp = client.server.gobgp
    assert any("198.51.100.0/24" in e["nlri"] for e in gobgp.list_flowspec_rib())

    status, body = client.request("DELETE", f"/api/rules/{ri}", None)
    assert (status, body["flowspec_withdrawn"]) == (200, True)
    assert not any("198.51.100.0/24" in e["nlri"] for e in gobgp.list_flowspec_rib())


# ---------------------------------------------------------------------------
# RBAC: users, tokens; VIPs, snapshots, cluster nodes
# ---------------------------------------------------------------------------

def test_user_routes_create_delete_and_self_guard(client):
    status, body = client.request("POST", "/api/users",
                                  {"username": "alice", "password": "pw-123456", "role": "viewer"})
    assert status == 201 and body["user"]["role"] == "viewer"
    assert client.request("POST", "/api/users", {"username": "bob"})[0] == 400
    assert client.request("POST", "/api/users",
                          {"username": "bob", "password": "x", "role": "root"})[0] == 400

    status, body = client.request("DELETE", "/api/users/alice", None)
    assert (status, body) == (200, {"deleted": "alice"})
    assert client.request("DELETE", "/api/users/alice", None)[0] == 404

    # A session principal cannot delete the account it is logged in as.
    session = Client(client.server, None)
    login = session.opener.open(
        urllib.request.Request(
            f"http://127.0.0.1:{client.server.server_address[1]}/api/auth/login",
            data=json.dumps({"username": "admin", "password": "routes-pass"}).encode(),
            headers={"Content-Type": "application/json",
                     "Origin": f"http://127.0.0.1:{client.server.server_address[1]}"},
        ), timeout=10)
    assert login.status == 200
    status, body = session.request("DELETE", "/api/users/admin", None, token=None)
    assert (status, body) == (400, {"error": "Cannot delete the currently logged-in user"})


def test_token_routes_create_list_revoke(client):
    status, body = client.request("POST", "/api/tokens", {"name": "sweep", "role": "viewer"})
    assert status == 201
    tok = body["token"]
    tid, plaintext = tok["id"], tok["token"]
    assert tok["role"] == "viewer"

    status, listed = client.request("GET", "/api/tokens")
    assert any(t["id"] == tid for t in listed["tokens"])
    assert client.request("POST", "/api/tokens", {"role": "viewer"})[0] == 400
    assert client.request("POST", "/api/tokens", {"name": "x", "role": "sudo"})[0] == 400

    revoked = Client(client.server, plaintext)
    status, _ = revoked.request("GET", "/api/rules")
    assert status == 200

    status, body = client.request("DELETE", f"/api/tokens/{tid}", None)
    assert (status, body) == (200, {"deleted": tid})
    status, _ = revoked.request("GET", "/api/rules")
    assert status == 401
    assert client.request("DELETE", f"/api/tokens/{tid}", None)[0] == 404


def test_vip_snapshot_and_cluster_node_delete_routes(client):
    store = client.server.store
    vip = store.upsert_vip({"name": "web", "cidr": "203.0.113.1/32", "pps_threshold": 1})
    snap = store.create_snapshot("sweep-snap", "sweep", {"rules": [], "ipsets": []})
    node = store.upsert_cluster_node({"name": "peer2", "url": "http://127.0.0.1:9/x"})

    assert client.request("DELETE", f"/api/vips/{vip['id']}", None) == (200, {"deleted": vip["id"], "resolved_incidents": []})
    assert client.request("DELETE", f"/api/vips/{vip['id']}", None)[0] == 404

    assert client.request("DELETE", f"/api/snapshots/{snap['id']}", None) == (200, {"deleted": snap["id"]})
    assert client.request("DELETE", f"/api/snapshots/{snap['id']}", None)[0] == 404

    assert client.request("DELETE", f"/api/cluster/nodes/{node['id']}", None) == (200, {"deleted": node["id"]})
    assert client.request("DELETE", f"/api/cluster/nodes/{node['id']}", None)[0] == 404


# ---------------------------------------------------------------------------
# CIDR import errors, reorder modes, static/SPA fallback, raw-hex playground
# ---------------------------------------------------------------------------

def test_cidr_preview_and_import_error_branches(client):
    assert client.request("POST", "/api/rules/preview-cidrs", ["not-an-object"])[0] == 400
    status, body = client.request("POST", "/api/rules/preview-cidrs", {"cidrs": "192.0.2.1, garbage"})
    assert status == 200 and body["error_count"] == 1 and body["valid_count"] == 1

    status, body = client.request("POST", "/api/rules/import-cidrs", {"cidrs": "garbage 300.1.1.1"})
    assert status == 400 and "failed validation" in body["error"]
    status, body = client.request("POST", "/api/rules/import-cidrs", {"cidrs": "   "})
    assert (status, body["error"]) == (400, "No valid IP/CIDR entries provided")


def test_reorder_routes_assignments_and_moves_modes(client):
    base = {"match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}}
    for order in (10, 20, 30):
        assert client.request("POST", "/api/rules", {**base, "order": order})[0] == 201
    rules = {r["order"]: r for r in client.request("GET", "/api/rules")[1]["rules"]}
    seq = [rules[30]["rule_index"], rules[10]["rule_index"], rules[20]["rule_index"]]

    status, body = client.request("POST", "/api/rules/reorder", {"ordered_indices": seq, "start": 5, "step": 7})
    assert status == 200
    rules_after = client.request("GET", "/api/rules")[1]["rules"]
    mine = [r for r in rules_after if r["match"]["dst"] == "192.0.2.0/24" and r["action"]["type"] == "drop"]
    assert sorted(r["order"] for r in mine) == [5, 12, 19]

    status, body = client.request("POST", "/api/rules/reorder",
                                  {"assignments": [{"rule_index": mine[0]["rule_index"], "order": 50}]})
    assert status == 200
    rules_after = client.request("GET", "/api/rules")[1]["rules"]
    assert any(r["order"] == 50 for r in rules_after)

    # Validation branches.
    assert client.request("POST", "/api/rules/reorder", ["not-an-object"])[0] == 400
    assert client.request("POST", "/api/rules/reorder", {"ordered_indices": ["x"]})[0] == 400
    assert client.request("POST", "/api/rules/reorder", {"ordered_indices": seq, "start": -1})[0] == 400
    assert client.request("POST", "/api/rules/reorder", {"assignments": [{"rule_index": seq[0], "order": "5"}]})[0] == 400

    client.request("POST", "/api/rules/bulk-delete",
                  {"rule_indices": [r["rule_index"] for r in client.request("GET", "/api/rules")[1]["rules"]
                                     if r["match"]["dst"] == "192.0.2.0/24"]})


def test_static_and_spa_fallback_routes(client):
    status, _, ctype = raw_get(client, "/")
    assert status == 200 and "text/html" in ctype
    status, _, ctype = raw_get(client, "/client-app-page")
    assert status == 200 and "text/html" in ctype  # SPA fallback serves index.html
    status, body, _ = raw_get(client, "/static/missing-file.txt")
    assert (status, body) == (404, '{"error":"Not found"}')

    static_dir = Path(client.server.static_dir)
    asset = next(p for p in static_dir.rglob("*") if p.is_file() and "." in p.name)
    status, _, ctype = raw_get(client, f"/static/{asset.relative_to(static_dir)}")
    assert status == 200 and ctype is not None


def raw_get(client, path):
    conn = http.client.HTTPConnection(*client.server.server_address, timeout=10)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {client.token}"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace"), resp.getheader("Content-Type")
    finally:
        conn.close()


def test_login_route_error_branches(client):
    fresh = Client(client.server, None)
    status, body = fresh.request("POST", "/api/auth/login", {"username": "admin"})
    assert (status, body["error"]) == (400, "Expected JSON object with username and password")
    status, body = fresh.request("POST", "/api/auth/login", {"username": "admin", "password": "wrong"})
    assert status == 401


def test_malformed_request_target_is_400(client):
    with socket.create_connection(client.server.server_address, timeout=10) as sock:
        sock.sendall(b"GET http://[ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        data = b"".join(iter(lambda: sock.recv(4096), b""))
    assert data.startswith(b"HTTP/1.1 400")


def test_playground_raw_hex_packet_evaluation(client):
    # 20-byte IPv4 header: proto 17, src 10.0.0.1, dst 192.0.2.1, plus an 8-byte UDP header.
    header = bytes.fromhex("4500001c00010000401100000a000001c0000201")
    udp = bytes.fromhex("3039003500080000")
    raw_hex = (header + udp).hex()

    status, body = client.request(
        "POST", "/api/playground/test",
        {"raw_hex": raw_hex},
    )
    assert status == 200
    meta = body["packet"]
    assert (meta["src_ip"], meta["dst_ip"]) == ("10.0.0.1", "192.0.2.1")
    assert (meta["proto"], meta["dst_port"]) == (17, 53)

    # Same packet wrapped in an Ethernet+VLAN frame evaluates identically.
    eth = bytes.fromhex("aaaaaaaaaaaa" "bbbbbbbbbbbb" "8100" "0064" "0800")  # VLAN 100, IPv4
    status, body = client.request("POST", "/api/playground/test", {"raw_hex": (eth + header + udp).hex()})
    assert status == 200
    assert (body["packet"]["dst_ip"], body["packet"]["vlan"]) == ("192.0.2.1", 100)

    assert client.request("POST", "/api/playground/test", {"raw_hex": "abcd"})[0] == 400


# ---------------------------------------------------------------------------
# Remaining validation and failure branches
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("path", "body"), [
    ("/api/rules/batch", {"rules": "nope"}),
    ("/api/rules/bulk-delete", {"rule_indices": "1"}),
    ("/api/rules/bulk-delete", {"rule_indices": [-1]}),
    ("/api/rules/reorder", {"assignments": "nope"}),
    ("/api/rules/reorder", {"assignments": [5]}),
    ("/api/scrub", []),
    ("/api/playground/test", []),
    ("/api/signatures/analyze", []),
    ("/api/signatures/analyze", {}),
    ("/api/bgp/peers", {"name": "no-address"}),
    ("/api/bgp/divert", {"prefix": "not-a-prefix"}),
    ("/api/bgp/divert", {"prefix": "192.0.2.0/24", "action": "flap"}),
    ("/api/bgp/flowspec/announce", []),
    ("/api/bgp/flowspec/withdraw", []),
    ("/api/bgp/flowspec/ingest", []),
    ("/api/rules/parse-cli", {"script": 5}),
    ("/api/rules/import-cli", {"script": 5}),
    ("/api/ipsets", {"name": "bad-entries", "entries": "192.0.2.1"}),
    ("/api/ipsets/1/entries", []),
])
def test_malformed_bodies_are_400(client, path, body):
    status, reply = client.request("POST", path, body)
    assert status == 400 and reply["error"]


def test_batch_reports_each_invalid_rule_and_adds_none(client):
    before = client.request("GET", "/api/rules")[1]["rules"]
    status, body = client.request("POST", "/api/rules/batch", {"rules": [RULE, {"order": "x"}]})
    assert status == 400
    assert [d["index"] for d in body["details"]] == [1]
    assert client.request("GET", "/api/rules")[1]["rules"] == before


def test_delete_all_and_bulk_delete_withdraw_linked_flowspec(client):
    gobgp = client.server.gobgp
    announce = {"match": {"destination": "203.0.113.0/24"}, "action": {"rate-limit": 0},
                "install_local": True}
    for method, path in (("DELETE", "/api/rules"), ("POST", "/api/rules/bulk-delete")):
        status, body = client.request("POST", "/api/bgp/flowspec/announce", announce)
        assert status == 201
        payload = None if method == "DELETE" else {"rule_indices": body["local_ingest"]["rule_indices"]}
        status, body = client.request(method, path, payload)
        assert (status, body["flowspec_withdrawn"]) == (200, 1)
        assert not any("203.0.113.0/24" in e["nlri"] for e in gobgp.list_flowspec_rib())


def test_divert_withdraw_removes_prefix_from_peer(client):
    peer = client.request("POST", "/api/bgp/peers",
                          {"name": "divert", "neighbor_address": "192.0.2.20"})[1]["peer"]
    for action, expected in (("announce", ["198.51.100.0/24"]), ("withdraw", [])):
        status, _ = client.request("POST", "/api/bgp/divert",
                                   {"prefix": "198.51.100.0/24", "action": action, "peer_id": peer["id"]})
        assert status == 200
        assert store_peer(client, peer["id"])["announced_prefixes"] == expected
    client.request("DELETE", f"/api/bgp/peers/{peer['id']}", None)


def test_flowspec_ingest_can_also_announce(client):
    status, body = client.request("POST", "/api/bgp/flowspec/ingest",
                                  {"match": {"destination": "192.0.2.128/25"},
                                   "action": {"rate-limit": 0}, "announce_gobgp": True})
    assert (status, body["ingested"], body["gobgp_announced"]) == (201, 1, 1)
    assert any("192.0.2.128/25" in e["nlri"] for e in client.server.gobgp.list_flowspec_rib())


def test_persistence_restore_without_saved_state_is_404(tmp_path):
    store = ControlPlaneStore(str(tmp_path / "empty.db"))
    server = FastACLWebServer(("127.0.0.1", 0), backend=MockBackend(demo=False, simulate_traffic=False),
                              auth=AuthManager("admin", "pw", secret_key="restore-empty"), store=store)
    token = store.create_api_token("t", "admin", "admin")["token"]
    server.start_background()
    try:
        # Startup may persist the (empty) state; drop it to model a database that never saved one.
        store.save_kv("desired_state", None)
        status, body = Client(server, token).request("POST", "/api/persistence/restore", {})
        assert (status, body["error"]) == (404, "No saved desired state in database")
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_unknown_api_endpoint_and_authenticate_headers(client):
    status, body = client.request("GET", "/api/nope")
    assert (status, body) == (404, {"error": "Unknown API endpoint: GET /api/nope"})
    auth = AuthManager("admin", "pw", secret_key="headers")
    assert auth.authenticate_headers({}) is None
    basic = base64.b64encode(b"admin:pw").decode()
    assert auth.authenticate_headers({"Authorization": f"Basic {basic}"}) == "admin"


def test_collection_reads_reflect_stored_state(client):
    store = client.server.store
    vip = store.upsert_vip({"name": "read-vip", "cidr": "203.0.113.9/32"})
    feed = store.upsert_feed({"name": "read-feed", "ipset_name": "read-set", "inline_cidrs": "192.0.2.0/24"})
    snap = store.create_snapshot("read-snap", "sweep", {"rules": [], "ipsets": []})
    node = store.upsert_cluster_node({"name": "read-node", "url": "http://127.0.0.1:9/x"})
    try:
        for path, key, field, expected in (
            ("/api/vips", "vips", "cidr", "203.0.113.9/32"),
            ("/api/feeds", "feeds", "ipset_name", "read-set"),
            ("/api/snapshots", "snapshots", "name", "read-snap"),
            ("/api/cluster/nodes", "nodes", "name", "read-node"),
            ("/api/users", "users", "username", "admin"),
        ):
            status, body = client.request("GET", path)
            assert status == 200
            assert expected in [item[field] for item in body[key]], path
        store.create_incident(vip["id"], "read-vip", "high", "pps", 2.0, 3.0, "sweep")
        status, body = client.request("GET", "/api/incidents")
        assert status == 200 and "read-vip" in [i["vip_name"] for i in body["incidents"]]
    finally:
        store.delete_vip(vip["id"])
        store.delete_feed(feed["id"])
        store.delete_snapshot(snap["id"])
        store.delete_cluster_node(node["id"])


def test_dashboard_reads_match_backend(client):
    backend = client.server.backend
    status, overview = client.request("GET", "/api/overview")
    assert status == 200
    assert overview["rules_count"] == len(backend.list_rules())
    assert overview["scrub"] == backend.get_scrub_config()
    status, scrub = client.request("GET", "/api/scrub")
    assert (status, scrub["scrub"]) == (200, backend.get_scrub_config())
    status, counters = client.request("GET", "/api/counters")
    assert status == 200 and set(counters) == set(backend.get_counters())
    assert client.request("POST", "/api/counters/clear", {}) == (200, {"cleared": True})
    status, templates = client.request("GET", "/api/templates")
    assert status == 200 and templates["templates"]
    for template in templates["templates"]:
        rules = template.get("rules") or [template["rule"]]
        status, added = client.request("POST", "/api/rules/batch", {"rules": rules})
        assert (status, added["added"]) == (201, len(rules)), template["id"]


def test_persistence_save_and_flowspec_sync(client):
    store = client.server.store
    status, body = client.request("POST", "/api/persistence/save", {})
    assert (status, body) == (200, {"saved": True, "db_path": store.db_path})
    assert store.load_kv("desired_state")

    client.server.gobgp.announce_flowspec(
        {"match": {"destination": "192.0.2.64/26"}, "action": {"rate-limit": 0}})
    status, body = client.request("POST", "/api/bgp/flowspec/sync", {})
    assert status == 200 and body["synced"] >= 1
    assert any(r["match"]["dst"] == "192.0.2.64/26"
               for r in client.request("GET", "/api/rules")[1]["rules"])
    client.request("DELETE", "/api/rules", None)


def test_signature_samples_accept_newline_separated_strings(client):
    packet = "4500001c00010000401100000a000001c00002013039003500080000"
    status, body = client.request("POST", "/api/signatures/analyze",
                                  {"attack_samples": f"{packet}\n{packet}\n", "clean_samples": "\n"})
    assert status == 200
    assert (body["attack_samples"], body["clean_samples"]) == (2, 0)


def test_offload_promote_refuses_ineligible_rule(client):
    status, body = client.request("POST", "/api/rules", {**RULE, "action": {"type": "permit"}})
    ri = body["rule"]["rule_index"]
    status, body = client.request("POST", f"/api/offload/{ri}/promote", {})
    assert (status, body["error"]) == (400, "Only drop/redirect rules benefit from NIC rte_flow offload")
    client.request("DELETE", f"/api/rules/{ri}", None)


def test_gobgp_failures_do_not_block_local_changes(client, monkeypatch):
    def fail(*args, **kwargs):
        raise GoBGPError("daemon down")

    gobgp = client.server.gobgp
    body = client.request("POST", "/api/bgp/flowspec/announce",
                          {"match": {"destination": "198.51.100.128/25"}, "action": {"rate-limit": 0},
                           "install_local": True})[1]
    ri = body["local_ingest"]["rule_indices"][0]
    peer = client.request("POST", "/api/bgp/peers",
                          {"name": "down", "neighbor_address": "192.0.2.30"})[1]["peer"]
    for name in ("withdraw_flowspec", "list_neighbors", "delete_neighbor", "sync_peer_export_policy"):
        monkeypatch.setattr(gobgp, name, fail)

    status, body = client.request("DELETE", f"/api/rules/{ri}", None)
    assert (status, body["flowspec_withdrawn"]) == (200, False)
    listed = client.request("GET", "/api/bgp/peers")[1]["peers"]
    assert next(p for p in listed if p["id"] == peer["id"])["session_state"] == "OFFLINE"
    status, deleted = client.request("DELETE", f"/api/bgp/peers/{peer['id']}", None)
    assert status == 200
    assert "neighbor removal failed" in deleted["live_error"]
    assert "policy sync failed" in deleted["live_error"]
    assert store_peer(client, peer["id"]) is None
    monkeypatch.undo()
    gobgp.withdraw_flowspec({"match": {"destination": "198.51.100.128/25"}, "action": {"rate-limit": 0}})


def test_peer_move_and_disable_remove_previous_neighbor(client):
    gobgp = client.server.gobgp
    path = "/api/bgp/peers"
    peer = {"name": "move", "neighbor_address": "192.0.2.21"}
    assert client.request("POST", path, peer)[0] == 201
    peer["neighbor_address"] = "192.0.2.22"
    assert client.request("POST", path, peer)[0] == 201

    def addresses():
        return {n["neighbor_address"] for n in gobgp.list_neighbors()}

    assert "192.0.2.21" not in addresses()
    assert "192.0.2.22" in addresses()
    assert client.request("POST", path, {**peer, "enabled": False})[0] == 201
    assert "192.0.2.22" not in addresses()


def test_peer_disable_failure_keeps_previous_address(client, monkeypatch):
    def fail(addr):
        raise GoBGPError("daemon down")

    peer = {"name": "retry", "neighbor_address": "192.0.2.23"}
    path = "/api/bgp/peers"
    pid = client.request("POST", path, peer)[1]["peer"]["id"]
    monkeypatch.setattr(client.server.gobgp, "delete_neighbor", fail)
    assert client.request("POST", path, {**peer, "enabled": False})[0] == 502
    assert store_peer(client, pid)["enabled"]


def test_policy_failure_prevents_opening_new_session(client, monkeypatch):
    def fail(peers):
        raise GoBGPError("cannot install export policy")

    gobgp = client.server.gobgp
    monkeypatch.setattr(gobgp, "sync_peer_export_policy", fail)
    peer = {"name": "unprotected", "neighbor_address": "192.0.2.24"}
    status, result = client.request("POST", "/api/bgp/peers", peer)
    assert status == 201 and not result["live_synced"] and result["live_error"]
    assert "192.0.2.24" not in {n["neighbor_address"] for n in gobgp.list_neighbors()}


def test_duplicate_neighbor_does_not_replace_another_peer(client):
    path = "/api/bgp/peers"
    peer = {"name": "original", "neighbor_address": "192.0.2.25"}
    assert client.request("POST", path, peer)[0] == 201
    assert client.request("POST", path, {**peer, "name": "duplicate"})[0] == 400
    assert not any(p["name"] == "duplicate" for p in client.server.store.list_bgp_peers())


def test_deleting_disabled_peer_preserves_active_neighbor(client):
    path = "/api/bgp/peers"
    address = "192.0.2.26"
    assert client.request("POST", path, {"name": "active", "neighbor_address": address})[0] == 201
    status, saved = client.request("POST", path, {"name": "draft", "neighbor_address": address, "enabled": False})
    assert status == 201
    assert client.request("DELETE", f"{path}/{saved['peer']['id']}", None)[0] == 200
    assert address in {n["neighbor_address"] for n in client.server.gobgp.list_neighbors()}
