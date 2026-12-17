# SPDX-License-Identifier: Apache-2.0
"""Live integration tests against a real managed gobgpd daemon (unicast diversion, neighbors, FlowSpec, VIP automation)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import time
from contextlib import ExitStack
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from webui.auth import AuthManager
from webui.backend import MockBackend
from webui.gobgp import GoBGPClient, GoBGPError
from webui.server import FastACLWebServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _gobgp_available() -> bool:
    gb = os.environ.get("FASTACL_GOBGP_BIN") or shutil.which("gobgp")
    gbd = os.environ.get("FASTACL_GOBGPD_BIN") or shutil.which("gobgpd")
    return bool(gb and gbd and os.path.isfile(gb) and os.path.isfile(gbd))


pytestmark = pytest.mark.skipif(
    not _gobgp_available(),
    reason="gobgp/gobgpd binaries not found in PATH or FASTACL_GOBGP_BIN/FASTACL_GOBGPD_BIN",
)


def _http(
    base_url: str,
    method: str,
    path: str,
    body: object | None = None,
    *,
    auth_header: str,
) -> tuple[int, object]:
    headers = {"Authorization": auth_header}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


@pytest.fixture()
def live_gobgp_server():
    grpc_port = _free_port()
    gobgp = GoBGPClient(
        host="127.0.0.1",
        port=grpc_port,
        managed=True,
        local_asn=65001,
        router_id="192.0.2.1",
        listen_port=-1,
    )
    backend = MockBackend(demo=False, simulate_traffic=False)
    auth = AuthManager("admin", "gobgp-test-pass", secret_key="gobgp-live-secret")
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth, gobgp=gobgp)
    server.start_background()
    host, port = server.server_address
    basic = "Basic " + base64.b64encode(b"admin:gobgp-test-pass").decode("ascii")
    try:
        yield f"http://{host}:{port}", basic, gobgp, backend
    finally:
        server.shutdown()
        server.server_close()
        gobgp.close()
        backend.close()


def test_live_gobgp_neighbors_unicast_and_flowspec(live_gobgp_server):
    """Real gobgpd: status, neighbor CRUD, IPv4/IPv6 unicast announce/withdraw, FlowSpec announce/sync/withdraw."""
    base_url, auth, gobgp, backend = live_gobgp_server

    # 1. Verify live GoBGP daemon status
    st, status = _http(base_url, "GET", "/api/bgp/status", auth_header=auth)
    assert st == 200
    assert status["connected"] is True
    assert status["mode"] == "managed"
    assert status["global"]["asn"] == 65001
    assert status["global"]["router_id"] == "192.0.2.1"

    # 2. Add a live GoBGP neighbor via REST API and verify it exists inside gobgpd
    st, peer_res = _http(
        base_url,
        "POST",
        "/api/bgp/peers",
        {
            "name": "core-rtr-01",
            "neighbor_address": "192.0.2.254",
            "local_asn": 65001,
            "peer_asn": 65000,
            "next_hop": "192.0.2.1",
            "community": "65001:666",
            "ebgp_multihop_ttl": 2,
        },
        auth_header=auth,
    )
    assert st == 201 and peer_res["live_synced"] is True
    peer_id = peer_res["peer"]["id"]

    live_neighbors = gobgp.list_neighbors()
    assert len(live_neighbors) == 1
    assert live_neighbors[0]["neighbor_address"] == "192.0.2.254"
    assert live_neighbors[0]["peer_asn"] == 65000
    assert "ipv4-flowspec" in live_neighbors[0]["families"]

    # 3. Announce IPv4 + IPv6 unicast diversion routes into real gobgpd RIB
    st, d4 = _http(
        base_url,
        "POST",
        "/api/bgp/divert",
        {"peer_id": peer_id, "prefix": "198.51.100.10/32", "action": "announce"},
        auth_header=auth,
    )
    assert st == 200
    assert any(r["prefix"] == "198.51.100.10/32" and "65001:666" in r["communities"] for r in d4["unicast_rib"])

    st, d6 = _http(
        base_url,
        "POST",
        "/api/bgp/divert",
        {"peer_id": peer_id, "prefix": "2001:db8:cafe::10/128", "next_hop": "2001:db8::1", "action": "announce"},
        auth_header=auth,
    )
    assert st == 200
    assert any(r["prefix"] == "2001:db8:cafe::10/128" for r in d6["unicast_rib"])

    # Withdraw both prefixes and confirm gobgpd RIB is empty
    st, _ = _http(base_url, "POST", "/api/bgp/divert", {"prefix": "198.51.100.10/32", "action": "withdraw"}, auth_header=auth)
    assert st == 200
    st, w6 = _http(base_url, "POST", "/api/bgp/divert", {"prefix": "2001:db8:cafe::10/128", "action": "withdraw"}, auth_header=auth)
    assert st == 200 and w6["unicast_rib"] == []

    # 4. Announce an RFC 8955 IPv4 FlowSpec discard rule AND a rate-limit rule into real gobgpd
    fs_drop = {
        "match": {"destination": "198.51.100.20/32", "protocol": 17, "destination-port": 53},
        "action": {"type": "drop"},
    }
    fs_police = {
        "match": {"destination": "198.51.100.21/32", "protocol": 6, "destination-port": 443},
        "action": {"type": "police", "rate_bps": 8_000_000},
    }
    st, r1 = _http(base_url, "POST", "/api/bgp/flowspec/announce", fs_drop, auth_header=auth)
    assert st == 201 and len(r1["flowspec_rib"]) == 1
    st, r2 = _http(base_url, "POST", "/api/bgp/flowspec/announce", fs_police, auth_header=auth)
    assert st == 201 and len(r2["flowspec_rib"]) == 2

    # Sync live FlowSpec RIB from real gobgpd -> FastACL rules!
    st, sync_res = _http(base_url, "POST", "/api/bgp/flowspec/sync", auth_header=auth)
    assert st == 200 and sync_res["synced"] == 2
    installed = backend.list_rules()
    assert len(installed) == 2
    assert any(r.match.dst == "198.51.100.20/32" and r.match.dst_port == (53, 53) and r.action.type == "drop" for r in installed)
    assert any(r.match.dst == "198.51.100.21/32" and r.action.type == "police" and r.action.rate_bps > 0 for r in installed)

    # Withdraw FlowSpec rule from real gobgpd
    st, wf = _http(base_url, "POST", "/api/bgp/flowspec/withdraw", fs_drop, auth_header=auth)
    assert st == 200 and len(wf["flowspec_rib"]) == 1

    # 5. Delete neighbor via REST API and confirm removed from real gobgpd
    st, _ = _http(base_url, "DELETE", f"/api/bgp/peers/{peer_id}", auth_header=auth)
    assert st == 200
    assert gobgp.list_neighbors() == []


def test_live_gobgp_vip_autonomous_diversion_and_withdrawal(live_gobgp_server):
    """VIP attack auto-announces into real gobgpd RIB and incident resolution withdraws it automatically."""
    base_url, auth, gobgp, _ = live_gobgp_server

    st, _ = _http(
        base_url,
        "POST",
        "/api/bgp/peers",
        {
            "name": "edge-peer",
            "neighbor_address": "192.0.2.253",
            "peer_asn": 65000,
            "local_asn": 65001,
            "next_hop": "192.0.2.10",
            "community": "65001:999",
        },
        auth_header=auth,
    )
    assert st == 201

    st, _ = _http(
        base_url,
        "POST",
        "/api/vips",
        {
            "name": "vip-auto-bgp",
            "cidr": "198.51.100.77/32",
            "auto_mitigate": True,
            "pps_threshold": 5000,
            "bgp_divert_enabled": True,
        },
        auth_header=auth,
    )
    assert st == 201

    st, ev = _http(
        base_url,
        "POST",
        "/api/anomaly/evaluate",
        {"simulated_telemetry": {"vip-auto-bgp": {"pps": 150000, "bps": 500_000_000, "drop_ratio": 0.4}}},
        auth_header=auth,
    )
    assert st == 200 and len(ev["new_incidents"]) == 1
    inc_id = ev["new_incidents"][0]["id"]

    # Confirm prefix is LIVE inside real gobgpd RIB with peer's next-hop & community!
    rib = gobgp.list_unicast_rib()
    assert any(
        r["prefix"] == "198.51.100.77/32" and r["nexthop"] == "192.0.2.10" and "65001:999" in r["communities"]
        for r in rib
    )

    # Resolve incident -> prefix MUST be automatically withdrawn from real gobgpd!
    st, res = _http(base_url, "POST", f"/api/incidents/{inc_id}/resolve", auth_header=auth)
    assert st == 200 and res["withdrawn_prefix"] == "198.51.100.77/32"
    assert gobgp.list_unicast_rib() == []


def test_live_gobgp_per_peer_scoped_flowspec_and_unicast_export_policy(live_gobgp_server):
    """Peer-targeted FlowSpec (with tcp_flags) and unicast routes install real GoBGP export policies and decode peer names."""
    base_url, auth, gobgp, backend = live_gobgp_server

    # Add two real GoBGP neighbors
    st, p1 = _http(
        base_url,
        "POST",
        "/api/bgp/peers",
        {"name": "core-rtr-01", "neighbor_address": "192.0.2.254", "peer_asn": 65000, "local_asn": 65001},
        auth_header=auth,
    )
    assert st == 201 and p1["live_synced"] is True
    st, p2 = _http(
        base_url,
        "POST",
        "/api/bgp/peers",
        {"name": "transit-rtr-02", "neighbor_address": "192.0.2.253", "peer_asn": 64512, "local_asn": 65001},
        auth_header=auth,
    )
    assert st == 201 and p2["live_synced"] is True
    pid1, pid2 = p1["peer"]["id"], p2["peer"]["id"]

    # Verify real GoBGP global export policy was installed with per-peer allow + scoped reject
    export_txt = gobgp._run(["global", "policy", "export"])
    assert "fastacl_peer_export" in export_txt
    assert f"fastacl_allow_{pid1}" in export_txt
    assert f"fastacl_allow_{pid2}" in export_txt
    assert "fastacl_block_scoped" in export_txt

    # Announce FlowSpec TCP SYN rate-limit scoped ONLY to core-rtr-01 + enforce locally
    st, fs_res = _http(
        base_url,
        "POST",
        "/api/bgp/flowspec/announce",
        {
            "order": 80,
            "ttl_sec": 300,
            "match": {"dst": "198.51.100.10/32", "proto": 6, "dst_port": [443, 443], "tcp_flags": "=S"},
            "action": {"type": "police", "rate_bps": 50_000_000},
            "target_peer_ids": [pid1],
            "install_local": True,
        },
        auth_header=auth,
    )
    assert st == 201 and fs_res["local_ingest"]["ingested"] == 1
    assert fs_res["result"]["target_peer_ids"] == [pid1]

    # Announce unicast diversion scoped ONLY to transit-rtr-02
    st, u_res = _http(
        base_url,
        "POST",
        "/api/bgp/divert",
        {
            "prefix": "198.51.100.99/32",
            "next_hop": "192.0.2.1",
            "community": "64512:666",
            "target_peer_ids": [pid2],
            "action": "announce",
        },
        auth_header=auth,
    )
    assert st == 200

    # Verify /api/bgp/status resolves peer names cleanly and strips internal 64999:* scope communities
    st, status = _http(base_url, "GET", "/api/bgp/status", auth_header=auth)
    assert st == 200
    assert len(status["flowspec_rib"]) == 1
    fs_entry = status["flowspec_rib"][0]
    assert fs_entry["target_peer_ids"] == [pid1]
    assert fs_entry["target_peer_names"] == ["core-rtr-01"]
    assert all(not c.startswith("64999:") for c in fs_entry["communities"])

    assert len(status["unicast_rib"]) == 1
    u_entry = status["unicast_rib"][0]
    assert u_entry["target_peer_ids"] == [pid2]
    assert u_entry["target_peer_names"] == ["transit-rtr-02"]
    assert u_entry["communities"] == ["64512:666"]

    # Confirm local VPP rule got TCP SYN flags installed cleanly AND is tagged source="flowspec"
    rules = backend.list_rules()
    assert len(rules) == 1 and rules[0].match.tcp_flags == (0x02, 0x3F)

    st, rules_resp = _http(base_url, "GET", "/api/rules", auth_header=auth)
    assert st == 200 and len(rules_resp["rules"]) == 1
    r0 = rules_resp["rules"][0]
    assert r0["source"] == "flowspec"
    assert r0["flowspec"]["afi"] == "ipv4-flowspec"
    assert r0["flowspec"]["target_peer_names"] == ["core-rtr-01"]

    # Reorder the FlowSpec rule -> FlowSpec origin badge MUST survive VPP rule_index remapping!
    st, reord = _http(
        base_url,
        "POST",
        "/api/rules/reorder",
        {"assignments": [{"rule_index": r0["rule_index"], "order": 42}]},
        auth_header=auth,
    )
    assert st == 200 and reord["rules"][0]["source"] == "flowspec"
    new_ri = reord["rules"][0]["rule_index"]

    # Deleting the VPP rule MUST automatically withdraw the FlowSpec announcement from live gobgpd!
    st, del_res = _http(base_url, "DELETE", f"/api/rules/{new_ri}", auth_header=auth)
    assert st == 200 and del_res["flowspec_withdrawn"] is True
    assert gobgp.list_flowspec_rib() == []

    # Reverse direction: announce FlowSpec + install local, then withdraw via FlowSpec RIB -> removes VPP rule too!
    fs2 = {
        "order": 95,
        "match": {"dst": "198.51.100.88/32", "proto": 17, "dst_port": [123, 123]},
        "action": {"type": "drop"},
        "install_local": True,
    }
    st, _ = _http(base_url, "POST", "/api/bgp/flowspec/announce", fs2, auth_header=auth)
    assert st == 201 and len(backend.list_rules()) == 1
    st, wd = _http(base_url, "POST", "/api/bgp/flowspec/withdraw", fs2, auth_header=auth)
    assert st == 200 and len(wd["removed_local_rules"]) == 1
    assert backend.list_rules() == []
    assert gobgp.list_flowspec_rib() == []



def test_export_policy_survives_failed_refresh(live_gobgp_server, monkeypatch):
    _, _, gobgp, _ = live_gobgp_server
    peers = [{"id": 1, "neighbor_address": "192.0.2.2"}]
    run = gobgp._run

    def active():
        return run(["global", "policy", "export"], parse_json=True)

    def interrupt(args, **kwargs):
        if args[:2] == ["policy", "add"]:
            raise GoBGPError("interrupted refresh")
        return run(args, **kwargs)

    gobgp.sync_peer_export_policy(peers)
    original = active()
    assert original["policies"]
    with monkeypatch.context() as patch:
        patch.setattr(gobgp, "_run", interrupt)
        with pytest.raises(GoBGPError, match="interrupted"):
            gobgp.sync_peer_export_policy([])
    assert active() == original
    gobgp.sync_peer_export_policy([])
    assert len(active()["policies"][0]["statements"]) == 1
    gobgp.sync_peer_export_policy(peers)
    assert active() == original


def test_scoped_routes_require_active_export_policy(live_gobgp_server):
    _, _, gobgp, _ = live_gobgp_server
    with pytest.raises(GoBGPError, match="export policy"):
        gobgp.announce_prefix("192.0.2.0/24", nexthop="192.0.2.1", target_peer_ids=[2])
    gobgp.sync_peer_export_policy([{"id": 1, "neighbor_address": "192.0.2.2"}])
    with pytest.raises(GoBGPError, match="export policy"):
        gobgp.announce_flowspec({"match": {"destination-port": 53}, "action": "drop"}, target_peer_ids=[2])
    assert gobgp.list_unicast_rib() == []
    assert gobgp.list_flowspec_rib() == []


def test_only_selected_receivers_learn_scoped_routes(tmp_path):
    """Check the actual receiving RIBs across both export policy slots."""
    def wait_for(predicate):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.1)
        pytest.fail("Timed out waiting for loopback BGP convergence")

    with ExitStack() as stack:
        port = _free_port()
        routers = []
        for n in (1, 2, 3):
            router = GoBGPClient(port=_free_port())
            routers.append(router)
            config = tmp_path / f"router-{n}.toml"
            # Only the sender listens for BGP. Receivers connect from distinct loopback addresses.
            text = f"""[global.config]
  as = {65000 + n}
  router-id = "192.0.2.{n}"
  port = {port if n == 1 else -1}
  local-address-list = ["127.0.0.{n}"]
"""
            for remote in ([2, 3] if n == 1 else [1]):
                text += f"""[[neighbors]]
  [neighbors.config]
    neighbor-address = "127.0.0.{remote}"
    peer-as = {65000 + remote}
  [neighbors.transport.config]
    local-address = "127.0.0.{n}"
    remote-port = {port}
    passive-mode = {'true' if n == 1 else 'false'}
  [neighbors.timers.config]
    connect-retry = 1
"""
            config.write_text(text)
            proc = stack.enter_context(subprocess.Popen(
                [router.gobgpd_bin, "-f", str(config), "--api-hosts", f"127.0.0.1:{router.port}"]
            ))
            stack.callback(proc.kill)

        sender, first, second = routers

        def established():
            try:
                neighbors = sender.list_neighbors()
            except GoBGPError:
                return False
            return len(neighbors) == 2 and all(n["session_state"] == "ESTABLISHED" for n in neighbors)

        wait_for(established)
        peers = [{"id": i, "neighbor_address": f"127.0.0.{i}"} for i in (2, 3)]
        for i in range(3):
            sender.sync_peer_export_policy(peers)
            sender.announce_prefix(f"198.51.{100+i}.0/24", nexthop="192.0.2.1", target_peer_ids=[2 + i % 2])

        # A final unscoped announcement must arrive on both sessions.
        marker = "203.0.113.0/24"
        sender.announce_prefix(marker, nexthop="192.0.2.1")

        def prefixes(router):
            return {r["prefix"] for r in router.list_unicast_rib()}

        wait_for(lambda: marker in prefixes(first) and marker in prefixes(second))
        assert prefixes(first) == {marker, "198.51.100.0/24", "198.51.102.0/24"}
        assert prefixes(second) == {marker, "198.51.101.0/24"}
