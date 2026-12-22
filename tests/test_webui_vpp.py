# SPDX-License-Identifier: Apache-2.0
"""End-to-end integration tests: Spillway Web UI HTTP API backed by a real VPP instance."""

from __future__ import annotations

import base64
import ipaddress
import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest
from scapy.all import ICMP, IP, ICMPv6EchoRequest, IPv6, IPv6ExtHdrFragment, Raw, TCP, UDP

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import webui.__main__ as webui_main
from vpp_harness import L3_EGRESS_IP4, L3_INGRESS_IP4, L3_NEXTHOP_IP4, L3_NEXTHOP_MAC, VPPInstance
from webui.auth import AuthManager
from webui.backend import TABLE_FULL, BackendError, VPPBackend, _stored_match
from webui.models import IPSET_NONE, ActionSpec, MatchSpec, OffsetTerm, RuleSpec
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore


def _http(
    base_url: str,
    method: str,
    path: str,
    body: object | None = None,
    *,
    auth_header: str | None = None,
) -> tuple[int, object]:
    headers: dict[str, str] = {}
    if auth_header:
        headers["Authorization"] = auth_header
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, (json.loads(raw) if "json" in ctype else raw.decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read()
        ctype = err.headers.get("Content-Type", "")
        return err.code, (json.loads(raw) if "json" in ctype else raw.decode("utf-8"))


@pytest.fixture()
def vpp_webui(vpp_default: VPPInstance):
    """Run the Web UI server connected directly to the live VPPInstance."""
    backend = VPPBackend(vpp_client=vpp_default.vpp)
    auth = AuthManager("operator", "vpp-pass-123", secret_key="vpp-test-secret")
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth)
    server.start_background()
    host, port = server.server_address
    basic = "Basic " + base64.b64encode(b"operator:vpp-pass-123").decode("ascii")
    yield f"http://{host}:{port}", basic, vpp_default
    server.shutdown()
    server.server_close()


def test_vpp_backend_recovers_committed_state_after_mid_update_restart(monkeypatch):
    daemon = VPPInstance(setup_topology=False)
    restarted = VPPInstance(setup_topology=False)
    backend = None
    try:
        daemon.start()
        backend = VPPBackend(api_socket=str(daemon.api_sock), api_json=str(daemon.fastacl_api_json))
        sid = backend.create_ipset("wanted")["set_id"]
        backend.ipset_entry_add_del(sid, "192.0.2.0/24")
        wanted = RuleSpec.from_dict({"order": 10, "match": {"dst_ipset_id": sid}, "action": {"type": "drop"}})
        record = backend.add_rule(wanted)
        backend.set_scrub_config({"syn_cookie_enabled": True, "syn_dst_ipset_id": sid})
        committed = backend.export_state(ipset_entries_map={"wanted": ["192.0.2.0/24"]})
        wanted_new = RuleSpec.from_dict({"order": 20, "match": {"dst": "198.51.100.0/24"},
                                         "action": {"type": "drop"}})

        def kill_after_add(index):
            assert sorted(r.order for r in backend.list_rules()) == [10, 20]
            daemon.proc.kill()
            daemon.proc.wait(timeout=5)
            delete(index)  # The stale socket must fail, not rerun on the new process.

        delete = backend._raw_del_rule
        with monkeypatch.context() as patch:
            patch.setattr(backend, "_raw_del_rule", kill_after_add)
            with pytest.raises(BackendError, match="VPP API connection lost"):
                backend.update_rule(record.rule_index, wanted_new)
        assert backend.recovery_required
        with pytest.raises(BackendError, match="Could not connect"):
            backend.reconnect_and_reconcile(committed)
        assert backend.recovery_required

        restarted.start()
        # Simulate an unexpected startup/CLI rule and shifted IP set pool IDs.
        peer = VPPBackend(vpp_client=restarted.vpp)
        peer.create_ipset("startup-set")
        peer.add_rule(wanted_new)
        backend.api_socket = str(restarted.api_sock)
        backend.reconnect_and_reconcile(committed)
        assert not backend.recovery_required
        live, = backend.list_rules()
        sets = {s["name"]: s for s in backend.list_ipsets()}
        assert live.order == 10 and live.match.dst_ipset_id == sets["wanted"]["set_id"] != sid
        assert live.action.type == "drop"
        assert sets["wanted"]["n_entries"] == 1
        assert backend.get_scrub_config()["syn_dst_ipset_id"] == live.match.dst_ipset_id
        assert backend.get_scrub_config()["syn_cookie_enabled"]
    finally:
        if backend is not None:
            backend.close()
        restarted.stop()
        daemon.stop()


def test_vpp_ipset_n_entries_counts_normalized_prefixes(vpp_default: VPPInstance):
    """VPP masks host bits and dedupes entries; n_entries must match the normalized set."""
    backend = VPPBackend(api_socket=str(vpp_default.api_sock), api_json=str(vpp_default.fastacl_api_json))
    try:
        sid = backend.create_ipset("norm")["set_id"]
        backend.ipset_entry_add_del(sid, "198.51.100.5/24")   # host bits masked by VPP
        backend.ipset_entry_add_del(sid, "198.51.100.0/24")   # duplicate after masking
        backend.ipset_entry_add_del(sid, "198.51.100.0/24")   # exact duplicate
        backend.ipset_entry_add_del(sid, "203.0.113.5/26")    # distinct after masking
        raw = ["198.51.100.5/24", "198.51.100.0/24", "203.0.113.5/26"]
        normalized = {str(ipaddress.ip_network(p, strict=False)) for p in raw}
        assert len(normalized) == 2 < len(set(raw))
        info, = backend.list_ipsets()
        # n_entries counts distinct masked prefixes: comparing a committed list
        # by raw strings would report a false mismatch, by normalized set it agrees.
        assert info["n_entries"] == len(normalized)
    finally:
        backend.close()


def test_webui_live_vpp_add_reorder_and_dataplane_precedence(vpp_webui):
    """Adding and reordering rules via the Web UI REST API changes live VPP packet filtering."""
    base_url, auth, vpp = vpp_webui

    # 1. Verify overview & interfaces against real VPP
    st, ov = _http(base_url, "GET", "/api/overview", auth_header=auth)
    assert st == 200
    assert ov["engine"]["backend"] == "vpp"
    assert ov["engine"]["connected"] is True
    assert ov["interfaces_enabled"] >= 1

    # 2. Install two overlapping rules via Web UI API:
    #    - order 10: PERMIT dst 10.50.0.50/32 proto 17 dport 53
    #    - order 20: DROP   dst 10.50.0.0/24  proto 17 dport 53
    st, r_permit = _http(
        base_url,
        "POST",
        "/api/rules",
        {
            "order": 10,
            "match": {"dst": "10.50.0.50/32", "proto": 17, "dst_port": 53},
            "action": {"type": "permit"},
        },
        auth_header=auth,
    )
    assert st == 201
    st, r_drop = _http(
        base_url,
        "POST",
        "/api/rules",
        {
            "order": 20,
            "match": {"dst": "10.50.0.0/24", "proto": 17, "dst_port": 53},
            "action": {"type": "drop"},
        },
        auth_header=auth,
    )
    assert st == 201

    pkt = IP(src="198.18.0.50", dst="10.50.0.50", ttl=64) / UDP(sport=12345, dport=53) / Raw(b"dns")
    # With permit at order 10 and drop at order 20 -> packet MUST PASS
    assert len(vpp.send_and_capture([pkt])) == 1

    # 3. Reorder via Web UI drag-and-drop sequence API so DROP comes BEFORE PERMIT!
    permit_id = r_permit["rule"]["rule_index"]
    drop_id = r_drop["rule"]["rule_index"]
    st, reord = _http(
        base_url,
        "POST",
        "/api/rules/reorder",
        {"ordered_indices": [drop_id, permit_id], "start": 10, "step": 10},
        auth_header=auth,
    )
    assert st == 200
    assert [r["action"]["type"] for r in reord["rules"]] == ["drop", "permit"]
    assert [r["order"] for r in reord["rules"]] == [10, 20]

    # Now DROP (order 10) outranks PERMIT (order 20) -> packet MUST BE DROPPED in VPP!
    assert len(vpp.send_and_capture([pkt])) == 0

    # 4. Verify live counters & tuples reflected in the Web UI API
    st, counters = _http(base_url, "GET", "/api/counters", auth_header=auth)
    assert st == 200
    assert counters["total_dropped"] >= 1
    assert counters["total_processed"] >= 2

    st, tuples = _http(base_url, "GET", "/api/tuples", auth_header=auth)
    assert st == 200
    assert tuples["tuples_count"] >= 1

    # 5. Verify /api/datapath accurately reflects VPP dirty (pg0/pg2) -> clean (pg1/pg3) topology
    st, dp = _http(base_url, "GET", "/api/datapath", auth_header=auth)
    assert st == 200
    dirty_names = {i["name"] for i in dp["dirty"]}
    clean_names = {i["name"] for i in dp["clean"]}
    assert "pg0" in dirty_names and "pg2" in dirty_names
    assert "pg1" in clean_names and "pg3" in clean_names
    pg0 = next(i for i in dp["dirty"] if i["name"] == "pg0")
    pg2 = next(i for i in dp["dirty"] if i["name"] == "pg2")
    assert pg0["mode"] == "l3" and len(pg0["addresses"]) >= 1
    assert pg2["mode"] == "l2-bridge" and pg2["bridge_domain"] == 10
    assert any(lk["from"] == "pg2" and lk["to"] == "pg3" and lk["kind"] == "l2-bridge" for lk in dp["links"])


def test_webui_live_vpp_cli_import_cidr_import_and_interfaces(vpp_webui):
    """CLI script import, CIDR batch import, and interface toggling work against real VPP."""
    base_url, auth, vpp = vpp_webui
    assert vpp.pg0 is not None

    # CLI import: IPv4 TCP SYN drop + IPv6 UDP drop + byte/bit offset drop
    cli_script = """
    fastacl rule add order 10 dst 10.60.0.99/32 proto 6 dst-port 443 tcp-flags value 0x02 mask 0x12 action drop
    fastacl rule add order 20 dst6 2001:db8:cafe::99/128 proto 17 dst-port 53 action drop
    fastacl rule add order 25 dst 10.60.0.88/32 proto 17 dst-port 123 offset payload 0 bytes 4 value 0x1700032a mask 0x07ffffff action drop
    """
    st, res = _http(base_url, "POST", "/api/rules/import-cli", {"script": cli_script}, auth_header=auth)
    assert st == 201 and res["added"] == 3

    # CIDR batch import
    st, cres = _http(
        base_url,
        "POST",
        "/api/rules/import-cidrs",
        {
            "cidrs": "198.18.0.200/32, 198.18.0.201/32",
            "direction": "src",
            "order_start": 30,
            "order_step": 0,
            "action": {"type": "drop"},
        },
        auth_header=auth,
    )
    assert st == 201 and cres["added"] == 2

    syn_pkt = IP(src="198.18.0.5", dst="10.60.0.99", ttl=64) / TCP(sport=40000, dport=443, flags="S")
    ack_pkt = IP(src="198.18.0.5", dst="10.60.0.99", ttl=64) / TCP(sport=40000, dport=443, flags="A")
    v6_pkt = IPv6(src="2001:db8:dead::5", dst="2001:db8:cafe::99", hlim=64) / UDP(sport=40000, dport=53) / Raw(b"q")
    src_drop_pkt = IP(src="198.18.0.200", dst="10.60.0.10", ttl=64) / UDP(sport=1000, dport=80)

    # SYN, IPv6 UDP/53, and blocked src dropped; plain ACK passes
    assert len(vpp.send_and_capture([syn_pkt, ack_pkt, src_drop_pkt])) == 1
    assert len(vpp.send_and_capture([v6_pkt])) == 0

    # Disable fastacl on pg0 via Web UI interfaces API -> SYN now passes
    st, tog = _http(
        base_url,
        "POST",
        f"/api/interfaces/{vpp.pg0.sw_if_index}",
        {"enable": False},
        auth_header=auth,
    )
    assert st == 200 and tog["fastacl_enabled"] is False
    assert len(vpp.send_and_capture([syn_pkt])) == 1

    # Re-enable pg0 and flush all rules via API
    st, _ = _http(
        base_url,
        "POST",
        f"/api/interfaces/{vpp.pg0.sw_if_index}",
        {"enable": True},
        auth_header=auth,
    )
    assert st == 200
    st, _ = _http(base_url, "DELETE", "/api/rules", auth_header=auth)
    assert st == 200
    st, listed = _http(base_url, "GET", "/api/rules", auth_header=auth)
    assert st == 200 and listed["count"] == 0


def test_webui_live_vpp_ipsets_scrubbing_shadow_enforce_and_playground(vpp_webui):
    """Exercise v2 scrubber endpoints (IP sets, shadow->enforce, policing, active scrub, playground) on live VPP."""
    base_url, auth, vpp = vpp_webui

    # 1. Create IP set & populate via REST API
    st, sres = _http(
        base_url,
        "POST",
        "/api/ipsets",
        {"name": "live-bad-v4", "is_ip6": False, "entries": ["198.18.77.0/24"]},
        auth_header=auth,
    )
    assert st == 201
    sid = sres["ipset"]["set_id"]

    # 2. Add Shadow DROP rule matching @live-bad-v4
    st, rshd = _http(
        base_url,
        "POST",
        "/api/rules",
        {
            "order": 10,
            "match": {"ip_version": 4, "src_ipset_id": sid, "proto": 17},
            "action": {"type": "drop", "shadow": True},
        },
        auth_header=auth,
    )
    assert st == 201
    rid = rshd["rule"]["rule_index"]

    bad_pkt = IP(src="198.18.77.9", dst="10.90.0.1", ttl=64) / UDP(sport=2222, dport=80) / Raw(b"probe")
    # In Shadow mode -> packet PASSES in real VPP, counter increments
    assert len(vpp.send_and_capture([bad_pkt])) == 1
    st, counters = _http(base_url, "GET", "/api/counters", auth_header=auth)
    assert st == 200 and counters["total_shadow"] >= 1

    # 3. Packet Playground matches the shadow rule identically
    st, pg = _http(
        base_url,
        "POST",
        "/api/playground/test",
        {"src_ip": "198.18.77.9", "dst_ip": "10.90.0.1", "proto": 17, "src_port": 2222, "dst_port": 80},
        auth_header=auth,
    )
    assert st == 200 and pg["verdict"] == "shadow_pass"

    # 4. 1-click Enforce -> real VPP now DROPS the packet!
    st, enf = _http(base_url, "POST", f"/api/rules/{rid}/enforce", auth_header=auth)
    assert st == 200 and enf["rule"]["action"]["shadow"] is False
    assert len(vpp.send_and_capture([bad_pkt])) == 0

    # 5. Toggle active scrubbing (UDP knock) via Web UI REST API -> verified on live VPP
    st, sc = _http(
        base_url,
        "PUT",
        "/api/scrub",
        {"udp_knock_enabled": True, "tunnel_decap_enabled": True},
        auth_header=auth,
    )
    assert st == 200 and sc["scrub"]["udp_knock_enabled"] is True

    u1 = IP(src="10.99.88.77", dst="10.90.0.2", ttl=64) / UDP(sport=5000, dport=27015) / Raw(b"k1")
    u2 = IP(src="10.99.88.77", dst="10.90.0.2", ttl=64) / UDP(sport=5000, dport=27015) / Raw(b"k2")
    assert len(vpp.send_and_capture([u1])) == 0
    assert len(vpp.send_and_capture([u2])) == 1

    # 6. Prometheus /metrics reports live VPP counters
    st, metrics = _http(base_url, "GET", "/metrics", auth_header=auth)
    assert st == 200 and "fastacl_scrub_events_total{kind=\"udp_knock_verified\"} 1" in metrics


@pytest.mark.parametrize("v6", [False, True])
def test_webui_open_incident_keeps_operator_drops(vpp_webui, v6):
    """The automatic policer must not let in UDP an operator's rule drops."""
    base_url, auth, vpp = vpp_webui
    # The second rule has no address: VPP applies it to both families.
    dst, host, cidr = (("2001:db8:90::1", "2001:db8:90::1/128", "2001:db8:90::/64") if v6
                       else ("10.90.0.1", "10.90.0.1/32", "10.90.0.0/24"))
    ip = IPv6(src="2001:db8:99::77", dst=dst) if v6 else IP(src="10.99.88.77", dst=dst)

    def passed(port: int) -> int:
        return len(vpp.send_and_capture([ip / UDP(sport=5000, dport=port) / Raw(b"x")] * 5))

    def add_drop(order: int, match: dict) -> None:
        st, res = _http(base_url, "POST", "/api/rules",
                        {"order": order, "match": match, "action": {"type": "drop"}}, auth_header=auth)
        assert st == 201, res

    def evaluate() -> dict:
        st, res = _http(base_url, "POST", "/api/anomaly/evaluate",
                        {"simulated_telemetry": {"live-vip": {"pps": 200000}}}, auth_header=auth)
        assert st == 200, res
        return res

    def policers() -> list[int]:
        st, res = _http(base_url, "GET", "/api/rules", auth_header=auth)
        assert st == 200
        return [r["order"] for r in res["rules"] if r["action"]["type"] == "police"]

    st, res = _http(base_url, "POST", "/api/vips", {
        "name": "live-vip", "cidr": cidr, "pps_threshold": 1000, "auto_mitigate": True,
        "syn_cookie_on_attack": False,
    }, auth_header=auth)
    assert st == 201, res
    add_drop(20, {"dst": host, "proto": 17, "dst_port": 9})
    assert (passed(9), passed(10)) == (0, 5)

    incident, = evaluate()["new_incidents"]
    assert (passed(9), passed(10)) == (0, 5)
    assert policers() == [21]

    add_drop(200, {"proto": 17, "dst_port": 10})
    evaluate()
    assert (passed(9), passed(10), passed(11)) == (0, 0, 5)
    assert policers() == [201]

    st, res = _http(base_url, "POST", f"/api/incidents/{incident['id']}/resolve", auth_header=auth)
    assert st == 200 and len(res["removed_rules"]) == 1
    assert policers() == []
    assert (passed(9), passed(10), passed(11)) == (0, 0, 5)


def test_webui_slow_dropped_traffic_opens_no_incident(vpp_webui):
    """A VIP with default thresholds around a host whose UDP/9 the operator drops."""
    base_url, auth, vpp = vpp_webui
    pkt = IP(src="10.99.88.77", dst="10.90.0.1") / UDP(sport=5000, dport=9) / Raw(b"x")
    for path, body in (
        ("/api/rules", {"order": 20, "match": {"dst": "10.90.0.1/32", "proto": 17, "dst_port": 9},
                        "action": {"type": "drop"}}),
        ("/api/vips", {"name": "live-vip", "cidr": "10.90.0.0/24", "auto_mitigate": True}),
    ):
        st, res = _http(base_url, "POST", path, body, auth_header=auth)
        assert st == 201, res

    def send_and_evaluate(count: int) -> list[dict]:
        # VPP computes rates over the time since the last reading, at least 0.5 s.
        time.sleep(0.6)
        _http(base_url, "GET", "/api/counters", auth_header=auth)
        if count:
            assert vpp.send_and_capture([pkt] * count) == []
        time.sleep(0.6)
        st, res = _http(base_url, "POST", "/api/anomaly/evaluate", {}, auth_header=auth)
        assert st == 200, res
        return res["new_incidents"]

    for _ in range(3):
        assert send_and_evaluate(10) == []

    # A real flood does open one, and the operator's rule keeps dropping.
    incident, = send_and_evaluate(20000)
    assert incident["trigger_metric"].startswith("drop_ratio") and len(incident["auto_rule_indices"]) == 1
    assert vpp.send_and_capture([pkt] * 10) == []

    # The flood is over: its drops in the lifetime counters open no second incident.
    st, res = _http(base_url, "POST", f"/api/incidents/{incident['id']}/resolve", auth_header=auth)
    assert st == 200, res
    assert send_and_evaluate(0) == []
    st, counters = _http(base_url, "GET", "/api/counters", auth_header=auth)
    assert counters["drop_ratio"] > 0.9


# ---------------------------------------------------------------------------
# Web UI recovery across VPP restarts (HTTP end-to-end)
# ---------------------------------------------------------------------------

@contextmanager
def _owned_webui(**options):
    vpp = VPPInstance(setup_topology=False)
    vpp.start()
    backend = VPPBackend(api_socket=str(vpp.api_sock), api_json=str(vpp.fastacl_api_json))
    auth = AuthManager("operator", "vpp-pass-123", secret_key="vpp-test-secret")
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth, **options)
    server.start_background()
    host, port = server.server_address
    basic = "Basic " + base64.b64encode(b"operator:vpp-pass-123").decode("ascii")
    try:
        yield f"http://{host}:{port}", basic, vpp, backend, server
    finally:
        server.shutdown()
        server.server_close()
        backend.close()
        vpp.stop()


@pytest.fixture()
def vpp_webui_owned():
    """Web UI server whose VPPBackend owns its API client through the socket.

    Unlike the vpp_webui fixture (externally owned client), this backend can
    reconnect on its own after VPP is restarted, which is what production runs.
    """
    with _owned_webui() as webui:
        yield webui


@pytest.fixture()
def vpp_webui_checking():
    """As vpp_webui_owned, also checking the saved toggles on its own as production does."""
    with _owned_webui(node_state_interval=0.2) as webui:
        yield webui


def _kill_vpp(vpp: VPPInstance) -> None:
    vpp.proc.kill()
    vpp.proc.wait(timeout=10)


def _restart_vpp(vpp: VPPInstance) -> None:
    # stop() removes the instance tmpdir; recreate it so start() reuses the
    # same socket paths (as a production restart would).
    vpp.stop()
    vpp.tmpdir.mkdir(parents=True, exist_ok=True)
    vpp.start()


def _wait_for_rules(base_url: str, auth: str, expected_orders: list[int], timeout: float = 30.0):
    """Poll GET /api/rules until the server recovered and re-pushed desired state."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        st, body = _http(base_url, "GET", "/api/rules", auth_header=auth)
        last = (st, body)
        if st == 200 and [r["order"] for r in body["rules"]] == expected_orders:
            return body
        time.sleep(0.1)
    raise AssertionError(f"recovery did not restore rules {expected_orders}: {last}")


def test_webui_recovers_persisted_state_after_vpp_restart(vpp_webui_owned, monkeypatch):
    """VPP is killed mid-update while the server runs: the request gets 503, and
    after VPP comes back the server reconnects and re-pushes the persisted
    desired state (rules, IP sets, scrub) with no orphan rule left behind."""
    base_url, auth, vpp, backend, server = vpp_webui_owned

    st, sres = _http(base_url, "POST", "/api/ipsets", {"name": "bad", "entries": ["192.0.2.0/24"]}, auth_header=auth)
    assert st == 201, sres
    sid = sres["ipset"]["set_id"]
    st, rres = _http(
        base_url, "POST", "/api/rules",
        {"order": 10, "match": {"dst_ipset_id": sid}, "action": {"type": "drop"}},
        auth_header=auth,
    )
    assert st == 201, rres
    rid = rres["rule"]["rule_index"]
    st, _ = _http(base_url, "PUT", "/api/scrub", {"syn_cookie_enabled": True, "syn_dst_ipset_id": sid}, auth_header=auth)
    assert st == 200
    desired = server.store.load_kv("desired_state")
    assert desired and len(desired["rules"]) == 1

    # Socket loss mid-update (hitless add-before-delete): the replacement rule
    # is already installed when VPP dies, so the outcome is unknown and the
    # request must answer 503 instead of replaying the delete.
    real_del = backend._raw_del_rule
    killed = {"done": False}

    def kill_then_delete(index):
        if not killed["done"]:
            killed["done"] = True
            _kill_vpp(vpp)
        return real_del(index)  # the stale socket must fail, not rerun on the new process

    monkeypatch.setattr(backend, "_raw_del_rule", kill_then_delete)
    st, err = _http(
        base_url, "PUT", f"/api/rules/{rid}",
        {"order": 20, "match": {"dst_ipset_id": sid}, "action": {"type": "drop"}},
        auth_header=auth,
    )
    monkeypatch.undo()
    assert st == 503, err
    assert backend.recovery_required

    # VPP restarts empty; the next request re-triggers recovery which re-pushes
    # the committed desired state (the half-applied update left no orphan).
    _restart_vpp(vpp)
    _wait_for_rules(base_url, auth, [10])
    assert not backend.recovery_required

    rules = backend.list_rules()
    desired = server.store.load_kv("desired_state")
    assert len(rules) == len(desired["rules"]) == 1
    sets = {s["name"]: s for s in backend.list_ipsets()}
    assert sets["bad"]["n_entries"] == 1
    assert server.store.list_ipset_entries("bad") == ["192.0.2.0/24"]
    # The restored rule references the re-created IP set (ids are remapped).
    assert rules[0].order == 10
    assert rules[0].match.dst_ipset_id == sets["bad"]["set_id"]
    st, scrub = _http(base_url, "GET", "/api/scrub", auth_header=auth)
    assert st == 200 and scrub["scrub"]["syn_cookie_enabled"] is True
    assert scrub["scrub"]["syn_dst_ipset_id"] == sets["bad"]["set_id"]

    # The very next request succeeds.
    st, _ = _http(
        base_url, "POST", "/api/rules",
        {"order": 30, "match": {"dst": "198.51.100.0/24"}, "action": {"type": "drop"}},
        auth_header=auth,
    )
    assert st == 201
    _wait_for_rules(base_url, auth, [10, 30])


def test_webui_reapplies_interface_toggle_after_vpp_restart(vpp_webui_owned):
    """The toggle lives only in VPP: recovery must re-enable the interface by
    name, or every restored rule sits on no interface."""
    base_url, auth, vpp, backend, _server = vpp_webui_owned
    vpp.cli("create loopback interface")
    sw_if_index = next(i["sw_if_index"] for i in backend.list_interfaces() if i["name"] == "loop0")
    st, res = _http(base_url, "POST", f"/api/interfaces/{sw_if_index}", {"enable": True}, auth_header=auth)
    assert st == 200, res
    st, res = _http(
        base_url, "POST", "/api/rules",
        {"order": 10, "match": {"dst": "198.51.100.0/24"}, "action": {"type": "drop"}},
        auth_header=auth,
    )
    assert st == 201, res

    _kill_vpp(vpp)
    _restart_vpp(vpp)
    # A second loopback first, so loop0 is restored by name, not by old index.
    vpp.cli("create loopback interface instance 7")
    vpp.cli("create loopback interface instance 0")
    _wait_for_rules(base_url, auth, [10])
    # Rules are visible as soon as the reconcile lifts the fence; the toggles
    # are re-applied right after it, still inside the recovery.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        interfaces = {i["name"]: i for i in backend.list_interfaces()}
        if interfaces["loop0"]["fastacl_enabled"]:
            break
        time.sleep(0.1)

    assert interfaces["loop0"]["sw_if_index"] != sw_if_index
    assert interfaces["loop0"]["fastacl_enabled"] is True
    assert interfaces["loop7"]["fastacl_enabled"] is False


def _wait_for(check, what: str, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting until {what}")


def _filtered(vpp: VPPInstance, name: str) -> bool:
    """As VPP says; asking the Web UI could make it notice a change."""
    return name in vpp.cli("show fastacl interface").split()


def _create_l3_pair(vpp: VPPInstance) -> None:
    """The harness's pg0 -> pg1, without switching the filter on."""
    vpp.pg0, vpp.pg1 = vpp._create_pg("pg0"), vpp._create_pg("pg1")
    vpp.cli(f"set interface ip address pg0 {L3_INGRESS_IP4}/24")
    vpp.cli(f"set interface ip address pg1 {L3_EGRESS_IP4}/24")
    vpp.cli(f"set ip neighbor static pg1 {L3_NEXTHOP_IP4} {L3_NEXTHOP_MAC}")
    vpp.cli(f"ip route add 0.0.0.0/0 via {L3_NEXTHOP_IP4} pg1")


def test_webui_filters_an_interface_created_after_the_recovery(vpp_webui_checking):
    """VPP is killed, and its interfaces are only created once the Web UI has recovered.
    Nothing but the Web UI's own check may be needed for the rules to hold again."""
    base_url, auth, vpp, backend, server = vpp_webui_checking
    _create_l3_pair(vpp)
    st, res = _http(base_url, "POST", f"/api/interfaces/{vpp.pg0.sw_if_index}", {"enable": True}, auth_header=auth)
    assert st == 200, res
    st, res = _http(base_url, "POST", "/api/rules",
                    {"order": 10, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}}, auth_header=auth)
    assert st == 201, res
    listed, other = (IP(src="10.99.88.77", dst=dst, ttl=64) / UDP(sport=5000, dport=80) / Raw(b"x")
                     for dst in ("203.0.113.1", "10.90.0.1"))
    assert [len(vpp.send_and_capture([pkt])) for pkt in (listed, other)] == [0, 1]

    old = vpp.pg0.sw_if_index
    _kill_vpp(vpp)
    _wait_for(lambda: backend.recovery_required, "the Web UI noticed that VPP is gone")
    _restart_vpp(vpp)
    _wait_for(lambda: not backend.recovery_required and server._interfaces_pending, "VPP was recovered")
    assert _http(base_url, "GET", "/api/health") == (200, {"ok": True, "unfiltered_interfaces": 1})
    st, res = _http(base_url, "GET", "/api/recovery", auth_header=auth)
    assert st == 200 and [(i["name"], i["enable"]) for i in res["interfaces"]] == [("pg0", True)]

    vpp.cli("create loopback interface")  # takes the index pg0 had
    _create_l3_pair(vpp)
    assert vpp.pg0.sw_if_index != old
    _wait_for(lambda: _filtered(vpp, "pg0"), "pg0 is filtered")

    assert not _filtered(vpp, "loop0") and not _filtered(vpp, "pg1")
    assert [len(vpp.send_and_capture([pkt])) for pkt in (listed, other)] == [0, 1]
    _wait_for(lambda: not server._interfaces_pending, "no toggle is pending")
    assert _http(base_url, "GET", "/api/health") == (200, {"ok": True})
    st, metrics = _http(base_url, "GET", "/metrics", auth_header=auth)
    assert st == 200 and 'fastacl_interface_filter_active{interface="pg0"} 1' in metrics


@pytest.mark.parametrize("same_index", [True, False])
def test_webui_filters_an_interface_deleted_and_created_again(vpp_webui_checking, same_index):
    """VPP keeps running; the interface comes back with its old index or another one."""
    base_url, auth, vpp, backend, server = vpp_webui_checking
    vpp.cli("create loopback interface instance 0")
    index = backend.interface_filters()["loop0"][0]
    st, res = _http(base_url, "POST", f"/api/interfaces/{index}", {"enable": True}, auth_header=auth)
    assert st == 200, res
    assert _filtered(vpp, "loop0")

    vpp.cli("delete loopback interface intfc loop0")
    _wait_for(lambda: server._interfaces_pending, "the interface is reported")
    if not same_index:
        vpp.cli("create loopback interface instance 7")
    vpp.cli("create loopback interface instance 0")

    _wait_for(lambda: _filtered(vpp, "loop0"), "loop0 is filtered")
    assert (backend.interface_filters()["loop0"][0] == index) is same_index
    assert not _filtered(vpp, "loop7")

    # The operator's own change is not undone.
    index = backend.interface_filters()["loop0"][0]
    st, res = _http(base_url, "POST", f"/api/interfaces/{index}", {"enable": False}, auth_header=auth)
    assert st == 200, res
    time.sleep(1)
    assert not _filtered(vpp, "loop0")


def test_webui_process_filters_an_interface_created_after_its_start(tmp_path):
    """The whole program with --auto-restore and without the automation scheduler,
    started before the interface exists."""
    vpp = VPPInstance(setup_topology=False)
    db = tmp_path / "state.db"
    store = ControlPlaneStore(db)
    store.save_kv("node_state", {"interfaces": {"loop0": True}})
    store.close()
    proc = None
    try:
        vpp.start()
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "webui", "--backend", "vpp", "--auto-restore", "--db-path", str(db),
             "--api-socket", str(vpp.api_sock), "--api-json", str(vpp.fastacl_api_json), "--gobgp-mode", "mock",
             "--automation-interval", "0", "--host", "127.0.0.1", "--port", "0", "--password", "vpp-pass-123"],
            cwd=Path(webui_main.__file__).parents[1], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert "listening" in proc.stdout.readline()
        assert not _filtered(vpp, "loop0")
        vpp.cli("create loopback interface instance 0")
        _wait_for(lambda: _filtered(vpp, "loop0"), "loop0 is filtered", timeout=10)
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()
        vpp.stop()


def test_webui_recovery_quarantines_redirect_to_vanished_interface(vpp_webui_owned):
    """A rule VPP cannot take after a restart must not keep the server fenced:
    the rest of the state comes back and the rule is reported."""
    base_url, auth, vpp, backend, _server = vpp_webui_owned
    vpp.cli("create loopback interface")
    sw_if_index = next(i["sw_if_index"] for i in backend.list_interfaces() if i["name"] == "loop0")
    st, res = _http(base_url, "POST", "/api/ipsets", {"name": "bad", "entries": ["192.0.2.0/24"]}, auth_header=auth)
    assert st == 201, res
    st, res = _http(
        base_url, "POST", "/api/rules",
        {"order": 10, "match": {"dst_ipset_id": res["ipset"]["set_id"]}, "action": {"type": "drop"}},
        auth_header=auth,
    )
    assert st == 201, res
    st, res = _http(
        base_url, "POST", "/api/rules",
        {"order": 20, "match": {"dst": "198.51.100.0/24"},
         "action": {"type": "redirect", "redirect_sw_if_index": sw_if_index}},
        auth_header=auth,
    )
    assert st == 201, res

    _kill_vpp(vpp)
    _restart_vpp(vpp)  # loop0 is gone
    _wait_for_rules(base_url, auth, [10])
    # The quarantine is stored just after the fence lifts, still inside recovery.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        st, engine = _http(base_url, "GET", "/api/engine", auth_header=auth)
        assert st == 200, engine
        if engine["recovery_quarantine"]:
            break
        time.sleep(0.1)

    entry, = engine["recovery_quarantine"]
    assert entry["rule"]["order"] == 20 and entry["rule"]["redirect_interface"] == "loop0"
    _wait_for_rules(base_url, auth, [10])
    assert not backend.recovery_required


def test_webui_flowspec_link_follows_its_rule_after_vpp_restart(vpp_webui_owned):
    """VPP numbers the restored rules again; the link must not stay at the old index."""
    base_url, auth, vpp, backend, server = vpp_webui_owned
    flowspec = {"order": 85, "match": {"dst": "198.51.100.50/32", "proto": 17}, "action": {"type": "drop"}}

    def ok(method, path, body=None):
        st, res = _http(base_url, method, path, body, auth_header=auth)
        assert st in (200, 201), res
        return res

    ok("POST", "/api/rules", {"order": 50, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}})
    res = ok("POST", "/api/bgp/flowspec/announce", {**flowspec, "install_local": True})
    old, = res["local_ingest"]["rule_indices"]
    ok("POST", "/api/rules", {"order": 10, "match": {"dst": "198.51.100.0/24"}, "action": {"type": "drop"}})

    _kill_vpp(vpp)
    _restart_vpp(vpp)
    _wait_for_rules(base_url, auth, [10, 50, 85])
    with server.mutation_lock:  # the links are corrected before recovery releases it
        indices = {r.order: r.rule_index for r in backend.list_rules()}
    assert indices[50] == old != indices[85]

    assert ok("DELETE", f"/api/rules/{old}")["flowspec_withdrawn"] is False
    assert len(server.gobgp.list_flowspec_rib()) == 1
    assert ok("POST", "/api/bgp/flowspec/withdraw", flowspec)["removed_local_rules"] == [indices[85]]
    assert [r.order for r in backend.list_rules()] == [10]


def test_webui_recovers_after_vpp_restart_mid_multi_rule_operation(vpp_webui_owned, monkeypatch):
    """VPP dies after the first delete of a bulk delete: the operation reports
    503, and recovery re-pushes the persisted desired state so all three rules
    come back (nothing partially applied, no orphans)."""
    base_url, auth, vpp, backend, server = vpp_webui_owned

    indices = []
    for order in (10, 20, 30):
        st, rres = _http(
            base_url, "POST", "/api/rules",
            {"order": order, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}},
            auth_header=auth,
        )
        assert st == 201, rres
        indices.append(rres["rule"]["rule_index"])
    assert len(server.store.load_kv("desired_state")["rules"]) == 3

    # The first delete succeeds, VPP dies, the second delete hits the dead
    # socket: outcome unknown, rule_transaction must not roll back blindly.
    real_del = backend._raw_del_rule
    calls = {"n": 0}

    def kill_after_first(index):
        calls["n"] += 1
        if calls["n"] == 1:
            real_del(index)
            _kill_vpp(vpp)
            return None
        return real_del(index)

    monkeypatch.setattr(backend, "_raw_del_rule", kill_after_first)
    st, err = _http(base_url, "POST", "/api/rules/bulk-delete", {"rule_indices": indices}, auth_header=auth)
    monkeypatch.undo()
    assert st == 503, err
    assert backend.recovery_required

    _restart_vpp(vpp)
    _wait_for_rules(base_url, auth, [10, 20, 30])
    assert not backend.recovery_required

    rules = backend.list_rules()
    desired = server.store.load_kv("desired_state")
    assert [r.order for r in rules] == [10, 20, 30]
    assert len(desired["rules"]) == 3


def test_webui_startup_reconcile_drifted_non_empty_vpp(vpp_default: VPPInstance):
    """Startup with saved desired state against a drifted non-empty VPP:
    the missing rule is re-added, the out-of-band orphan removed, the matching
    rule left alone, and the store's IP set entries healed."""
    backend = VPPBackend(api_socket=str(vpp_default.api_sock), api_json=str(vpp_default.fastacl_api_json))
    store = ControlPlaneStore(":memory:")
    peer = VPPBackend(vpp_client=vpp_default.vpp)
    try:
        sid = backend.create_ipset("startup-set")["set_id"]
        backend.ipset_entry_add_del(sid, "192.0.2.0/24")
        kept = backend.add_rule(
            RuleSpec.from_dict({"order": 10, "match": {"dst_ipset_id": sid}, "action": {"type": "drop"}})
        )
        missing = backend.add_rule(
            RuleSpec.from_dict({"order": 20, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}})
        )
        store.save_kv("desired_state", backend.export_state(ipset_entries_map={"startup-set": ["192.0.2.0/24"]}))
        store.clear_ipset_entries("startup-set")  # stale entries, as an older release left behind

        # Out-of-band drift: one desired rule deleted, one orphan added.
        peer.delete_rule(missing.rule_index)
        peer.add_rule(RuleSpec.from_dict({"order": 99, "match": {"dst": "198.18.0.0/15"}, "action": {"type": "drop"}}))

        res = webui_main._restore_saved_state(backend, store)

        assert res["restored_rules"] == 2 and res["restored_ipsets"] == 1
        rules = backend.list_rules()
        sets = {s["name"]: s for s in backend.list_ipsets()}
        assert [r.order for r in rules] == [10, 20]
        # The matching rule was left completely alone.
        assert rules[0].rule_index == kept.rule_index
        assert rules[0].match.dst_ipset_id == sets["startup-set"]["set_id"]
        assert rules[1].match.dst == "203.0.113.0/24"
        assert sets["startup-set"]["n_entries"] == 1
        assert store.list_ipset_entries("startup-set") == ["192.0.2.0/24"]
    finally:
        peer.close()
        backend.close()
        store.close()


def test_webui_batch_counts_duplicates_as_live_vpp_does(vpp_webui):
    """A batch re-posting live rules is not taken for a VPP refusal: the
    duplicates counted from the dump match what the plugin refuses as duplicates."""
    base_url, auth, _vpp = vpp_webui
    rules = [
        {"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}},
        {"order": 20, "match": {"dst": "2001:db8::/32", "proto": 6, "dst_port": 443}, "action": {"type": "drop"}},
        {"order": 30, "match": {"src": "198.51.100.0/24", "dst": "203.0.113.0/24", "proto": 17,
                                "src_port": [1000, 2000]}, "action": {"type": "permit"}},
        {"order": 40, "match": {"dst": "10.40.0.0/16", "proto": 6, "tcp_flags": {"value": 2, "mask": 18}},
         "action": {"type": "drop"}},
    ]
    st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": rules}, auth_header=auth)
    assert st == 201, body
    assert body == {"requested": 4, "added": 4, "skipped_duplicates": 0}

    again = rules + [
        rules[0],  # repeated within the batch
        {"order": 10, "match": {"dst": "192.0.2.7/24"}, "action": {"type": "drop"}},  # host bits: same rule
        {"order": 20, "match": {"dst": "2001:DB8::/32", "proto": 6, "dst_port": [443, 443]},
         "action": {"type": "drop"}},  # other spelling of a live rule
        {"order": 50, "match": {"dst": "192.0.2.128/25"}, "action": {"type": "drop"}},  # new
    ]
    st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": again}, auth_header=auth)

    assert st == 201, body
    assert body == {"requested": 8, "added": 1, "skipped_duplicates": 7}
    st, listed = _http(base_url, "GET", "/api/rules", auth_header=auth)
    assert st == 200
    assert sorted(r["order"] for r in listed["rules"]) == [10, 20, 30, 40, 50]


def test_webui_keeps_live_rule_current_validation_refuses(vpp_default: VPPInstance):
    """Startup and a recovery without a VPP restart leave live a rule an earlier
    release accepted but current validation refuses: the saved match must
    equal the one VPP dumps back."""
    backend = VPPBackend(api_socket=str(vpp_default.api_sock), api_json=str(vpp_default.fastacl_api_json))
    store = ControlPlaneStore(":memory:")
    server = None
    try:
        # As an earlier release installed it: a tab in substr, bypassing today's validation.
        backend._raw_add_rule(RuleSpec(20, MatchSpec(proto=6, substr="GET /x\tHTTP"), ActionSpec("drop")))
        # A mask wider than its bit length, with a depth but no substr.
        wide = OffsetTerm(base="l4", byte_offset=2, bit_len=8, value=2, mask=0xFFFF)
        backend._raw_add_rule(RuleSpec(31, MatchSpec(proto=6, offsets=(wide,), substr_max_depth=100),
                                       ActionSpec("drop")))
        backend.add_rule(RuleSpec.from_dict({"order": 30, "match": {"dst": "203.0.113.0/24"},
                                             "action": {"type": "drop"}}))
        before = {(r.order, r.rule_index, r.match) for r in backend.list_rules()}
        state = backend.export_state()
        # An earlier release's decoder dropped that depth, so its saved state holds 0.
        next(r for r in state["rules"] if r["order"] == 31)["match"]["substr_max_depth"] = 0
        store.save_kv("desired_state", state)

        res = webui_main._restore_saved_state(backend, store)

        assert sorted(k["order"] for k in res["kept_live"]) == [20, 31]
        assert {(r.order, r.rule_index, r.match) for r in backend.list_rules()} == before
        assert not store.load_kv("recovery_quarantine")

        auth = AuthManager("operator", "vpp-pass-123", secret_key="vpp-test-secret")
        server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth, store=store)
        server.recover_backend()

        assert {(r.order, r.rule_index, r.match) for r in backend.list_rules()} == before
        assert not store.load_kv("recovery_quarantine")
        assert len([a for a in store.list_audit() if a["action"] == "recovery.kept_live"]) == 2
    finally:
        if server is not None:
            server.server_close()
        backend.close()
        store.close()



def _make_sets(vpp: VPPInstance) -> tuple[VPPBackend, int, int]:
    backend = VPPBackend(vpp_client=vpp.vpp)
    v4 = backend.create_ipset("v4bl")["set_id"]
    backend.ipset_entry_add_del(v4, "192.0.2.0/24")
    v6 = backend.create_ipset("v6bl", is_ip6=True)["set_id"]
    backend.ipset_entry_add_del(v6, "2001:db8:bad::/48")
    return backend, v4, v6


def test_webui_cli_reimport_with_an_ipv6_set(vpp_webui):
    """Re-importing rules that name an IPv6 set skips them; VPP stores them as IPv6 rules."""
    base_url, auth, vpp = vpp_webui
    backend, _v4, v6 = _make_sets(vpp)
    lines = ["fastacl rule add order 10 src-set v6bl action drop",
             "fastacl rule add order 20 src-set v4bl action drop"]

    st, body = _http(base_url, "POST", "/api/rules/import-cli", {"script": "\n".join(lines)}, auth_header=auth)
    assert st == 201, body
    assert body["added"] == 2
    lines.append("fastacl rule add order 30 dst 203.0.113.0/24 action drop")
    st, body = _http(base_url, "POST", "/api/rules/import-cli", {"script": "\n".join(lines)}, auth_header=auth)
    assert st == 201, body
    assert body == {"requested": 3, "added": 1, "skipped_duplicates": 2}

    # A single add of a v6-set rule without ip_version is read back, then refused as a duplicate.
    rule = {"order": 40, "match": {"dst_ipset_id": v6}, "action": {"type": "drop"}}
    st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=auth)
    assert st == 201, body
    assert body["rule"]["match"]["ip_version"] == 6
    st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=auth)
    assert st == 409, body
    assert [r.order for r in backend.list_rules()] == [10, 20, 30, 40]


def test_webui_updates_a_rule_with_an_ipv6_set(vpp_webui):
    """PUT without ip_version is read back as VPP stores it."""
    base_url, auth, vpp = vpp_webui
    backend, _v4, v6 = _make_sets(vpp)
    rule = {"order": 10, "match": {"src_ipset_id": v6}, "action": {"type": "drop"}}
    st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=auth)
    assert st == 201, body
    index = body["rule"]["rule_index"]

    for change in ({"action": {"type": "drop", "shadow": True}}, {"order": 20}):
        rule = {**rule, **change}
        st, body = _http(base_url, "PUT", f"/api/rules/{index}", rule, auth_header=auth)
        assert st == 200, (change, body)
        index = body["rule"]["rule_index"]
        assert [(r.order, r.action.shadow, r.rule_index) for r in backend.list_rules()] == [
            (rule["order"], True, index)]


def test_webui_failed_change_rolls_back_rules_differing_only_in_a_depth(vpp_webui):
    """VPP tells apart two rules that differ only in a depth without substr; a failed
    configuration change must roll back with both live."""
    base_url, auth, vpp = vpp_webui
    peer = VPPBackend(vpp_client=vpp.vpp)
    # As an earlier release's JSON API installed it.
    peer._raw_add_rule(RuleSpec(40, MatchSpec(dst="198.51.100.0/24", proto=6, substr_max_depth=100),
                                ActionSpec("drop")))
    rule = {"order": 40, "match": {"dst": "198.51.100.0/24", "proto": 6}, "action": {"type": "drop"}}
    st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=auth)
    assert st == 201, body
    before = sorted((r.rule_index, r.match.substr_max_depth) for r in peer.list_rules())
    assert sorted(depth for _, depth in before) == [0, 100]

    st, body = _http(base_url, "POST", "/api/ipsets", {"name": "typo", "entries": ["10.1.0.0/16", "10.0.0.0/33"]},
                     auth_header=auth)

    assert st in (400, 502), body  # refused and rolled back, not 503 and a fenced backend
    assert sorted((r.rule_index, r.match.substr_max_depth) for r in peer.list_rules()) == before
    st, engine = _http(base_url, "GET", "/api/engine", auth_header=auth)
    assert st == 200, engine
    assert engine["recovery_quarantine"] == []
    assert "typo" not in [s["name"] for s in peer.list_ipsets()]


def test_webui_failed_change_keeps_entries_added_outside_the_web_ui(vpp_webui):
    """Rolling back a failed IP set change leaves the entries of every other set alone."""
    base_url, auth, vpp = vpp_webui
    st, body = _http(base_url, "POST", "/api/ipsets", {"name": "block", "entries": ["10.1.0.0/16"]}, auth_header=auth)
    assert st == 201, body
    sid = body["ipset"]["set_id"]
    peer = VPPBackend(vpp_client=vpp.vpp)
    peer.ipset_entry_add_del(sid, "10.9.0.0/16")
    peer.add_rule(RuleSpec(10, MatchSpec(src_ipset_id=sid), ActionSpec("drop")))

    for path, change in (("/api/ipsets", {"name": "typo", "entries": ["10.2.0.0/16", "10.0.0.0/33"]}),
                         (f"/api/ipsets/{sid}/entries", {"prefix": "10.0.0.0/33"})):
        st, body = _http(base_url, "POST", path, change, auth_header=auth)
        assert st in (400, 502), body
        assert [(s["name"], s["n_entries"]) for s in peer.list_ipsets()] == [("block", 2)]
        assert [(r.order, r.match.src_ipset_id) for r in peer.list_rules()] == [(10, sid)]

    # A failed change to the set itself still puts back the web UI's own list.
    st, body = _http(base_url, "POST", f"/api/ipsets/{sid}/entries", {"prefixes": ["10.3.0.0/16", "10.0.0.0/33"]},
                     auth_header=auth)
    assert st in (400, 502), body
    assert [(s["name"], s["n_entries"]) for s in peer.list_ipsets()] == [("block", 1)]


def test_webui_batch_over_capacity_installs_nothing():
    """The plugin adds part of a batch, then refuses the rest for room (TABLE_TOO_BIG): the
    request fails clearly and installs none of it."""
    vpp = VPPInstance(setup_topology=False, fastacl_stanza="tuple-merge off\n  max-rules 3")
    server = None
    try:
        vpp.start()
        backend = VPPBackend(vpp_client=vpp.vpp)
        auth = AuthManager("operator", "vpp-pass-123", secret_key="vpp-test-secret")
        server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth)
        server.start_background()
        host, port = server.server_address
        base_url = f"http://{host}:{port}"
        basic = "Basic " + base64.b64encode(b"operator:vpp-pass-123").decode("ascii")
        rule = {"order": 1, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}}
        st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=basic)
        assert st == 201, body
        before = [(r.order, r.rule_index) for r in backend.list_rules()]
        rules = [{"order": 10 + i, "match": {"dst": f"198.51.100.{i}/32"}, "action": {"type": "drop"}}
                 for i in range(3)]

        st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": rules}, auth_header=basic)

        assert st == 502, body
        assert "rule table is full" in body["error"]
        assert [(r.order, r.rule_index) for r in backend.list_rules()] == before
        # The room is still there for what fits.
        st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": rules[:2]}, auth_header=basic)
        assert (st, body.get("added")) == (201, 2), body
        # Full now: a single add, and an update that adds before it deletes, say so too.
        full = [(r.order, r.rule_index) for r in backend.list_rules()]
        st, body = _http(base_url, "POST", "/api/rules", rules[2], auth_header=basic)
        assert (st, body.get("error")) == (502, TABLE_FULL), body
        st, body = _http(base_url, "PUT", f"/api/rules/{full[0][1]}", {**rule, "order": 2}, auth_header=basic)
        assert (st, body.get("error")) == (502, TABLE_FULL), body
        assert [(r.order, r.rule_index) for r in backend.list_rules()] == full
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        vpp.stop()


def test_webui_api_and_saved_state_with_a_negation_of_an_absent_field(vpp_default: VPPInstance):
    """The hardened plugin refuses to negate a field the match does not set. The API answers
    400; such a rule in a saved state or snapshot of an earlier release is quarantined
    visibly while the rest restores."""
    backend = VPPBackend(api_socket=str(vpp_default.api_sock), api_json=str(vpp_default.fastacl_api_json))
    store = ControlPlaneStore(":memory:")
    server = None
    try:
        negated = MatchSpec(proto=17, negate_flags=MatchSpec.from_dict(
            {"proto": 17, "dst": "192.0.2.0/24", "substr": "x", "negate": ["proto", "dst", "substr"]}).negate_flags)
        state = {"version": 2, "ipsets": [], "rules": [
            {"order": 10, "match": MatchSpec.from_dict({"dst": "203.0.113.0/24"}).to_dict(), "action": {"type": "drop"}},
            {"order": 20, "match": negated.to_dict(), "action": {"type": "drop"}},
        ]}
        store.save_kv("desired_state", state)

        webui_main._restore_saved_state(backend, store)

        assert [r.order for r in backend.list_rules()] == [10]
        entry, = store.load_kv("recovery_quarantine")
        assert (entry["rule"]["order"], entry["permanent"]) == (20, True)
        assert "negate" in entry["error"]

        auth = AuthManager("operator", "vpp-pass-123", secret_key="vpp-test-secret")
        server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth, store=store)
        server.start_background()
        host, port = server.server_address
        base_url = f"http://{host}:{port}"
        basic = "Basic " + base64.b64encode(b"operator:vpp-pass-123").decode("ascii")
        rule = {"order": 30, "match": {"proto": 17, "negate": ["proto", "dst", "substr"]}, "action": {"type": "drop"}}
        st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=basic)
        assert st == 400, body
        st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": [rule]}, auth_header=basic)
        assert st == 400, body

        snapshot = store.create_snapshot("old", "admin", state)
        for path in ("/api/persistence/restore", f"/api/snapshots/{snapshot['id']}/restore"):
            store.save_kv("desired_state", state)
            st, body = _http(base_url, "POST", path, {}, auth_header=basic)
            assert st == 200, (path, body)
            assert (body["restored_rules"], body["quarantined"]) == (1, 1), (path, body)
            assert [r.order for r in backend.list_rules()] == [10]
            st, engine = _http(base_url, "GET", "/api/engine", auth_header=basic)
            assert [e["rule"]["order"] for e in engine["recovery_quarantine"]] == [20], path
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        backend.close()
        store.close()


def test_webui_works_beside_a_second_api_client_adding_rules(vpp_webui):
    """Another binary-API client adds rules while the web UI lists and adds its own: every web
    UI request succeeds and no rule either client was told is installed goes missing."""
    base_url, auth, vpp = vpp_webui
    peer = VPPBackend(api_socket=str(vpp.api_sock), api_json=str(vpp.fastacl_api_json))
    stop = threading.Event()
    acknowledged: list[int] = []
    errors: list[str] = []

    def writer():
        order = 100000
        while not stop.is_set():
            try:
                peer._raw_add_rule(RuleSpec(order, MatchSpec(dst=f"10.{order // 65536 % 256}.{order // 256 % 256}"
                                                             f".{order % 256}/32"), ActionSpec("drop")))
                acknowledged.append(order)
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(repr(exc))
            order += 1
            time.sleep(0.02)

    try:
        # A long list, so that listing it takes a while.
        peer.add_rules_batch([RuleSpec(50000 + i, MatchSpec(dst=f"172.16.{i // 256}.{i % 256}/32"),
                                       ActionSpec("drop")) for i in range(500)])
        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        answers = []
        for i in range(20):
            rule = {"order": 10 + i, "match": {"dst": f"198.51.100.{i}/32"}, "action": {"type": "drop"}}
            answers.append(_http(base_url, "POST", "/api/rules", rule, auth_header=auth)[0])
            answers.append(_http(base_url, "GET", "/api/rules", auth_header=auth)[0])
        stop.set()
        thread.join(10)

        assert answers == [201, 200] * 20
        assert not errors
        live = {r.order for r in peer.list_rules()}
        assert set(range(10, 30)) <= live
        assert set(acknowledged) <= live
        assert len(acknowledged) > 20
    finally:
        stop.set()
        peer.close()


def test_webui_reimports_its_own_cli_export(vpp_webui):
    base_url, auth, vpp = vpp_webui
    backend, v4, v6 = _make_sets(vpp)
    matches = [
        {"src_ipset_id": v4},
        {"src_ipset_id": v6},
        {"dst_ipset_id": v6, "src_ipset_id": v6, "negate": ["src_ipset"]},
        {"dst": "2001:db8::/32", "src_ipset_id": v6, "proto": 6},
        {"dst": "198.51.100.0/24", "proto": 17, "substr": "EVIL", "substr_max_depth": 64},
        {"dst": "198.51.100.0/24", "proto": 17, "substr": "EVIL BOT"},
        {"dst": "203.0.113.0/24", "proto": 6, "dst_port": [80, 90], "tcp_flags": {"value": 2, "mask": 18},
         "fragment": {"flags": 2, "mask": 6}, "dscp": 0, "ttl": [1, 64], "pkt_len": [64, 128]},
        {"proto": 17, "offsets": [{"base": "payload", "byte_offset": 0, "bit_len": 32, "value": 7}]},
    ]
    rules = [{"order": 10 * (i + 1), "match": m, "action": {"type": "drop"}} for i, m in enumerate(matches)]
    st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": rules}, auth_header=auth)
    assert st == 201, body
    assert body["added"] == len(rules)
    before = [(r.rule_index, r.order, r.match) for r in backend.list_rules()]
    st, export = _http(base_url, "GET", "/api/rules/export?format=cli", auth_header=auth)
    assert st == 200

    for _ in range(2):
        st, body = _http(base_url, "POST", "/api/rules/import-cli", {"script": export}, auth_header=auth)
        assert st == 201, body
        assert body == {"requested": len(rules), "added": 0, "skipped_duplicates": len(rules)}
    script = export + "fastacl rule add order 500 dst 192.0.2.0/24 action drop\n"
    st, body = _http(base_url, "POST", "/api/rules/import-cli", {"script": script}, auth_header=auth)

    assert st == 201, body
    assert body == {"requested": len(rules) + 1, "added": 1, "skipped_duplicates": len(rules)}
    assert [(r.rule_index, r.order, r.match) for r in backend.list_rules() if r.order != 500] == before


def test_webui_stored_match_equals_the_dumped_match(vpp_webui):
    """Each spec shape, added over HTTP: what the plugin dumps is what duplicates are judged on."""
    base_url, auth, vpp = vpp_webui
    backend, v4, v6 = _make_sets(vpp)
    shapes = [
        {},
        {"ip_version": 6},
        {"dst": "0.0.0.0/0"},
        {"dst": "192.0.2.7/24", "src": "198.51.100.9/32"},
        {"dst": "2001:DB8::7/32", "src": "::ffff:192.0.2.1/128"},
        {"src_ipset_id": v4},
        {"dst_ipset_id": v4, "src_ipset_id": v4},
        {"src_ipset_id": v6},
        {"dst_ipset_id": v6},
        {"dst_ipset_id": v6, "src_ipset_id": v6},
        {"src_ipset_id": v6, "ip_version": 6},
        {"src": "2001:db8::/32", "dst_ipset_id": v6},
        {"src_ipset_id": IPSET_NONE, "proto": 0},
        {"proto": 6, "dst_port": 0, "src_port": [1, 65535], "tcp_flags": {"value": 2, "mask": 0}},
        {"either_port": 53},
        {"proto": 1, "icmp_type": 0, "icmp_code": 0, "dscp": 0, "pkt_len": [0, 0]},
        {"ttl": [0, 0], "ip_id": [1, 2], "vlan": 0, "fragment": {"flags": 0, "mask": 2}},
        {"proto": 17, "offsets": [{"base": "l4", "byte_offset": 2, "bit_offset": 3, "bit_len": 5, "value": 9}]},
        {"proto": 17, "substr": "\u00e9" * 16},
        {"proto": 17, "substr": "x", "substr_max_depth": 2048},
        {"proto": 17, "substr_max_depth": 100},
        {"proto": 17, "dst": "192.0.2.0/24", "substr": "x", "negate": ["proto", "dst", "substr"]},
    ]

    for i, shape in enumerate(shapes):
        rule = {"order": 10 + i, "match": shape, "action": {"type": "drop"}}
        st, body = _http(base_url, "POST", "/api/rules", rule, auth_header=auth)
        assert st == 201, (shape, body)
        dumped = next(r.match for r in backend.list_rules() if r.order == 10 + i)
        assert dumped == _stored_match(RuleSpec.from_dict(rule).match, {v6}), shape
        st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": [rule]}, auth_header=auth)
        assert (st, body.get("added")) == (201, 0), (shape, body)

    # The plugin compares a depth without substr too: the same match without one is another rule.
    rule = {"order": 10 + shapes.index({"proto": 17, "substr_max_depth": 100}), "match": {"proto": 17},
            "action": {"type": "drop"}}
    st, body = _http(base_url, "POST", "/api/rules/batch", {"rules": [rule]}, auth_header=auth)
    assert (st, body.get("added")) == (201, 1), body


def test_webui_restores_snapshot_and_saved_state_with_a_rule_kept_live(vpp_webui):
    """After an upgrade kept such a rule live, its snapshot and the saved state restore: the
    rule stays live with the same index and is reported as kept live."""
    base_url, auth, vpp = vpp_webui
    peer = VPPBackend(vpp_client=vpp.vpp)
    try:
        # As an earlier release installed it: a tab in substr, bypassing today's validation.
        peer._raw_add_rule(RuleSpec(20, MatchSpec(proto=6, substr="GET /x\tHTTP"), ActionSpec("drop")))
    finally:
        peer.close()
    st, body = _http(base_url, "POST", "/api/rules",
                     {"order": 30, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop"}}, auth_header=auth)
    assert st == 201, body

    def live():
        st, listed = _http(base_url, "GET", "/api/rules", auth_header=auth)
        assert st == 200
        return sorted((r["order"], r["rule_index"]) for r in listed["rules"])

    before = live()
    st, snap = _http(base_url, "POST", "/api/snapshots", {"name": "kept"}, auth_header=auth)
    assert st == 201, snap
    st, body = _http(base_url, "POST", "/api/persistence/save", {}, auth_header=auth)
    assert st == 200, body

    for path in (f"/api/snapshots/{snap['snapshot']['id']}/restore", "/api/persistence/restore"):
        st, body = _http(base_url, "POST", path, {}, auth_header=auth)
        assert st == 200, (path, body)
        assert [k["order"] for k in body["kept_live"]] == [20]
        assert body["quarantined"] == 0
        assert live() == before


def test_a_web_ui_started_again_compares_the_saved_state_with_vpp(vpp_webui):
    """Nothing is reported while VPP has the saved state, and its rules, IP sets and scrub settings
    once it has not: a new web UI knows nothing of what is live but what VPP tells it."""
    base_url, auth, vpp = vpp_webui

    def post(path, body):
        st, res = _http(base_url, "POST", path, body, auth_header=auth)
        assert st in (200, 201), res
        return res

    sid = post("/api/ipsets", {"name": "bl", "entries": ["192.0.2.0/24", "198.51.100.7/32"]})["ipset"]["set_id"]
    drop = {"type": "drop"}
    for order, match, action in (
        (10, {"dst": "203.0.113.9/24", "proto": 6, "dst_port": [80, 443], "tcp_flags": {"value": 2, "mask": 18}}, drop),
        (20, {"src_ipset_id": sid}, {"type": "police", "rate_pps": 1000, "burst_packets": 100}),
        (30, {"proto": 17}, {"type": "drop", "ttl_sec": 600}),
        (40, {"dst": "2001:db8::/32", "substr": "GET /"}, {"type": "redirect", "redirect_sw_if_index": vpp.pg1.sw_if_index}),
        (50, {"offsets": [{"base": "l3", "byte_offset": 8, "bit_len": 8, "value": 64, "mask": 255}]}, drop),
    ):
        post("/api/rules", {"order": order, "match": match, "action": action})
    post("/api/scrub", {"syn_cookie_enabled": True, "syn_dst_ipset_id": sid})
    peer = VPPBackend(vpp_client=vpp.vpp)
    try:
        saved = VPPBackend(vpp_client=vpp.vpp).export_state({"bl": ["192.0.2.0/24", "198.51.100.7/32"]})
        assert len(saved["rules"]) == 5
        assert peer.missing_from_live(saved) == {"rules": 0, "ipsets": 0, "scrub": 0}

        vpp.cli("fastacl rule del all")
        peer.set_scrub_config({"syn_cookie_enabled": False, "syn_dst_ipset_id": None})
        peer.delete_ipset(sid)
        assert peer.missing_from_live(saved) == {"rules": 5, "ipsets": 1, "scrub": 2}
    finally:
        peer.close()


def test_a_rule_that_expires_during_a_rollback_is_no_lost_vpp(vpp_webui, monkeypatch):
    """The rule is listed, VPP's reaper deletes it, and only then the rollback comes to it."""
    _base_url, _auth, vpp = vpp_webui
    backend = VPPBackend(vpp_client=vpp.vpp)
    dump = backend._raw_dump_rules
    kept = RuleSpec(10, MatchSpec(dst="203.0.113.0/24"), ActionSpec("drop"))
    timed = RuleSpec(20, MatchSpec(dst="198.51.100.0/24"), ActionSpec("drop", ttl_sec=2))
    try:
        backend.add_rule(kept)

        def dump_then_expire():
            rules = dump()
            _wait_for(lambda: len(dump()) == 1, "VPP deleted the expired rule")
            return rules

        with pytest.raises(BackendError, match="refused"):
            with backend.rule_transaction():
                backend._raw_add_rule(timed)
                monkeypatch.setattr(backend, "_raw_dump_rules", dump_then_expire)
                raise BackendError("refused")
        monkeypatch.undo()
        assert not backend.recovery_required
        assert [r.to_spec() for r in backend.list_rules()] == [kept]

        moved = backend.add_rule(replace(timed, action=replace(timed.action, ttl_sec=60)))
        _wait_for(lambda: 0 < dump()[-1].stats.remaining_ttl_sec < 59, "some of the lifetime is over")
        backend.reorder_rules(assignments=[(moved.rule_index, 30)])
        assert 0 < next(r for r in backend.list_rules() if r.order == 30).stats.remaining_ttl_sec < 59
    finally:
        backend.close()


def test_webui_malformed_template_drops_only_malformed_packets(vpp_webui):
    base, auth, vpp = vpp_webui
    templates = _http(base, "GET", "/api/templates", auth_header=auth)[1]["templates"]
    rules = next(t for t in templates if t["id"] == "malformed-packets")["rules"]
    status, result = _http(base, "POST", "/api/rules/batch", {"rules": rules}, auth_header=auth)
    assert (status, result["added"]) == (201, len(rules))

    def ip4(l4, **fields):
        return IP(**{"src": "198.18.0.1", "dst": "10.1.0.1", **fields}) / l4

    def ip6(l4, src="2001:db8:1::1"):
        return IPv6(src=src, dst="2001:db8:e1::1") / l4

    def tcp(flags, **fields):
        return TCP(sport=40000, dport=443, flags=flags, **fields)

    udp = UDP(sport=40000, dport=443) / Raw(b"payload")
    # One packet for each rule, in the order of the template.
    bad = [
        ip4(udp, src="127.0.0.1"),
        ip4(udp, src="224.0.0.5"),
        ip6(udp, src="ff02::5"),
        ip6(udp, src="::1"),
        ip4(Raw(bytes(tcp("S"))[:10]), proto=6),
        ip4(Raw(bytes(udp)[:4]), proto=17),
        IPv6(src="2001:db8:1::1", dst="2001:db8:e1::1", nh=6) / Raw(bytes(tcp("S"))[:10]),
        IPv6(src="2001:db8:1::1", dst="2001:db8:e1::1", nh=17) / Raw(bytes(udp)[:4]),
        ip4(tcp("FPU")),
        ip4(tcp("SF")),
        ip4(tcp("SR")),
        ip4(tcp("S", dataofs=0)),
        ip4(tcp("S", dataofs=4)),
        ip4(TCP(sport=40000, dport=0, flags="S")),
        ip4(UDP(sport=40000, dport=0) / Raw(b"payload")),
        ip4(UDP(sport=40000, dport=443, len=4) / Raw(b"payload")),
        ip4(Raw(b"x" * 600), proto=1, frag=8190),
    ]
    assert len(vpp.send_and_capture(bad)) == 0
    listed = _http(base, "GET", "/api/rules", auth_header=auth)[1]["rules"]
    assert [r["stats"]["packet_count"] for r in sorted(listed, key=lambda r: r["order"])] == [1] * len(rules)

    good = [
        *(family(tcp(flags)) for family in (ip4, ip6) for flags in ("S", "SEC", "SA", "A", "PA", "FA", "R", "RA")),
        ip4(tcp("S", options=[("MSS", 1460), ("WScale", 7)])),
        ip4(udp),
        ip6(udp),
        ip4(UDP(sport=40000, dport=443)),
        ip6(UDP(sport=40000, dport=443)),
        ip4(UDP(sport=0, dport=443) / Raw(b"payload")),
        ip4(udp, flags="MF"),
        *(ip4(Raw(b"tail"), proto=proto, frag=185) for proto in (6, 17)),
        ip6(IPv6ExtHdrFragment(offset=185, m=0, nh=6, id=5) / Raw(b"tail")),
        ip4(ICMP() / Raw(b"ping")),
        ip6(ICMPv6EchoRequest(data=b"ping")),
    ]
    assert len(vpp.send_and_capture(good)) == len(good)
