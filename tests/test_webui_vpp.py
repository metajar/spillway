# SPDX-License-Identifier: Apache-2.0
"""End-to-end integration tests: Spillway Web UI HTTP API backed by a real VPP instance."""

from __future__ import annotations

import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from scapy.all import IP, IPv6, Raw, TCP, UDP

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vpp_harness import VPPInstance
from webui.auth import AuthManager
from webui.backend import VPPBackend
from webui.server import FastACLWebServer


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
