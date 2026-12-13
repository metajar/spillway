# SPDX-License-Identifier: Apache-2.0
"""End-to-end integration test: live GoBGP (gobgpd) + live VPP data plane + Spillway Web UI."""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from scapy.all import IP, Raw, UDP

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vpp_harness import VPPInstance
from webui.auth import AuthManager
from webui.backend import VPPBackend
from webui.gobgp import GoBGPClient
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


def test_live_gobgp_flowspec_sync_drops_real_vpp_traffic(vpp_default: VPPInstance):
    """Announce an RFC 8955 FlowSpec route in live gobgpd, sync to VPP, and verify real VPP drops matching packets."""
    grpc_port = _free_port()
    gobgp = GoBGPClient(
        host="127.0.0.1",
        port=grpc_port,
        managed=True,
        local_asn=65001,
        router_id="192.0.2.1",
        listen_port=-1,
    )
    backend = VPPBackend(vpp_client=vpp_default.vpp)
    auth = AuthManager("operator", "vpp-gobgp-pass", secret_key="vpp-gobgp-secret")
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth, gobgp=gobgp)
    server.start_background()
    host, port = server.server_address
    base_url = f"http://{host}:{port}"
    basic = "Basic " + base64.b64encode(b"operator:vpp-gobgp-pass").decode("ascii")

    try:
        # 1. Inject FlowSpec route directly into live gobgpd RIB (as if received from an upstream BGP peer)
        gobgp.announce_flowspec(
            {
                "match": {"dst": "10.77.0.42/32", "proto": 17, "dst_port": [5353, 5353]},
                "action": {"type": "drop"},
            }
        )

        # Before syncing to VPP, both attack and clean packets pass through VPP
        attack_pkt = IP(src="198.18.1.9", dst="10.77.0.42", ttl=64) / UDP(sport=44444, dport=5353) / Raw(b"mdns-amp")
        clean_pkt = IP(src="198.18.1.9", dst="10.77.0.42", ttl=64) / UDP(sport=44444, dport=443) / Raw(b"quic-ok")
        assert len(vpp_default.send_and_capture([attack_pkt, clean_pkt])) == 2

        # 2. Sync FlowSpec RIB from live gobgpd -> live VPP FastACL via REST API
        st, sync_res = _http(base_url, "POST", "/api/bgp/flowspec/sync", auth_header=basic)
        assert st == 200 and sync_res["synced"] == 1

        # 3. Verify live VPP now DROPS the FlowSpec-matched packet and FORWARDS the clean packet!
        captured = vpp_default.send_and_capture([attack_pkt, clean_pkt])
        assert len(captured) == 1
        assert captured[0][UDP].dport == 443

        # 4. Trigger VIP anomaly -> real gobgpd announces diversion prefix AND VPP installs auto-policer -> resolve withdraws both
        st, _ = _http(
            base_url,
            "POST",
            "/api/vips",
            {
                "name": "vpp-vip-01",
                "cidr": "10.77.0.42/32",
                "auto_mitigate": True,
                "pps_threshold": 1000,
                "bgp_divert_enabled": True,
            },
            auth_header=basic,
        )
        assert st == 201
        st, ev = _http(
            base_url,
            "POST",
            "/api/anomaly/evaluate",
            {"simulated_telemetry": {"vpp-vip-01": {"pps": 200000, "bps": 400_000_000, "drop_ratio": 0.5}}},
            auth_header=basic,
        )
        assert st == 200 and len(ev["new_incidents"]) == 1
        inc_id = ev["new_incidents"][0]["id"]
        assert any(r["prefix"] == "10.77.0.42/32" for r in gobgp.list_unicast_rib())

        st, res = _http(base_url, "POST", f"/api/incidents/{inc_id}/resolve", auth_header=basic)
        assert st == 200 and res["withdrawn_prefix"] == "10.77.0.42/32"
        assert gobgp.list_unicast_rib() == []
    finally:
        server.shutdown()
        server.server_close()
        gobgp.close()
