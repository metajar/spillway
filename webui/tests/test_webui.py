# SPDX-License-Identifier: Apache-2.0
"""Unit and HTTP API tests for the Spillway Web UI (runs without VPP)."""

from __future__ import annotations

import base64
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from webui.auth import AuthManager, hash_password, verify_password
from webui.backend import MockBackend
from webui.models import (
    MatchSpec,
    RuleSpec,
    ValidationError,
    expand_cidr_list,
    flowspec_cmp,
    format_cli_rule,
    parse_cli_rule,
    parse_cli_script,
)
from webui.server import FastACLWebServer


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


@pytest.fixture()
def webui_server():
    backend = MockBackend(demo=False, simulate_traffic=False)
    auth = AuthManager("admin", "s3cret-pass", secret_key="unit-test-secret")
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=auth)
    server.start_background()
    host, port = server.server_address
    yield f"http://{host}:{port}", backend, server
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# Model, validation, RFC precedence & CLI parser tests
# ---------------------------------------------------------------------------

def test_password_hashing_and_verification():
    hashed = hash_password("hunter2")
    assert hashed.startswith("scrypt$")
    assert verify_password("hunter2", hashed)
    assert not verify_password("wrong", hashed)


def test_cli_roundtrip_all_fields_ipv4_and_ipv6():
    cmd4 = (
        "fastacl rule add order 42 dst 198.51.100.0/24 src 203.0.113.0/24 "
        "proto 6 dst-port 80-443 src-port 1024-65535 either-port 53 "
        "icmp-type 8 icmp-code 0 tcp-flags value 0x02 mask 0x12 "
        "pkt-len 64-1500 dscp 46 fragment flags 0x2 mask 0x6 "
        "action permit sample 100 group 7"
    )
    spec4 = parse_cli_rule(cmd4)
    assert spec4.order == 42
    assert spec4.match.ip_version == 4
    assert spec4.match.dst == "198.51.100.0/24"
    assert spec4.match.src == "203.0.113.0/24"
    assert spec4.match.dst_port == (80, 443)
    assert spec4.match.tcp_flags == (0x02, 0x12)
    assert spec4.match.fragment == (0x2, 0x6)
    assert spec4.action.type == "permit"
    assert spec4.action.sample_ratio == 100
    assert spec4.action.sample_group == 7
    assert format_cli_rule(spec4) == cmd4

    cmd6 = "fastacl rule add order 99 dst6 2001:db8:cafe::/48 proto 17 dst-port 53 action drop"
    spec6 = parse_cli_rule(cmd6)
    assert spec6.match.is_ip6
    assert spec6.match.dst == "2001:db8:cafe::/48"
    assert format_cli_rule(spec6) == cmd6

    # Byte & bit offset CLI roundtrip
    cmd_off = (
        "fastacl rule add order 55 dst 198.51.100.0/24 proto 17 dst-port 123 "
        "offset payload 0 bytes 4 value 0x1700032a mask 0x07ffffff "
        "offset payload 2.3 bits 5 value 0x15 mask 0x1f action drop"
    )
    spec_off = parse_cli_rule(cmd_off)
    assert len(spec_off.match.offsets) == 2
    assert spec_off.match.offsets[0].bit_len == 32
    assert spec_off.match.offsets[0].value == 0x1700032A
    assert spec_off.match.offsets[1].byte_offset == 2
    assert spec_off.match.offsets[1].bit_offset == 3
    assert spec_off.match.offsets[1].bit_len == 5
    assert format_cli_rule(spec_off) == cmd_off


def test_match_validation_rejects_invalid_inputs():
    # Mixing IPv4 and IPv6
    with pytest.raises(ValidationError):
        MatchSpec.from_dict({"dst": "10.0.0.0/24", "src": "2001:db8::/32"})
    # Reversed port range
    with pytest.raises(ValidationError):
        MatchSpec.from_dict({"dst_port": [443, 80]})
    # DSCP out of range
    with pytest.raises(ValidationError):
        MatchSpec.from_dict({"dscp": 64})
    # Zero fragment flags and mask
    with pytest.raises(ValidationError):
        MatchSpec.from_dict({"fragment": {"flags": 0, "mask": 0}})
    # Missing action in CLI
    with pytest.raises(ValidationError):
        parse_cli_rule("fastacl rule add order 10 dst 10.0.0.1/32")


def test_flowspec_canonical_ordering():
    # More specific /32 outranks /24 with same prefix
    a = MatchSpec.from_dict({"dst": "10.0.0.0/32"})
    b = MatchSpec.from_dict({"dst": "10.0.0.0/24"})
    assert flowspec_cmp(a, b) < 0

    # IPv4 outranks IPv6
    v4 = MatchSpec.from_dict({"dst": "10.0.0.0/8"})
    v6 = MatchSpec.from_dict({"dst": "2001:db8::/32"})
    assert flowspec_cmp(v4, v6) < 0


def test_expand_cidr_list_mixed_v4_v6():
    text = """
    # attackers
    192.0.2.10/32
    198.51.100.0/24, 2001:db8:bad::/48
    not-an-ip
    """
    rules, errors = expand_cidr_list(
        text,
        direction="src",
        order_start=100,
        order_step=10,
        action="drop",
        extra_match={"proto": 17, "dst_port": "53"},
    )
    assert len(rules) == 3
    assert len(errors) == 1
    assert [r.order for r in rules] == [100, 110, 120]
    assert rules[0].match.ip_version == 4 and rules[0].match.src == "192.0.2.10/32"
    assert rules[2].match.ip_version == 6 and rules[2].match.src == "2001:db8:bad::/48"


# ---------------------------------------------------------------------------
# HTTP Auth, Static, CRUD, Batch, Reorder & Engine API tests
# ---------------------------------------------------------------------------

def test_auth_session_cookie_and_basic_auth(webui_server):
    base_url, _, _ = webui_server
    client = HttpClient(base_url)

    # Health & static assets work without login
    st, data, _ = client.request("GET", "/api/health")
    assert st == 200 and data == {"ok": True}
    st, html, _ = client.request("GET", "/")
    assert st == 200 and "Spillway" in html
    st, css, _ = client.request("GET", "/static/css/app.css")
    assert st == 200 and "--accent" in css
    st, _, font_hdrs = client.request("HEAD", "/static/fonts/ibm-plex-sans-latin.woff2")
    assert st == 200 and "font/woff2" in font_hdrs.get("Content-Type", "")

    # Unauthenticated API rejected with 401
    st, _, _ = client.request("GET", "/api/rules")
    assert st == 401
    st, me, _ = client.request("GET", "/api/auth/me")
    assert st == 200 and me["authenticated"] is False

    # Wrong password rejected
    st, _, _ = client.request("POST", "/api/auth/login", {"username": "admin", "password": "bad"})
    assert st == 401

    # Valid login sets session cookie
    st, login_data, hdrs = client.request(
        "POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"}
    )
    assert st == 200 and login_data["authenticated"] is True
    assert "HttpOnly" in hdrs.get("Set-Cookie", "")

    st, me, _ = client.request("GET", "/api/auth/me")
    assert st == 200 and me["authenticated"] is True and me["username"] == "admin" and me["role"] == "admin"

    # Authenticated endpoint works with cookie
    st, rules_res, _ = client.request("GET", "/api/rules")
    assert st == 200 and rules_res["count"] == 0

    # Logout invalidates cookie
    st, _, _ = client.request("POST", "/api/auth/logout")
    assert st == 200
    st, _, _ = client.request("GET", "/api/rules")
    assert st == 401

    # HTTP Basic Auth works without session cookie
    basic = base64.b64encode(b"admin:s3cret-pass").decode("ascii")
    st, rules_res, _ = client.request(
        "GET", "/api/rules", headers={"Authorization": f"Basic {basic}"}
    )
    assert st == 200 and rules_res["count"] == 0


def test_rules_crud_reorder_edit_import_export(webui_server):
    base_url, _, _ = webui_server
    client = HttpClient(base_url)
    st, _, _ = client.request(
        "POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"}
    )
    assert st == 200

    # Add 3 rules via visual JSON payload
    r1 = client.request(
        "POST",
        "/api/rules",
        {
            "order": 10,
            "match": {"dst": "198.51.100.1/32", "proto": 17, "dst_port": [53, 53]},
            "action": {"type": "drop"},
        },
    )
    assert r1[0] == 201
    r2 = client.request(
        "POST",
        "/api/rules",
        {
            "order": 20,
            "match": {"dst": "198.51.100.2/32", "proto": 6, "tcp_flags": {"value": 2, "mask": 18}},
            "action": {"type": "drop"},
        },
    )
    assert r2[0] == 201
    r3 = client.request(
        "POST",
        "/api/rules",
        {
            "order": 30,
            "match": {"dst": "2001:db8::/48", "proto": 17},
            "action": {"type": "permit", "sample_ratio": 100, "sample_group": 2},
        },
    )
    assert r3[0] == 201

    # Duplicate rejected with 409
    dup = client.request(
        "POST",
        "/api/rules",
        {
            "order": 10,
            "match": {"dst": "198.51.100.1/32", "proto": 17, "dst_port": [53, 53]},
            "action": {"type": "drop"},
        },
    )
    assert dup[0] == 409

    # Drag-and-drop sequence reorder: reverse [r3, r1, r2]
    id1 = r1[1]["rule"]["rule_index"]
    id2 = r2[1]["rule"]["rule_index"]
    id3 = r3[1]["rule"]["rule_index"]
    st, reord, _ = client.request(
        "POST",
        "/api/rules/reorder",
        {"ordered_indices": [id3, id1, id2], "start": 10, "step": 10},
    )
    assert st == 200
    assert reord["moved"] == 3
    dsts = [r["match"]["dst"] for r in reord["rules"]]
    orders = [r["order"] for r in reord["rules"]]
    assert dsts == ["2001:db8::/48", "198.51.100.1/32", "198.51.100.2/32"]
    assert orders == [10, 20, 30]

    # Edit rule action in place (same order & match)
    first_id = reord["rules"][0]["rule_index"]
    st, upd, _ = client.request(
        "PUT",
        f"/api/rules/{first_id}",
        {
            "order": 10,
            "match": {"dst": "2001:db8::/48", "proto": 17},
            "action": {"type": "drop", "sample_ratio": 50, "sample_group": 3},
        },
    )
    assert st == 200
    assert upd["rule"]["action"]["type"] == "drop"
    assert upd["rule"]["action"]["sample_ratio"] == 50
    assert upd["rule"]["action"]["sample_group"] == 3

    # CLI script preview + import
    cli_script = """
    # Bulk rules
    fastacl rule add order 40 dst 10.10.0.0/16 proto 1 icmp-type 8 action drop
    fastacl rule add order 50 dst 10.20.0.0/16 fragment flags 0x2 mask 0x6 action drop
    """
    st, prev, _ = client.request("POST", "/api/rules/parse-cli", {"script": cli_script})
    assert st == 200 and prev["valid_count"] == 2 and prev["error_count"] == 0

    st, imp, _ = client.request("POST", "/api/rules/import-cli", {"script": cli_script})
    assert st == 201 and imp["added"] == 2

    # CIDR bulk import
    st, cimp, _ = client.request(
        "POST",
        "/api/rules/import-cidrs",
        {
            "cidrs": "192.0.2.1/32\n192.0.2.2/32",
            "direction": "src",
            "order_start": 60,
            "order_step": 5,
            "action": {"type": "drop"},
        },
    )
    assert st == 201 and cimp["added"] == 2

    # Export CLI & JSON
    st, cli_export, _ = client.request("GET", "/api/rules/export?format=cli")
    assert st == 200 and "192.0.2.1/32" in cli_export
    st, json_export, _ = client.request("GET", "/api/rules/export?format=json")
    assert st == 200 and len(json_export["rules"]) == 7

    # Interfaces, Datapath & Engine toggles
    st, ifaces, _ = client.request("GET", "/api/interfaces")
    assert st == 200 and len(ifaces["interfaces"]) >= 1
    st, dp, _ = client.request("GET", "/api/datapath")
    assert st == 200
    assert len(dp["dirty"]) >= 1 and len(dp["clean"]) >= 1
    assert len(dp["links"]) >= 1
    st, toggled, _ = client.request("POST", "/api/interfaces/2", {"enable": True})
    assert st == 200 and toggled["fastacl_enabled"] is True

    st, eng, _ = client.request("POST", "/api/engine/rule-stats", {"enable": False})
    assert st == 200 and eng["rule_stats_enabled"] is False
    st, tuples, _ = client.request("GET", "/api/tuples")
    assert st == 200 and tuples["tuples_count"] > 0

    # Bulk delete & flush all
    st, listed, _ = client.request("GET", "/api/rules")
    two_ids = [listed["rules"][0]["rule_index"], listed["rules"][1]["rule_index"]]
    st, bdel, _ = client.request("POST", "/api/rules/bulk-delete", {"rule_indices": two_ids})
    assert st == 200 and len(bdel["deleted"]) == 2

    st, _, _ = client.request("DELETE", "/api/rules")
    assert st == 200
    st, listed, _ = client.request("GET", "/api/rules")
    assert st == 200 and listed["count"] == 0


def test_v2_scrubber_ipsets_feeds_playground_autosig_snapshots_and_metrics(webui_server):
    """End-to-end verification of IP sets, feeds, shadow->enforce, Playground, Auto-Sig, Snapshots & Prometheus."""
    base_url, _, _ = webui_server
    client = HttpClient(base_url)
    st, _, _ = client.request("POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})
    assert st == 200

    # 1. Named IP set + entries + threat feed sync
    st, sres, _ = client.request(
        "POST", "/api/ipsets", {"name": "botnet-v4", "is_ip6": False, "entries": ["203.0.113.0/24"]}
    )
    assert st == 201
    set_id = sres["ipset"]["set_id"]

    st, fres, _ = client.request(
        "POST",
        "/api/feeds",
        {
            "name": "inline-drop",
            "ipset_name": "feed-set",
            "is_ip6": False,
            "inline_cidrs": "# Spamhaus style\n198.18.10.0/24 ; SBL001\n198.18.20.5\n",
        },
    )
    assert st == 201
    st, ssync, _ = client.request("POST", f"/api/feeds/{fres['feed']['id']}/sync")
    assert st == 200 and ssync["synced_count"] == 2

    # 2. Active scrubbing config round-trip
    st, sc, _ = client.request(
        "PUT",
        "/api/scrub",
        {"syn_cookie_enabled": True, "dns_tc_enabled": True, "tunnel_decap_enabled": True, "verified_ttl_sec": 120},
    )
    assert st == 200 and sc["scrub"]["syn_cookie_enabled"] is True and sc["scrub"]["verified_ttl_sec"] == 120

    # 3. Auto-Signature Finder -> 1-click Shadow Rule -> Packet Playground -> Enforce
    st, sig, _ = client.request(
        "POST",
        "/api/signatures/analyze",
        {
            "attack_samples": [
                "1700032a0001000041414141",
                "1700032a0002000042424242",
                "1700032a0003000043434343",
            ],
            "clean_samples": [
                "230000000001000051525354",
                "230000000002000061626364",
            ],
            "base": "payload",
            "dst": "198.51.100.0/24",
            "proto": 17,
            "dst_port": 123,
        },
    )
    assert st == 200
    assert sig["attack_hit_count"] == 3 and sig["clean_false_positives"] == 0
    assert sig["confidence"] > 0.7
    assert sig["suggested_rule"]["action"]["shadow"] is True

    # Install synthesized shadow rule
    st, add_shd, _ = client.request("POST", "/api/rules", sig["suggested_rule"])
    assert st == 201
    shd_id = add_shd["rule"]["rule_index"]

    # Packet Playground tests shadow rule (verdict = shadow_pass, matched_spans non-empty)
    st, pg1, _ = client.request(
        "POST",
        "/api/playground/test",
        {
            "src_ip": "10.1.2.3",
            "dst_ip": "198.51.100.10",
            "proto": 17,
            "src_port": 40000,
            "dst_port": 123,
            "payload_hex": "1700032a0009000044444444",
        },
    )
    assert st == 200 and pg1["verdict"] == "shadow_pass" and len(pg1["matched_spans"]) >= 1

    # 1-click Shadow -> Enforce
    st, enf, _ = client.request("POST", f"/api/rules/{shd_id}/enforce")
    assert st == 200 and enf["rule"]["action"]["shadow"] is False

    # Re-test Playground -> verdict is now hard DROP!
    st, pg2, _ = client.request(
        "POST",
        "/api/playground/test",
        {
            "src_ip": "10.1.2.3",
            "dst_ip": "198.51.100.10",
            "proto": 17,
            "src_port": 40000,
            "dst_port": 123,
            "payload_hex": "1700032a0009000044444444",
        },
    )
    assert st == 200 and pg2["verdict"] == "drop"

    # 4. Snapshot + modify + 1-click Rollback
    st, snap, _ = client.request("POST", "/api/snapshots", {"name": "baseline-v2", "note": "good state"})
    assert st == 201
    snap_id = snap["snapshot"]["id"]

    st, _, _ = client.request("DELETE", "/api/rules")
    assert st == 200
    st, empty_rules, _ = client.request("GET", "/api/rules")
    assert empty_rules["count"] == 0

    st, rest, _ = client.request("POST", f"/api/snapshots/{snap_id}/restore")
    assert st == 200 and rest["restored_rules"] == 1
    st, restored_rules, _ = client.request("GET", "/api/rules")
    assert restored_rules["count"] == 1

    # 5. Prometheus /metrics & Audit Log
    st, prom_text, _ = client.request("GET", "/metrics")
    assert st == 200 and "fastacl_packets_processed_total" in prom_text and "fastacl_scrub_events_total" in prom_text

    st, audit, _ = client.request("GET", "/api/audit")
    assert st == 200 and len(audit["audit"]) >= 5


def test_v2_vips_anomaly_bgp_offload_rbac_and_cluster_sync(webui_server):
    """Verify VIP anomaly detection/incidents, BGP FlowSpec/diversion, NIC offload, RBAC, and live 2-node cluster sync."""
    base_url, _, _ = webui_server
    client = HttpClient(base_url)
    assert client.request("POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})[0] == 200

    # 1. Protected VIP + GoBGP peer + simulated attack -> auto-mitigation + live GoBGP announce/withdraw
    st, bp, _ = client.request(
        "POST",
        "/api/bgp/peers",
        {
            "name": "gobgp-core-01",
            "neighbor_address": "192.0.2.254",
            "local_asn": 65001,
            "peer_asn": 65000,
            "next_hop": "192.0.2.1",
            "community": "65001:666",
            "ebgp_multihop_ttl": 2,
        },
    )
    assert st == 201 and bp["live_synced"] is True
    st, vp, _ = client.request(
        "POST",
        "/api/vips",
        {
            "name": "vip-web",
            "cidr": "198.51.100.10/32",
            "auto_mitigate": True,
            "pps_threshold": 10000,
            "syn_cookie_on_attack": True,
            "bgp_divert_enabled": True,
        },
    )
    assert st == 201

    st, ev, _ = client.request(
        "POST",
        "/api/anomaly/evaluate",
        {"simulated_telemetry": {"vip-web": {"pps": 250000, "bps": 500000000, "drop_ratio": 0.5}}},
    )
    assert st == 200 and len(ev["new_incidents"]) == 1
    inc_id = ev["new_incidents"][0]["id"]
    assert len(ev["new_incidents"][0]["auto_rule_indices"]) == 1

    # Verify VIP prefix was automatically announced in GoBGP RIB
    st, bgp_st, _ = client.request("GET", "/api/bgp/status")
    assert st == 200 and bgp_st["connected"] is True
    assert any(r["prefix"] == "198.51.100.10/32" for r in bgp_st["unicast_rib"])

    st, res_inc, _ = client.request("POST", f"/api/incidents/{inc_id}/resolve")
    assert st == 200 and res_inc["incident"]["status"] == "resolved" and len(res_inc["removed_rules"]) == 1
    assert res_inc["withdrawn_prefix"] == "198.51.100.10/32"

    # Verify VIP prefix was automatically withdrawn from GoBGP RIB
    st, bgp_st2, _ = client.request("GET", "/api/bgp/status")
    assert st == 200 and not any(r["prefix"] == "198.51.100.10/32" for r in bgp_st2["unicast_rib"])

    # 2. GoBGP FlowSpec announce/sync/ingest & live unicast diversion
    st, bgp_fs, _ = client.request(
        "POST",
        "/api/bgp/flowspec/announce",
        {
            "order": 85,
            "match": {"destination": "198.51.100.50/32", "protocol": 17, "destination-port": 53},
            "action": {"traffic-action": "discard"},
            "install_local": True,
        },
    )
    assert st == 201 and bgp_fs["local_ingest"]["ingested"] == 1
    assert len(bgp_fs["flowspec_rib"]) == 1

    st, bgp_div, _ = client.request(
        "POST", "/api/bgp/divert", {"peer_id": bp["peer"]["id"], "prefix": "198.51.100.50/32", "action": "announce"}
    )
    assert st == 200 and any(r["prefix"] == "198.51.100.50/32" for r in bgp_div["unicast_rib"])

    # 3. NIC Hardware Offload promote & demote
    st, off, _ = client.request("GET", "/api/offload")
    assert st == 200 and len(off["rules"]) >= 1
    elig_rule = next(r for r in off["rules"] if r["eligible"])
    st, prom, _ = client.request("POST", f"/api/offload/{elig_rule['rule_index']}/promote", {})
    assert st == 200 and prom["offloaded"] is True
    st, dem, _ = client.request("POST", f"/api/offload/{elig_rule['rule_index']}/demote")
    assert st == 200 and dem["offloaded"] is False

    # 4. RBAC: create viewer user & Bearer API token -> viewer gets 403 on write, 200 on read
    st, _, _ = client.request("POST", "/api/users", {"username": "readonly", "password": "view-pass", "role": "viewer"})
    assert st == 201
    st, tok_res, _ = client.request("POST", "/api/tokens", {"name": "ro-tok", "role": "viewer"})
    assert st == 201
    ro_token = tok_res["token"]["token"]

    ro_client = HttpClient(base_url)
    st, _, _ = ro_client.request("GET", "/api/rules", headers={"Authorization": f"Bearer {ro_token}"})
    assert st == 200
    st, _, _ = ro_client.request(
        "POST",
        "/api/rules",
        {"order": 999, "match": {"dst": "10.0.0.1/32"}, "action": {"type": "drop"}},
        headers={"Authorization": f"Bearer {ro_token}"},
    )
    assert st == 403

    # 5. Live 2-node Multi-Node Cluster Fleet Sync!
    from webui.auth import AuthManager as _AM
    from webui.backend import MockBackend as _MB
    from webui.server import FastACLWebServer as _Srv

    peer_backend = _MB(demo=False, simulate_traffic=False)
    peer_auth = _AM("admin", "peer-pass", secret_key="peer-secret")
    peer_srv = _Srv(("127.0.0.1", 0), backend=peer_backend, auth=peer_auth)
    peer_srv.start_background()
    try:
        phost, pport = peer_srv.server_address
        peer_url = f"http://{phost}:{pport}"
        peer_tok = peer_srv.store.create_api_token("sync-from-primary", "operator", "admin")["token"]

        st, _, _ = client.request(
            "POST",
            "/api/cluster/nodes",
            {"name": "edge-02", "url": peer_url, "api_token": peer_tok, "role": "edge"},
        )
        assert st == 201
        st, sync_res, _ = client.request("POST", "/api/cluster/sync")
        assert st == 200 and sync_res["pushed_nodes"] == 1 and sync_res["results"][0]["ok"] is True
        assert len(peer_backend.list_rules()) == 1
    finally:
        peer_srv.shutdown()
        peer_srv.server_close()
