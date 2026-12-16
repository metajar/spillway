# SPDX-License-Identifier: Apache-2.0
"""Regression tests for cleanup through remembered FastACL rule indices."""

from dataclasses import replace

import pytest

from test_webui import HttpClient, webui_server  # noqa: F401

from webui.backend import MockBackend
from webui.intelligence import evaluate_vip_anomalies, resolve_incident_and_withdraw
from webui.models import RuleSpec
from webui.storage import ControlPlaneStore


def _reuse_index(backend, live, **changes):
    backend.delete_rule(live.rule_index)
    # The mock allocates monotonically; force the reuse the VPP pool allows.
    backend._next_index = live.rule_index
    replacement = backend.add_rule(replace(live.to_spec(), **changes))
    assert replacement.rule_index == live.rule_index
    return replacement.to_spec()


@pytest.mark.parametrize("replacement", [None, "order", "match", "action", "parameter", "expired", "edited_vip"])
def test_incident_resolve_checks_live_rule(replacement):
    backend = MockBackend(demo=False, simulate_traffic=False)
    store = ControlPlaneStore(":memory:")
    try:
        vip = {
            "name": "vip", "cidr": "198.51.100.10/32", "pps_threshold": 100,
            "auto_mitigate": True, "syn_cookie_on_attack": False,
        }
        store.upsert_vip(vip)
        (incident,) = evaluate_vip_anomalies(
            backend, store, simulated_telemetry={"vip": {"pps": 1000}},
        )["new_incidents"]
        (live,) = backend.list_rules()
        assert incident["auto_rule_indices"] == [live.rule_index]
        changes = {
            "order": {"order": live.order + 1},
            "match": {"match": replace(live.match, dst="198.51.100.11/32")},
            "action": {"action": replace(live.action, type="drop")},
            "parameter": {"action": replace(live.action, per_src_pps=600)},
        }
        if replacement == "expired":
            backend.delete_rule(live.rule_index)
        elif replacement == "edited_vip":
            store.upsert_vip({**vip, "cidr": changes["match"]["match"].dst})
            other = _reuse_index(backend, live, **changes["match"])
        elif replacement:
            other = _reuse_index(backend, live, **changes[replacement])

        result = resolve_incident_and_withdraw(incident["id"], backend, store)

        assert result["incident"]["status"] == "resolved"
        if replacement:
            assert [rule.to_spec() for rule in backend.list_rules()] == ([] if replacement == "expired" else [other])
            assert result["removed_rules"] == []
            assert result["skipped_rules"] == [
                f"Auto rule #{live.rule_index} already expired or replaced; not deleted",
            ]
        else:
            assert backend.list_rules() == []
            assert result["removed_rules"] == [live.rule_index]
    finally:
        backend.close()
        store.close()


@pytest.mark.parametrize("reuse", [False, True])
def test_legacy_incident_uses_vip_for_rule_check(reuse):
    backend = MockBackend(demo=False, simulate_traffic=False)
    store = ControlPlaneStore(":memory:")
    try:
        vip = store.upsert_vip({"name": "legacy", "cidr": "2001:db8::10/128"})
        live = backend.add_rule(RuleSpec.from_dict({
            "order": 15,
            "match": {"dst": vip["cidr"], "proto": 17},
            "action": {"type": "police", "per_src_pps": 500, "per_src_burst": 1000, "ttl_sec": 900},
        }))
        incident = store.create_incident(
            vip["id"], vip["name"], "high", "pps", 1000, 0, "Auto per-src policer",
            auto_rule_indices=[live.rule_index],
        )
        assert incident["auto_rule_spec"] is None
        if reuse:
            other = _reuse_index(backend, live, order=16)

        result = resolve_incident_and_withdraw(incident["id"], backend, store)

        assert result["removed_rules"] == ([] if reuse else [live.rule_index])
        assert [rule.to_spec() for rule in backend.list_rules()] == ([other] if reuse else [])
    finally:
        backend.close()
        store.close()


@pytest.mark.parametrize("scenario", [
    "live", "reused", "reordered", "edited_order", "reordered_replacement",
    "enforced", "edited_action", "edited_match",
])
def test_flowspec_withdraw_checks_live_rule(webui_server, scenario):
    base_url, backend, server = webui_server
    client = HttpClient(base_url)
    assert client.request("POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})[0] == 200
    body = {
        "match": {"dst": "198.51.100.10/32", "proto": 17, "dst_port": 53},
        "action": {"type": "drop", "ttl_sec": 900, "shadow": scenario == "enforced"},
        "install_local": True,
    }
    status, announced, _ = client.request("POST", "/api/bgp/flowspec/announce", body)
    assert status == 201, announced
    (live,) = backend.list_rules()
    index = live.rule_index
    assert announced["local_ingest"]["rule_indices"] == [index]
    if scenario == "reused":
        other = _reuse_index(backend, live, action=replace(live.action, type="permit"))
    elif scenario in ("reordered", "edited_order", "reordered_replacement"):
        order = live.order + 1
        if scenario == "reordered_replacement":
            _reuse_index(backend, live, order=order)
            order = live.order
        if scenario == "edited_order":
            status, moved_result, _ = client.request("PUT", f"/api/rules/{index}", {**live.to_spec().to_dict(), "order": order})
        else:
            status, moved_result, _ = client.request("POST", "/api/rules/reorder", {
                "assignments": [{"rule_index": index, "order": order}],
            })
        assert status == 200, moved_result
        (moved,) = backend.list_rules()
        assert moved.rule_index != index
        if scenario == "reordered_replacement":
            other = moved.to_spec()
        else:
            index = moved.rule_index
    elif scenario in ("enforced", "edited_action", "edited_match"):
        if scenario == "enforced":
            status, edited, _ = client.request("POST", f"/api/rules/{index}/enforce", {})
        else:
            spec = live.to_spec().to_dict()
            if scenario == "edited_action":
                spec["action"] = {"type": "police", "rate_bps": 8000}
            else:
                spec["match"]["dst"] = "198.51.100.11/32"
            status, edited, _ = client.request("PUT", f"/api/rules/{index}", spec)
        assert status == 200, edited
        (updated,) = backend.list_rules()
        index = updated.rule_index
        other = updated.to_spec()
        if scenario == "edited_match":
            assert updated.match != live.match
        else:
            assert updated.action != live.action
    else:
        # Model a backend with a changed TTL value; it is not rule identity.
        backend._rules[index].action = replace(live.action, ttl_sec=600)
    assert index in server.store.list_flowspec_links()

    status, withdrawn, _ = client.request("POST", "/api/bgp/flowspec/withdraw", body)

    assert status == 200, withdrawn
    assert withdrawn["flowspec_rib"] == []
    assert server.store.list_flowspec_links() == {}
    if scenario in ("reused", "reordered_replacement", "edited_match"):
        assert [rule.to_spec() for rule in backend.list_rules()] == [other]
        assert withdrawn["removed_local_rules"] == []
        assert withdrawn["skipped_local_rules"] == [
            f"FlowSpec rule #{index} already expired or replaced; not deleted",
        ]
    else:
        assert backend.list_rules() == []
        assert withdrawn["removed_local_rules"] == [index]
