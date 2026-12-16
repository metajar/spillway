# SPDX-License-Identifier: Apache-2.0
"""Automatic mitigation must not let in traffic an operator blocked, nor react to other traffic."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from test_desired_state import PASSWORD, Api
from test_security import basic

from webui.__main__ import _restore_saved_state
from webui.backend import BackendError, MockBackend
from webui.intelligence import (
    _auto_policer_spec,
    build_cluster_payload,
    evaluate_vip_anomalies,
    resolve_incident_and_withdraw,
)
from webui.models import U32_MAX, RuleSpec
from webui.playground import evaluate_packet
from webui.storage import ControlPlaneStore

VIP = "198.51.100.10/32"
VIP6 = "2001:db8::10/128"
UDP = {"src_ip": "203.0.113.5", "dst_ip": "198.51.100.10", "proto": 17}
UDP6 = {"src_ip": "2001:db8:1::5", "dst_ip": "2001:db8::10", "proto": 17}
DROP = {"type": "drop"}
POLICE = {"type": "police", "per_src_pps": 500, "per_src_burst": 1000, "ttl_sec": 900}


@pytest.fixture
def backend():
    instance = MockBackend(demo=False, simulate_traffic=False)
    yield instance
    instance.close()


@pytest.fixture
def store():
    instance = ControlPlaneStore(":memory:")
    yield instance
    instance.close()


def add(backend, order, match, action=DROP):
    return backend.add_rule(RuleSpec.from_dict({"order": order, "match": match, "action": action}))


def add_vip(store, name="vip", cidr=VIP, **settings):
    return store.upsert_vip({
        "name": name, "cidr": cidr, "pps_threshold": 100, "auto_mitigate": True,
        "syn_cookie_on_attack": False, **settings,
    })


def attack(backend, store, *names):
    return evaluate_vip_anomalies(
        backend, store, simulated_telemetry={name: {"pps": 1000} for name in names or ("vip",)})


def verdict(backend, packet=UDP):
    """The rule deciding for a packet, as the order and the action type."""
    rule = evaluate_packet(packet, backend.list_rules(), {})["matched_rule"]
    return rule["order"], rule["action"]["type"]


def layout(backend):
    return [(r.rule_index, r.order) for r in backend.list_rules()]


def traffic(backend, total, dropped, *, lifetime=None):
    """Current rates, with lifetime totals of the same share unless given."""
    backend._total_pps, backend._dropped_pps = float(total), float(dropped)
    backend._total_processed, backend._total_dropped = lifetime or (total * 100, dropped * 100)


def set_pps(backend, rule, pps):
    stats = backend._rules[rule.rule_index].stats
    stats.pps, stats.l1_bps = float(pps), pps * 1000.0


# ---------------------------------------------------------------------------
# Effect: the policer goes behind what the operator restricts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cidr, match, action", [
    (VIP, {"dst": VIP, "proto": 17}, DROP),
    (VIP, {"dst": VIP, "proto": 17}, {"type": "police", "per_src_pps": 10}),
    (VIP, {"dst": VIP, "proto": 17}, {"type": "permit", "per_src_pps": 10}),
    (VIP, {"dst": VIP, "proto": 17}, {"type": "redirect", "set_dscp": 8}),
    (VIP, {"dst": VIP}, DROP),
    (VIP, {"proto": 17}, DROP),
    (VIP, {"dst": "198.51.0.0/16"}, DROP),
    (VIP, {"src": "203.0.113.0/24"}, DROP),
    (VIP, {"dst": VIP, "proto": 6, "negate": ["proto"]}, DROP),
    (VIP, {"dst": "192.0.2.0/24", "negate": ["dst"]}, DROP),
    (VIP6, {"dst": VIP6, "proto": 17}, DROP),
    (VIP6, {"ip_version": 6, "proto": 17}, DROP),
    # Without addresses a rule is stored as IPv4, but VPP applies it to IPv6 as well.
    (VIP6, {"proto": 17}, DROP),
])
def test_operator_rule_decides_before_the_policer(backend, store, cidr, match, action):
    add(backend, 100, match, action)
    add_vip(store, cidr=cidr)
    incident, = attack(backend, store)["new_incidents"]

    assert verdict(backend, UDP6 if cidr == VIP6 else UDP) == (100, action["type"])
    policer, = [r for r in backend.list_rules() if r.rule_index in incident["auto_rule_indices"]]
    assert policer.order == 101


@pytest.mark.parametrize("match, action", [
    ({"dst": VIP, "proto": 17}, {"type": "drop", "shadow": True}),
    ({"dst": VIP, "proto": 17}, {"type": "permit"}),
    ({"dst": VIP, "proto": 6}, DROP),
    ({"dst": VIP, "proto": 17, "negate": ["proto"]}, DROP),
    ({"dst": VIP, "negate": ["dst"]}, DROP),
    ({"dst": "198.51.100.11/32"}, DROP),
    ({"ip_version": 6, "proto": 17}, DROP),
])
def test_rules_that_do_not_restrict_the_traffic_keep_the_policer_in_front(backend, store, match, action):
    add(backend, 100, match, action)
    add_vip(store)
    attack(backend, store)
    assert verdict(backend) == (15, "police")


def test_no_order_left_adds_no_policer(backend, store):
    add(backend, U32_MAX, {"dst": VIP})
    add_vip(store)
    incident, = attack(backend, store)["new_incidents"]
    assert incident["auto_rule_indices"] == []
    assert "no rule order left" in incident["mitigation_summary"]
    assert verdict(backend) == (U32_MAX, "drop")


# ---------------------------------------------------------------------------
# An open incident follows the operator's rules
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("still_attacked", [True, False])
def test_drop_added_during_the_incident_moves_the_policer(backend, store, still_attacked):
    add_vip(store)
    incident, = attack(backend, store)["new_incidents"]
    drop = add(backend, 100, {"dst": VIP, "proto": 17})
    assert verdict(backend) == (15, "police")

    result = attack(backend, store) if still_attacked else evaluate_vip_anomalies(backend, store)

    assert result["changed_live_state"]
    assert verdict(backend) == (100, "drop")
    assert [r.rule_index for r in backend.list_rules() if r.action.type == "drop"] == [drop.rule_index]
    policer, = [r for r in backend.list_rules() if r.action.type == "police"]
    assert policer.order == 101
    assert not attack(backend, store)["changed_live_state"]
    resolved = resolve_incident_and_withdraw(incident["id"], backend, store)
    assert resolved["removed_rules"] == [policer.rule_index]
    assert layout(backend) == [(drop.rule_index, 100)]


def test_policer_is_moved_without_a_gap_and_keeps_its_lifetime(backend, store, monkeypatch):
    now = [100.0]
    monkeypatch.setattr("webui.backend.time.monotonic", lambda: now[0])
    add_vip(store)
    attack(backend, store)
    now[0] += 600
    add(backend, 100, {"dst": VIP, "proto": 17})
    policers = []
    delete = backend._raw_del_rule

    def record(index):
        policers.append(sorted(r.order for r in backend._rules.values() if r.action.type == "police"))
        delete(index)

    monkeypatch.setattr(backend, "_raw_del_rule", record)
    attack(backend, store)
    assert policers == [[15, 101]]
    assert backend.list_rules()[-1].stats.remaining_ttl_sec == 300


def test_policer_without_a_place_is_removed_and_comes_back(backend, store):
    add_vip(store)
    incident, = attack(backend, store)["new_incidents"]
    drop = add(backend, U32_MAX, {"dst": VIP})
    for _ in range(2):
        attack(backend, store)
        assert layout(backend) == [(drop.rule_index, U32_MAX)]
    backend.delete_rule(drop.rule_index)
    attack(backend, store)
    assert verdict(backend) == (15, "police")
    resolve_incident_and_withdraw(incident["id"], backend, store)
    assert backend.list_rules() == []


def test_policer_is_removed_if_the_same_match_is_already_at_its_new_place(backend, store):
    add_vip(store)
    attack(backend, store)
    add(backend, 100, {"dst": VIP})
    add(backend, 101, {"dst": VIP, "proto": 17}, {"type": "permit"})
    for _ in range(3):
        attack(backend, store)
        assert [(r.order, r.action.type) for r in backend.list_rules()] == [(100, "drop"), (101, "permit")]


def test_overlapping_vips_do_not_chase_each_other(backend, store):
    add(backend, 100, {"dst": "198.51.100.0/24"})
    add_vip(store, "host")
    add_vip(store, "net", "198.51.100.0/24")
    first = attack(backend, store, "host", "net")
    assert len(first["new_incidents"]) == 2
    before = layout(backend)
    assert [order for _, order in before] == [100, 101, 101]
    for _ in range(10):
        assert not attack(backend, store, "host", "net")["changed_live_state"]
        assert layout(backend) == before
    add(backend, 200, {"proto": 17})
    attack(backend, store, "host", "net")
    before = layout(backend)
    assert [order for _, order in before] == [100, 200, 201, 201]
    for _ in range(10):
        attack(backend, store, "host", "net")
        assert layout(backend) == before


# ---------------------------------------------------------------------------
# Only the incident's own rule, wherever it is
# ---------------------------------------------------------------------------

def test_expired_policer_comes_back_behind_the_drop(backend, store):
    add(backend, 100, {"dst": VIP, "proto": 17})
    add_vip(store)
    incident, = attack(backend, store)["new_incidents"]
    backend.delete_rule(incident["auto_rule_indices"][0])
    add(backend, 200, {"dst": VIP})
    attack(backend, store)
    assert [r.order for r in backend.list_rules()] == [100, 200, 201]
    assert verdict(backend) == (100, "drop")
    resolve_incident_and_withdraw(incident["id"], backend, store)
    assert [r.order for r in backend.list_rules()] == [100, 200]


@pytest.mark.parametrize("saved_spec", [True, False])
@pytest.mark.parametrize("evaluate", [True, False])
def test_stored_order_15_incident(backend, store, saved_spec, evaluate):
    """An incident of the release that always used order 15, with and without a saved rule."""
    vip = add_vip(store)
    drop = add(backend, 100, {"dst": VIP, "proto": 17})
    old = add(backend, 15, {"dst": VIP, "proto": 17}, POLICE)
    incident = store.create_incident(
        vip["id"], "vip", "high", "pps", 1000, 0, "", auto_rule_indices=[old.rule_index],
        auto_rule_spec=old.to_spec().to_dict() if saved_spec else None)
    if evaluate:
        attack(backend, store)
        assert verdict(backend) == (100, "drop")
        assert [r.order for r in backend.list_rules()] == [100, 101]
    resolve_incident_and_withdraw(incident["id"], backend, store)
    assert layout(backend) == [(drop.rule_index, 100)]


def test_policer_of_a_changed_cidr_follows_its_old_prefix(backend, store):
    vip = add_vip(store)
    incident, = attack(backend, store)["new_incidents"]
    store.upsert_vip({**vip, "cidr": "192.0.2.1/32"})
    drop = add(backend, 100, {"dst": VIP})
    attack(backend, store)
    assert verdict(backend) == (100, "drop")
    resolve_incident_and_withdraw(incident["id"], backend, store)
    assert layout(backend) == [(drop.rule_index, 100)]


def test_shared_policer_behind_a_drop_passes_to_the_other_incident(backend, store):
    add(backend, 100, {"dst": VIP})
    add_vip(store)
    add_vip(store, "second")
    attack(backend, store, "vip", "second")
    assert [r.order for r in backend.list_rules()] == [100, 101]
    owner, = [i for i in store.list_active_incidents() if i["auto_rule_indices"]]
    other, = [i for i in store.list_active_incidents() if not i["auto_rule_indices"]]
    resolve_incident_and_withdraw(owner["id"], backend, store)
    assert [r.order for r in backend.list_rules()] == [100, 101]
    resolve_incident_and_withdraw(other["id"], backend, store)
    assert [r.order for r in backend.list_rules()] == [100]


@pytest.mark.parametrize("change", [{"per_src_pps": 400}, {"ttl_sec": 0}, {"type": "permit"}])
def test_operator_rule_at_the_saved_order_is_not_taken_over(backend, store, change):
    add_vip(store)
    incident, = attack(backend, store)["new_incidents"]
    policer, = backend.list_rules()
    backend.delete_rule(policer.rule_index)
    operator = backend.add_rule(replace(policer.to_spec(), action=replace(policer.action, **change)))
    attack(backend, store)
    assert operator.rule_index in [r.rule_index for r in backend.list_rules()]
    resolve_incident_and_withdraw(incident["id"], backend, store)
    assert [r.rule_index for r in backend.list_rules()] == [operator.rule_index]


@pytest.mark.parametrize("remove", ["resolve", "delete_vip"])
@pytest.mark.parametrize("evaluate", [True, False])
@pytest.mark.parametrize("how", ["restart", "snapshot", "cluster"])
def test_policer_is_found_after_a_restore_changed_its_index(how, evaluate, remove):
    api = Api()
    try:
        vip_id = api.add_vip()
        api.add_rule(100, "203.0.113.0/24")
        api.add_rule(5, "198.51.100.0/24")
        incident, = api.attack()["new_incidents"]
        api.add_rule(1, "198.51.100.0/24")  # ahead of the policer, but with a later index
        orders = [1, 5, 100]
        if how == "restart":
            api.restart_and_recover()
        else:
            orders.append(200)
            drop = api.add_rule(200, "203.0.113.0/24")
            snapshot = take_snapshot(api)
            payload = json.loads(build_cluster_payload(api.backend, api.store))
            api.ok("DELETE", f"/api/rules/{drop}")
            if how == "snapshot":
                restore(api, snapshot)
            else:
                api.ok("POST", "/api/cluster/receive", payload)
        with_policer = [*orders, orders[-1] + 1]
        assert [r.order for r in api.backend.list_rules()] == with_policer
        assert api.backend.list_rules()[-1].rule_index != incident["auto_rule_indices"][0]
        if evaluate:
            api.attack()
            assert [r.order for r in api.backend.list_rules()] == with_policer
        if remove == "resolve":
            api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        else:
            api.ok("DELETE", f"/api/vips/{vip_id}")
        assert [r.order for r in api.backend.list_rules()] == orders
    finally:
        api.close()


@pytest.mark.parametrize("how", ["reorder", "assign", "put"])
def test_policer_the_operator_moved_stays_the_incidents(how):
    api = Api()
    try:
        api.add_vip()
        api.add_rule(5)
        incident, = api.attack()["new_incidents"]
        index, = incident["auto_rule_indices"]
        policer = api.backend.list_rules()[-1]
        if how == "reorder":
            ordered = [r.rule_index for r in api.backend.list_rules()]
            api.ok("POST", "/api/rules/reorder", {"ordered_indices": ordered})
        elif how == "assign":
            api.ok("POST", "/api/rules/reorder", {"assignments": [{"rule_index": index, "order": 20}]})
        else:
            api.ok("PUT", f"/api/rules/{index}", {**policer.to_spec().to_dict(), "order": 20})
        assert [r.order for r in api.backend.list_rules() if r.action.type == "police"] == [20]
        api.add_rule(100, "203.0.113.10/32")
        api.attack()
        assert verdict(api.backend, {**UDP, "dst_ip": "203.0.113.10"}) == (100, "drop")
        assert [r.order for r in api.backend.list_rules() if r.action.type == "police"] == [101]
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        assert all(r.action.type == "drop" for r in api.backend.list_rules())
    finally:
        api.close()


@pytest.mark.parametrize("change", [{"per_src_pps": 400}, {"ttl_sec": 0}])
def test_policer_the_operator_edited_becomes_the_operators(change):
    api = Api()
    try:
        api.add_vip()
        incident, = api.attack()["new_incidents"]
        policer, = api.backend.list_rules()
        edited = replace(policer.to_spec(), order=20, action=replace(policer.action, **change))
        index = api.ok("PUT", f"/api/rules/{policer.rule_index}", edited.to_dict())["rule"]["rule_index"]
        api.attack()
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        assert [r.rule_index for r in api.backend.list_rules()] == [index]
    finally:
        api.close()


def policers(api):
    return [r.order for r in api.backend.list_rules() if r.action.type == "police"]


def take_snapshot(api):
    return api.ok("POST", "/api/snapshots", {"name": "s"})["snapshot"]["id"]


@pytest.fixture
def api():
    instance = Api()
    yield instance
    instance.close()


def restore(api, snapshot):
    return api.ok("POST", f"/api/snapshots/{snapshot}/restore")


def resolve(api, incident):
    return api.ok("POST", f"/api/incidents/{incident['id']}/resolve")


def old_snapshot(api, *rules):
    """As earlier releases stored it: nothing says which rules are incidents' policers."""
    state = {"version": 2, "ipsets": [], "rules": list(rules)}
    return api.store.create_snapshot("old", "admin", state)["id"]


def policer_rule(order, prefix="203.0.113.10/32", **action):
    spec = _auto_policer_spec(ipaddress.ip_network(prefix), order).to_dict()
    return {**spec, "action": {**spec["action"], **action}}


def test_snapshots_and_cluster_payloads_leave_out_incidents_policers(api):
    api.add_vip()
    api.add_rule(100, "203.0.113.10/32")
    api.ok("POST", "/api/rules", policer_rule(15))
    api.attack()
    assert policers(api) == [15, 101]
    states = [api.store.get_snapshot(take_snapshot(api))["state"],
              json.loads(build_cluster_payload(api.backend, api.store))["state"]]
    for state in states:
        assert [r["order"] for r in state["rules"]] == [15, 100]


def test_restore_keeps_the_open_incidents_policer_behind_the_restored_rules(api, monkeypatch):
    api.add_vip()
    api.add_rule(300, "203.0.113.10/32")
    snapshot = take_snapshot(api)
    incident, = api.attack()["new_incidents"]
    assert policers(api) == [301]
    removed = []
    delete = api.backend._raw_del_rule
    monkeypatch.setattr(api.backend, "_raw_del_rule", lambda index: removed.append(index) or delete(index))
    assert restore(api, snapshot)["restored_rules"] == 1
    assert policers(api) == [301] and removed == []

    api.ok("DELETE", f"/api/rules/{api.backend.list_rules()[0].rule_index}")
    policer, = api.backend.list_rules()
    api.backend._rule_expires[policer.rule_index] -= 600
    empty = old_snapshot(api, {"order": 400, "match": {"dst": "203.0.113.10/32"}, "action": DROP})
    restore(api, empty)
    policer = api.backend.list_rules()[-1]
    assert policer.order == 401 and policer.stats.remaining_ttl_sec <= 300
    assert resolve(api, incident)["removed_rules"] == [policer.rule_index]


@pytest.mark.parametrize("pps", [1000, 0])
def test_snapshot_from_before_the_incident_keeps_the_moved_policer(api, pps):
    """Below the thresholds no evaluation would add it again."""
    api.add_vip()
    api.add_rule(50, "203.0.113.10/32")
    snapshot = take_snapshot(api)
    incident, = api.attack()["new_incidents"]
    api.add_rule(100, "203.0.113.10/32")
    api.attack()
    assert policers(api) == [101]
    for _ in range(2):
        restore(api, snapshot)
        assert policers(api) == [51]
        restore(api, snapshot)
        assert policers(api) == [51]
        api.ok("POST", "/api/anomaly/evaluate", {"simulated_telemetry": {"vip": {"pps": pps}}})
        assert policers(api) == [51]
        assert verdict(api.backend, {**UDP, "dst_ip": "203.0.113.10"}) == (50, "drop")
    assert len(resolve(api, incident)["removed_rules"]) == 1
    assert policers(api) == []


def test_web_ui_names_the_policers_a_restore_left_out():
    views = Path(__file__).resolve().parents[1] / "static/js/scrubber_views.js"
    assert "automatic policers left out: order ${orders" in views.read_text()


@pytest.mark.parametrize("how", ["snapshot", "cluster"])
def test_state_of_an_earlier_release_brings_in_no_policer(api, how):
    """Nothing would move it behind a later drop rule or remove it."""
    api.add_vip()
    rules = [
        policer_rule(15), policer_rule(101, ttl_sec=640),
        policer_rule(19, "192.0.2.1/32"),  # no VIP here
        # An operator's: kept for a day, for good, with another limit.
        policer_rule(16, ttl_sec=86400), policer_rule(17, ttl_sec=0), policer_rule(18, per_src_pps=400),
    ]
    if how == "snapshot":
        result = restore(api, old_snapshot(api, *rules))
    else:
        result = api.ok("POST", "/api/cluster/receive", {"state": {"version": 2, "ipsets": [], "rules": rules}})
    assert policers(api) == [16, 17, 18]
    assert [r["order"] for r in result["skipped_policers"]] == [15, 101, 19]
    assert any("skipped_policers" in str(entry) for entry in api.ok("GET", "/api/audit")["audit"])


@pytest.mark.parametrize("how", ["snapshot", "cluster"])
def test_two_incidents_on_one_prefix_keep_their_policers(api, how):
    def attack(*names):
        return api.ok("POST", "/api/anomaly/evaluate",
                      {"simulated_telemetry": {name: {"pps": 1000} for name in names}})["new_incidents"]

    api.add_vip()
    api.add_vip(name="twin")
    drop = api.add_rule(100, "203.0.113.10/32")
    first, = attack("vip")
    api.ok("DELETE", f"/api/rules/{drop}")
    api.add_rule(50, "203.0.113.10/32")
    snapshot = take_snapshot(api)
    payload = json.loads(build_cluster_payload(api.backend, api.store))
    second, = attack("twin")
    assert policers(api) == [51, 101]
    if how == "snapshot":
        assert restore(api, snapshot)["quarantined"] == 0
    else:
        api.ok("POST", "/api/cluster/receive", payload)
    assert policers(api) == [51, 52]
    attack("vip", "twin")
    assert policers(api) == [51, 52]
    for incident in (first, second):
        assert len(resolve(api, incident)["removed_rules"]) == 1
    assert policers(api) == []


@pytest.mark.parametrize("how", ["put", "add"])
def test_policer_the_operator_keeps_longer_is_the_operators(api, how):
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    index, = incident["auto_rule_indices"]
    if how == "put":
        api.ok("PUT", f"/api/rules/{index}", policer_rule(15, ttl_sec=86400))
    else:
        api.ok("DELETE", f"/api/rules/{index}")
        api.backend._next_index = index  # VPP uses freed indices again
        api.ok("POST", "/api/rules", policer_rule(15, ttl_sec=86400))
    api.attack()
    assert resolve(api, incident)["removed_rules"] == []
    rule, = api.backend.list_rules()
    assert rule.action.ttl_sec == 86400


def test_rule_export_leaves_out_incidents_policers(api):
    api.add_vip()
    api.add_rule(100, "203.0.113.10/32")
    api.ok("POST", "/api/rules", policer_rule(15))
    api.attack()
    assert policers(api) == [15, 101]
    assert [r["order"] for r in api.ok("GET", "/api/rules/export")["rules"]] == [15, 100]
    script = api.client.request("GET", "/api/rules/export?format=cli", headers=basic("admin", PASSWORD))[1]
    assert "order 100" in str(script) and "order 101" not in str(script)


def test_snapshot_of_a_resolved_incident_brings_back_no_policer(api):
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    snapshot = take_snapshot(api)
    resolve(api, incident)
    assert "skipped_policers" not in restore(api, snapshot)
    assert policers(api) == []


@pytest.mark.parametrize("how", ["snapshot", "restart"])
def test_operators_rule_like_the_policer_is_restored_and_stays_the_operators(api, how):
    api.add_vip()
    earlier, = api.attack()["new_incidents"]  # its policer was at order 15
    resolve(api, earlier)
    api.ok("POST", "/api/rules", policer_rule(15))
    snapshot = take_snapshot(api)
    incident, = api.attack()["new_incidents"]
    own, = incident["auto_rule_indices"]
    api.ok("DELETE", f"/api/rules/{own}")
    if how == "snapshot":
        restore(api, snapshot)
    else:
        api.restart_and_recover()
    api.attack()
    assert policers(api) == [15, 16]
    resolve(api, incident)
    assert policers(api) == [15]


def test_refused_snapshot_leaves_the_incident_its_policer(api, monkeypatch):
    """The policer is no rule of the snapshot, so restoring only that one is still a failure."""
    api.add_rule(7)
    snapshot = take_snapshot(api)
    api.ok("DELETE", "/api/rules/0")
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    add_rule = api.backend._raw_add_rule

    def refuse(spec):
        if spec.order == 7:
            raise BackendError("refused")
        return add_rule(spec)

    monkeypatch.setattr(api.backend, "_raw_add_rule", refuse)
    assert api.call("POST", f"/api/snapshots/{snapshot}/restore")[0] == 502
    assert policers(api) == [15]
    api.add_rule(100, "203.0.113.10/32")
    start_again(api)
    api.attack()
    assert policers(api) == [101]
    resolve(api, incident)
    assert policers(api) == []


@pytest.fixture
def rolled_back(api, monkeypatch):
    """An open incident whose policer has another index, as a change was rolled back."""
    api.ok("POST", "/api/cluster/nodes", {"name": "peer", "url": "http://192.0.2.1:8080"})
    api.add_vip()
    api.add_rule(40, "203.0.113.10/32")
    api.attack()
    add_rule = api.backend._raw_add_rule

    def refuse(spec):
        if spec.order == 7:
            raise BackendError("refused")
        return add_rule(spec)

    with monkeypatch.context() as patch:
        patch.setattr(api.backend, "_raw_add_rule", refuse)
        state = {"version": 2, "ipsets": [], "rules": [{"order": 7, "match": {"proto": 6}, "action": DROP}]}
        assert api.call("POST", "/api/cluster/receive", {"state": state})[0] == 502
    assert policers(api) == [41] and api.backend.rules_readded
    return api


EXPORTS = {"sync": ("POST", "/api/cluster/sync"), "snapshot": ("POST", "/api/snapshots", {"name": "x"}),
           "rules": ("GET", "/api/rules/export")}


@pytest.mark.parametrize("how", EXPORTS)
def test_export_right_after_a_rolled_back_change_has_no_policer(rolled_back, monkeypatch, how):
    pushed = []
    monkeypatch.setattr("webui.server.push_cluster_state", lambda node, payload: pushed.append(
        json.loads(payload)["state"]) or {"node": node["name"], "ok": True, "status": "ok"})
    exported = rolled_back.ok(*EXPORTS[how])
    if how == "sync":
        exported, = pushed
    elif how == "snapshot":
        exported = rolled_back.store.get_snapshot(exported["snapshot"]["id"])["state"]
    assert [r["order"] for r in exported["rules"]] == [40]


@pytest.mark.parametrize("how", EXPORTS)
def test_export_is_refused_while_the_policer_is_unknown(rolled_back, monkeypatch, how):
    def fail(table):
        raise sqlite3.OperationalError("database is locked")

    pushed = []
    monkeypatch.setattr("webui.server.push_cluster_state", lambda node, payload: pushed.append(node))
    with monkeypatch.context() as patch:
        patch.setattr(rolled_back.store, "list_linked_rules", fail)
        assert rolled_back.call(*EXPORTS[how])[0] == 502
    assert pushed == [] and rolled_back.store.list_snapshots() == []


@pytest.mark.parametrize("how", ["snapshot", "cluster"])
@pytest.mark.parametrize("entry", [
    None, 5, [1], [{}], [{"incident": 1}], [{"incident": 1, "order": 50, "match": {"dst": "203.0.113.10/32"}}]])
@pytest.mark.parametrize("rules", [None, []])
def test_received_policer_entry_is_only_a_marker(api, how, entry, rules):
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    state = {"version": 2, "ipsets": [], "incident_policers": entry}
    if rules is not None:
        state["rules"] = [{"order": 50, "match": {"dst": "203.0.113.10/32"}, "action": DROP}]
    if how == "snapshot":
        result = restore(api, api.store.create_snapshot("x", "admin", state)["id"])
    else:
        result = api.ok("POST", "/api/cluster/receive", {"state": state})
    restored = 0 if rules is None else 1
    assert result["restored_rules"] == restored
    assert policers(api) == [51 if restored else 15]
    assert len(resolve(api, incident)["removed_rules"]) == 1
    assert len(api.backend.list_rules()) == restored


def test_received_rules_which_are_no_list_change_nothing(api):
    api.add_vip()
    api.attack()
    for rules in (None, {}, "", 7):
        state = {"version": 2, "ipsets": [], "rules": rules}
        assert api.call("POST", "/api/cluster/receive", {"state": state})[0] == 400
        assert policers(api) == [15]


def start_again(api):
    """A web UI start with what the database holds."""
    api.server._desired_state_dirty, api.server._pending_desired_state = False, None
    api.backend.__dict__.update(type(api.backend)(demo=False, simulate_traffic=False).__dict__)
    assert _restore_saved_state(api.backend, api.store) is not None


def without_saving_rules(api, monkeypatch, change):
    """The web UI ends after the incident was saved and before the rules were."""
    with monkeypatch.context() as patch:
        patch.setattr(api.server, "persist_desired_state", lambda: True)
        return change()


def test_rules_saved_before_the_policer_moved_leave_no_second_policer(api, monkeypatch):
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    api.add_rule(100, "203.0.113.10/32")
    without_saving_rules(api, monkeypatch, api.attack)
    assert policers(api) == [101]
    start_again(api)
    assert policers(api) == [15]
    api.attack()
    assert policers(api) == [101]
    assert verdict(api.backend, {**UDP, "dst_ip": "203.0.113.10"}) == (100, "drop")
    resolve(api, incident)
    assert policers(api) == []


def test_rules_saved_before_the_incident_was_resolved_bring_back_no_policer(api, monkeypatch):
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    without_saving_rules(api, monkeypatch, lambda: resolve(api, incident))
    start_again(api)
    assert policers(api) == []


def test_policer_moved_by_the_operator_is_the_incidents_after_a_start(api):
    api.add_vip()
    incident, = api.attack()["new_incidents"]
    index, = incident["auto_rule_indices"]
    api.ok("POST", "/api/rules/reorder", {"assignments": [{"rule_index": index, "order": 20}]})
    start_again(api)
    assert policers(api) == [20]
    resolve(api, incident)
    assert policers(api) == []


def test_refused_policer_is_not_quarantined(api, monkeypatch):
    """A retry would bring it back after the incident got another one."""
    api.add_vip()
    api.add_rule(100, "203.0.113.10/32")
    api.attack()
    add_rule = api.backend._raw_add_rule

    def refuse(spec):
        if spec.action.type == "police":
            raise BackendError("refused")
        return add_rule(spec)

    api.backend.delete_rule(api.backend.list_rules()[-1].rule_index)
    with monkeypatch.context() as patch:
        patch.setattr(api.backend, "_raw_add_rule", refuse)
        api.ok("POST", "/api/persistence/restore")
    assert api.ok("GET", "/api/recovery")["quarantine"] == []
    assert policers(api) == []
    api.attack()
    assert policers(api) == [101]


def test_moved_policer_is_saved_if_it_gets_the_index_saved_before():
    api = Api()
    try:
        api.add_vip()
        passing = [api.add_rule(order, f"192.0.2.{order}/32") for order in (10, 11)]
        incident, = api.attack()["new_incidents"]
        assert incident["auto_rule_indices"] == [2]
        api.add_rule(100, "203.0.113.10/32")
        for index in passing:
            api.ok("DELETE", f"/api/rules/{index}")
        # The policer comes back at index 0; moving it gives it index 2 again.
        api.restart_and_recover()
        for _ in range(2):
            api.attack()
            assert policers(api) == [101]
        saved, = api.store.list_active_incidents()
        assert (saved["auto_rule_indices"], saved["auto_rule_spec"]["order"]) == ([2], 101)
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        assert policers(api) == []
    finally:
        api.close()


@pytest.mark.parametrize("evaluate", [False, True])
def test_permanent_rule_at_the_policers_index_is_the_operators(evaluate):
    api = Api()
    try:
        api.add_vip()
        incident, = api.attack()["new_incidents"]
        policer, = api.backend.list_rules()
        api.ok("DELETE", f"/api/rules/{policer.rule_index}")
        api.backend._next_index = policer.rule_index  # VPP uses freed indices again
        permanent = replace(policer.to_spec(), action=replace(policer.action, ttl_sec=0))
        api.ok("POST", "/api/rules", permanent.to_dict())
        if evaluate:
            api.add_rule(100, "203.0.113.10/32")
            api.attack()
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        rule = api.backend.list_rules()[0]
        assert (rule.rule_index, rule.to_spec()) == (policer.rule_index, permanent)
    finally:
        api.close()


# ---------------------------------------------------------------------------
# Trigger: current traffic of this VIP
# ---------------------------------------------------------------------------

@pytest.fixture
def ratio_vip(store):
    return add_vip(store, pps_threshold=0, bps_threshold=0, drop_ratio_threshold=0.25)


@pytest.mark.parametrize("total, dropped, lifetime, opened", [
    (499, 490, None, False),
    (0, 0, (1_000_000, 900_000), False),
    (5000, 10, (1_000_000, 900_000), False),
    (500, 125, (1_000_000, 0), True),
    (5000, 4000, None, True),
])
def test_drop_ratio_measures_current_traffic(backend, store, ratio_vip, total, dropped, lifetime, opened):
    traffic(backend, total, dropped, lifetime=lifetime)
    assert len(evaluate_vip_anomalies(backend, store)["new_incidents"]) == opened


@pytest.mark.parametrize("pps, opened", [(499, False), (500, True)])
def test_simulated_drop_ratio_has_the_same_floor(backend, store, ratio_vip, pps, opened):
    result = evaluate_vip_anomalies(
        backend, store, simulated_telemetry={"vip": {"pps": pps, "drop_ratio": 0.9}})
    assert len(result["new_incidents"]) == opened


@pytest.mark.parametrize("action", [DROP, {"type": "police", "per_src_pps": 10}])
@pytest.mark.parametrize("rest, opened", [((600, 0), False), ((600, 300), True)])
def test_other_prefixes_drops_do_not_count_for_this_vip(backend, store, ratio_vip, action, rest, opened):
    other = add(backend, 50, {"dst": "192.0.2.0/24"}, action)
    general = add(backend, 60, {"proto": 17})
    set_pps(backend, other, 10_000)
    set_pps(backend, general, rest[1])
    traffic(backend, 10_000 + rest[0], 9_000 + rest[1])
    assert len(evaluate_vip_anomalies(backend, store)["new_incidents"]) == opened


@pytest.mark.parametrize("total, opened", [(400, False), (41_000, True)])
def test_flood_a_general_rule_drops_counts_beside_a_quiet_rule_of_the_vip(
        backend, store, ratio_vip, total, opened):
    general = add(backend, 50, {"proto": 17})
    own = add(backend, 60, {"dst": VIP, "proto": 6}, {"type": "permit"})
    set_pps(backend, general, total - 100)
    set_pps(backend, own, 100)
    traffic(backend, total, total - 100)
    assert len(evaluate_vip_anomalies(backend, store)["new_incidents"]) == opened


@pytest.mark.parametrize("threshold", [{"pps_threshold": 1000}, {"bps_threshold": 1_000_000}])
@pytest.mark.parametrize("unattributed, opened", [(100, False), (2000, True)])
def test_traffic_of_another_vips_rule_is_not_this_vips(backend, store, threshold, unattributed, opened):
    limits = {"pps_threshold": 0, "bps_threshold": 0, "drop_ratio_threshold": 0, **threshold}
    add_vip(store, "quiet", **limits)
    add_vip(store, "attacked", "192.0.2.1/32", **limits)
    rule = add(backend, 50, {"dst": "192.0.2.1/32"})
    set_pps(backend, rule, 50_000)
    traffic(backend, 50_000 + unattributed, 50_000)
    backend._total_l1_bps = (50_000 + unattributed) * 1000.0
    names = {i["vip_name"] for i in evaluate_vip_anomalies(backend, store)["new_incidents"]}
    assert names == ({"attacked", "quiet"} if opened else {"attacked"})
