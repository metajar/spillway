# SPDX-License-Identifier: Apache-2.0
"""desired_state is authoritative: every live change must survive recovery.

Recovery and startup reconcile delete whatever desired_state does not list, so
these tests change state through the HTTP API, simulate an empty restarted VPP
(mock backend) and require recover_backend() to bring the same state back.
"""

from __future__ import annotations

import sqlite3

import pytest

from test_security import ROUTES, HttpClient, basic
from webui import __main__ as webui_main
from webui.auth import AuthManager
from webui.backend import MockBackend
from webui.gobgp import GoBGPError
from webui.server import FastACLWebServer, quarantine_rules

PASSWORD = "s3cret-pass"
DROP = {"type": "drop"}
# A burst of UDP at the protected VIP, far above its threshold.
ATTACK = {"simulated_telemetry": {"vip": {"pps": 1000}}}


class RestartableBackend(MockBackend):
    """The mock has no socket to lose; give it VPPBackend's recovery entry point."""

    def reconnect_and_reconcile(self, desired: dict | None = None) -> None:
        if desired is not None:
            self.reconcile(desired)


class Api:
    def __init__(self) -> None:
        self.backend = RestartableBackend(demo=False, simulate_traffic=False)
        self.server = FastACLWebServer(
            ("127.0.0.1", 0), backend=self.backend,
            auth=AuthManager("admin", PASSWORD, secret_key="unit-test-secret"),
        )
        self.server.start_background()
        self.store = self.server.store
        self.gobgp = self.server.gobgp
        host, port = self.server.server_address
        self.client = HttpClient(f"http://{host}:{port}")

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def call(self, method: str, path: str, body: object = None) -> tuple[int, dict]:
        status, payload, _ = self.client.request(method, path, body, headers=basic("admin", PASSWORD))
        return status, payload

    def ok(self, method: str, path: str, body: object = None) -> dict:
        status, payload = self.call(method, path, body)
        assert status in (200, 201), (method, path, status, payload)
        return payload

    def add_rule(self, order: int = 10, dst: str = "198.51.100.0/24", **match) -> int:
        body = {"order": order, "match": {"dst": dst, **match}, "action": DROP}
        return self.ok("POST", "/api/rules", body)["rule"]["rule_index"]

    def add_ipset(self, name: str = "bl", entries: tuple[str, ...] = ("192.0.2.0/24",)) -> int:
        return self.ok("POST", "/api/ipsets", {"name": name, "entries": list(entries)})["ipset"]["set_id"]

    def add_vip(self, **extra) -> int:
        body = {"name": "vip", "cidr": "203.0.113.10/32", "pps_threshold": 10, "auto_mitigate": True, **extra}
        return self.ok("POST", "/api/vips", body)["vip"]["id"]

    def attack(self) -> dict:
        return self.ok("POST", "/api/anomaly/evaluate", ATTACK)

    def add_peer(self, address: str = "192.0.2.254") -> int:
        body = {"name": f"peer-{address}", "neighbor_address": address, "peer_asn": 65000}
        return self.ok("POST", "/api/bgp/peers", body)["peer"]["id"]

    def state(self) -> dict:
        """Everything recovery must preserve, independent of rule indices and set ids."""
        sets = self.backend.list_ipsets()
        names = {s["set_id"]: s["name"] for s in sets}
        rules = []
        for rule in self.backend.list_rules():
            match = rule.match.to_dict()
            for key in ("dst_ipset_id", "src_ipset_id"):
                if match.get(key) is not None:
                    match[key] = names[match[key]]
            rules.append((rule.order, str(sorted(match.items())), str(rule.action.to_dict())))
        scrub = self.backend.get_scrub_config()
        for key in ("syn_dst_ipset_id", "dns_dst_ipset_id", "udp_knock_dst_ipset_id"):
            if scrub[key] is not None:
                scrub[key] = names[scrub[key]]
        engine = self.backend.get_engine_status()
        return {
            "rules": sorted(rules),
            "ipsets": {s["name"]: sorted(self.backend._ipset_entries(s) or []) for s in sets},
            "store_entries": {s["name"]: sorted(self.store.list_ipset_entries(s["name"])) for s in sets},
            "scrub": scrub,
            "interfaces": {i["name"]: i["fastacl_enabled"] for i in self.backend.list_interfaces()},
            "engine": (engine["rule_stats_enabled"], engine["psample_enabled"]),
        }

    def restart_and_recover(self) -> None:
        """An empty, restarted VPP followed by the server's own recovery."""
        self.backend.__dict__.update(RestartableBackend(demo=False, simulate_traffic=False).__dict__)
        self.server.recover_backend()

    def assert_survives_recovery(self) -> dict:
        before = self.state()
        self.restart_and_recover()
        assert self.state() == before
        return before


@pytest.fixture()
def api():
    instance = Api()
    yield instance
    instance.close()


def fail(exc: Exception):
    def raiser(*args, **kwargs):
        raise exc

    return raiser


DISK_FULL = sqlite3.OperationalError("database or disk is full")


# ---------------------------------------------------------------------------
# Invariant table: every mutating route keeps desired_state authoritative
# ---------------------------------------------------------------------------

# A case prepares through the API and returns the request under test.
def _request(method: str, path: str, body: object = None):
    return lambda api: (method, path, body)


def _add_rules(api):
    return "POST", "/api/rules/batch", {"rules": [{"order": 30, "match": {"dst": "203.0.113.0/24"}, "action": DROP}]}


def _bulk_delete(api):
    return "POST", "/api/rules/bulk-delete", {"rule_indices": [api.add_rule(40, "203.0.113.0/24")]}


def _reorder(api):
    ids = [r["rule_index"] for r in api.ok("GET", "/api/rules")["rules"]]
    return "POST", "/api/rules/reorder", {"ordered_indices": ids[::-1], "start": 100, "step": 10}


def _enforce(api):
    body = {"order": 40, "match": {"dst": "203.0.113.0/24"}, "action": {"type": "drop", "shadow": True}}
    rid = api.ok("POST", "/api/rules", body)["rule"]["rule_index"]
    return "POST", f"/api/rules/{rid}/enforce", None


def _update_rule(api):
    rid = api.add_rule(40, "203.0.113.0/24")
    return "PUT", f"/api/rules/{rid}", {"order": 50, "match": {"dst": "203.0.113.0/25"}, "action": DROP}


def _delete_rule(api):
    return "DELETE", f"/api/rules/{api.add_rule(40, '203.0.113.0/24')}", None


def _ipset_path(suffix: str, method: str, body: object = None):
    def case(api):
        sid = api.add_ipset("other")
        return method, f"/api/ipsets/{sid}{suffix}", body

    return case


def _feed(api) -> int:
    body = {"name": "feed", "ipset_name": "feed", "inline_cidrs": "192.0.2.128/25"}
    return api.ok("POST", "/api/feeds", body)["feed"]["id"]


def _snapshot(api) -> int:
    """A snapshot that differs from the live state, so restoring it changes something."""
    sid = api.ok("POST", "/api/snapshots", {"name": "base"})["snapshot"]["id"]
    api.ok("DELETE", "/api/rules")
    return sid


def _saved_state(api):
    api.ok("POST", "/api/persistence/save")
    api.backend.delete_all_rules()  # drift for the restore to repair
    return "POST", "/api/persistence/restore", None


def _delete_vip(api):
    vid = api.add_vip(syn_cookie_on_attack=True)
    api.attack()
    return "DELETE", f"/api/vips/{vid}", None


def _evaluate(api):
    api.add_vip(syn_cookie_on_attack=True)
    return "POST", "/api/anomaly/evaluate", ATTACK


def _resolve(api):
    api.add_vip(syn_cookie_on_attack=True)
    (incident,) = api.attack()["new_incidents"]
    return "POST", f"/api/incidents/{incident['id']}/resolve", None


FLOWSPEC = {"order": 85, "match": {"destination": "198.51.100.50/32", "protocol": 17}, "action": DROP}


def _flowspec_withdraw(api):
    api.ok("POST", "/api/bgp/flowspec/announce", {**FLOWSPEC, "install_local": True})
    return "POST", "/api/bgp/flowspec/withdraw", FLOWSPEC


def _flowspec_sync(api):
    api.gobgp.announce_flowspec(FLOWSPEC)
    return "POST", "/api/bgp/flowspec/sync", None


def _cluster_receive(api):
    state = {"ipsets": [{"name": "remote", "entries": ["203.0.113.0/24"]}],
             "rules": [{"order": 70, "match": {"dst": "203.0.113.0/24"}, "action": DROP}], "scrub": {}}
    return "POST", "/api/cluster/receive", {"state": state}


def _quarantined(api):
    rule = {"order": 70, "match": {"dst": "203.0.113.0/24"}, "action": DROP}
    quarantine_rules(api.store, [{"rule": rule, "ipsets": {}, "error": "refused", "at": 0}])
    return "POST", "/api/recovery/quarantine/retry", None


# (method, route pattern) -> a case, or a one-word reason for no backend effect.
TABLE = {
    ("POST", "/api/auth/login"): "session",
    ("POST", "/api/auth/logout"): "session",
    ("POST", "/api/rules/parse-cli"): "preview",
    ("POST", "/api/rules/preview-cidrs"): "preview",
    ("POST", "/api/playground/test"): "simulation",
    ("POST", "/api/signatures/analyze"): "analysis",
    ("POST", "/api/rules"): _request(
        "POST", "/api/rules", {"order": 30, "match": {"dst": "203.0.113.0/24"}, "action": DROP}),
    ("POST", "/api/rules/batch"): _add_rules,
    ("POST", "/api/rules/import-cli"): _request(
        "POST", "/api/rules/import-cli", {"script": "fastacl rule add order 30 dst 203.0.113.0/24 action drop"}),
    ("POST", "/api/rules/import-cidrs"): _request(
        "POST", "/api/rules/import-cidrs", {"cidrs": "203.0.113.0/24", "start_order": 30}),
    ("POST", "/api/rules/bulk-delete"): _bulk_delete,
    ("POST", "/api/rules/reorder"): _reorder,
    ("POST", r"/api/rules/(\d+)/enforce"): _enforce,
    ("PUT", r"/api/rules/(\d+)"): _update_rule,
    ("DELETE", r"/api/rules/(\d+)"): _delete_rule,
    ("POST", "/api/counters/clear"): "counters",
    ("POST", r"/api/interfaces/(\d+)"): _request("POST", "/api/interfaces/1", {"enable": False}),
    ("POST", "/api/engine/rule-stats"): _request("POST", "/api/engine/rule-stats", {"enable": False}),
    ("POST", "/api/engine/psample"): _request("POST", "/api/engine/psample", {"enable": True}),
    ("POST", "/api/scrub"): _request("POST", "/api/scrub", {"dns_tc_enabled": True}),
    ("PUT", "/api/scrub"): _request("PUT", "/api/scrub", {"udp_knock_enabled": True}),
    ("POST", "/api/ipsets"): _request("POST", "/api/ipsets", {"name": "new", "entries": ["203.0.113.0/24"]}),
    ("POST", r"/api/ipsets/(\d+)/clear"): _ipset_path("/clear", "POST"),
    ("POST", r"/api/ipsets/(\d+)/entries"): _ipset_path("/entries", "POST", {"prefixes": ["203.0.113.0/24"]}),
    ("DELETE", r"/api/ipsets/(\d+)"): _ipset_path("", "DELETE"),
    ("POST", "/api/feeds"): "config",
    ("POST", r"/api/feeds/(\d+)/sync"): lambda api: ("POST", f"/api/feeds/{_feed(api)}/sync", None),
    ("DELETE", r"/api/feeds/(\d+)"): "config",
    ("POST", "/api/snapshots"): "copy",
    ("DELETE", r"/api/snapshots/(\d+)"): "copy",
    ("POST", r"/api/snapshots/(\d+)/restore"): lambda api: ("POST", f"/api/snapshots/{_snapshot(api)}/restore", None),
    ("POST", "/api/persistence/save"): _request("POST", "/api/persistence/save"),
    ("POST", "/api/persistence/restore"): _saved_state,
    ("POST", "/api/vips"): "config",
    ("DELETE", r"/api/vips/(\d+)"): _delete_vip,
    ("POST", "/api/anomaly/evaluate"): _evaluate,
    ("POST", r"/api/incidents/(\d+)/resolve"): _resolve,
    ("POST", "/api/bgp/peers"): "routing",
    ("DELETE", r"/api/bgp/peers/(\d+)"): "routing",
    ("POST", "/api/bgp/divert"): "routing",
    ("POST", "/api/bgp/flowspec/announce"): _request(
        "POST", "/api/bgp/flowspec/announce", {**FLOWSPEC, "install_local": True}),
    ("POST", "/api/bgp/flowspec/withdraw"): _flowspec_withdraw,
    ("POST", "/api/bgp/flowspec/sync"): _flowspec_sync,
    ("POST", "/api/bgp/flowspec/ingest"): _request("POST", "/api/bgp/flowspec/ingest", FLOWSPEC),
    ("POST", "/api/cluster/receive"): _cluster_receive,
    ("POST", "/api/cluster/nodes"): "config",
    ("DELETE", r"/api/cluster/nodes/(\d+)"): "config",
    ("POST", "/api/cluster/sync"): "outbound",
    ("POST", r"/api/offload/(\d+)/(promote|demote)"): "bookkeeping",
    ("POST", "/api/users"): "accounts",
    ("DELETE", r"/api/users/([A-Za-z0-9_.-]+)"): "accounts",
    ("POST", "/api/tokens"): "accounts",
    ("DELETE", r"/api/tokens/(\d+)"): "accounts",
    ("DELETE", "/api/rules"): _request("DELETE", "/api/rules"),
    ("DELETE", r"/api/recovery/quarantine/([A-Za-z0-9_.-]+)"): "bookkeeping",
    ("POST", "/api/recovery/quarantine/retry"): _quarantined,
    ("DELETE", "/api/recovery/interfaces/(.+)"): "bookkeeping",
    ("DELETE", "/api/recovery/unreadable"): "bookkeeping",
}


def test_every_mutating_route_has_an_authority_entry():
    mutating = {(method, path) for (method, _), paths in ROUTES.items() if method != "GET" for path in paths}
    assert set(TABLE) == mutating


@pytest.mark.parametrize("route", [key for key, case in TABLE.items() if callable(case)], ids=" ".join)
def test_mutation_survives_recovery(api, route):
    sid = api.add_ipset()
    api.add_rule(10)
    api.ok("POST", "/api/rules", {"order": 20, "match": {"dst_ipset_id": sid}, "action": DROP})
    api.ok("PUT", "/api/scrub", {"syn_cookie_enabled": False, "syn_dst_ipset_id": sid})
    method, path, body = TABLE[route](api)
    before = api.state()

    api.ok(method, path, body)

    after = api.assert_survives_recovery()
    # Saving alone changes nothing; every other case must really change state.
    if route != ("POST", "/api/persistence/save"):
        assert after != before


# ---------------------------------------------------------------------------
# A failed desired-state save
# ---------------------------------------------------------------------------

def test_desired_state_save_failure_keeps_mutation_and_recovers(api, monkeypatch):
    with monkeypatch.context() as broken:
        broken.setattr(api.store, "save_kv", fail(DISK_FULL))
        api.add_rule()
        assert api.ok("GET", "/api/engine")["desired_state_dirty"] is True
        api.assert_survives_recovery()

    api.add_rule(20, "203.0.113.0/24")
    assert api.ok("GET", "/api/engine")["desired_state_dirty"] is False
    assert [r["order"] for r in api.store.load_kv("desired_state")["rules"]] == [10, 20]


def test_dirty_state_is_saved_by_the_automation_cycle(api, monkeypatch):
    with monkeypatch.context() as broken:
        broken.setattr(api.store, "save_kv", fail(DISK_FULL))
        api.add_rule()
    api.server._automation_cycle()
    assert len(api.store.load_kv("desired_state")["rules"]) == 1


def test_persistence_restore_uses_the_newer_dirty_state(api, monkeypatch):
    api.add_rule()
    with monkeypatch.context() as broken:
        broken.setattr(api.store, "save_kv", fail(DISK_FULL))
        api.add_rule(20, "203.0.113.0/24")
        api.ok("POST", "/api/persistence/restore")
    assert len(api.backend.list_rules()) == 2


def test_persistence_save_reports_failure(api, monkeypatch):
    monkeypatch.setattr(api.store, "save_kv", fail(DISK_FULL))
    assert api.call("POST", "/api/persistence/save")[0] == 500


# ---------------------------------------------------------------------------
# Automation
# ---------------------------------------------------------------------------

def test_rearmed_mitigation_survives_recovery(api):
    api.add_vip()
    api.attack()
    (policer,) = api.backend.list_rules()
    # The TTL runs out, and a later save records the datapath without it.
    api.backend.delete_rule(policer.rule_index)
    api.server.persist_desired_state()

    assert api.attack()["new_incidents"] == []
    assert len(api.assert_survives_recovery()["rules"]) == 1


def test_failed_diversion_retry_does_not_skip_persisting(api, monkeypatch):
    api.add_vip(bgp_divert_enabled=True)
    monkeypatch.setattr(api.gobgp, "announce_prefix", fail(RuntimeError("boom")))
    api.attack()
    assert len(api.assert_survives_recovery()["rules"]) == 1


# ---------------------------------------------------------------------------
# Node-local toggles
# ---------------------------------------------------------------------------

def test_interface_toggle_survives_recovery(api):
    api.ok("POST", "/api/interfaces/1", {"enable": False})
    api.assert_survives_recovery()


def test_engine_toggles_survive_recovery(api):
    api.ok("POST", "/api/engine/rule-stats", {"enable": False})
    api.ok("POST", "/api/engine/psample", {"enable": True})
    assert api.assert_survives_recovery()["engine"] == (False, True)


def test_a_recovery_that_cannot_write_the_entries_brings_the_toggles_back(api, monkeypatch):
    api.add_ipset()
    off = next(i for i in api.backend.list_interfaces() if not i["fastacl_enabled"])["name"]
    api.ok("POST", f"/api/interfaces/{api.backend.interface_filters()[off][0]}", {"enable": True})
    api.ok("POST", "/api/engine/psample", {"enable": True})
    api.ok("POST", "/api/engine/rule-stats", {"enable": False})
    monkeypatch.setattr(api.store, "replace_ipset_entries", fail(DISK_FULL))
    with pytest.raises(sqlite3.OperationalError):
        api.restart_and_recover()
    assert api.backend.interface_filters()[off][1] is True
    engine = api.backend.get_engine_status()
    assert (engine["psample_enabled"], engine["rule_stats_enabled"]) == (True, False)


def test_node_state_skips_missing_interface(api):
    api.ok("POST", "/api/interfaces/1", {"enable": False})
    saved = api.store.load_kv("node_state")
    saved["interfaces"]["gone0"] = True
    api.store.save_kv("node_state", saved)
    api.server._node_state_cache = None
    name = api.backend.list_interfaces()[1]["name"]
    api.restart_and_recover()
    assert {i["name"]: i["fastacl_enabled"] for i in api.backend.list_interfaces()}[name] is False


def test_startup_reapplies_node_state(tmp_path, monkeypatch):
    db = str(tmp_path / "state.db")
    store = webui_main.ControlPlaneStore(db)
    name = MockBackend(demo=False, simulate_traffic=False).list_interfaces()[1]["name"]
    store.save_kv("node_state", {"interfaces": {name: False}, "psample": True})
    store.close()
    backend = MockBackend(demo=False, simulate_traffic=False)
    monkeypatch.setattr(webui_main, "_connect_vpp_backend", lambda *args: backend)
    monkeypatch.setattr(webui_main.FastACLWebServer, "serve_forever", lambda self: None)
    monkeypatch.setattr(webui_main.signal, "signal", lambda *args: None)

    webui_main.main([
        "--backend", "vpp", "--auto-restore", "--db-path", db, "--host", "127.0.0.1", "--port", "0",
        "--password", PASSWORD,
    ])

    assert backend.list_interfaces()[1]["fastacl_enabled"] is False
    assert backend.get_engine_status()["psample_enabled"] is True


# ---------------------------------------------------------------------------
# Backend + store pairs
# ---------------------------------------------------------------------------

def test_ipset_create_failure_leaves_no_orphan(api):
    status, _ = api.call("POST", "/api/ipsets", {"name": "bl", "entries": ["192.0.2.0/24", "not-a-cidr"]})
    assert status == 400
    assert api.backend.list_ipsets() == []
    assert api.store.list_ipset_entries("bl") == []


def test_ipset_entries_store_failure_compensates_backend(api, monkeypatch):
    sid = api.add_ipset()
    before = api.state()
    add = api.store.add_ipset_entry

    def second_fails(name, prefix):
        if prefix == "203.0.113.0/24":
            raise DISK_FULL
        add(name, prefix)

    monkeypatch.setattr(api.store, "add_ipset_entry", second_fails)
    body = {"prefixes": ["198.51.100.0/24", "203.0.113.0/24"]}
    assert api.call("POST", f"/api/ipsets/{sid}/entries", body)[0] == 500
    assert api.state() == before


@pytest.mark.parametrize("method,suffix", [("DELETE", ""), ("POST", "/clear")])
def test_ipset_removal_store_failure_is_compensated(api, monkeypatch, method, suffix):
    sid = api.add_ipset()
    before = api.state()
    monkeypatch.setattr(api.store, "clear_ipset_entries", fail(DISK_FULL))
    assert api.call(method, f"/api/ipsets/{sid}{suffix}")[0] == 500
    assert api.state() == before


def test_bulk_delete_store_failure_does_not_resurrect_rules(api, monkeypatch):
    ids = [api.add_rule(10), api.add_rule(20, "203.0.113.0/24")]
    monkeypatch.setattr(api.store, "remove_hw_offload", fail(DISK_FULL))
    assert api.call("POST", "/api/rules/bulk-delete", {"rule_indices": ids})[0] == 500
    assert api.assert_survives_recovery()["rules"] == []


def test_delete_all_store_failure_does_not_resurrect_rules(api, monkeypatch):
    api.add_rule()
    monkeypatch.setattr(api.store, "clear_flowspec_links", fail(DISK_FULL))
    assert api.call("DELETE", "/api/rules")[0] == 500
    assert api.assert_survives_recovery()["rules"] == []


@pytest.mark.parametrize("case,bookkeeping", [
    (_reorder, "remap_flowspec_rules"),
    (_enforce, "remap_flowspec_rules"),
    (_update_rule, "remap_flowspec_rules"),
    (_delete_rule, "remove_hw_offload"),
])
def test_rule_bookkeeping_failure_keeps_the_live_change(api, monkeypatch, case, bookkeeping):
    api.add_rule(10)
    api.add_rule(20, "192.0.2.0/24")
    method, path, body = case(api)
    before = api.state()
    monkeypatch.setattr(api.store, bookkeeping, fail(DISK_FULL))
    assert api.call(method, path, body)[0] == 500
    assert api.assert_survives_recovery() != before


def test_flowspec_ingest_announce_failure_still_persists(api, monkeypatch):
    monkeypatch.setattr(api.gobgp, "announce_flowspec", fail(GoBGPError("down")))
    assert api.call("POST", "/api/bgp/flowspec/ingest", {**FLOWSPEC, "announce_gobgp": True})[0] == 502
    assert len(api.assert_survives_recovery()["rules"]) == 1


def test_restore_store_failure_is_compensated(api, monkeypatch):
    api.add_rule()
    before = api.state()
    method, path, body = _cluster_receive(api)
    monkeypatch.setattr(api.store, "replace_ipset_entries", fail(DISK_FULL))
    assert api.call(method, path, body)[0] == 500
    assert api.state() == before


# ---------------------------------------------------------------------------
# VIP and peer deletion
# ---------------------------------------------------------------------------

def test_vip_delete_resolves_active_incidents(api):
    vid = api.add_vip(bgp_divert_enabled=True)
    api.attack()
    assert api.gobgp.list_unicast_rib()

    api.ok("DELETE", f"/api/vips/{vid}")

    assert api.store.list_active_incidents() == []
    assert api.backend.list_rules() == []
    assert api.gobgp.list_unicast_rib() == []


def _announce(api, peer_id: int, prefix: str) -> None:
    api.ok("POST", "/api/bgp/divert", {"peer_id": peer_id, "prefix": prefix})


def test_peer_delete_withdraws_announced_prefixes(api):
    first, second = api.add_peer(), api.add_peer("192.0.2.253")
    _announce(api, first, "203.0.113.0/24")
    _announce(api, first, "198.51.100.0/24")
    _announce(api, second, "198.51.100.0/24")

    api.ok("DELETE", f"/api/bgp/peers/{first}")

    # The prefix the other peer still records stays announced.
    assert [r["prefix"] for r in api.gobgp.list_unicast_rib()] == ["198.51.100.0/24"]


def test_peer_delete_keeps_the_ledger_when_withdraw_fails(api, monkeypatch):
    peer = api.add_peer()
    _announce(api, peer, "203.0.113.0/24")
    monkeypatch.setattr(api.gobgp, "withdraw_prefix", fail(GoBGPError("down")))
    assert api.call("DELETE", f"/api/bgp/peers/{peer}")[0] == 502
    assert api.store.get_bgp_peer(peer)["announced_prefixes"] == ["203.0.113.0/24"]


class UndumpableBackend(MockBackend):
    """Like VPPBackend: set entries cannot be dumped, only counted."""

    def _ipset_entries(self, info: dict) -> None:
        return None


def test_startup_reconcile_leaves_matching_ipsets_alone(monkeypatch):
    backend = UndumpableBackend(demo=False, simulate_traffic=False)
    store = webui_main.ControlPlaneStore(":memory:")
    sid = backend.create_ipset("bl")["set_id"]
    backend.ipset_entry_add_del(sid, "192.0.2.0/24")
    store.add_ipset_entry("bl", "192.0.2.0/24")
    store.save_kv("desired_state", backend.export_state({"bl": ["192.0.2.0/24"]}))
    # Clearing a live blocklist would let its traffic through until re-added.
    monkeypatch.setattr(backend, "clear_ipset", fail(AssertionError("cleared a matching set")))

    assert webui_main._restore_saved_state(backend, store) is not None
    store.close()
