# SPDX-License-Identifier: Apache-2.0
"""A start announces the saved prefixes again, but only once the saved rules are in VPP."""

from __future__ import annotations

import sqlite3

import pytest

from test_desired_state import Api, RestartableBackend
from test_unapplied_state import start  # noqa: F401  (fixture)
from webui import __main__ as webui_main
from webui.backend import BackendError
from webui.gobgp import MockGoBGPClient
from webui.server import _AUTOMATION_PRINCIPAL, QUARANTINE_KEY, UNREADABLE_STATE_KEY
from webui.storage import ControlPlaneStore

PREFIX = "198.51.100.0/24"
MOCK = ("--gobgp-mode", "mock")
RESTORE = (*MOCK, "--auto-restore")


def _backend() -> RestartableBackend:
    return RestartableBackend(demo=False, simulate_traffic=False)


def _announce(api: Api, prefix: str = PREFIX, **fields) -> None:
    api.ok("POST", "/api/bgp/divert", {"prefix": prefix, **fields})


def _routes(api: Api) -> tuple[list[dict], list[str]]:
    status = api.ok("GET", "/api/bgp/status")
    return sorted(status["unicast_rib"], key=lambda r: r["prefix"]), status["not_announced"]


def test_start_announces_saved_prefixes_as_they_were(start):  # noqa: F811
    def fill(api):
        api.add_rule()
        first, second = api.add_peer(), api.add_peer("192.0.2.253")
        _announce(api, peer_id=first, next_hop="192.0.2.7", community="65001:100,no-export", target_peer_ids=[second])
        _announce(api, "2001:db8:1::/48", peer_id=second, next_hop="2001:db8::7")
        return _routes(api)

    before = start(_backend(), fill, *RESTORE)
    assert len(before[0]) == 2 and before[0][0]["target_peer_ids"]
    assert start(_backend(), _routes, *RESTORE) == before


def test_withdrawn_prefix_stays_withdrawn(start):  # noqa: F811
    def fill(api):
        for address in ("192.0.2.254", "192.0.2.253"):
            _announce(api, peer_id=api.add_peer(address))
        # GoBGP has one route per prefix, so this withdraws what both peers record.
        _announce(api, action="withdraw")
        return [p["announced_prefixes"] for p in api.store.list_bgp_peers()]

    assert start(_backend(), fill, *RESTORE) == [[], []]
    assert start(_backend(), _routes, *RESTORE) == ([], [])


def test_prefix_of_a_deleted_peer_stays_withdrawn(start):  # noqa: F811
    def fill(api):
        peer = api.add_peer()
        _announce(api, peer_id=peer)
        api.ok("DELETE", f"/api/bgp/peers/{peer}")

    start(_backend(), fill, *RESTORE)
    assert start(_backend(), _routes, *RESTORE) == ([], [])


@pytest.mark.parametrize("choice", ["restore", "save"])
def test_prefix_waits_for_the_choice_about_unapplied_rules(start, choice):  # noqa: F811
    def fill(api):
        api.add_rule()
        _announce(api, peer_id=api.add_peer())

    def choose(api):
        assert _routes(api) == ([], [PREFIX])
        api.ok("POST", f"/api/persistence/{choice}")
        return _routes(api)

    start(_backend(), fill, *RESTORE)
    routes, missing = start(_backend(), choose, *MOCK)
    assert [r["prefix"] for r in routes] == [PREFIX] and missing == []


def test_prefix_waits_while_the_saved_state_is_unreadable(start):  # noqa: F811
    def fill(api):
        api.add_rule()
        _announce(api, peer_id=api.add_peer())
        api.store.save_kv("desired_state", {"rules": "broken"})

    def discard(api):
        assert _routes(api) == ([], [PREFIX])
        api.ok("DELETE", "/api/recovery/unreadable")
        return _routes(api)

    start(_backend(), fill, *RESTORE)
    assert start(_backend(), discard, *RESTORE)[1] == []


def test_held_interfaces_attract_no_traffic(start, monkeypatch):  # noqa: F811
    def fill(api):
        _announce(api, peer_id=api.add_peer())
        api.add_vip(bgp_divert_enabled=True)
        api.attack()
        assert len(_routes(api)[0]) == 2

    def evaluate(api):
        api.server.evaluate_anomalies(_AUTOMATION_PRINCIPAL)
        assert api.ok("GET", "/api/recovery")["last_recovery_error"]
        return _routes(api)[0]

    start(_backend(), fill, *RESTORE)
    monkeypatch.setenv("SPILLWAY_INTERFACES_HELD", "1")
    assert start(_backend(), evaluate, *RESTORE) == []
    monkeypatch.delenv("SPILLWAY_INTERFACES_HELD")

    def evaluate_again(api):
        api.server.evaluate_anomalies(_AUTOMATION_PRINCIPAL)
        return _routes(api)[0]

    assert len(start(_backend(), evaluate_again, *RESTORE)) == 2


def test_unusable_or_older_records_do_not_stop_the_others(start):  # noqa: F811
    old = "203.0.113.0/24"

    def fill(api):
        peer = api.add_peer()
        _announce(api, peer_id=peer)
        api.store.save_announcement("192.0.2.0/24", "no address", "65001:666", [])
        # Earlier versions recorded only the prefix, not whom it was announced to.
        api.store.update_bgp_announced(peer, [PREFIX, old])

    start(_backend(), fill, *RESTORE)
    routes, missing = start(_backend(), _routes, *RESTORE)
    assert [r["prefix"] for r in routes] == [PREFIX]
    assert missing == ["192.0.2.0/24", old]


def test_open_incident_leaves_a_manual_announcement_alone(start):  # noqa: F811
    vip = "203.0.113.10/32"

    def fill(api):
        api.add_peer()
        second = api.add_peer("192.0.2.253")
        api.add_vip(bgp_divert_enabled=True)
        _announce(api, vip, peer_id=second, next_hop="192.0.2.7", target_peer_ids=[second])
        api.attack()
        return _routes(api)

    def apply(api):
        api.server.evaluate_anomalies(_AUTOMATION_PRINCIPAL)
        assert _routes(api) == ([], [vip])
        api.ok("POST", "/api/persistence/restore")
        routes = _routes(api)
        api.server.evaluate_anomalies(_AUTOMATION_PRINCIPAL)
        api.ok("POST", f"/api/incidents/{api.store.list_active_incidents()[0]['id']}/resolve")
        assert _routes(api) == routes
        return routes

    before = start(_backend(), fill, *RESTORE)
    assert start(_backend(), apply, *MOCK) == before


def test_incident_leaves_an_announcement_made_during_it(start):  # noqa: F811
    vip = "203.0.113.10/32"

    def act(api):
        peer = api.add_peer()
        api.add_vip(bgp_divert_enabled=True)
        api.attack()
        assert _routes(api)[0]
        _announce(api, vip, peer_id=peer, next_hop="192.0.2.7")
        api.ok("POST", f"/api/incidents/{api.store.list_active_incidents()[0]['id']}/resolve")
        return [r["nexthop"] for r in _routes(api)[0]], list(api.store.list_announcements())

    assert start(_backend(), act, *RESTORE) == (["192.0.2.7"], [vip])


def test_incident_diverts_a_prefix_whose_own_peers_are_gone(start):  # noqa: F811
    vip = "203.0.113.10/32"

    def fill(api):
        api.add_peer()
        gone = api.add_peer("192.0.2.253")
        api.add_vip(bgp_divert_enabled=True)
        _announce(api, vip, target_peer_ids=[gone])
        api.attack()
        api.ok("DELETE", f"/api/bgp/peers/{gone}")

    def evaluate(api):
        api.server.evaluate_anomalies(_AUTOMATION_PRINCIPAL)
        return [r["prefix"] for r in _routes(api)[0]]

    start(_backend(), fill, *RESTORE)
    assert start(_backend(), evaluate, *RESTORE) == [vip]


def test_learned_route_is_not_our_announcement(start, monkeypatch):  # noqa: F811
    start(_backend(), lambda api: _announce(api, peer_id=api.add_peer()), *RESTORE)
    announced = []

    def learned(gobgp):
        return [{"afi": "ipv4", "prefix": PREFIX, "nexthop": "192.0.2.254", "communities": [],
                 "target_peer_ids": [], "best": True, "local": bool(announced)}]

    monkeypatch.setattr(MockGoBGPClient, "get_status", lambda self: {
        "connected": True, "neighbors": [], "unicast_rib": learned(self), "flowspec_rib": []})
    monkeypatch.setattr(MockGoBGPClient, "announce_prefix", lambda self, prefix, **route: announced.append(prefix))
    assert start(_backend(), _routes, *RESTORE)[1] == [] and announced == [PREFIX]


def test_scope_without_a_disabled_peer(start):  # noqa: F811
    def peer(api, enabled):
        api.ok("POST", "/api/bgp/peers", {"name": "peer-192.0.2.254", "neighbor_address": "192.0.2.254",
                                          "peer_asn": 65000, "enabled": enabled})

    def fill(api):
        first, second = api.add_peer(), api.add_peer("192.0.2.253")
        _announce(api, target_peer_ids=[first, second])
        _announce(api, "203.0.113.0/24", target_peer_ids=[first])
        peer(api, False)
        return first, second

    def targets(api):
        def scopes():
            routes, missing = _routes(api)
            return {r["prefix"]: r["target_peer_ids"] for r in routes}, missing

        before = scopes()
        peer(api, True)
        return before, scopes()

    first, second = start(_backend(), fill, *RESTORE)
    # Never to all peers because its only one is disabled.
    assert start(_backend(), targets, *RESTORE) == (
        ({PREFIX: [second]}, ["203.0.113.0/24"]),
        ({PREFIX: [first, second], "203.0.113.0/24": [first]}, []))


@pytest.mark.parametrize("by_operator", [False, True])
def test_prefix_waits_until_the_interface_is_filtered(start, by_operator):  # noqa: F811
    class Refusing(RestartableBackend):
        refuse = True

        def set_interface(self, sw_if_index, enable):
            if self.refuse:
                raise BackendError("refused")
            super().set_interface(sw_if_index, enable)

    def fill(api):
        api.ok("POST", "/api/interfaces/1", {"enable": False})
        api.ok("POST", "/api/interfaces/1", {"enable": True})
        _announce(api, peer_id=api.add_peer())

    def arm(api):
        waiting = _routes(api)
        api.backend.refuse = False
        if by_operator:
            api.ok("POST", "/api/interfaces/1", {"enable": True})
        else:
            api.server._interfaces_pending = dict.fromkeys(api.server._interfaces_pending)  # due at once
            api.server.check_node_state()
        return waiting, _routes(api)[1]

    start(_backend(), fill, *RESTORE)
    backend = Refusing(demo=False, simulate_traffic=False)
    RestartableBackend.set_interface(backend, 1, False)
    assert start(backend, arm, *RESTORE) == (([], [PREFIX]), [])


# ---------------------------------------------------------------------------
# Loading the rules before the container creates the interfaces
# ---------------------------------------------------------------------------

def _dump(db: str) -> list[str]:
    with sqlite3.connect(db) as conn:
        return list(conn.iterdump())


def test_preload_installs_rules_and_leaves_the_records_to_the_web_ui(start):  # noqa: F811
    def fill(api):
        sid = api.add_ipset()
        api.add_rule(10)
        api.add_rule(20, None, src_ipset_id=sid)
        api.ok("PUT", "/api/scrub", {"syn_cookie_enabled": True, "syn_dst_ipset_id": sid})
        api.ok("POST", "/api/rules", {"order": 40, "match": {"proto": 6},
                                      "action": {"type": "redirect", "redirect_sw_if_index": 2}})

    def orders(api):
        return [r.order for r in api.backend.list_rules()], api.store.load_kv(QUARANTINE_KEY)

    start(_backend(), fill, *RESTORE)
    backend = _backend()
    names, backend._interface_names = backend._interface_names, lambda: {}
    before = _dump(start.db)

    assert webui_main.preload_saved_state(backend, start.db)

    assert _dump(start.db) == before
    assert [r.order for r in backend.list_rules()] == [10, 20]
    assert backend.get_scrub_config()["syn_cookie_enabled"]
    kept = {r.order: r.rule_index for r in backend.list_rules()}
    # interfaces.vpp has run: now the redirect has its interface.
    backend._interface_names = names
    live, quarantine = start(backend, orders, *RESTORE)
    assert sorted(live) == [10, 20, 40] and not quarantine
    assert kept.items() <= {r.order: r.rule_index for r in backend.list_rules()}.items()


def test_preload_without_saved_state(tmp_path):
    backend = _backend()
    assert not webui_main.preload_saved_state(backend, str(tmp_path / "none.db"))
    ControlPlaneStore(tmp_path / "empty.db").close()
    assert not webui_main.preload_saved_state(backend, str(tmp_path / "empty.db"))
    assert backend.list_rules() == [] and not (tmp_path / "none.db").exists()


@pytest.mark.parametrize("key, value", [
    ("desired_state", {"rules": "broken"}),
    # Set aside by an earlier start; what was saved since may lack its rules.
    (UNREADABLE_STATE_KEY, {"state": {"rules": "broken"}, "error": "rules must be a list", "at": 1.0}),
])
def test_preload_fails_if_the_saved_state_cannot_be_applied(tmp_path, key, value):
    store = ControlPlaneStore(tmp_path / "cp.db")
    store.save_kv(key, value)
    store.close()
    with pytest.raises((BackendError, ValueError)):
        webui_main.preload_saved_state(_backend(), str(tmp_path / "cp.db"))
