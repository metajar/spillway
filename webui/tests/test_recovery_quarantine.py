# SPDX-License-Identifier: Apache-2.0
"""Recovery degrades instead of fencing for good: quarantine, backoff, redirect by name."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import test_recovery_e2e
from test_recovery_e2e import HttpClient, SocketLossBackend, _login, _wait_until
from webui import __main__ as webui_main
from webui.__main__ import _restore_saved_state
from webui.auth import AuthManager
from webui.backend import BackendError, MockBackend, RecoveryRequiredError, VPPBackend
from webui.models import RuleSpec, ValidationError
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore

recovery_server = test_recovery_e2e.recovery_server

REFUSED_DST = "198.51.100.0/24"
IFACE = "HundredGigabitEthernet3/0/1"
# An invalid IP set definition: nothing of such a state can be applied.
BAD_SETS = [{"name": "bad", "entries": ["nonsense"]}]


class PickyBackend(SocketLossBackend):
    """Runs VPPBackend's recovery, and refuses rules for REFUSED_DST as VPP
    refuses a rule it cannot install.
    """

    reconnect_and_reconcile = VPPBackend.reconnect_and_reconcile
    _owns_client = True

    def _invalidate(self) -> None:
        self.fenced = True

    def _connect(self) -> None:
        if not self.socket_up:
            raise RecoveryRequiredError("Could not connect to VPP API socket")
        self.fenced = False

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.refuse = False

    def _raw_add_rule(self, spec: RuleSpec) -> None:
        if self.refuse and spec.match.dst == REFUSED_DST:
            raise BackendError("fastacl_rule_add failed with retval=-1")
        super()._raw_add_rule(spec)

    def _raw_add_batch(self, specs: list[RuleSpec]) -> int:
        # VPP validates the whole batch before adding any of it.
        if self.refuse and any(s.match.dst == REFUSED_DST for s in specs):
            raise BackendError("fastacl_rule_add_batch failed with retval=-1")
        return super()._raw_add_batch(specs)

    def restart(self) -> None:
        refuse = self.refuse
        self.__dict__.update(PickyBackend().__dict__)
        self.refuse = refuse


@pytest.fixture()
def picky(recovery_server):
    base_url, _, server, store = recovery_server
    backend = server.backend = PickyBackend()
    client = HttpClient(base_url)
    _login(client)
    return client, backend, server, store


def _add(client: HttpClient, order: int, match: dict, action: dict | None = None) -> None:
    status, body, _ = client.request(
        "POST", "/api/rules", {"order": order, "match": match, "action": action or {"type": "drop"}}
    )
    assert status == 201, body


def _orders(client: HttpClient) -> list[int]:
    status, body, _ = client.request("GET", "/api/rules")
    assert status == 200, body
    return [r["order"] for r in body["rules"]]


def _engine(client: HttpClient) -> dict:
    status, body, _ = client.request("GET", "/api/engine")
    assert status == 200, body
    return body


def test_rejected_rule_is_quarantined_and_retried(picky):
    client, backend, server, store = picky
    status, ipset, _ = client.request("POST", "/api/ipsets", {"name": "bl", "entries": ["192.0.2.0/24"]})
    assert status == 201, ipset
    _add(client, 10, {"dst": "203.0.113.0/24"})
    _add(client, 20, {"dst": REFUSED_DST, "src_ipset_id": ipset["ipset"]["set_id"]})

    backend.restart()
    backend.create_ipset("other")  # the quarantined rule's set must be rebound by name
    backend.refuse = True
    server.recover_backend()

    assert _orders(client) == [10]
    entry, = _engine(client)["recovery_quarantine"]
    assert entry["rule"]["order"] == 20 and "retval=-1" in entry["error"]
    assert _engine(client)["last_recovery_error"] is None

    _add(client, 30, {"dst": "192.0.2.128/25"})  # its persist must not lose the rule
    assert [e["rule"]["order"] for e in _engine(client)["recovery_quarantine"]] == [20]
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [10, 30]

    backend.refuse = False
    server.recover_backend()

    assert _orders(client) == [10, 20, 30]
    assert _engine(client)["recovery_quarantine"] == []
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [10, 20, 30]
    set_id = next(s["set_id"] for s in backend.list_ipsets() if s["name"] == "bl")
    assert next(r for r in backend.list_rules() if r.order == 20).match.src_ipset_id == set_id


def test_unreadable_state_clears_the_fence_and_is_kept(picky):
    client, backend, server, store = picky
    state = {"ipsets": BAD_SETS, "rules": [{"order": 10, "match": {}, "action": {"type": "drop"}}]}
    store.save_kv("desired_state", state)
    backend.fenced = True

    server.recover_backend()

    assert _engine(client)["last_recovery_error"]
    assert store.load_kv("desired_state") == state
    assert store.load_kv("recovery_unreadable_state")["state"] == state


def test_backoff_limits_reconnect_attempts(picky, monkeypatch):
    client, backend, server, _store = picky
    attempts = []
    real = backend.reconnect_and_reconcile
    monkeypatch.setattr(backend, "reconnect_and_reconcile", lambda desired: attempts.append(1) or real(desired))
    backend.socket_up = False

    for _ in range(5):
        status, _body, _ = client.request("GET", "/api/rules")
        assert status == 503
        _wait_until(lambda: not server._recovering, message="recovery attempt to finish")
    assert len(attempts) == 1

    backend.socket_up = True
    _wait_until(lambda: client.request("GET", "/api/rules")[0] == 200, message="recovery after backoff")
    assert len(attempts) == 2
    assert server._recovery_delay == 0.0


def test_backoff_doubles_up_to_the_maximum(picky, monkeypatch):
    _client, backend, server, _store = picky
    backend.socket_up = False
    delays = []
    for _ in range(7):
        server._recovery_not_before = 0.0
        server.start_recovery()
        _wait_until(lambda: not server._recovering, message="recovery attempt to finish")
        delays.append(server._recovery_delay)
    assert delays == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]


def test_exported_redirect_rule_can_be_imported_again(picky):
    client, backend, _server, _store = picky
    _add(client, 10, {"dst": "192.0.2.0/24"}, {"type": "redirect", "redirect_sw_if_index": 2})
    exported = backend.export_state()["rules"]
    backend.delete_all_rules()

    status, body, _ = client.request("POST", "/api/rules/batch", {"rules": exported})

    assert status in (200, 201), body
    rule, = backend.list_rules()
    assert rule.action.redirect_sw_if_index == 2


@pytest.mark.parametrize("route", ["delete-all", "snapshot", "cluster"])
def test_replacing_the_rule_set_clears_the_quarantine(picky, route):
    client, backend, server, store = picky
    _add(client, 10, {"dst": REFUSED_DST})
    state = store.load_kv("desired_state")
    backend.restart()
    backend.refuse = True
    server.recover_backend()
    assert _engine(client)["recovery_quarantine"]
    store.save_kv("recovery_unreadable_state", {"state": state, "error": "old", "at": 0})

    replacement = {"rules": [{"order": 30, "match": {}, "action": {"type": "drop"}}]}
    if route == "delete-all":
        method, path, body = "DELETE", "/api/rules", None
    elif route == "snapshot":
        snapshot = store.create_snapshot("s", "admin", replacement)
        method, path, body = "POST", f"/api/snapshots/{snapshot['id']}/restore", {}
    else:
        method, path, body = "POST", "/api/cluster/receive", {"state": replacement}
    status, reply, _ = client.request(method, path, body)
    assert status == 200, reply

    backend.refuse = False
    server.recover_backend()

    assert 10 not in _orders(client)
    assert _engine(client)["recovery_quarantine"] == []
    assert store.load_kv("recovery_unreadable_state") is None


def test_failed_restore_keeps_the_quarantine(picky):
    client, backend, server, store = picky
    _add(client, 10, {"dst": REFUSED_DST})
    backend.restart()
    backend.refuse = True
    server.recover_backend()

    status, _body, _ = client.request("POST", "/api/cluster/receive", {"state": {"rules": [{"unknown": 1}]}})

    assert status == 400
    assert _engine(client)["recovery_quarantine"]


def test_startup_quarantines_a_refused_rule_and_keeps_the_rest():
    source = MockBackend()
    for order, dst in ((10, "203.0.113.0/24"), (20, REFUSED_DST)):
        source.add_rule(RuleSpec.from_dict({"order": order, "match": {"dst": dst}, "action": {"type": "drop"}}))
    store = ControlPlaneStore(":memory:")
    store.save_kv("desired_state", source.export_state())
    backend = PickyBackend()
    backend.refuse = True

    assert _restore_saved_state(backend, store) == {"restored_rules": 1, "restored_ipsets": 0}

    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, store=store,
                              auth=AuthManager("admin", "s3cret-pass", secret_key="unit-test-secret"))
    server.start_background()
    try:
        client = HttpClient("http://{}:{}".format(*server.server_address))
        _login(client)
        _add(client, 30, {"dst": "192.0.2.0/24"})
        assert _orders(client) == [10, 30]
        assert [e["rule"]["order"] for e in _engine(client)["recovery_quarantine"]] == [20]
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_startup_keeps_a_state_it_cannot_apply():
    state = {"ipsets": BAD_SETS, "rules": [{"order": 10, "match": {}, "action": {"type": "drop"}}]}
    store = ControlPlaneStore(":memory:")
    store.save_kv("desired_state", state)

    assert _restore_saved_state(MockBackend(), store) is None

    assert store.load_kv("recovery_unreadable_state")["state"] == state
    store.close()


@pytest.mark.parametrize("extra", [{}, {"ipsets": BAD_SETS}])
def test_startup_survives_a_store_which_cannot_be_written(monkeypatch, extra):
    store = ControlPlaneStore(":memory:")
    rule = {"order": 10, "match": {"dst": REFUSED_DST}, "action": {"type": "drop"}}
    store.save_kv("desired_state", {"rules": [rule], **extra})
    backend = PickyBackend()
    backend.refuse = True

    def full(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(store, "save_kv", full)

    _restore_saved_state(backend, store)

    store.close()


def test_failed_startup_restore_is_reported_by_the_server(tmp_path, monkeypatch):
    db = str(tmp_path / "state.db")
    store = ControlPlaneStore(db)
    store.save_kv("desired_state", {"ipsets": BAD_SETS, "rules": []})
    store.close()
    errors = []
    monkeypatch.setattr(webui_main, "_connect_vpp_backend", lambda *args: MockBackend())
    monkeypatch.setattr(webui_main.FastACLWebServer, "serve_forever",
                        lambda self: errors.append(self._last_recovery_error))
    monkeypatch.setattr(webui_main.signal, "signal", lambda *args: None)

    webui_main.main([
        "--backend", "vpp", "--auto-restore", "--db-path", db, "--host", "127.0.0.1", "--port", "0",
        "--password", "s3cret-pass",
    ])

    assert "nonsense" in errors[0]


def test_startup_transport_failure_stays_fenced_without_setting_state_aside():
    store = ControlPlaneStore(":memory:")
    store.save_kv("desired_state", {"rules": []})
    backend = PickyBackend()
    backend.socket_up = False

    assert _restore_saved_state(backend, store) is None

    assert backend.recovery_required
    assert store.load_kv("recovery_unreadable_state") is None
    store.close()


def _renumber(backend: MockBackend, name: str, new_index: int | None) -> None:
    old = next(i for i, v in backend._interfaces.items() if v["name"] == name)
    iface = backend._interfaces.pop(old)
    if new_index is not None:
        backend._interfaces[new_index] = {**iface, "sw_if_index": new_index}


@pytest.mark.parametrize("new_index", [9, None])
def test_redirect_target_follows_the_interface_name(picky, new_index):
    client, backend, server, _store = picky
    _add(client, 10, {"dst": "203.0.113.0/24"})
    _add(client, 20, {"dst": "192.0.2.0/24"}, {"type": "redirect", "redirect_sw_if_index": 2})

    backend.restart()
    _renumber(backend, IFACE, new_index)
    server.recover_backend()

    rules = {r.order: r for r in backend.list_rules()}
    quarantined = _engine(client)["recovery_quarantine"]
    if new_index is None:
        assert list(rules) == [10]
        assert quarantined[0]["rule"]["redirect_interface"] == IFACE
        assert "not present" in quarantined[0]["error"]
    else:
        assert rules[20].action.redirect_sw_if_index == new_index
        assert quarantined == []


def test_startup_quarantines_a_missing_redirect_target_then_retries_it():
    source = MockBackend()
    source.add_rule(RuleSpec.from_dict({"order": 10, "match": {}, "action": {"type": "drop"}}))
    source.add_rule(RuleSpec.from_dict({
        "order": 20, "match": {"dst": "192.0.2.0/24"},
        "action": {"type": "redirect", "redirect_sw_if_index": 2},
    }))
    store = ControlPlaneStore(":memory:")
    store.save_kv("desired_state", source.export_state())
    backend = MockBackend()
    _renumber(backend, IFACE, None)

    _restore_saved_state(backend, store)

    assert [r.order for r in backend.list_rules()] == [10]
    assert [e["rule"]["order"] for e in store.load_kv("recovery_quarantine")] == [20]

    # As a later persist would: rule 20 now survives only in the quarantine.
    store.save_kv("desired_state", backend.export_state())
    backend = MockBackend()
    _restore_saved_state(backend, store)

    assert [r.order for r in backend.list_rules()] == [10, 20]
    assert store.load_kv("recovery_quarantine") == []
    assert len(store.load_kv("desired_state")["rules"]) == 2
    store.close()


def test_rollback_restores_a_rule_whose_redirect_target_is_gone():
    backend = MockBackend()
    backend.add_rule(RuleSpec.from_dict({
        "order": 10, "match": {}, "action": {"type": "redirect", "redirect_sw_if_index": 99},
    }))
    assert backend.export_state()["rules"][0]["redirect_interface"] is None

    with pytest.raises(ValidationError):
        backend.restore_state({"rules": [{"order": 20, "match": {}, "action": {"type": "drop"}, "unknown": 1}]})

    assert [r.action.redirect_sw_if_index for r in backend.list_rules()] == [99]


def test_socket_loss_while_installing_keeps_the_fence():
    def lost(**_):
        raise BrokenPipeError("gone")

    api = SimpleNamespace(
        fastacl_ipset_dump=lambda **_: [], fastacl_rule_dump=lambda **_: [],
        fastacl_rule_add_batch=lost,
    )
    backend = VPPBackend(vpp_client=SimpleNamespace(api=api))
    state = {"rules": [{"order": 10, "match": {}, "action": {"type": "drop"}}]}
    with pytest.raises(BackendError, match="connection lost"):
        backend.reconnect_and_reconcile(state, vpp_client=SimpleNamespace(api=api))
    assert backend.recovery_required


@pytest.mark.parametrize("refuse", [False, True])
def test_recovery_of_a_legacy_state_with_a_redirect_rule(picky, refuse):
    client, backend, server, store = picky
    state = json.loads((Path(__file__).parent / "data" / "legacy_desired_state.json").read_text())
    set_id = state["rules"][0]["match"]["dst_ipset_id"]
    state["rules"].append({
        "order": 40, "match": {"dst": REFUSED_DST, "src_ipset_id": set_id},
        "action": {"type": "redirect", "redirect_sw_if_index": 2},
    })
    store.save_kv("desired_state", state)
    backend.refuse = refuse

    server.recover_backend()

    assert _engine(client)["last_recovery_error"] is None
    rules = {r.order: r for r in backend.list_rules()}
    names = {s["set_id"]: s["name"] for s in backend.list_ipsets()}
    wanted = names[rules[10].match.dst_ipset_id]
    if refuse:
        assert 40 not in rules
        entry, = store.load_kv("recovery_quarantine")
        assert entry["ipsets"] == {"src_ipset_id": wanted}
    else:
        assert rules[40].action.redirect_sw_if_index == 2
        assert names[rules[40].match.src_ipset_id] == wanted
