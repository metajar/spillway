# SPDX-License-Identifier: Apache-2.0
"""Saved interface toggles are applied whenever the interface exists, not only once."""

from __future__ import annotations

import pytest

import test_desired_state
from test_desired_state import PASSWORD, Api, RestartableBackend
from test_recovery_e2e import _wait_until
from test_recovery_routes import _as_role
from test_security import HttpClient
from webui import __main__ as webui_main
from webui.auth import AuthManager
from webui.backend import BackendError, MockBackend, RecoveryRequiredError
from webui.server import INTERFACE_MISSING, FastACLWebServer

api = test_desired_state.api


def _create(backend: MockBackend, index: int, name: str) -> None:
    """A new interface, unfiltered as VPP creates it."""
    backend._interfaces[index] = {**backend._interfaces[2], "sw_if_index": index, "name": name,
                                  "fastacl_enabled": False}


def _save(api: Api, **state) -> None:
    api.store.save_kv("node_state", state)
    api.server._node_state_cache = None


def _filtered(api: Api, name: str) -> bool:
    return api.backend.interface_filters()[name][1]


def _pending(api: Api) -> list[tuple[str, bool]]:
    return [(i["name"], i["enable"]) for i in api.ok("GET", "/api/recovery")["interfaces"]]


def _metrics(api: Api) -> str:
    return api.client.request("GET", "/metrics", headers=test_desired_state.basic("admin", PASSWORD))[1]


def test_toggle_waits_for_an_interface_created_after_recovery(api):
    _save(api, interfaces={"late0": True})
    api.server.recover_backend()
    assert _pending(api) == [("late0", True)]

    api.server.check_node_state()
    assert _pending(api) == [("late0", True)]
    _create(api.backend, 50, "late0")
    api.server.check_node_state()

    assert _filtered(api, "late0")
    assert _pending(api) == []


@pytest.mark.parametrize("index", [1, 50])
def test_interface_created_again_is_filtered_again(api, index):
    name = api.backend.list_interfaces()[1]["name"]
    api.ok("POST", "/api/interfaces/1", {"enable": True})
    del api.backend._interfaces[1]
    _create(api.backend, 40, "other0")
    api.server.check_node_state()
    assert _pending(api) == [(name, True)]

    _create(api.backend, index, name)
    api.server.check_node_state()

    assert _filtered(api, name)
    assert not _filtered(api, "other0")
    assert _pending(api) == []


def test_interface_created_again_between_two_checks_is_filtered_again(api):
    name = api.backend.list_interfaces()[1]["name"]
    api.ok("POST", "/api/interfaces/1", {"enable": True})
    _create(api.backend, 1, name)
    api.server.check_node_state()
    assert _filtered(api, name)


def test_the_operators_toggle_wins_over_a_pending_one(api):
    _save(api, interfaces={"late0": True})
    api.server.recover_backend()
    _create(api.backend, 50, "late0")
    api.ok("POST", "/api/interfaces/50", {"enable": False})
    api.server.check_node_state()
    assert not _filtered(api, "late0")
    assert _pending(api) == []
    assert api.store.load_kv("node_state")["interfaces"] == {"late0": False}


def test_the_operators_toggle_wins_over_a_check_already_under_way(api, monkeypatch):
    """The toggle arrives after the check saw work to do and before it has the lock."""
    _save(api, interfaces={"late0": True})
    api.server.recover_backend()
    _create(api.backend, 50, "late0")
    guard = api.server._mutation_guard

    def toggled_first(**kwargs):
        api.ok("POST", "/api/interfaces/50", {"enable": False})
        return guard(**kwargs)

    monkeypatch.setattr(api.server, "_mutation_guard", toggled_first)
    api.server.check_node_state()
    assert not _filtered(api, "late0")


def test_a_pending_off_toggle_is_applied_once(api):
    """Afterwards the filter stays on where somebody turned it on with vppctl."""
    name = api.backend.list_interfaces()[1]["name"]
    api.backend.set_interface(1, True)
    _save(api, interfaces={name: False})
    api.server.recover_backend()
    assert not _filtered(api, name)
    api.backend.set_interface(1, True)
    api.server.check_node_state()
    assert _filtered(api, name)


def test_a_missing_interface_is_logged_once_and_does_not_take_the_lock(api, caplog):
    _save(api, interfaces={"gone0": True})
    with caplog.at_level("WARNING", logger="webui.server"):
        api.server.recover_backend()
        with api.server.mutation_lock:  # as during a long import
            for _ in range(5):
                api.server.check_node_state()
    assert [r.getMessage() for r in caplog.records if "gone0" in r.getMessage()] == [
        f"Interface 'gone0': filter not on yet: {INTERFACE_MISSING}"]


def test_a_refused_toggle_is_tried_again(api, monkeypatch):
    name = api.backend.list_interfaces()[1]["name"]
    api.backend.set_interface(1, False)
    _save(api, interfaces={name: True})

    def refuse(index, enable):
        raise BackendError("rv=-1")

    with monkeypatch.context() as broken:
        broken.setattr(api.backend, "set_interface", refuse)
        api.server.recover_backend()
    (entry,) = api.ok("GET", "/api/recovery")["interfaces"]
    assert entry == {"name": name, "enable": True, "error": "rv=-1"}
    api.server.check_node_state()
    assert _filtered(api, name)


def test_a_refused_toggle_is_logged_again_only_for_another_reason(api, monkeypatch, caplog):
    name = api.backend.list_interfaces()[1]["name"]
    api.backend.set_interface(1, False)
    _save(api, interfaces={name: True})
    reason = ["rv=-1"]

    def refuse(index, enable):
        raise BackendError(reason[0])

    monkeypatch.setattr(api.backend, "set_interface", refuse)
    with caplog.at_level("WARNING", logger="webui.server"):
        api.server.recover_backend()
        for reason[0] in ("rv=-1", "rv=-1", "rv=-2", "rv=-2"):
            api.server.check_node_state()
    assert [r.getMessage() for r in caplog.records if name in r.getMessage()] == [
        f"Interface {name!r}: filter not on yet: {why}" for why in ("rv=-1", "rv=-2")]


def test_a_missing_interface_stays_pending_while_another_one_is_applied(api):
    _save(api, interfaces={"gone0": True, "late0": True})
    api.server.recover_backend()
    _create(api.backend, 50, "late0")
    api.server.check_node_state()
    assert _filtered(api, "late0")
    assert api.ok("GET", "/api/recovery")["interfaces"] == [
        {"name": "gone0", "enable": True, "error": INTERFACE_MISSING}]


def test_interfaces_that_could_not_be_listed_stay_pending(api, monkeypatch):
    name = api.backend.list_interfaces()[1]["name"]
    api.backend.set_interface(1, False)
    _save(api, interfaces={name: True})

    def fail():
        raise BackendError("no answer")

    with monkeypatch.context() as broken:
        broken.setattr(api.backend, "interface_filters", fail)
        api.server.recover_backend()
    assert _pending(api) == [(name, True)]
    api.server.check_node_state()
    assert _filtered(api, name)


def test_a_refused_engine_switch_is_tried_again(api, monkeypatch):
    _save(api, psample=True, rule_stats=False)

    def refuse(enable):
        raise BackendError("psample module not loaded")

    with monkeypatch.context() as broken:
        broken.setattr(api.backend, "set_psample", refuse)
        api.server.recover_backend()
        assert api.ok("GET", "/api/recovery")["engine_switches"] == [
            {"name": "psample", "enable": True, "error": "psample module not loaded"}]
    api.server.check_node_state()
    status = api.backend.get_engine_status()
    assert (status["rule_stats_enabled"], status["psample_enabled"]) == (False, True)
    assert api.ok("GET", "/api/recovery")["engine_switches"] == []


def test_the_operators_engine_switch_wins_over_a_pending_one(api, monkeypatch):
    _save(api, psample=True)

    def refuse(enable):
        raise BackendError("psample module not loaded")

    with monkeypatch.context() as broken:
        broken.setattr(api.backend, "set_psample", refuse)
        api.server.recover_backend()
    api.ok("POST", "/api/engine/psample", {"enable": False})
    api.server.check_node_state()
    assert api.backend.get_engine_status()["psample_enabled"] is False


def test_the_operator_sees_an_unfiltered_interface(api):
    _save(api, interfaces={"late0": True, "off0": False})
    api.server.recover_backend()

    assert _pending(api) == [("late0", True), ("off0", False)]
    status, body, _ = HttpClient("http://{}:{}".format(*api.server.server_address)).request("GET", "/api/health")
    assert (status, body) == (200, {"ok": True, "unfiltered_interfaces": 1})
    text = _metrics(api)
    assert 'fastacl_interface_filter_wanted{interface="late0"} 1' in text
    assert 'fastacl_interface_filter_active{interface="late0"} 0' in text
    assert 'fastacl_interface_filter_wanted{interface="off0"} 0' in text

    _create(api.backend, 50, "late0")
    _create(api.backend, 51, "off0")
    api.server.check_node_state()
    assert api.ok("GET", "/api/health") == {"ok": True}
    assert 'fastacl_interface_filter_active{interface="late0"} 1' in _metrics(api)


def test_metrics_escape_the_name_of_a_saved_interface(api):
    _save(api, interfaces={'a"b\\c\nd': True})
    api.server.recover_backend()
    lines = _metrics(api).splitlines()
    assert r'fastacl_interface_filter_wanted{interface="a\"b\\c\nd"} 1' in lines
    assert r'fastacl_interface_filter_active{interface="a\"b\\c\nd"} 0' in lines


def test_switching_off_tells_that_the_filter_stays_on_when_vpp_is_gone(api, monkeypatch):
    """The recovery applies the saved "on" again, also if VPP took the "off" before it was saved."""
    name = api.backend.list_interfaces()[1]["name"]
    api.ok("POST", "/api/interfaces/1", {"enable": True})
    monkeypatch.setattr(api.server, "start_recovery", lambda: None)

    def gone(*args):
        raise RecoveryRequiredError("VPP API timeout")

    for call in ("set_interface", "list_interfaces"):
        with monkeypatch.context() as broken:
            broken.setattr(api.backend, call, gone)
            status, body = api.call("POST", "/api/interfaces/1", {"enable": True})
            assert (status, body["error"]) == (503, "VPP unavailable; recovering")
            status, body = api.call("POST", "/api/interfaces/1", {"enable": False})
            assert (status, body["error"]) == (503, (
                "VPP unavailable; recovering. The filter is still on or will be switched on again: "
                "switch it off again when VPP answers"))
        api.server.recover_backend()
        assert _filtered(api, name)
    api.ok("POST", "/api/interfaces/1", {"enable": False})
    assert not _filtered(api, name)


def test_an_interface_gone_for_good_can_be_forgotten(api):
    name = "GigabitEthernet0/8/0.100"
    path = f"/api/recovery/interfaces/{name.replace('/', '%2F')}"
    _save(api, interfaces={name: True, "late0": True})
    api.server.recover_backend()
    assert _as_role(api.server, api.store, "viewer", "DELETE", path) == 403

    assert api.ok("DELETE", path) == {"discarded": name}

    assert _pending(api) == [("late0", True)]
    assert api.store.load_kv("node_state")["interfaces"] == {"late0": True}
    assert [r["target"] for r in api.store.list_audit() if r["action"] == "recovery.interface.discard"] == [name]
    assert api.call("DELETE", path)[0] == 404


def test_checks_run_without_the_automation_scheduler_or_any_request():
    backend = RestartableBackend(demo=False, simulate_traffic=False)
    name = backend.list_interfaces()[1]["name"]
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=AuthManager("admin", PASSWORD),
                              node_state_interval=0.02)
    try:
        server.store.save_kv("node_state", {"interfaces": {name: True}})
        server.recover_backend()
        _create(backend, 1, name)
        _wait_until(lambda: backend.interface_filters()[name][1], message="the interface was not filtered again")
    finally:
        server.server_close()


def test_checks_notice_that_vpp_is_gone():
    backend = RestartableBackend(demo=False, simulate_traffic=False)
    recovered = []

    def gone():
        raise RecoveryRequiredError("VPP API connection lost")

    backend.interface_filters = gone
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, auth=AuthManager("admin", PASSWORD))
    try:
        server.start_recovery = lambda: (recovered.append(True), server._automation_stop.set())
        server._node_state_loop(0.001)
    finally:
        server.server_close()
    assert recovered == [True]


def test_a_failing_check_is_logged_once_until_one_succeeds(api, monkeypatch, caplog):
    answers = iter(["fail", "fail", "fail", "ok", "fail", "fail"])

    def filters():
        answer = next(answers, None)
        if answer is None:
            api.server._automation_stop.set()
        if answer != "ok":
            raise BackendError("no answer")
        return {}

    monkeypatch.setattr(api.backend, "interface_filters", filters)
    with caplog.at_level("ERROR", logger="webui.server"):
        api.server._node_state_loop(0.001)
    assert [r.getMessage() for r in caplog.records] == ["Interface check failed (BackendError)"] * 2


@pytest.mark.parametrize("setter", ["set_interface", "set_rule_stats"])
def test_a_check_that_loses_vpp_while_switching_starts_the_recovery(api, monkeypatch, setter):
    name = api.backend.list_interfaces()[1]["name"]
    api.backend.set_interface(1, False)
    _save(api, **({"interfaces": {name: True}} if setter == "set_interface" else {"rule_stats": True}))

    def refuse(*args):
        raise BackendError("rv=-1")

    def gone(*args):
        raise RecoveryRequiredError("VPP API connection lost")

    with monkeypatch.context() as broken:
        broken.setattr(api.backend, setter, refuse)
        api.server.recover_backend()
    before = api.server.pending_node_state()
    recovered = []
    monkeypatch.setattr(api.backend, setter, gone)
    monkeypatch.setattr(api.server, "start_recovery",
                        lambda: (recovered.append(True), api.server._automation_stop.set()))
    checks = iter(range(3))

    def filters(read=api.backend.interface_filters):
        if next(checks, None) is None:
            api.server._automation_stop.set()
        return read()

    monkeypatch.setattr(api.backend, "interface_filters", filters)
    api.server._node_state_loop(0.001)
    assert recovered == [True]
    assert api.server.pending_node_state() == before


@pytest.mark.parametrize("auto_restore", [True, False])
def test_start_keeps_the_saved_toggles(tmp_path, monkeypatch, auto_restore):
    """Without --auto-restore nothing is changed at start, but what VPP already
    has as saved is kept: the interface may be created again later."""
    db = str(tmp_path / "state.db")
    backend = MockBackend(demo=False, simulate_traffic=False)
    live, differs = (i["name"] for i in backend.list_interfaces()[1:3])
    backend.set_interface(1, True)
    backend.set_interface(2, False)
    store = webui_main.ControlPlaneStore(db)
    store.save_kv("node_state", {"interfaces": {live: True, differs: True, "late0": True}})
    store.close()
    servers = []
    monkeypatch.setattr(webui_main, "_connect_vpp_backend", lambda *args: backend)
    monkeypatch.setattr(webui_main.FastACLWebServer, "serve_forever", lambda self: servers.append(self))
    monkeypatch.setattr(webui_main.signal, "signal", lambda *args: None)

    webui_main.main(["--backend", "vpp", "--db-path", db, "--host", "127.0.0.1", "--port", "0",
                     "--password", PASSWORD, *(["--auto-restore"] if auto_restore else [])])

    server, = servers
    assert server._node_state_thread is not None and not server._node_state_thread.is_alive()
    assert backend.interface_filters()[differs][1] is auto_restore
    expected = {live: True, differs: True, "late0": True} if auto_restore else {live: True}
    assert server._interface_toggles == expected
    assert list(server._interfaces_pending) == (["late0"] if auto_restore else [])
