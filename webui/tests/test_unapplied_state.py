# SPDX-License-Identifier: Apache-2.0
"""A start which restores nothing reports a saved state VPP lacks, and nothing overwrites it unasked."""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from test_desired_state import DROP, PASSWORD, Api, RestartableBackend
from test_legacy_restore import _RuleFakeVppApi, fixture, snapshot_state
from test_recovery_e2e import _wait_until
from test_recovery_routes import _as_role
from test_security import HttpClient, basic
from webui import __main__ as webui_main
from webui.backend import BackendError, RecoveryRequiredError, VPPBackend
from webui.models import ActionSpec, RuleSpec, ValidationError
from webui.server import OPEN_CHOICE_KEY, FastACLWebServer
from webui.storage import ControlPlaneStore

SAVE, RESTORE = "/api/persistence/save", "/api/persistence/restore"


def _backend() -> RestartableBackend:
    return RestartableBackend(demo=False, simulate_traffic=False)


@pytest.fixture()
def start(tmp_path, monkeypatch):
    """Start the web UI as a user does, without --auto-restore; call ``act`` while it runs."""
    db = str(tmp_path / "state.db")
    serve_forever = FastACLWebServer.serve_forever
    monkeypatch.setattr(webui_main.signal, "signal", lambda *args: None)

    def run(backend, act, *options: str):
        result = []

        def serve(server):
            thread = threading.Thread(target=serve_forever, args=(server,), daemon=True)
            thread.start()
            api = Api.__new__(Api)
            api.backend, api.server, api.store = server.backend, server, server.store
            api.client = HttpClient("http://{}:{}".format(*server.server_address))
            try:
                result.append(act(api))
            finally:
                server.shutdown()
                thread.join()

        monkeypatch.setattr(webui_main, "_connect_vpp_backend", lambda *args: backend)
        monkeypatch.setattr(FastACLWebServer, "serve_forever", serve)
        webui_main.main(["--backend", "vpp", "--db-path", db, "--host", "127.0.0.1", "--port", "0",
                         "--password", PASSWORD, "--automation-interval", "0", *options])
        return result[0]

    run.db = db
    return run


class CountingBackend(RestartableBackend):
    """Reports how many entries an IP set has but not which, as VPP does."""

    def list_ipsets(self):
        return [{k: v for k, v in s.items() if k != "entries"} for s in super().list_ipsets()]

    def _ipset_entries(self, info):
        return None if info["n_entries"] else []

    def entries(self, name: str) -> list[str]:
        return next(sorted(s["entries"]) for s in super().list_ipsets() if s["name"] == name)

    def vppctl_set(self, name: str, *entries: str) -> None:
        """Create or fill a set behind the web UI's back."""
        ids = {s["name"]: s["set_id"] for s in self.list_ipsets()}
        sid = ids[name] if name in ids else self.create_ipset(name)["set_id"]
        for entry in entries:
            self.ipset_entry_add_del(sid, entry)


def _counting() -> CountingBackend:
    return CountingBackend(demo=False, simulate_traffic=False)


def _fill(api: Api) -> dict:
    """One of everything a saved state has. Returns the saved rows."""
    sid = api.add_ipset("bl", ("192.0.2.0/24", "198.51.100.7/32"))
    api.add_rule(10)
    api.add_rule(20, None, src_ipset_id=sid)
    api.ok("POST", "/api/rules", {"order": 30, "match": {"proto": 17}, "action": {"type": "drop", "ttl_sec": 600}})
    api.ok("POST", "/api/rules", {"order": 40, "match": {"proto": 6},
                                  "action": {"type": "redirect", "redirect_sw_if_index": 2}})
    api.ok("PUT", "/api/scrub", {"syn_cookie_enabled": True, "syn_dst_ipset_id": sid})
    api.ok("POST", "/api/interfaces/1", {"enable": not api.backend.list_interfaces()[1]["fastacl_enabled"]})
    api.ok("POST", "/api/engine/psample", {"enable": True})
    return _saved(api)


def _saved(api: Api) -> dict:
    return {key: api.store.load_kv(key) for key in ("desired_state", "node_state")}


def _orders(api: Api) -> list[int]:
    return sorted(r.order for r in api.backend.list_rules())


def _saved_orders(api: Api) -> list[int]:
    return sorted(r["order"] for r in api.store.load_kv("desired_state")["rules"])


def _unapplied(api: Api) -> dict | None:
    return api.ok("GET", "/api/recovery").get("unapplied")


def _gauge(api: Api) -> str:
    text = api.client.request("GET", "/metrics", headers=basic("admin", PASSWORD))[1]
    return next(line for line in text.splitlines() if line.startswith("fastacl_saved_state_unapplied "))


def _health(api: Api) -> tuple[int, dict]:
    status, body, _ = HttpClient("http://{}:{}".format(*api.server.server_address)).request("GET", "/api/health")
    return status, body


def test_a_rule_added_before_the_choice_does_not_replace_the_saved_rules(start, capsys):
    saved = start(_backend(), _fill)
    capsys.readouterr()

    def act(api):
        assert "WARNING: the saved state is not in VPP (rules: 4, IP sets: 1" in capsys.readouterr().err
        assert _unapplied(api) == {"rules": 4, "ipsets": 1, "scrub": 2, "interfaces": 1, "engine_switches": 1,
                                   "error": None, "unsaved_changes": False}
        assert _health(api)[0] == 200 and _health(api)[1]["saved_state_unapplied"] is True
        assert _gauge(api).endswith(" 1")
        assert _orders(api) == []

        api.add_rule(50)
        api.add_ipset("bl", ("203.0.113.0/24",))
        assert _orders(api) == [50]
        assert _saved(api) == saved
        assert _unapplied(api)["unsaved_changes"] is True
        assert api.ok("GET", "/api/engine")["desired_state_dirty"] is True

    vpp = _backend()
    start(vpp, act)
    # Nor does the next start, which finds VPP with the rule added meanwhile.
    start(vpp, lambda api: (_unapplied(api)["rules"] == 4 and _saved(api) == saved) or pytest.fail("saved state lost"))


def test_the_operator_applies_the_saved_state(start):
    def lasting(api):
        state = api.state()
        return {**state, "rules": [r for r in state["rules"] if r[0] != 30]}  # its lifetime goes on

    def fill(api):
        _fill(api)
        return lasting(api)

    state = start(_backend(), fill)

    def act(api):
        api.add_rule(50)
        api.add_ipset("bl", ("203.0.113.0/24",))
        assert api.ok("POST", RESTORE)["restored_rules"] == 4
        assert lasting(api) == state
        assert _unapplied(api) is None
        assert _health(api) == (200, {"ok": True})
        assert _gauge(api).endswith(" 0")
        api.add_rule(60)
        assert _saved_orders(api) == [10, 20, 30, 40, 60]
        api.assert_survives_recovery()

    start(_backend(), act)


def test_the_operator_keeps_what_vpp_has(start):
    start(_backend(), _fill)

    def act(api):
        api.add_rule(50)
        before = api.state()
        api.ok("POST", SAVE)
        assert api.state() == before
        assert _saved_orders(api) == [50]
        assert _unapplied(api) is None
        assert api.ok("GET", "/api/recovery")["interfaces"] == []
        assert _health(api) == (200, {"ok": True})
        row = next(r for r in api.store.list_audit() if r["action"] == "persistence.save")
        assert row["details"]["discarded"]["rules"] == 4
        api.assert_survives_recovery()

    vpp = _backend()
    start(vpp, act)
    start(vpp, lambda api: _unapplied(api) and pytest.fail("reported again"))


def test_a_save_that_fails_keeps_the_saved_state_and_the_choice(start, monkeypatch):
    saved = start(_backend(), _fill)

    def act(api):
        save_kv = api.store.save_kv
        monkeypatch.setattr(api.store, "save_kv", lambda *args: (_ for _ in ()).throw(OSError("disk full")))
        assert api.call("POST", SAVE)[0] == 500
        monkeypatch.setattr(api.store, "save_kv", save_kv)
        api.add_rule(50)
        assert _saved(api) == saved and _unapplied(api)["rules"] == 4

    start(_backend(), act)


def test_a_start_with_the_saved_state_in_vpp_is_silent(start, capsys):
    vpp = _backend()
    start(vpp, _fill)
    # Live only: nothing saved is missing.
    vpp.add_rule(RuleSpec.from_dict({"order": 99, "match": {"proto": 1}, "action": DROP}))
    capsys.readouterr()

    def act(api):
        assert "WARNING: the saved state" not in capsys.readouterr().err
        assert _unapplied(api) is None
        assert _health(api) == (200, {"ok": True})
        api.add_rule(50)
        assert _saved_orders(api) == [10, 20, 30, 40, 50, 99]

    start(vpp, act)


def test_a_start_with_an_empty_database_is_silent(start, capsys):
    def act(api):
        assert "WARNING: the saved state" not in capsys.readouterr().err
        assert _unapplied(api) is None and _gauge(api).endswith(" 0")
        api.add_rule(50)
        assert _saved_orders(api) == [50]

    start(_backend(), act)


def test_a_saved_rule_that_expired_meanwhile_is_not_missing(start):
    def fill(api):
        api.add_rule(10)
        api.ok("POST", "/api/rules", {"order": 30, "match": {"proto": 17}, "action": {"type": "drop", "ttl_sec": 60}})
        state = api.store.load_kv("desired_state")
        next(r for r in state["rules"] if r["order"] == 30)["expires_at"] = time.time() - 5
        api.store.save_kv("desired_state", state)

    vpp = _backend()
    start(vpp, fill)
    vpp.delete_rule(next(r.rule_index for r in vpp.list_rules() if r.order == 30))
    start(vpp, lambda api: _unapplied(api) and pytest.fail("reported"))


@pytest.mark.parametrize("part, change", [
    ("rules", lambda b: b.delete_rule(b.list_rules()[0].rule_index)),
    ("rules", lambda b: b.update_rule(b.list_rules()[0].rule_index, replace(
        b.list_rules()[0].to_spec(), action=ActionSpec(type="permit")))),
    ("ipsets", lambda b: b.clear_ipset(b.list_ipsets()[0]["set_id"])),
    ("scrub", lambda b: b.set_scrub_config({"syn_cookie_enabled": False})),
    ("interfaces", lambda b: b.set_interface(1, not b.list_interfaces()[1]["fastacl_enabled"])),
    ("engine_switches", lambda b: b.set_psample(False)),
])
def test_each_part_of_the_saved_state_is_reported_and_kept(start, capsys, part, change):
    vpp = _backend()
    saved = start(vpp, _fill)
    change(vpp)

    def act(api):
        report = _unapplied(api)
        assert {key for key, n in report.items() if n} == {part}
        assert _saved(api) == saved
        api.ok("POST", RESTORE)
        assert _unapplied(api) is None

    start(vpp, act)
    held = "changes are not saved" in capsys.readouterr().err
    assert held is (part in ("rules", "ipsets", "scrub"))
    start(vpp, lambda api: _unapplied(api) and pytest.fail("not applied"))


@pytest.mark.parametrize("rule", [
    {"match": {"proto": "bogus"}, "action": DROP},
    {"match": {}, "action": {"type": "redirect", "redirect_sw_if_index": 2}, "redirect_interface": "gone0"},
])
def test_a_saved_rule_that_cannot_be_applied_is_reported_and_kept(start, rule):
    def fill(api):
        api.add_rule(10)
        state = api.store.load_kv("desired_state")
        state["rules"].append({"order": 20, **rule})
        api.store.save_kv("desired_state", state)

    vpp = _backend()
    start(vpp, fill)

    def act(api):
        assert _unapplied(api)["rules"] == 1
        api.add_rule(30)
        assert _saved_orders(api) == [10, 20]

    start(vpp, act)


def test_a_viewer_cannot_choose(start):
    saved = start(_backend(), _fill)

    def act(api):
        assert [_as_role(api.server, api.store, "viewer", "POST", path) for path in (SAVE, RESTORE)] == [403, 403]
        assert _saved(api) == saved and _orders(api) == [] and _unapplied(api)

    start(_backend(), act)


def test_keep_saves_the_toggles_vpp_has(start):
    saved = start(_backend(), _fill)
    (name, enable), = saved["node_state"]["interfaces"].items()

    def act(api):
        api.ok("POST", SAVE)
        assert api.store.load_kv("node_state")["interfaces"] == {name: not enable}

    start(_backend(), act)


def test_a_toggle_on_another_interface_keeps_the_one_not_applied(start):
    saved = start(_backend(), _fill)
    (name, enable), = saved["node_state"]["interfaces"].items()

    def act(api):
        api.ok("POST", "/api/interfaces/2", {"enable": True})
        assert api.store.load_kv("node_state")["interfaces"][name] is enable
        pending, = api.ok("GET", "/api/recovery")["interfaces"]
        assert (pending["name"], pending["enable"]) == (name, enable)
        api.server.check_node_state()
        assert api.backend.interface_filters()[name][1] is not enable  # only reported

        api.ok("POST", "/api/interfaces/1", {"enable": enable})
        assert api.ok("GET", "/api/recovery")["interfaces"] == []

    start(_backend(), act)


def test_a_toggle_vpp_has_after_all_is_no_longer_reported(start):
    saved = start(_backend(), _fill)
    (name, enable), = saved["node_state"]["interfaces"].items()

    def act(api):
        api.backend.set_interface(1, enable)  # a startup script that came later
        api.server.check_node_state()
        assert api.ok("GET", "/api/recovery")["interfaces"] == []
        assert api.server._interface_toggles == {name: enable}

    start(_backend(), act)


def test_a_recovery_applies_the_saved_state_if_nothing_was_changed(start):
    start(_backend(), _fill)

    def act(api):
        api.restart_and_recover()
        assert _orders(api) == [10, 20, 30, 40]
        assert _unapplied(api) is None
        api.add_rule(50)
        assert _saved_orders(api) == [10, 20, 30, 40, 50]

    start(_backend(), act)


def test_a_recovery_brings_back_what_was_changed_and_keeps_the_saved_state(start):
    saved = start(_backend(), _fill)

    def act(api):
        api.add_rule(50)
        api.restart_and_recover()
        assert _orders(api) == [50]
        assert _saved(api)["desired_state"] == saved["desired_state"]
        api.ok("POST", RESTORE)
        assert _orders(api) == [10, 20, 30, 40]

    start(_backend(), act)


def test_other_changes_of_the_whole_rule_set_keep_the_saved_state(start, monkeypatch):
    saved = start(_backend(), _fill)

    def act(api):
        snapshot = api.ok("POST", "/api/snapshots", {"name": "empty"})["snapshot"]["id"]
        api.ok("DELETE", "/api/rules")
        api.ok("POST", f"/api/snapshots/{snapshot}/restore")
        feed = api.ok("POST", "/api/feeds", {"name": "f", "ipset_name": "feed", "inline_cidrs": "203.0.113.0/24"})
        api.server._automation_cycle()
        assert api.store.get_feed(feed["feed"]["id"])["last_status"] == "ok"
        assert _saved(api) == saved

    start(_backend(), act)


def test_cluster_sync_is_refused_until_the_choice(start, monkeypatch):
    start(_backend(), _fill)
    pushed = []
    monkeypatch.setattr("webui.server.push_cluster_state", lambda node, payload: pushed.append(node) or {"ok": True})

    def act(api):
        status, body = api.call("POST", "/api/cluster/sync")
        assert status == 409 and body["unapplied"] is True
        api.ok("POST", RESTORE)
        api.ok("POST", "/api/cluster/sync")

    start(_backend(), act)


def test_a_saved_state_that_cannot_be_compared_is_kept(start, capsys):
    start(_backend(), _fill)
    store = ControlPlaneStore(start.db)
    with store.transaction():
        store._conn.execute("UPDATE kv_state SET value_json='{damaged' WHERE key='desired_state'")
    store.close()

    def act(api):
        assert "could not be compared with VPP (JSONDecodeError" in capsys.readouterr().err
        api.add_rule(50)
        row = api.store._conn.execute("SELECT value_json FROM kv_state WHERE key='desired_state'").fetchone()
        assert row[0] == "{damaged"
        api.ok("POST", SAVE)
        assert _saved_orders(api) == [50] and _unapplied(api) is None

    start(_backend(), act)


def test_toggles_vpp_cannot_be_asked_about_are_reported(start, monkeypatch, capsys):
    start(_backend(), _fill)
    vpp = _backend()
    interface_filters = vpp.interface_filters

    def act(api):
        monkeypatch.setattr(vpp, "interface_filters", interface_filters)
        report = _unapplied(api)
        assert (report["interfaces"], report["engine_switches"]) == (1, 1)

    monkeypatch.setattr(vpp, "interface_filters", lambda: (_ for _ in ()).throw(BackendError("no reply")))
    start(vpp, act)


def test_auto_restore_leaves_nothing_to_choose(start):
    start(_backend(), _fill)

    def act(api):
        assert _orders(api) == [10, 20, 30, 40]
        assert _unapplied(api) is None

    start(_backend(), act, "--auto-restore")


@pytest.mark.parametrize("state", ["legacy_snapshot", "legacy_desired_state", "exported"])
def test_vpp_reports_only_the_size_of_a_set(state):
    """A web UI started again knows no entries: only the size of each set can be compared."""
    fake = _RuleFakeVppApi()
    fake.next_id = 0 if state != "exported" else 5
    client = SimpleNamespace(api=fake)
    first = VPPBackend(vpp_client=client)
    saved = snapshot_state() if state != "legacy_desired_state" else fixture(state)
    first.restore_state(saved)
    if state == "exported":
        saved = {**first.export_state(), "rules": []}
    fresh = VPPBackend(vpp_client=client)

    missing = fresh.missing_from_live(saved)
    assert (missing["ipsets"], missing["scrub"]) == (0, 0)

    fresh.clear_ipset(fresh.list_ipsets()[0]["set_id"])
    assert fresh.missing_from_live(saved)["ipsets"] == 1


def test_the_mock_has_nothing_to_choose(start):
    start(_backend(), _fill)
    start(None, lambda api: _unapplied(api) and pytest.fail("reported"), "--backend", "mock")


def test_a_start_that_cannot_list_the_interfaces_serves_and_reports_them(start, monkeypatch, capsys):
    backend = _backend()
    name = backend.list_interfaces()[1]["name"]
    start(backend, lambda api: api.ok("POST", "/api/interfaces/1", {"enable": True}))

    def fail():
        raise BackendError("no answer")

    monkeypatch.setattr(backend, "interface_filters", fail)
    recovery = start(backend, lambda api: api.ok("GET", "/api/recovery"))
    assert [i["name"] for i in recovery["interfaces"]] == [name]
    assert "Saved interface toggles are not kept applied: no answer" in capsys.readouterr().err


OLD, NEW = ("192.0.2.0/24", "198.51.100.7/32"), "203.0.113.0/24"


def _saved_entries(api: Api) -> dict[str, list[str]]:
    return {s["name"]: s["entries"] for s in api.store.load_kv("desired_state")["ipsets"]}


def _assert_silent(api: Api, order: int) -> None:
    """Nothing is reported, and changes are saved."""
    assert _unapplied(api) is None
    api.add_rule(order)
    assert order in _saved_orders(api)


def test_a_set_filled_outside_the_web_ui_is_not_reported_and_stays(start):
    vpp = _counting()
    vpp.vppctl_set("cli4", *OLD)
    start(vpp, lambda api: api.add_rule(10))
    start(vpp, lambda api: _assert_silent(api, 11))

    vpp.delete_rule(vpp.list_rules()[0].rule_index)

    def keep(api):
        sets = [{"name": "cli4", "live_entries": 2, "saved_entries": 0}]
        # Applying the saved state would empty the set: that is said before.
        report = _unapplied(api)
        assert (report["rules"], report["ipsets"], report["replaced_ipsets"]) == (1, 0, sets)
        assert api.ok("POST", SAVE)["ipsets_not_saved"] == sets

    start(vpp, keep)
    assert vpp.entries("cli4") == sorted(OLD)
    start(vpp, lambda api: _assert_silent(api, 12))


@pytest.mark.parametrize("live", [1, 3])
def test_keep_ends_the_report_of_a_set_changed_outside_the_web_ui(start, live):
    """One entry was removed with vppctl, or a startup script fills the set."""
    def fill(api):
        api.add_ipset("bl", OLD)
        api.add_rule(10)

    start(_counting(), fill)
    vpp = _counting()
    vpp.vppctl_set("bl", *(f"10.{i}.0.0/16" for i in range(live)))
    sets = [{"name": "bl", "live_entries": live, "saved_entries": 2}]

    def keep(api):
        assert _unapplied(api)["replaced_ipsets"] == sets
        answer = api.ok("POST", SAVE)
        assert answer["saved"] is True and answer["ipsets_not_saved"] == sets

    start(vpp, keep)
    assert len(vpp.entries("bl")) == live
    start(vpp, lambda api: _assert_silent(api, 11))


def test_entries_given_up_with_keep_do_not_return(start):
    def fill(api):
        api.add_rule(20, None, src_ipset_id=api.add_ipset("bl", OLD))

    start(_counting(), fill)
    vpp = _counting()

    def keep(api):
        api.add_ipset("bl", (NEW,))
        assert _unapplied(api)["replaced_ipsets"] == [{"name": "bl", "live_entries": 1, "saved_entries": 2}]
        assert "ipsets_not_saved" not in api.ok("POST", SAVE)
        assert _saved_entries(api) == {"bl": [NEW]}

    start(vpp, keep)

    def go_on(api):
        _assert_silent(api, 30)
        assert _saved_entries(api) == {"bl": [NEW]}

    start(vpp, go_on)
    start(vpp, lambda api: _assert_silent(api, 31))
    rebooted = _counting()
    start(rebooted, lambda api: None, "--auto-restore")
    assert rebooted.entries("bl") == [NEW]


@pytest.mark.parametrize("live", ["absent", "empty"])
def test_keep_forgets_the_entries_of_a_set_vpp_has_not_or_has_empty(start, live):
    start(_counting(), lambda api: api.add_ipset("bl", OLD))
    vpp = _counting()
    if live == "empty":
        vpp.vppctl_set("bl")

    def keep(api):
        assert _unapplied(api)["ipsets"] == 1
        api.ok("POST", SAVE)
        vpp.vppctl_set("bl", NEW)
        api.add_rule(10)
        assert _saved_entries(api) == {"bl": []}

    start(vpp, keep)


def test_a_set_of_the_other_address_family_is_missing(start):
    start(_counting(), lambda api: api.add_ipset("bl", OLD))
    vpp = _counting()
    sid = vpp.create_ipset("bl", is_ip6=True)["set_id"]
    for entry in ("2001:db8:1::/48", "2001:db8:2::/48"):
        vpp.ipset_entry_add_del(sid, entry)

    def keep(api):
        assert _unapplied(api)["ipsets"] == 1
        assert api.ok("POST", SAVE)["ipsets_not_saved"] == [{"name": "bl", "live_entries": 2, "saved_entries": 0}]
        assert _saved_entries(api) == {"bl": []}

    start(vpp, keep)
    assert len(vpp.entries("bl")) == 2


def test_the_first_entry_added_to_an_empty_set_ends_its_old_ones(start):
    start(_counting(), lambda api: api.add_ipset("bl", OLD))
    vpp = _counting()
    vpp.vppctl_set("bl")

    def act(api):
        sid = api.ok("GET", "/api/ipsets")["ipsets"][0]["set_id"]
        api.ok("POST", f"/api/ipsets/{sid}/entries", {"prefix": NEW})
        api.ok("POST", SAVE)
        assert _saved_entries(api) == {"bl": [NEW]}

    start(vpp, act)


def test_the_replaced_sets_follow_changes_outside_the_web_ui(start, monkeypatch):
    monkeypatch.setattr(webui_main, "NODE_STATE_INTERVAL", 0.02)
    start(_counting(), lambda api: api.add_ipset("bl", OLD))
    vpp = _counting()

    def act(api):
        assert "replaced_ipsets" not in _unapplied(api)
        vpp.vppctl_set("bl", NEW)
        _wait_until(lambda: "replaced_ipsets" in _unapplied(api), message="the set was not compared again")
        assert _unapplied(api)["replaced_ipsets"] == [{"name": "bl", "live_entries": 1, "saved_entries": 2}]
        api.ok("POST", RESTORE)
        assert vpp.entries("bl") == sorted(OLD)

    start(vpp, act)


def test_a_failing_comparison_is_logged_once_and_a_lost_vpp_is_recovered(start, monkeypatch, caplog):
    """The toggles do not wait for it."""
    start(_counting(), lambda api: api.add_ipset("bl", OLD))
    vpp = _counting()

    def act(api):
        errors = iter([BackendError("no answer")] * 3)
        checked, recovered = [], []

        def list_ipsets():
            raise next(errors, None) or RecoveryRequiredError("VPP API connection lost")

        monkeypatch.setattr(vpp, "list_ipsets", list_ipsets)
        def check():
            checked.append(True)
            if len(checked) == 10:
                api.server._automation_stop.set()

        monkeypatch.setattr(api.server, "check_node_state", check)
        monkeypatch.setattr(api.server, "start_recovery",
                            lambda: (recovered.append(True), api.server._automation_stop.set()))
        with caplog.at_level("ERROR", logger="webui.server"):
            api.server._node_state_loop(0.001)
        assert (len(checked), recovered) == (4, [True])
        assert [r.getMessage() for r in caplog.records] == ["Interface check failed (BackendError)"]

    start(vpp, act)


# ---------------------------------------------------------------------------
# An open choice survives restarts of the web UI
# ---------------------------------------------------------------------------

FIVE = tuple(f"10.{i}.0.0/16" for i in range(5))


def _open_choice(start) -> CountingBackend:
    """Five entries are saved; VPP came up empty and the operator created the set again with one."""
    def fill(api):
        api.add_ipset("bl", FIVE)
        api.add_rule(10)

    start(_counting(), fill)
    vpp = _counting()

    def act(api):
        assert (_unapplied(api)["ipsets"], _unapplied(api)["rules"]) == (1, 1)
        api.add_ipset("bl", (NEW,))
        api.add_rule(10)

    start(vpp, act)
    return vpp


def _assert_open(api: Api, order: int) -> None:
    """The choice is still reported, and a change is not saved."""
    assert _unapplied(api)["ipsets"] == 1
    assert _unapplied(api)["replaced_ipsets"] == [{"name": "bl", "live_entries": 1, "saved_entries": 5}]
    api.add_rule(order)
    assert _saved_entries(api) == {"bl": sorted(FIVE)} and _saved_orders(api) == [10]


def test_an_open_choice_survives_restarts_of_the_web_ui(start, capsys):
    vpp = _open_choice(start)
    for order in (30, 31):
        capsys.readouterr()
        start(vpp, lambda api: _assert_open(api, order))
        assert "is not in VPP (IP sets: 1)" in capsys.readouterr().err
    rebooted = _counting()
    rebooted.vppctl_set("bl", NEW)
    rebooted.add_rule(RuleSpec.from_dict({"order": 10, "match": {"dst": "198.51.100.0/24"}, "action": DROP}))
    start(rebooted, lambda api: _assert_open(api, 32))


def test_an_open_choice_about_rules_survives_restarts_of_the_web_ui(start):
    def fill(api):
        api.add_rule(10)
        api.add_rule(11)

    start(_backend(), fill)
    vpp = _backend()
    start(vpp, lambda api: api.add_rule(10))
    for order in (30, 31):
        def act(api):
            assert _unapplied(api)["rules"] == 1
            api.add_rule(order)
            assert _saved_orders(api) == [10, 11]

        start(vpp, act)


def test_an_open_choice_survives_a_kill_before_the_first_save(start, monkeypatch):
    start(_counting(), lambda api: api.add_ipset("bl", FIVE))
    vpp = _counting()

    def killed(api):
        monkeypatch.setattr(api.server, "persist_desired_state", lambda **kwargs: False)
        api.add_ipset("bl", (NEW,))

    start(vpp, killed)

    def act(api):
        assert _unapplied(api)["ipsets"] == 1
        api.add_rule(30)
        assert _saved_entries(api) == {"bl": sorted(FIVE)}

    start(vpp, act)


@pytest.mark.parametrize("choice, live", [(SAVE, [NEW]), (RESTORE, sorted(FIVE))])
def test_a_choice_made_after_a_restart_ends_it_for_good(start, choice, live):
    vpp = _open_choice(start)

    def act(api):
        assert _unapplied(api)["ipsets"] == 1
        api.ok("POST", choice)
        assert _unapplied(api) is None
        assert vpp.entries("bl") == live and _saved_entries(api) == {"bl": live}

    start(vpp, act)
    start(vpp, lambda api: _assert_silent(api, 30))
    vpp.vppctl_set("bl", "192.0.2.0/24")  # no choice is open, so another number is no alarm
    start(vpp, lambda api: _assert_silent(api, 31))


def test_keep_ends_an_open_choice_also_if_entries_cannot_be_saved(start):
    vpp = _open_choice(start)
    vpp.vppctl_set("bl", "192.0.2.0/24")

    def keep(api):
        assert _unapplied(api)["replaced_ipsets"] == [{"name": "bl", "live_entries": 2, "saved_entries": 5}]
        assert api.ok("POST", SAVE)["ipsets_not_saved"] == [{"name": "bl", "live_entries": 2, "saved_entries": 1}]

    start(vpp, keep)
    start(vpp, lambda api: _assert_silent(api, 30))


def test_auto_restore_ends_an_open_choice(start):
    vpp = _open_choice(start)
    start(vpp, lambda api: None, "--auto-restore")
    assert vpp.entries("bl") == sorted(FIVE)
    vpp.vppctl_set("bl", "192.0.2.0/24")
    start(vpp, lambda api: _assert_silent(api, 30))


def test_a_choice_ends_when_vpp_has_the_saved_state_again(start):
    vpp = _open_choice(start)
    vpp.vppctl_set("bl", *FIVE[:4])  # five again

    def go_on(api):
        _assert_silent(api, 30)
        assert _saved_entries(api) == {"bl": sorted(FIVE)}

    start(vpp, go_on)
    vpp.vppctl_set("bl", FIVE[4])
    start(vpp, lambda api: _assert_silent(api, 31))


def test_a_set_made_again_with_as_many_entries_ends_the_choice_with_its_own(start):
    vpp = _open_choice(start)
    others = tuple(f"172.{i}.0.0/16" for i in range(16, 20))

    def add(api):
        sid, = (s["set_id"] for s in vpp.list_ipsets())
        api.ok("POST", f"/api/ipsets/{sid}/entries", {"prefixes": list(others)})

    start(vpp, add)

    def go_on(api):
        _assert_silent(api, 30)
        assert _saved_entries(api) == {"bl": vpp.entries("bl")} == {"bl": sorted((NEW, *others))}

    start(vpp, go_on)


def test_the_choice_stays_open_if_the_saved_entries_cannot_be_written(start, monkeypatch):
    vpp = _open_choice(start)
    vpp.vppctl_set("bl", *FIVE[:4])

    def fail(*args):
        raise sqlite3.OperationalError("database or disk is full")

    def act(api):
        assert _unapplied(api)["error"] == "OperationalError: database or disk is full"
        api.add_rule(30)
        assert _saved_entries(api) == {"bl": sorted(FIVE)} and _saved_orders(api) == [10]

    with monkeypatch.context() as broken:
        broken.setattr(ControlPlaneStore, "replace_ipset_entries", fail)
        start(vpp, act)

    def go_on(api):
        _assert_silent(api, 31)
        assert _saved_entries(api) == {"bl": sorted(FIVE)}

    start(vpp, go_on)


def test_a_kill_while_a_start_ends_the_choice_loses_no_saved_entry(start, monkeypatch):
    vpp = _open_choice(start)
    vpp.vppctl_set("bl", *FIVE[:4])

    class Killed(BaseException):
        pass

    def kill(*args):
        raise Killed

    with monkeypatch.context() as killed, pytest.raises(Killed):
        killed.setattr(ControlPlaneStore, "replace_ipset_entries", kill)
        start(vpp, lambda api: None)

    def go_on(api):
        _assert_silent(api, 30)
        assert _saved_entries(api) == {"bl": sorted(FIVE)}

    start(vpp, go_on)


@pytest.mark.parametrize("option", [(), ("--auto-restore",)])
def test_a_recovery_after_a_restart_brings_back_all_saved_entries(start, option):
    """The web UI knows only the entry added before the restart, VPP gets the five saved ones."""
    vpp = _open_choice(start)

    def gone(*args, **kwargs):
        raise RecoveryRequiredError("VPP API connection lost")

    broken = pytest.MonkeyPatch()
    if option:
        broken.setattr(vpp, "restore_state", gone)

    def act(api):
        broken.undo()
        api.restart_and_recover()
        assert _unapplied(api) is None
        assert api.store.list_ipset_entries("bl") == sorted(FIVE)

    start(vpp, act, *option)

    def go_on(api):
        _assert_silent(api, 30)
        assert _saved_entries(api) == {"bl": sorted(FIVE)}

    start(vpp, go_on)


def _assert_recovery_brings_back_five(api: Api) -> None:
    """VPP, the web UI's list and the saved state agree after VPP was started again."""
    assert _unapplied(api) is None
    api.restart_and_recover()
    assert api.backend.entries("bl") == sorted(FIVE)
    assert api.store.list_ipset_entries("bl") == sorted(FIVE)
    _assert_silent(api, 30)
    assert _saved_entries(api) == {"bl": sorted(FIVE)}


def test_a_recovery_drops_an_entry_the_web_ui_could_not_save_before_it_was_killed(start, monkeypatch):
    vpp = _counting()

    def killed(api):
        sid = api.add_ipset("bl", FIVE)
        monkeypatch.setattr(api.server, "persist_desired_state", lambda **kwargs: False)
        api.ok("POST", f"/api/ipsets/{sid}/entries", {"prefixes": [NEW]})

    start(vpp, killed)
    start(vpp, _assert_recovery_brings_back_five)


def test_a_recovery_brings_back_the_saved_entries_after_a_set_of_the_same_size_ended_the_choice(start):
    vpp = _open_choice(start)

    def add(api):
        sid, = (s["set_id"] for s in vpp.list_ipsets())
        api.ok("POST", f"/api/ipsets/{sid}/entries", {"prefixes": [f"172.{i}.0.0/16" for i in range(16, 20)]})

    start(vpp, add)
    start(vpp, _assert_recovery_brings_back_five)


def test_a_recovery_vpp_refuses_leaves_the_entries_of_the_live_sets(start, monkeypatch):
    """The connection was lost, not VPP: the set still has the one entry added before the restart."""
    vpp = _open_choice(start)
    store = ControlPlaneStore(start.db)
    state = store.load_kv("desired_state")
    state["ipsets"].append({"name": "bad", "entries": ["nonsense"]})
    store.save_kv("desired_state", state)
    store.close()

    def reconnect(desired):
        try:
            vpp.reconcile(desired)
        except ValidationError as exc:
            return {"error": str(exc)}  # as VPPBackend does

    monkeypatch.setattr(vpp, "reconnect_and_reconcile", reconnect)

    def act(api):
        assert _unapplied(api)["ipsets"] == 2
        api.server.recover_backend()
        assert "nonsense" in api.ok("GET", "/api/recovery")["last_recovery_error"]
        _assert_silent(api, 30)
        assert _saved_entries(api) == {"bl": vpp.entries("bl")} == {"bl": [NEW]}

    start(vpp, act)


def test_a_choice_the_store_could_not_note_is_noted_before_the_next_change(start, monkeypatch, caplog):
    start(_counting(), lambda api: api.add_ipset("bl", FIVE))
    vpp = _counting()
    save_kv, refused = ControlPlaneStore.save_kv, []

    def fail_once(self, key, value):
        if key == OPEN_CHOICE_KEY and not refused:
            refused.append(key)
            raise sqlite3.OperationalError("database or disk is full")
        save_kv(self, key, value)

    monkeypatch.setattr(ControlPlaneStore, "save_kv", fail_once)

    def act(api):
        with monkeypatch.context() as killed:
            create = vpp.create_ipset

            def create_ipset(*args, **kwargs):
                killed.setattr(api.server, "persist_desired_state", lambda **kw: False)
                return create(*args, **kwargs)

            killed.setattr(vpp, "create_ipset", create_ipset)
            api.add_ipset("bl", (NEW,))

    start(vpp, act)
    assert refused and "Could not note that the saved state is not applied (OperationalError)" in caplog.text
    start(vpp, lambda api: _unapplied(api) or pytest.fail("the choice is lost"))


def test_keep_saves_and_ends_the_choice_together_or_not_at_all(start, monkeypatch):
    vpp = _open_choice(start)

    def fail(*args):
        raise sqlite3.OperationalError("database or disk is full")

    def act(api):
        with monkeypatch.context() as broken:
            broken.setattr(api.store, "delete_kv", fail)
            assert api.call("POST", SAVE)[0] == 500
        assert _saved_entries(api) == {"bl": sorted(FIVE)}
        assert _unapplied(api)["ipsets"] == 1

    start(vpp, act)
    start(vpp, lambda api: _unapplied(api) or pytest.fail("the choice is lost"))


# ---------------------------------------------------------------------------
# Incidents opened or closed between the saved state and the choice
# ---------------------------------------------------------------------------

def _syn(api: Api) -> bool:
    return api.backend.get_scrub_config()["syn_cookie_enabled"]


def _policers(api: Api) -> list[int]:
    return [r.order for r in api.backend.list_rules() if r.action.per_src_pps]


def _open_incident(api: Api) -> dict:
    api.attack()
    return next(i for i in api.ok("GET", "/api/incidents")["incidents"] if i["status"] == "active")


def _with_vip(api: Api) -> None:
    api.add_rule(10)
    api.add_vip(syn_cookie_on_attack=True)


def test_apply_keeps_the_mitigation_of_an_incident_opened_since(start):
    start(_backend(), _with_vip)

    def act(api):
        incident = _open_incident(api)
        assert _syn(api) and len(_policers(api)) == 1
        api.ok("POST", RESTORE)
        assert 10 in _orders(api)
        assert _syn(api) and len(_policers(api)) == 1
        owned, = [i for i in api.ok("GET", "/api/incidents")["incidents"] if i["id"] == incident["id"]]
        assert owned["auto_scrub_modes"] == ["syn_cookie_enabled"]
        assert [r.rule_index for r in api.backend.list_rules() if r.action.per_src_pps] == owned["auto_rule_indices"]
        api.assert_survives_recovery()
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        assert not _syn(api) and _orders(api) == [10]

    start(_backend(), act)


def test_apply_does_not_bring_back_what_a_closed_incident_had_switched_on(start):
    def attacked(api):
        _with_vip(api)
        return _open_incident(api)["id"]

    iid = start(_backend(), attacked)

    def act(api):
        api.ok("POST", f"/api/incidents/{iid}/resolve")
        api.ok("POST", RESTORE)
        assert _orders(api) == [10]
        assert not _syn(api)

    start(_backend(), act)


@pytest.mark.parametrize("attacked_again", [False, True])
def test_apply_brings_back_the_mitigation_of_an_incident_still_open(start, attacked_again):
    def attacked(api):
        _with_vip(api)
        _open_incident(api)

    start(_backend(), attacked)

    def act(api):
        if attacked_again:
            api.attack()
        api.ok("POST", RESTORE)
        assert _syn(api) and len(_policers(api)) == 1 and 10 in _orders(api)

    start(_backend(), act)


def test_apply_brings_back_the_policer_of_an_open_incident_beside_a_live_one(start):
    """Two incidents were open; only one attack went on after VPP came up empty."""
    def attacked(api):
        api.add_vip()
        api.add_vip(name="vip2", cidr="203.0.113.20/32")
        telemetry = {"pps": 50000, "bps": 1, "drop_ratio": 0}
        api.ok("POST", "/api/anomaly/evaluate", {"simulated_telemetry": {"vip": telemetry, "vip2": telemetry}})
        assert len(_policers(api)) == 2

    start(_backend(), attacked)

    def act(api):
        api.attack()
        assert len(_policers(api)) == 1
        api.ok("POST", RESTORE)
        policers = {r.rule_index: r.match.dst for r in api.backend.list_rules() if r.action.per_src_pps}
        assert sorted(policers.values()) == ["203.0.113.10/32", "203.0.113.20/32"]
        owned = [i["auto_rule_indices"] for i in api.ok("GET", "/api/incidents")["incidents"]]
        assert sorted(owned) == sorted([index] for index in policers)

    start(_backend(), act)


def test_resolving_an_incident_leaves_the_scrub_mode_the_operator_had_saved(start):
    """VPP came up empty, so the incident switched on what the operator had on already."""
    def fill(api):
        _with_vip(api)
        api.ok("PUT", "/api/scrub", {"syn_cookie_enabled": True})

    start(_backend(), fill)

    def act(api):
        incident = _open_incident(api)
        api.ok("POST", RESTORE)
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        assert _syn(api)

    start(_backend(), act)


def test_a_snapshot_keeps_the_scrub_modes_of_open_incidents_only(start):
    def act(api):
        _with_vip(api)
        before = api.ok("POST", "/api/snapshots", {"name": "before"})["snapshot"]["id"]
        incident = _open_incident(api)
        during = api.ok("POST", "/api/snapshots", {"name": "during"})["snapshot"]["id"]
        api.ok("POST", f"/api/snapshots/{before}/restore")
        assert _syn(api) and len(_policers(api)) == 1
        api.ok("POST", f"/api/incidents/{incident['id']}/resolve")
        api.ok("POST", f"/api/snapshots/{during}/restore")
        assert not _syn(api) and _orders(api) == [10]

    start(_backend(), act)
