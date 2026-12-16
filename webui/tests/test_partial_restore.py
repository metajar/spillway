# SPDX-License-Identifier: Apache-2.0
"""One saved rule which cannot be parsed or bound must not block the others."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from test_recovery_e2e import HttpClient, _login
from test_recovery_quarantine import REFUSED_DST, PickyBackend, _engine, _orders
from webui.__main__ import _restore_saved_state
from webui.auth import AuthManager
from webui.backend import BackendError, MockBackend, RecoveryRequiredError
from webui.models import ActionSpec, MatchSpec, RuleSpec, ValidationError
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore

DATA = Path(__file__).parent / "data"
DROP = {"type": "drop"}


def _fixture(name: str) -> dict:
    return json.loads((DATA / f"legacy_{name}_desired_state.json").read_text())


@pytest.fixture()
def store(tmp_path):
    db = ControlPlaneStore(tmp_path / "state.db")
    yield db
    db.close()


@pytest.fixture()
def serve(store):
    servers = []

    def start(backend):
        server = FastACLWebServer(("127.0.0.1", 0), backend=backend, store=store,
                                  auth=AuthManager("admin", "s3cret-pass", secret_key="unit-test-secret"))
        server.start_background()
        servers.append(server)
        client = HttpClient("http://{}:{}".format(*server.server_address))
        _login(client)
        return server, client

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("via", ["startup", "recovery"])
@pytest.mark.parametrize("name, installed, bad, error", [
    ("gap", [20, 30], 10, "cannot identify IP set #2"),
    ("invalid_rule", [10, 30], 20, "control characters"),
])
def test_one_bad_rule_is_set_aside_and_the_rest_installed(serve, store, via, name, installed, bad, error):
    store.save_kv("desired_state", _fixture(name))
    backend = PickyBackend()
    if via == "startup":
        _restore_saved_state(backend, store)
        server, client = serve(backend)
    else:
        server, client = serve(backend)
        backend.fenced = True
        server.recover_backend()

    assert _orders(client) == installed
    status = _engine(client)
    entry, = status["recovery_quarantine"]
    assert entry["rule"]["order"] == bad and error in entry["error"]
    assert entry["permanent"] is True
    assert status["last_recovery_error"] is None and status["recovery_unreadable"] is None
    if via == "recovery":  # startup leaves the saved state for the next change to rewrite
        assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == installed
    if name == "gap":
        rule = next(r for r in backend.list_rules() if r.order == 20)
        sets = {s["set_id"]: s["name"] for s in backend.list_ipsets()}
        assert sets[rule.match.src_ipset_id] == "a"
        # A set taking the unknown ID must not attract the rule later.
        while max(s["set_id"] for s in backend.list_ipsets()) < 2:
            backend.create_ipset(f"later-{len(backend.list_ipsets())}")

    server.recover_backend()

    assert _orders(client) == installed
    entry, = _engine(client)["recovery_quarantine"]
    assert entry["rule"]["order"] == bad

    # Discarding the entry also drops the rule from the saved state.
    status, reply, _ = client.request("DELETE", f"/api/recovery/quarantine/{entry['id']}")
    assert status == 200, reply
    server.recover_backend()

    assert _orders(client) == installed
    assert _engine(client)["recovery_quarantine"] == []


def test_permanent_and_refused_rules_are_set_aside_together(serve, store):
    state = _fixture("invalid_rule")
    state["rules"].append({"order": 40, "match": {"dst": REFUSED_DST}, "action": DROP})
    state["rules"].append({"order": 50, "action": {"type": "drop", "ttl_sec": 60}, "expires_at": 4e9,
                           "match": {"dst_ipset_id": 7}})
    store.save_kv("desired_state", state)
    backend = PickyBackend()
    backend.refuse = True
    server, client = serve(backend)

    server.recover_backend()

    assert _orders(client) == [10, 30]
    entries = {e["rule"]["order"]: e.get("permanent", False) for e in _engine(client)["recovery_quarantine"]}
    assert entries == {20: True, 40: False, 50: True}

    backend.refuse = False
    server.recover_backend()

    assert _orders(client) == [10, 30, 40]
    assert sorted(e["rule"]["order"] for e in _engine(client)["recovery_quarantine"]) == [20, 50]


def test_duplicate_rule_is_set_aside(serve, store):
    rule = {"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": DROP}
    store.save_kv("desired_state", {"rules": [rule, rule, {"order": 20, "action": DROP}]})
    server, client = serve(PickyBackend())

    server.recover_backend()

    assert _orders(client) == [10, 20]
    entry, = _engine(client)["recovery_quarantine"]
    assert "duplicate" in entry["error"]


def test_unmappable_scrub_reference_is_reported_not_fatal(store, caplog):
    store.save_kv("desired_state", {
        "rules": [{"order": 10, "match": {}, "action": DROP}],
        "scrub": {"syn_cookie_enabled": True, "dns_tc_enabled": True, "dns_dst_ipset_id": 5},
    })
    backend = MockBackend()

    result = _restore_saved_state(backend, store)

    assert result["restored_rules"] == 1
    assert result["scrub_errors"] == ["dns_dst_ipset_id: cannot identify IP set #5; dns_tc_enabled not restored"]
    assert "cannot identify IP set #5" in caplog.text
    assert backend.get_scrub_config()["syn_cookie_enabled"] is True
    assert backend.get_scrub_config()["dns_dst_ipset_id"] is None
    assert backend.get_scrub_config()["dns_tc_enabled"] is False  # no set would mean every destination


@pytest.mark.parametrize("bad", ["drop everything", {"order": 10, "match": "any", "action": DROP}])
def test_malformed_rule_is_set_aside(serve, store, bad):
    store.save_kv("desired_state", {"rules": [bad, {"order": 20, "action": DROP}]})
    server, client = serve(PickyBackend())

    server.recover_backend()

    assert _orders(client) == [20]
    entry, = _engine(client)["recovery_quarantine"]
    assert entry["rule"] == bad and entry["permanent"] is True


def test_malformed_shape_still_fails_the_whole_state(store):
    state = {"rules": {"order": 10}}
    store.save_kv("desired_state", state)

    assert _restore_saved_state(MockBackend(), store) is None

    assert store.load_kv("recovery_unreadable_state")["state"] == state


@pytest.mark.parametrize("name", ["gap", "invalid_rule"])
def test_api_restore_stays_all_or_nothing(name):
    backend = MockBackend()

    with pytest.raises(ValidationError):
        backend.restore_state(_fixture(name))

    assert backend.list_rules() == [] and backend.list_ipsets() == []


def test_unreadable_state_is_reported_after_a_server_restart(serve, store):
    store.save_kv("desired_state", {"ipsets": [{"name": "bad", "entries": ["nonsense"]}], "rules": []})
    _restore_saved_state(MockBackend(), store)

    # A new server has no memory of the failure.
    _server, client = serve(MockBackend())

    status = _engine(client)
    assert "Invalid CIDR prefix" in status["recovery_unreadable"]["error"]
    assert status["recovery_unreadable"]["at"] > 0
    assert set(status["recovery_unreadable"]) == {"error", "at"}
    assert status["last_recovery_error"] == status["recovery_unreadable"]["error"]


def _keep_live(via, serve, store, backend):
    """Apply the saved state over the running rules, as an upgrade or a recovery does."""
    if via == "startup":
        _restore_saved_state(backend, store)
        return serve(backend)
    server, client = serve(backend)
    backend.fenced = True
    server.recover_backend()
    return server, client


def _assert_kept(client, store, order, error):
    assert _engine(client)["recovery_quarantine"] == []
    row, = [r for r in store.list_audit() if r["action"] == "recovery.kept_live"]
    assert row["actor"] == row["role"] == "system"
    kept, = row["details"]
    assert kept["order"] == order and error in kept["error"]


@pytest.mark.parametrize("via", ["startup", "recovery"])
def test_live_rule_current_validation_refuses_stays_live(serve, store, caplog, via):
    backend = PickyBackend()
    # The previous release accepted a tab in substr.
    backend._raw_add_rule(RuleSpec(20, MatchSpec(proto=6, substr="GET /x\tHTTP"), ActionSpec("drop")))
    backend._raw_add_rule(RuleSpec(30, MatchSpec(dst="10.30.0.0/16"), ActionSpec("drop")))
    store.save_kv("desired_state", backend.export_state())
    before = {(r.order, r.rule_index) for r in backend.list_rules()}

    server, client = _keep_live(via, serve, store, backend)

    assert {(r.order, r.rule_index) for r in backend.list_rules()} == before
    _assert_kept(client, store, 20, "control characters")
    assert "kept live rule order=20" in caplog.text
    assert [r["order"] for r in store.load_kv("desired_state")["rules"]] == [20, 30]


@pytest.mark.parametrize("via", ["startup", "recovery"])
def test_live_rule_with_an_unidentifiable_ip_set_stays_live(serve, store, via):
    state = _fixture("gap")
    store.save_kv("desired_state", state)
    backend = PickyBackend()
    for other in ("x", "y", "z"):  # the live set #2 is none of the saved ones
        backend.create_ipset(other)
    backend._raw_add_rule(RuleSpec(10, MatchSpec(dst_ipset_id=2), ActionSpec("drop")))

    server, client = _keep_live(via, serve, store, backend)

    assert _orders(client) == [10, 20, 30]
    assert next(r for r in backend.list_rules() if r.order == 10).match.dst_ipset_id == 2
    _assert_kept(client, store, 10, "cannot identify IP set #2")


def test_duplicate_of_a_live_usable_rule_is_quarantined_not_kept(serve, store):
    backend = PickyBackend()
    backend._raw_add_rule(RuleSpec(10, MatchSpec(dst="192.0.2.0/24"), ActionSpec("drop")))
    state = backend.export_state()
    state["rules"] *= 2
    store.save_kv("desired_state", state)

    server, client = serve(backend)
    server.recover_backend()

    assert _orders(client) == [10]
    entry, = _engine(client)["recovery_quarantine"]
    assert "duplicate" in entry["error"]
    assert not [r for r in store.list_audit() if r["action"] == "recovery.kept_live"]


@pytest.mark.parametrize("via", ["startup", "recovery"])
def test_rules_the_previous_release_saved_stay_live(serve, store, via):
    state = _fixture("invalid_rule")
    store.save_kv("desired_state", state)
    backend = PickyBackend()
    for rule in state["rules"]:
        match = {k: tuple(v) if isinstance(v, list) else v for k, v in rule["match"].items() if k != "negate"}
        backend._raw_add_rule(RuleSpec(rule["order"], MatchSpec(**match), ActionSpec(**rule["action"])))

    _server, client = _keep_live(via, serve, store, backend)

    assert _orders(client) == [10, 20, 30]
    _assert_kept(client, store, 20, "control characters")


def test_failed_change_rolls_back_around_a_kept_live_rule(serve, store):
    backend = PickyBackend()
    backend._raw_add_rule(RuleSpec(20, MatchSpec(proto=6, substr="GET /x\tHTTP"), ActionSpec("drop")))
    backend._raw_add_rule(RuleSpec(30, MatchSpec(dst="10.30.0.0/16"), ActionSpec("drop")))
    before = {(r.order, r.rule_index) for r in backend.list_rules()}
    _server, client = serve(backend)

    status, reply, _ = client.request("POST", "/api/ipsets", {"name": "s", "entries": ["nonsense"]})

    assert status == 400, reply
    assert not backend.fenced and backend.list_ipsets() == []
    assert _orders(client) == [20, 30]
    assert {(r.order, r.rule_index) for r in backend.list_rules()} == before


def test_rollback_still_fails_if_an_unparseable_rule_was_removed():
    backend = MockBackend()
    backend._raw_add_rule(RuleSpec(20, MatchSpec(proto=6, substr="GET /x\tHTTP"), ActionSpec("drop")))

    with pytest.raises(RecoveryRequiredError, match="control characters"):
        with backend.configuration_transaction():
            backend.delete_all_rules()
            raise BackendError("later step failed")
