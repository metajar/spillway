# SPDX-License-Identifier: Apache-2.0
"""Restore desired_state and snapshots written by the previous release (see data/README.md)."""
from __future__ import annotations

import json
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from test_consistency import _FakeVppApi
from test_desired_state import PASSWORD
from test_security import HttpClient, basic
from webui.__main__ import _restore_saved_state
from webui.auth import AuthManager
from webui.backend import MockBackend, VPPBackend
from webui.models import ValidationError
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore

DATA = Path(__file__).parent / "data"
ZULU = ["198.51.100.0/24"]
ALPHA = ["203.0.113.7/32", "203.0.113.8/32"]


def fixture(name):
    return json.loads((DATA / f"{name}.json").read_text())


def snapshot_state(name="legacy"):
    return json.loads(fixture(f"{name}_snapshot")["state_json"])


@pytest.fixture
def store(tmp_path):
    with_db = ControlPlaneStore(tmp_path / "control.sqlite")
    try:
        yield with_db
    finally:
        with_db.close()


@contextmanager
def serving(backend, store):
    server = FastACLWebServer(("127.0.0.1", 0), backend=backend, store=store,
                              auth=AuthManager("admin", PASSWORD, secret_key="unit-test-secret"))
    server.start_background()
    client = HttpClient("http://{}:{}".format(*server.server_address))

    def post(path):
        status, body, _ = client.request("POST", path, {}, headers=basic("admin", PASSWORD))
        return status, body

    try:
        yield post
    finally:
        server.shutdown()
        server.server_close()


def empty_backend():
    """Burn two IDs so live IDs differ from the saved ones: only names can match."""
    backend = MockBackend()
    for name in ("burn-a", "burn-b"):
        backend.delete_ipset(backend.create_ipset(name)["set_id"])
    return backend


def assert_bound(backend):
    sets = {s["set_id"]: (s["name"], sorted(s["entries"])) for s in backend.list_ipsets()}
    rules = {r.order: r.match for r in backend.list_rules()}
    scrub = backend.get_scrub_config()
    zulu, alpha = ("zulu-servers", ZULU), ("alpha-attackers", ALPHA)
    assert len(rules) == 3
    assert sets[rules[10].dst_ipset_id] == zulu
    assert sets[rules[20].src_ipset_id] == alpha
    assert rules[30].dst_ipset_id is None and rules[30].src_ipset_id is None
    assert sets[scrub["syn_dst_ipset_id"]] == zulu
    assert sets[scrub["dns_dst_ipset_id"]] == alpha
    assert scrub["udp_knock_dst_ipset_id"] is None


def assert_upgraded(store):
    assert all("set_id" in s for s in store.load_kv("desired_state")["ipsets"])


def test_persistence_restore_of_legacy_desired_state(store):
    store.save_kv("desired_state", fixture("legacy_desired_state"))
    backend = empty_backend()
    with serving(backend, store) as post:
        status, body = post("/api/persistence/restore")
    assert status == 200, body
    assert_bound(backend)
    assert_upgraded(store)


def test_snapshot_restore_of_legacy_snapshot(store):
    row = fixture("legacy_snapshot")
    snap = store.create_snapshot(row["name"], row["actor"], json.loads(row["state_json"]))
    backend = empty_backend()
    with serving(backend, store) as post:
        status, body = post(f"/api/snapshots/{snap['id']}/restore")
    assert status == 200, body
    assert_bound(backend)
    assert_upgraded(store)


def test_startup_restore_of_legacy_desired_state(store):
    store.save_kv("desired_state", fixture("legacy_desired_state"))
    backend = empty_backend()
    assert _restore_saved_state(backend, store) == {"restored_rules": 3, "restored_ipsets": 2}
    assert_bound(backend)


class _RuleFakeVppApi(_FakeVppApi):
    def __init__(self):
        super().__init__()
        self.added = []
        self.scrub = dict.fromkeys(("syn_cookie_enabled", "dns_tc_enabled", "udp_knock_enabled",
                                    "tunnel_decap_enabled"), False)
        self.scrub.update(verified_ttl_sec=300, udp_knock_window_ms=5000, syn_dst_ipset_id=0xFFFFFFFF,
                          dns_dst_ipset_id=0xFFFFFFFF, udp_knock_dst_ipset_id=0xFFFFFFFF)

    def fastacl_rule_add_batch(self, count, rules):
        self.added.extend(rules)
        return SimpleNamespace(retval=0, n_added=count)

    def fastacl_scrub_config_get(self):
        return SimpleNamespace(retval=0, **self.scrub)

    def fastacl_scrub_config_set(self, **config):
        self.scrub.update(config)
        return SimpleNamespace(retval=0)


def test_vpp_backend_restores_legacy_state_with_shifted_ids():
    fake = _RuleFakeVppApi()
    fake.next_id = 5
    VPPBackend(vpp_client=SimpleNamespace(api=fake)).restore_state(snapshot_state())

    ids = {i["name"]: sid for sid, i in fake.ipsets.items()}
    zulu, alpha = ids["zulu-servers"], ids["alpha-attackers"]
    matches = {r["order"]: r["match"] for r in fake.added}
    assert matches[10]["dst_ipset_id"] == zulu
    assert matches[20]["src_ipset_id"] == alpha
    assert (fake.scrub["syn_dst_ipset_id"], fake.scrub["dns_dst_ipset_id"]) == (zulu, alpha)
    assert sorted(fake.ipsets[alpha]["entries"]) == ALPHA


def test_sparse_legacy_ids_beyond_the_set_count_are_refused():
    backend = MockBackend()
    with pytest.raises(ValidationError, match="cannot identify IP set #2"):
        backend.restore_state(snapshot_state("legacy_sparse"))
    assert backend.list_ipsets() == [] and backend.list_rules() == []


def test_sparse_legacy_ids_bind_by_name_to_live_sets():
    backend = MockBackend()
    gone = backend.create_ipset("temporary")["set_id"]
    zulu = backend.create_ipset("zulu-servers")["set_id"]
    alpha = backend.create_ipset("alpha-attackers")["set_id"]
    backend.delete_ipset(gone)

    backend.restore_state(snapshot_state("legacy_sparse"))

    rules = {r.order: r.match for r in backend.list_rules()}
    assert (rules[10].dst_ipset_id, rules[20].src_ipset_id) == (zulu, alpha)


@pytest.mark.parametrize("live", [
    ["alpha-attackers", "zulu-servers"],  # both recreated in the other order
    ["alpha-attackers"],  # one recreated, taking the other's saved ID
])
def test_live_ids_that_contradict_the_saved_order_are_ignored(live):
    backend = MockBackend()
    for name in live:
        backend.create_ipset(name)

    backend.restore_state(snapshot_state())

    assert_bound(backend)


def test_partly_identified_state_never_guesses_the_unidentified_set():
    state = snapshot_state()
    state["ipsets"][0]["set_id"] = 0  # alpha (#1) stays unidentified
    backend = MockBackend()
    backend.create_ipset("burn")
    backend.create_ipset("alpha-attackers")  # live #1, which proves nothing about the saved #1

    with pytest.raises(ValidationError, match="cannot identify IP set #1"):
        backend.restore_state(state)
    assert backend.list_rules() == []


def test_reference_left_unmapped_by_live_ids_is_refused():
    backend = MockBackend()
    for name in ("other-a", "other-b", "alpha-attackers"):
        backend.create_ipset(name)  # alpha is live #2; nothing claims the saved #1

    with pytest.raises(ValidationError, match="cannot identify IP set #1"):
        backend.restore_state(snapshot_state())
    assert backend.list_rules() == []


def test_recovery_of_a_restarted_vpp_accepts_legacy_state():
    fake = _RuleFakeVppApi()
    backend = VPPBackend(vpp_client=SimpleNamespace(api=fake))

    backend.reconnect_and_reconcile(fixture("legacy_desired_state"), vpp_client=SimpleNamespace(api=fake))

    assert not backend.recovery_required
    ids = {i["name"]: sid for sid, i in fake.ipsets.items()}
    matches = {r["order"]: r["match"] for r in fake.added}
    assert (matches[10]["dst_ipset_id"], matches[20]["src_ipset_id"]) == (ids["zulu-servers"], ids["alpha-attackers"])


def renamed_state(name):
    """The previous release only length-checked IP set names."""
    state = snapshot_state()
    state["ipsets"][0]["name"] = name
    return state


def test_restore_recreates_a_set_whose_name_the_previous_release_allowed():
    backend = MockBackend()

    backend.restore_state(renamed_state("my set"))

    sets = {s["set_id"]: s for s in backend.list_ipsets()}
    rules = {r.order: r.match for r in backend.list_rules()}
    assert sets[rules[10].dst_ipset_id]["name"] == "my set"
    assert sets[rules[10].dst_ipset_id]["entries"] == ZULU


def test_vpp_restore_recreates_a_set_whose_name_the_previous_release_allowed():
    fake = _RuleFakeVppApi()

    VPPBackend(vpp_client=SimpleNamespace(api=fake)).restore_state(renamed_state("my set"))

    ids = {i["name"]: sid for sid, i in fake.ipsets.items()}
    assert {r["order"]: r["match"] for r in fake.added}[10]["dst_ipset_id"] == ids["my set"]


@pytest.mark.parametrize("name", ["tab\tname", "line\nbreak", "nul\x00", "x" * 64])
def test_restore_still_refuses_unsafe_set_names(name):
    backend = MockBackend()
    with pytest.raises(ValidationError):
        backend.restore_state(renamed_state(name))
    assert backend.list_ipsets() == []
