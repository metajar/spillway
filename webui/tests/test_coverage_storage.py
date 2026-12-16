# SPDX-License-Identifier: Apache-2.0
"""Coverage sweep (unit K): ControlPlaneStore entry-point behaviours that no other
unit's tests reach: single IP-set entry removal, BGP peer deletion, and the public
`transaction` savepoint semantics (nested rollback, outer commit).
"""

from __future__ import annotations

import sqlite3

import pytest

from webui.storage import ControlPlaneStore


@pytest.fixture()
def store(tmp_path):
    s = ControlPlaneStore(tmp_path / "control.sqlite")
    try:
        yield s
    finally:
        s.close()


def test_del_ipset_entry_removes_only_that_prefix(store):
    for prefix in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        store.add_ipset_entry("block", prefix)
    store.add_ipset_entry("other", "192.0.2.0/24")

    store.del_ipset_entry("block", "198.51.100.0/24")

    assert store.list_ipset_entries("block") == ["192.0.2.0/24", "203.0.113.0/24"]
    assert store.list_ipset_entries("other") == ["192.0.2.0/24"]
    # Removing an absent entry is a no-op, not an error.
    store.del_ipset_entry("block", "198.51.100.0/24")
    assert store.list_ipset_entries("block") == ["192.0.2.0/24", "203.0.113.0/24"]


def test_delete_bgp_peer_roundtrip(store):
    assert store.delete_bgp_peer(999) is False  # unknown id

    peer = store.upsert_bgp_peer({"name": "upstream", "neighbor_address": "192.0.2.9",
                                  "peer_asn": 65002, "enabled": True})
    store.update_bgp_announced(peer["id"], ["203.0.113.0/24"])
    assert store.get_bgp_peer(peer["id"])["announced_prefixes"] == ["203.0.113.0/24"]

    assert store.delete_bgp_peer(peer["id"]) is True
    assert store.get_bgp_peer(peer["id"]) is None
    assert store.list_bgp_peers() == []
    assert store.delete_bgp_peer(peer["id"]) is False


def test_transaction_commits_outer_and_rolls_back_inner(store):
    store.save_kv("outer", "committed")

    # A nested transaction that fails rolls back only to its own savepoint.
    with store.transaction():
        store.save_kv("outer", "second")
        with pytest.raises(RuntimeError, match="inner boom"):
            with store.transaction():
                store.save_kv("inner", "pending")
                raise RuntimeError("inner boom")
        store.save_kv("after", "kept")

    assert store.load_kv("outer") == "second"
    assert store.load_kv("inner") is None
    assert store.load_kv("after") == "kept"

    # A failure in the outer transaction discards everything since its savepoint.
    with pytest.raises(RuntimeError, match="outer boom"):
        with store.transaction():
            store.save_kv("outer", "third")
            raise RuntimeError("outer boom")
    assert store.load_kv("outer") == "second"
    assert store.load_kv("after") == "kept"


def test_transaction_rolls_back_sql_failures_atomically(store, monkeypatch):
    store.save_kv("keeper", 1)
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        with store.transaction():
            store._conn.execute("INSERT INTO missing_table VALUES (1)")
            raise AssertionError("sqlite should have failed first")
    assert store.load_kv("keeper") == 1
