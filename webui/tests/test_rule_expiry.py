# SPDX-License-Identifier: Apache-2.0
"""A rule whose lifetime ends while an operation runs is gone, not a fault; another missing rule is one."""

from __future__ import annotations

import pytest

from test_consistency import rule, specs
from webui.backend import BackendError, MockBackend, NotFoundError, RecoveryRequiredError


class ExpiringBackend(MockBackend):
    """Ends the lifetime of rules right after they were listed, as VPP's reaper can."""

    def __init__(self) -> None:
        super().__init__(demo=False, simulate_traffic=False)
        self.gone_after_dump: set[int] = set()  # orders

    def _raw_dump_rules(self):
        rules = super()._raw_dump_rules()
        for r in rules:
            if r.order in self.gone_after_dump:
                self._rules.pop(r.rule_index, None)
                self._rule_expires.pop(r.rule_index, None)
        return rules


@pytest.fixture()
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("webui.backend.time.monotonic", lambda: now[0])
    monkeypatch.setattr("webui.backend.time.time", lambda: now[0])
    return now


def _fail_in(transaction, change) -> None:
    with transaction:
        change()
        raise BackendError("refused")


@pytest.mark.parametrize("transaction", ["rule_transaction", "configuration_transaction"])
def test_a_rule_that_expires_during_the_rollback_is_no_failed_rollback(transaction):
    backend = ExpiringBackend()
    backend.add_rule(rule(10))

    def change():
        backend.add_rule(rule(20, ttl=60))
        backend.add_rule(rule(30))
        backend.gone_after_dump = {20}

    with pytest.raises(BackendError, match="refused") as caught:
        _fail_in(getattr(backend, transaction)(), change)
    assert not isinstance(caught.value, RecoveryRequiredError)
    assert specs(backend) == [rule(10)]


@pytest.mark.parametrize("transaction", ["rule_transaction", "configuration_transaction"])
def test_another_rule_missing_in_the_rollback_still_needs_a_recovery(transaction):
    backend = ExpiringBackend()

    def change():
        backend.add_rule(rule(20))
        backend.gone_after_dump = {20}

    with pytest.raises(RecoveryRequiredError, match="rollback failed: Rule #0 not found"):
        _fail_in(getattr(backend, transaction)(), change)


@pytest.mark.parametrize("transaction", ["rule_transaction", "configuration_transaction"])
def test_a_rollback_does_not_renew_a_lifetime(clock, transaction):
    backend = ExpiringBackend()
    backend.add_rule(rule(10, ttl=5))
    backend.add_rule(rule(20, ttl=60))

    def change():
        backend.delete_all_rules()
        clock[0] += 6

    with pytest.raises(BackendError, match="refused"):
        _fail_in(getattr(backend, transaction)(), change)
    left, = backend.list_rules()
    assert (left.order, left.stats.remaining_ttl_sec) == (20, 54)


def test_a_rollback_accepts_that_a_rule_kept_from_an_earlier_release_expired(clock):
    """Such a rule does not validate, so it cannot be put back, but it need not be."""
    backend = ExpiringBackend()
    raw = rule(10, ttl=5)
    object.__setattr__(raw.match, "substr", "GET /x\tHTTP")
    backend._raw_add_rule(raw)

    def change():
        clock[0] += 6

    with pytest.raises(BackendError, match="refused") as caught:
        _fail_in(backend.configuration_transaction(), change)
    assert not isinstance(caught.value, RecoveryRequiredError)
    assert backend.list_rules() == []


def test_a_restore_does_not_renew_a_lifetime_by_the_time_the_ip_sets_take(clock, monkeypatch):
    backend = ExpiringBackend()
    sid = backend.create_ipset("bl")["set_id"]
    backend.ipset_entry_add_del(sid, "192.0.2.0/24")
    for spec in (rule(10, ttl=60), rule(20, ttl=5), rule(30)):
        backend.add_rule(spec)
    state = backend.export_state()
    backend.delete_all_rules()
    backend.clear_ipset(sid)
    write = backend.ipset_entry_add_del

    def slow_write(*args, **kwargs):
        write(*args, **kwargs)
        clock[0] += 20

    monkeypatch.setattr(backend, "ipset_entry_add_del", slow_write)
    backend.restore_state(state)
    assert [(r.order, r.stats.remaining_ttl_sec) for r in backend.list_rules()] == [(10, 40), (30, 0)]


def test_a_restore_does_not_renew_a_lifetime_if_the_wall_clock_goes_back(clock, monkeypatch):
    backend = ExpiringBackend()
    sid = backend.create_ipset("bl")["set_id"]
    backend.ipset_entry_add_del(sid, "192.0.2.0/24")
    backend.add_rule(rule(10, ttl=60))
    state = backend.export_state()
    backend.delete_all_rules()
    backend.clear_ipset(sid)
    write, wall = backend.ipset_entry_add_del, clock[0]

    def write_while_the_clock_is_set(*args, **kwargs):
        write(*args, **kwargs)
        clock[0] += 20
        monkeypatch.setattr("webui.backend.time.time", lambda: wall - 3600)

    monkeypatch.setattr(backend, "ipset_entry_add_del", write_while_the_clock_is_set)
    backend.restore_state(state)
    left, = backend.list_rules()
    assert left.stats.remaining_ttl_sec == 40


def test_a_restore_accepts_that_a_rule_it_removes_expires(monkeypatch):
    backend = ExpiringBackend()
    backend.add_rule(rule(20, ttl=60))
    reconcile_rules = backend._reconcile_rules

    def reconcile_while_it_expires(*args):
        backend.gone_after_dump = {20}
        reconcile_rules(*args)

    monkeypatch.setattr(backend, "_reconcile_rules", reconcile_while_it_expires)
    assert backend.restore_state({"ipsets": [], "rules": [rule(30).to_dict()]})["restored_rules"] == 1
    assert specs(backend) == [rule(30)]


# 20 and 30 trade places, which takes a detour through unused orders.
@pytest.mark.parametrize("orders", [{10: 40}, {20: 30, 30: 20}], ids=["direct", "staged"])
def test_a_reorder_accepts_that_a_rule_expires_and_does_not_bring_it_back(clock, monkeypatch, orders):
    backend = ExpiringBackend()
    for order in (10, 20, 30):
        backend.add_rule(rule(order, ttl=5 if order in (10, 20) else 0))
    index = {r.order: r.rule_index for r in backend.list_rules()}
    add, waited = backend._raw_add_rule, []

    def slow_add(spec):
        add(spec)
        if not waited:
            waited.append(True)
            clock[0] += 6  # the timed rules end within the first step
            backend.list_rules()

    monkeypatch.setattr(backend, "_raw_add_rule", slow_add)
    backend.reorder_rules(assignments=[(index[a], b) for a, b in orders.items()])

    clock[0] += 1
    assert [r.order for r in backend.list_rules()] == [orders.get(30, 30)]


def _reuse_the_index_of(backend, monkeypatch, timed, expire):
    """VPP gives a freed index to the next rule it adds, here one that is being moved."""
    add = backend._raw_add_rule

    def add_with_the_freed_index(spec):
        monkeypatch.setattr(backend, "_raw_add_rule", add)
        expire()
        backend.list_rules()
        assert timed.rule_index not in backend._rules
        backend._next_index = timed.rule_index
        add(spec)
        backend._next_index = 100

    monkeypatch.setattr(backend, "_raw_add_rule", add_with_the_freed_index)


def test_a_reorder_does_not_delete_the_rule_that_got_the_index_of_an_expired_one(clock, monkeypatch):
    backend = ExpiringBackend()
    kept, timed = backend.add_rule(rule(10)), backend.add_rule(rule(20, ttl=5))

    def expire():
        clock[0] += 6

    _reuse_the_index_of(backend, monkeypatch, timed, expire)
    backend.reorder_rules(assignments=[(kept.rule_index, 5), (timed.rule_index, 15)])
    assert specs(backend) == [rule(5)]


def test_a_reorder_that_lost_a_rule_is_rolled_back(clock, monkeypatch):
    """The timed rule is gone although its time was not up, so its index is deleted after all."""
    backend = ExpiringBackend()
    kept, timed = backend.add_rule(rule(10)), backend.add_rule(rule(20, ttl=60))
    _reuse_the_index_of(backend, monkeypatch, timed, lambda: backend._raw_del_rule(timed.rule_index))
    with pytest.raises(BackendError, match="lost while reordering") as caught:
        backend.reorder_rules(assignments=[(kept.rule_index, 5), (timed.rule_index, 15)])
    assert not isinstance(caught.value, RecoveryRequiredError)
    assert specs(backend) == [rule(10), rule(20, ttl=60)]


def test_a_reorder_keeps_the_remaining_lifetime(clock):
    backend = ExpiringBackend()
    moved = backend.add_rule(rule(10, ttl=60))
    clock[0] += 20
    backend.reorder_rules(assignments=[(moved.rule_index, 40)])
    left, = backend.list_rules()
    assert (left.order, left.stats.remaining_ttl_sec) == (40, 40)


@pytest.mark.parametrize("orders", [{10: 40}, {10: 20, 20: 10}], ids=["direct", "staged"])
def test_a_reorder_still_fails_if_another_rule_is_missing(monkeypatch, orders):
    backend = ExpiringBackend()
    index = {order: backend.add_rule(rule(order)).rule_index for order in (10, 20)}
    add = backend._raw_add_rule

    def add_while_another_deletes(spec):
        add(spec)
        backend._rules.pop(index[10], None)

    monkeypatch.setattr(backend, "_raw_add_rule", add_while_another_deletes)
    with pytest.raises(NotFoundError):
        backend.reorder_rules(assignments=[(index[a], b) for a, b in orders.items()])


def test_a_reorder_reports_a_permanent_rule_another_program_deleted_meanwhile(monkeypatch):
    """Trading places takes two steps, and the rule is gone between them."""
    backend = ExpiringBackend()
    index = {order: backend.add_rule(rule(order)).rule_index for order in (10, 20)}
    dump, dumps = backend._raw_dump_rules, []

    def dump_after_a_delete():
        dumps.append(True)
        if len(dumps) == 3:  # the transaction, the plan, the staged rules
            staged = next(i for i, r in backend._rules.items() if r.match == rule(10).match)
            del backend._rules[staged]
        return dump()

    monkeypatch.setattr(backend, "_raw_dump_rules", dump_after_a_delete)
    with pytest.raises(NotFoundError, match=f"Rule #{index[10]} not found"):
        backend.reorder_rules(assignments=[(index[10], 20), (index[20], 10)])
    assert len(dumps) > 3


def test_a_reorder_that_lost_a_timed_rule_with_time_left_is_rolled_back(clock, monkeypatch):
    backend = ExpiringBackend()
    backend.add_rule(rule(10))
    timed = backend.add_rule(rule(20, ttl=60))
    add = backend._raw_add_rule

    def add_and_lose(spec):
        monkeypatch.setattr(backend, "_raw_add_rule", add)
        add(spec)
        del backend._rules[next(i for i, r in backend._rules.items() if r.order == 40)]

    monkeypatch.setattr(backend, "_raw_add_rule", add_and_lose)
    with pytest.raises(BackendError, match="lost while reordering"):
        backend.reorder_rules(assignments=[(timed.rule_index, 40)])
    assert specs(backend) == [rule(10), rule(20, ttl=60)]


def test_a_batch_accepts_that_the_rule_it_repeats_expires(clock, monkeypatch):
    backend = ExpiringBackend()
    backend.add_rule(rule(10, ttl=5))
    raw_add_batch = backend._raw_add_batch

    def add_after_it_expired(rules):
        clock[0] += 6
        backend.list_rules()
        return raw_add_batch(rules)

    monkeypatch.setattr(backend, "_raw_add_batch", add_after_it_expired)
    result = backend.add_rules_batch([rule(10), rule(20)])
    assert result == {"requested": 2, "added": 2, "skipped_duplicates": 0}
    assert specs(backend) == [rule(10), rule(20)]


def test_editing_a_rule_that_just_expired_reports_it_as_gone(clock, monkeypatch):
    backend = ExpiringBackend()
    timed = backend.add_rule(rule(10, ttl=5))
    backend.add_rule(rule(20))
    add = backend._raw_add_rule

    def slow_add(spec):
        add(spec)
        clock[0] += 6
        backend.list_rules()

    monkeypatch.setattr(backend, "_raw_add_rule", slow_add)
    with pytest.raises(NotFoundError):
        backend.update_rule(timed.rule_index, rule(40))
    assert specs(backend) == [rule(20)]
