# SPDX-License-Identifier: Apache-2.0
"""Check rule precedence at each individual dataplane mutation during reorder."""

import sys
from itertools import combinations
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from webui.backend import MockBackend
from webui.models import U32_MAX, RuleSpec, ValidationError


@pytest.mark.parametrize(
    "old_orders,new_orders,match_ranks",
    [
        pytest.param([10, 20], [100, 150], [2, 1], id="permit-above-drop"),
        pytest.param([10, 20, 30], [20, 30, 40], [2, 0, 1], id="ascending"),
        pytest.param([20, 30, 40], [10, 20, 30], [2, 0, 1], id="descending"),
        pytest.param([10, 20, 30], [30, 20, 10], [2, 0, 1], id="reversal"),
        pytest.param([10, 20, 30, 40], [25, 35, 5, 40], [2, 0, 1, 0], id="mixed-directions"),
        pytest.param([0, 1, 2, U32_MAX], [1, 0, 2, U32_MAX], [0, 0, 0, 1], id="swap-cycle"),
        pytest.param([10, 20], [20, 20], [1, 0], id="flowspec-tie"),
        pytest.param([10, 10], [20, 20], [0, 1], id="renumber-tied-rules"),
        pytest.param([10, 10], [20, 20], [1, 2], id="negation-before-dst"),
    ],
)
def test_reorder_preserves_precedence_after_each_raw_operation(monkeypatch, old_orders, new_orders, match_ranks):
    backend = MockBackend()
    # Dataplane compares negation flags before prefixes, and dst presence before src.
    matches = [
        {"dst": "198.51.100.10/32", "proto": 17, "dscp": 1},
        {"dst": "198.51.100.10/32", "proto": 17},
        {"src": "203.0.113.12/32"},
    ]
    if match_ranks == [1, 2]:
        matches[2] = {"dst": "192.0.2.1/32", "negate": ["dst"]}

    records = [
        backend.add_rule(RuleSpec.from_dict({
            "order": order,
            "match": matches[rank],
            # Keep logical rules distinguishable even when their matches are identical.
            "action": {"type": "permit" if i == 0 else "drop", "sample_group": i},
        }))
        for i, (order, rank) in enumerate(zip(old_orders, match_ranks))
    ]
    identities = {(r.match, r.action): i for i, r in enumerate(records)}
    operations = []
    raw_add, raw_del = backend._raw_add_rule, backend._raw_del_rule

    def record(operation):
        operations.append(operation)
        effective = {}
        for r in backend._raw_dump_rules():
            i = identities[r.match, r.action]
            key = (r.order, match_ranks[i])
            effective[i] = min(effective.get(i, key), key)
        for i, r in enumerate(records):
            assert i in effective, f"{r.action} rule {i} disappeared after {operations}"
        for i, j in combinations(range(len(records)), 2):
            before = (old_orders[i], match_ranks[i]) < (old_orders[j], match_ranks[j])
            after = (new_orders[i], match_ranks[i]) < (new_orders[j], match_ranks[j])
            assert (effective[i] < effective[j]) in (before, after), (i, j, operations)

    def add(spec):
        assert 0 <= spec.order <= U32_MAX
        raw_add(spec)
        record(("add", spec.order))

    def delete(idx):
        raw_del(idx)
        record(("del", idx))

    monkeypatch.setattr(backend, "_raw_add_rule", add)
    monkeypatch.setattr(backend, "_raw_del_rule", delete)
    result = backend.reorder_rules(assignments=[
        (r.rule_index, order)
        for r, order in zip(records, new_orders)
        if r.order != order
    ])

    assert operations
    assert result["moved"] == sum(old != new for old, new in zip(old_orders, new_orders))
    assert len(result["rules"]) == len(records)
    final = {(r.match, r.action): r for r in result["rules"]}
    for r, order in zip(records, new_orders):
        replacement = final[r.match, r.action]
        assert replacement.order == order
        assert result["remapped"].get(r.rule_index, r.rule_index) == replacement.rule_index
        if r.order != order:
            assert r.rule_index in result["remapped"]


def test_reorder_rejects_order_overflow_before_mutating():
    backend = MockBackend()
    first = backend.add_rule(RuleSpec.from_dict({"order": 10, "action": {"type": "permit"}}))
    second = backend.add_rule(RuleSpec.from_dict({"order": 20, "action": {"type": "drop"}}))

    with pytest.raises(ValidationError, match="order"):
        backend.reorder_rules(ordered_indices=[first.rule_index, second.rule_index], start=U32_MAX, step=1)

    assert backend.list_rules() == [first, second]
