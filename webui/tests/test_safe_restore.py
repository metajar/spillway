# SPDX-License-Identifier: Apache-2.0
import pytest

from webui.backend import BackendError, MockBackend
from webui.models import IPSET_NONE, RuleSpec, ValidationError


def rule(src, dst):
    return {"order": 10, "match": {"src_ipset_id": src, "dst_ipset_id": dst}, "action": {"type": "drop"}}


@pytest.mark.parametrize("bad", [
    {}, {"rules": {}}, {"rules": [], "scrub": {"verified_ttl_sec": "bad"}},
    {"rules": [], "scrub": {"syn_dst_ipset_id": 0.5}},
    {"rules": [], "scrub": {"dns_tc_enabled": "false"}},
    {"rules": [], "ipsets": [{"name": "first"}, {"name": "bad\x00name"}]},
    {"rules": [], "ipsets": [{"name": "bad", "set_id": IPSET_NONE}]},
])
def test_invalid_snapshot_never_begins_writes(monkeypatch, bad):
    backend = MockBackend()
    backend.add_rule(RuleSpec.from_dict(rule(None, None)))
    before = backend.export_state()
    monkeypatch.setattr(backend, "configuration_transaction", lambda **kw: pytest.fail("entered transaction"))
    with pytest.raises(ValidationError):
        backend.restore_state(bad)
    assert backend.export_state() == before


def test_swapped_ids_and_rollback_after_scrub_write(monkeypatch):
    backend = MockBackend()
    a, b = [backend.create_ipset(name)["set_id"] for name in ("a", "b")]
    backend.ipset_entry_add_del(a, "192.0.2.1/32")
    backend.add_rule(RuleSpec.from_dict(rule(a, b)))
    backend.set_scrub_config({"syn_dst_ipset_id": a})
    before = backend.export_state()
    desired = {"ipsets": [{"name": "b", "set_id": a}, {"name": "a", "set_id": b}],
               "rules": [rule(a, b)], "scrub": {"syn_dst_ipset_id": str(a)}}
    write = backend.set_scrub_config

    def interrupt(cfg):
        result = write(cfg)
        if result["syn_dst_ipset_id"] == b:
            raise BackendError("interrupted")
        return result

    monkeypatch.setattr(backend, "set_scrub_config", interrupt)
    with pytest.raises(BackendError, match="interrupted"):
        backend.restore_state(desired)
    assert backend.export_state() == before
    monkeypatch.setattr(backend, "set_scrub_config", write)
    backend.restore_state(desired)
    assert backend.list_rules()[0].to_spec() == RuleSpec.from_dict(rule(b, a))
    assert backend.get_scrub_config()["syn_dst_ipset_id"] == b
