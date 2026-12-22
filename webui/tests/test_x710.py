# SPDX-License-Identifier: Apache-2.0
"""The lab controller accepts only the exact confirmed operator intent."""
import json
import os

import pytest
from test_desired_state import Api

from hardware import x710
from webui import server


@pytest.fixture
def lab(monkeypatch, tmp_path):
    controller = x710.Controller("ens16np0", "198.18.0.6", "198.18.0.5", "49870", "49871")
    monkeypatch.setattr(x710, "OWNER", tmp_path / "owner")
    monkeypatch.setattr(x710, "STATUS", tmp_path / "x710.json")
    monkeypatch.setattr(server, "X710_STATUS", x710.STATUS)
    monkeypatch.setattr(x710, "capacity", lambda _: 7680)
    info = {"rule_index": 7, "sw_if_index": 1, "updated_at": 123}
    state = {
        "offload": {"rules": [{"offload_info": info}]},
        "rules": {"rules": [{"rule_index": 7, "source": "manual", "stats": {"generation": 3},
                             "match": controller.spec.match.to_dict(), "action": controller.spec.action.to_dict()}]},
        "interfaces": {"interfaces": [{"name": "host-ens16np0", "sw_if_index": 1,
                                       "fastacl_enabled": True, "admin_up": True, "link_up": True}]},
    }
    monkeypatch.setattr(x710, "get", state.__getitem__)
    return controller, state


@pytest.mark.parametrize("change", ["shadow", "ttl", "sample", "range", "masked", "second", "foreign", "disabled"])
def test_no_broadening(lab, change):
    controller, state = lab
    rule = state["rules"]["rules"][0]
    assert controller.request()
    if change == "shadow":
        rule["action"]["shadow"] = True
    elif change == "ttl":
        rule["action"]["ttl_sec"] = 60
    elif change == "sample":
        rule["action"]["sample_ratio"] = 2
    elif change == "range":
        rule["match"]["dst_port"][1] += 1
    elif change == "masked":
        rule["match"]["src"] = "198.18.0.4/30"
    elif change == "second":
        state["rules"]["rules"].append(rule)
    elif change == "foreign":
        state["interfaces"]["interfaces"][0]["name"] = "host-mgmt"
    elif change == "disabled":
        state["interfaces"]["interfaces"][0]["fastacl_enabled"] = False
    assert controller.request() is None


def test_verified_lifecycle(lab, monkeypatch):
    controller, state = lab
    active = False

    def tool(op, *args):
        nonlocal active
        if op == "-u":
            return "16 RX rings available\nTotal 1 rules\n" + "\n".join(controller.expected) if active else "Total 0 rules"
        if op == "-S":
            return "port.fdir_sb_match: 20\nport.rx_unicast: 19"
        assert op == "-N"
        assert args == (("delete", "0") if active else tuple(controller.flow))
        active = not active

    monkeypatch.setattr(controller, "tool", tool)
    controller.sync()
    assert active
    counters = json.loads(x710.STATUS.read_text())["hardware"]["ens16np0"]
    assert counters["policy_drops_total"] == 20
    assert counters["rx_unicast_total"] == 19
    assert server._x710_receipt() == {"rule_index": 7, "generation": 3, "sw_if_index": 1, "updated_at": 123}
    os.utime(x710.STATUS, (0, 0))
    assert server._x710_receipt() is None
    state["offload"]["rules"] = []
    controller.sync()
    assert not active
    assert not x710.OWNER.exists()
    assert server._x710_receipt() is None
    assert json.loads(x710.STATUS.read_text())["hardware"]["ens16np0"]["flow_entries"] == 0


def test_foreign_table_untouched(lab, monkeypatch):
    controller, _ = lab

    def tool(op):
        assert op == "-u"
        return "16 RX rings available\nTotal 1 rules\nFilter: 0\nAction: Drop"

    monkeypatch.setattr(controller, "tool", tool)
    with pytest.raises(RuntimeError, match="unowned"):
        controller.sync()
    assert not x710.OWNER.exists()


def test_api_requires_matching_receipt(lab):
    controller, _ = lab
    api = Api()
    try:
        index = api.add_rule(**controller.spec.match.to_dict())
        api.ok("POST", f"/api/offload/{index}/promote", {})
        rule = api.ok("GET", "/api/rules")["rules"][0]
        pending = api.ok("GET", "/api/offload")["rules"][0]
        assert not pending["offloaded"]
        info = pending["offload_info"]
        receipt = {k: info[k] for k in ("rule_index", "sw_if_index", "updated_at")}
        receipt["generation"] = rule["stats"]["generation"]
        x710.write(x710.STATUS, {"request": receipt})
        active = api.ok("GET", "/api/offload")["rules"][0]
        assert active["offloaded"] and active["offload_info"]["nic_driver"] == "i40e"
        receipt["generation"] += 1
        x710.write(x710.STATUS, {"request": receipt})
        assert not api.ok("GET", "/api/offload")["rules"][0]["offloaded"]
    finally:
        api.close()
