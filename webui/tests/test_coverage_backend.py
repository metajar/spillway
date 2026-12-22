# SPDX-License-Identifier: Apache-2.0
"""Coverage sweep (unit K): exercise VPPBackend engine/scrub/IP-set counters and
interface code paths against an injected fake VPP client, plus the VPP CLI output
parsers and the mock backend's psample switch.

These paths otherwise only run against real VPP in the Docker suite; here every
test asserts concrete parsed values, dispatch arguments and error handling.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from webui.backend import (
    BackendError,
    MockBackend,
    NotFoundError,
    RecoveryRequiredError,
    VPPBackend,
    _discover_fastacl_api_json,
    parse_show_interface_address,
    parse_show_interface_counters,
    parse_show_mode,
    parse_show_tuples,
)
from webui.models import IPSET_NONE, RuleSpec

# ---------------------------------------------------------------------------
# VPP `show` CLI output parsers
# ---------------------------------------------------------------------------

SHOW_MODE = """\
l3 GigabitEthernet0/1/0
l2 bridge HundredGigabitEthernet0/0/1 bd_id 10 shg 0 bvi
l2 xconnect TwentyFiveGigE0/2/0 TwentyFiveGigE0/2/1
l2 bridge broken bd_id notadigit
junk
"""

SHOW_INTERFACE_ADDRESS = """\
local0 (up):
  L3 192.0.2.10/24
  L3 2001:db8::1/64
TenGigabitEthernet7/0/0 (up):
  L3 10.0.0.1/8
not an interface header
"""

SHOW_INTERFACE = """\
  Name Idx State MTU(M) RX-Bytes RX-Packets TX-Bytes TX-Packets Drops
TenGigabitEthernet7/0/0 1 up 9000 2000 100 4000 50 3
  rx packets 1000 rx bytes 2000
  tx packets 500 tx bytes 1000 drops 3
  rx-miss 7
HundredGigabitEthernet0/0/1 2 up 9000 0 0 0 0 0
"""

SHOW_FASTACL_TUPLES = """\
tuples: 3
tuple-merge: on
id flags dplen splen v6 key rules chains chained deepest
0 0x1f 32 0 0 16B 2 1 2 2
1 0x1f 0 24 1 40B 1 0 0 1
garbage line that is not a tuple
"""


def test_parse_show_mode_maps_l3_bridge_and_xconnect():
    modes = parse_show_mode(SHOW_MODE)
    assert modes["GigabitEthernet0/1/0"] == {"mode": "l3", "bridge_domain": None, "xconnect_peer": None}
    assert modes["HundredGigabitEthernet0/0/1"] == {"mode": "l2-bridge", "bridge_domain": 10, "xconnect_peer": None}
    assert modes["TwentyFiveGigE0/2/0"] == {"mode": "l2-xconnect", "bridge_domain": None,
                                            "xconnect_peer": "TwentyFiveGigE0/2/1"}
    # A non-numeric bd_id degrades to None; short/junk lines are ignored.
    assert modes["broken"]["bridge_domain"] is None
    assert "junk" not in modes
    assert parse_show_mode("") == {}


def test_parse_show_interface_address_collects_l3_cidrs():
    addrs = parse_show_interface_address(SHOW_INTERFACE_ADDRESS)
    assert addrs["local0"] == ["192.0.2.10/24", "2001:db8::1/64"]
    assert addrs["TenGigabitEthernet7/0/0"] == ["10.0.0.1/8"]
    assert "not an interface header" not in addrs


def test_parse_show_interface_counters_pairs():
    stats = parse_show_interface_counters(SHOW_INTERFACE)
    ten = stats["TenGigabitEthernet7/0/0"]
    assert ten == {"rx_packets": 1000, "rx_bytes": 2000, "tx_packets": 500, "tx_bytes": 1000, "drops": 3, "rx_miss": 7}
    # Counters missing from the output stay at 0.
    assert stats["HundredGigabitEthernet0/0/1"]["rx_packets"] == 0
    assert "Name" not in stats


def test_parse_show_tuples_rows_and_flags():
    info = parse_show_tuples(SHOW_FASTACL_TUPLES)
    assert info["tuple_merge"] is True
    assert info["tuples_count"] == 3
    row = info["tuples"][0]
    assert row == {"id": 0, "flags": "0x1f", "dplen": 32, "splen": 0, "v6": False, "key": "16B",
                   "rules": 2, "chains": 1, "chained": 2, "deepest": 2}
    assert info["tuples"][1]["v6"] is True and info["tuples"][1]["key"] == "40B"
    assert len(info["tuples"]) == 2  # the garbage line is skipped


# ---------------------------------------------------------------------------
# VPPBackend against an injected fake client
# ---------------------------------------------------------------------------

class FakeVppApi:
    """Stateful double for the vpp_papi client surface VPPBackend touches."""

    def __init__(self, cli_replies: dict[str, str] | None = None):
        self.cli_replies = cli_replies or {}
        self.calls: list[tuple[str, dict]] = []
        self.scrub = {
            "syn_cookie_enabled": False, "dns_tc_enabled": False, "udp_knock_enabled": False,
            "tunnel_decap_enabled": False, "verified_ttl_sec": 300,
            "syn_dst_ipset_id": IPSET_NONE, "dns_dst_ipset_id": IPSET_NONE,
            "udp_knock_dst_ipset_id": IPSET_NONE, "udp_knock_window_ms": 5000,
        }
        self.ipsets = {}

    # -- raw API dispatch ---------------------------------------------------
    def __getattr__(self, method):
        def call(**kwargs):
            canned = FAKE_API_REPLIES.get(method)
            if isinstance(canned, list):
                self.calls.append((method, kwargs))
                return canned
            reply = {**(canned or {}), **self._stateful(method, kwargs)}
            reply.setdefault("retval", 0)
            return SimpleNamespace(**reply)
        return call

    def _stateful(self, method, kwargs):
        self.calls.append((method, kwargs))
        if method == "cli_inband":
            cmd = kwargs["cmd"]
            if cmd not in self.cli_replies:
                return {"retval": -1, "reply": f"unknown command {cmd!r}"}
            return {"reply": self.cli_replies[cmd]}
        if method == "fastacl_scrub_config_get":
            return dict(self.scrub)
        if method == "fastacl_scrub_config_set":
            for key, value in kwargs.items():
                self.scrub[key] = value
            return {}
        if method == "fastacl_ipset_del":
            if kwargs["set_id"] in self.ipsets:
                del self.ipsets[kwargs["set_id"]]
                return {}
            return {"retval": -9}
        return {}

    # -- helpers used by tests ----------------------------------------------
    def api_call(self, method: str, **kwargs):
        return getattr(self, method)(**kwargs)


FAKE_API_REPLIES = {
    "fastacl_counters_get": {
        "total_processed": 100, "total_dropped": 25, "total_bytes_processed": 10_000,
        "total_bytes_dropped": 2_500, "total_pps": 50.0, "dropped_pps": 12.5,
        "total_l3_bps": 800.0, "total_l1_bps": 900.0, "dropped_l3_bps": 200.0,
        "dropped_l1_bps": 225.0, "n_hit_rules": 3,
    },
    "show_version": {"version": "25.06-release\x00"},
    "sw_interface_dump": [
        SimpleNamespace(interface_name="TenGigabitEthernet7/0/0\x00", flags=3, sw_if_index=1),
        SimpleNamespace(interface_name="HundredGigabitEthernet0/0/1\x00", flags=1, sw_if_index=2),
        SimpleNamespace(interface_name="TwentyFiveGigE0/2/0\x00", flags=2, sw_if_index=3),
        SimpleNamespace(interface_name="local0", flags=0, sw_if_index=0),
    ],
}

ENGINE_CLI = {
    "show fastacl interface": "TenGigabitEthernet7/0/0\n",
    "show mode": SHOW_MODE,
    "show interface address": SHOW_INTERFACE_ADDRESS,
    "show interface": SHOW_INTERFACE,
    "show fastacl tuples": SHOW_FASTACL_TUPLES,
    "fastacl per-rule-stats": "per-rule stats: enabled\n",
    "show fastacl sampling": "psample: enabled\n  multicast group id: 42\n",
}


def make_backend(cli_replies=None) -> tuple[VPPBackend, FakeVppApi]:
    api = FakeVppApi(cli_replies)
    backend = VPPBackend(vpp_client=SimpleNamespace(api=api))
    return backend, api


def test_get_counters_computes_derived_fields_and_uses_defaults():
    backend, _ = make_backend()
    counters = backend.get_counters()
    assert counters["total_processed"] == 100 and counters["total_dropped"] == 25
    assert counters["total_passed"] == 75
    assert counters["drop_ratio"] == pytest.approx(0.25)
    # Optional counter fields fall back to 0.
    for key in ("total_policed", "syn_challenges_sent", "udp_knock_verified", "total_shadow"):
        assert counters[key] == 0


def test_get_counters_with_zero_total_has_zero_drop_ratio():
    api = FakeVppApi()
    api.calls = []
    backend = VPPBackend(vpp_client=SimpleNamespace(api=api))

    def zero_counters(**_):
        return SimpleNamespace(retval=0, **{k: 0 for k in FAKE_API_REPLIES["fastacl_counters_get"]})

    backend._vpp.api.fastacl_counters_get = zero_counters
    assert backend.get_counters()["drop_ratio"] == 0.0


def test_api_failure_raises_backend_error():
    api = FakeVppApi()

    def clear(**_):
        return SimpleNamespace(retval=-7)

    api.fastacl_counters_clear = clear
    backend = VPPBackend(vpp_client=SimpleNamespace(api=api))
    with pytest.raises(BackendError, match="retval=-7"):
        backend.clear_counters()


def test_list_interfaces_classifies_roles_and_metadata():
    backend, _ = make_backend(ENGINE_CLI)
    ifaces = backend.list_interfaces()

    by_name = {i["name"]: i for i in ifaces}
    ten = by_name["TenGigabitEthernet7/0/0"]
    assert ten["fastacl_enabled"] is True and ten["role"] == "dirty"
    assert ten["admin_up"] is True and ten["link_up"] is True
    assert ten["mode"] == "l3" and ten["addresses"] == ["10.0.0.1/8"]
    assert ten["rx_packets"] == 1000 and ten["drops"] == 3

    hundred = by_name["HundredGigabitEthernet0/0/1"]
    assert hundred["role"] == "clean" and hundred["mode"] == "l2-bridge"
    assert hundred["bridge_domain"] == 10

    xconn = by_name["TwentyFiveGigE0/2/0"]
    assert xconn["role"] == "clean" and xconn["mode"] == "l2-xconnect"
    assert xconn["xconnect_peer"] == "TwentyFiveGigE0/2/1"

    assert by_name["local0"]["role"] == "idle"
    assert [i["sw_if_index"] for i in ifaces] == [0, 1, 2, 3]  # sorted by index

    # A second call computes rates against the previous sample.
    ifaces2 = backend.list_interfaces()
    ten2 = {i["name"]: i for i in ifaces2}["TenGigabitEthernet7/0/0"]
    assert ten2["rx_pps"] == 0.0 and ten2["tx_bps"] == 0.0  # counters unchanged


def test_set_interface_dispatches_enable_flag():
    backend, api = make_backend()
    backend.set_interface(3, True)
    backend.set_interface(3, False)
    assert api.calls[-2:] == [("fastacl_interface_enable_disable", {"sw_if_index": 3, "enable_disable": True}),
                              ("fastacl_interface_enable_disable", {"sw_if_index": 3, "enable_disable": False})]


def test_set_interface_failure_is_backend_error():
    api = FakeVppApi()

    def fail(**_):
        return SimpleNamespace(retval=-11)

    api.fastacl_interface_enable_disable = fail
    backend = VPPBackend(vpp_client=SimpleNamespace(api=api))
    with pytest.raises(BackendError, match=r"fastacl_interface_enable_disable\(3, True\) failed"):
        backend.set_interface(3, True)


def test_get_tuples_and_engine_status():
    backend, _ = make_backend(ENGINE_CLI)
    assert backend.get_tuples()["tuples_count"] == 3

    status = backend.get_engine_status()
    assert status["backend"] == "vpp" and status["connected"] is True
    assert status["vpp_version"] == "25.06-release"
    assert status["api_socket"] == "/run/vpp/api.sock"
    assert status["tuple_merge"] is True and status["tuples_count"] == 3
    assert status["rule_stats_enabled"] is True
    assert status["psample_enabled"] is True and status["psample_group_id"] == 42


def test_set_rule_stats_and_psample_dispatch_and_report_failure():
    backend, api = make_backend()
    backend.set_rule_stats(False)
    backend.set_psample(True)
    assert api.calls[-2:] == [("fastacl_rule_stats_set", {"enable": False}),
                              ("fastacl_psample_enable", {"enable": True})]

    def failing_psample(**_):
        return SimpleNamespace(retval=-99)

    api.fastacl_psample_enable = failing_psample
    with pytest.raises(BackendError, match="psample kernel module"):
        backend.set_psample(True)


def test_get_engine_status_without_enabled_features():
    cli = dict(ENGINE_CLI)
    cli["fastacl per-rule-stats"] = "per-rule stats: disabled\n"
    cli["show fastacl sampling"] = "psample: disabled\n"
    backend, _ = make_backend(cli)
    status = backend.get_engine_status()
    assert status["rule_stats_enabled"] is False
    assert status["psample_enabled"] is False and status["psample_group_id"] == 0


def test_delete_ipset_success_and_in_use_failure():
    backend, api = make_backend()
    backend._known_ipsets[5] = ("block", set())
    api.ipsets[5] = "block"
    backend.delete_ipset(5)
    assert 5 not in backend._known_ipsets and 5 not in api.ipsets

    with pytest.raises(BackendError, match="set may be in use"):
        backend.delete_ipset(77)


def test_scrub_config_get_maps_ipset_none_and_set_merges():
    backend, api = make_backend()
    cfg = backend.get_scrub_config()
    assert cfg == {
        "syn_cookie_enabled": False, "dns_tc_enabled": False, "udp_knock_enabled": False,
        "tunnel_decap_enabled": False, "verified_ttl_sec": 300,
        "syn_dst_ipset_id": None, "dns_dst_ipset_id": None, "udp_knock_dst_ipset_id": None,
        "udp_knock_window_ms": 5000,
    }

    merged = backend.set_scrub_config({"syn_cookie_enabled": True, "syn_dst_ipset_id": 5,
                                       "udp_knock_window_ms": 750})
    set_call = next(c for c in api.calls if c[0] == "fastacl_scrub_config_set")
    assert set_call[1]["syn_cookie_enabled"] is True
    assert set_call[1]["syn_dst_ipset_id"] == 5
    assert set_call[1]["dns_dst_ipset_id"] == IPSET_NONE  # untouched keys keep their value
    assert set_call[1]["udp_knock_window_ms"] == 750
    assert merged["syn_cookie_enabled"] is True and merged["syn_dst_ipset_id"] == 5

    cleared = backend.set_scrub_config({"syn_dst_ipset_id": None})
    assert cleared["syn_dst_ipset_id"] is None
    final = next(c for c in reversed(api.calls) if c[0] == "fastacl_scrub_config_set")
    assert final[1]["syn_dst_ipset_id"] == IPSET_NONE


def test_close_and_connection_loss_require_recovery():
    backend, api = make_backend()
    assert backend.recovery_required is False

    def lost(**_):
        raise OSError("socket gone")

    api.fastacl_counters_get = lost
    with pytest.raises(RecoveryRequiredError, match="connection lost"):
        backend.get_counters()
    assert backend.recovery_required is True

    backend.close()
    assert backend.recovery_required is True
    with pytest.raises(RecoveryRequiredError, match="VPP unavailable"):
        backend.clear_counters()


def test_backend_error_when_cli_replies_failure():
    backend, _ = make_backend()  # no CLI replies registered
    with pytest.raises(BackendError, match="unknown command"):
        backend.get_tuples()


# ---------------------------------------------------------------------------
# VPPBackend rule CRUD via the papi double (covers _raw_add_batch/_raw_del_* and
# MatchSpec/ActionSpec.from_vpp_api decoding; deeper VPP behaviour lives in the --vpp suite)
# ---------------------------------------------------------------------------

def _vpp_rule_record(rule_index: int, match: dict, action: dict, order: int = 100) -> SimpleNamespace:
    return SimpleNamespace(
        rule_index=rule_index, order=order, match=match, action=action,
        packet_count=10, byte_count=100, pps=1.0, l3_bps=10.0, l1_bps=11.0,
        sample_count=0, sample_missed=0, generation=2, remaining_ttl_sec=42,
    )


def test_vpp_backend_rule_crud_roundtrip():
    api = FakeVppApi()
    dumped: list = []
    api.fastacl_rule_dump = lambda **_: dumped

    def add_batch(**kwargs):
        for entry in kwargs["rules"]:
            dumped.append(_vpp_rule_record(len(dumped), entry["match"], entry["action"], entry["order"]))
        api.calls.append(("fastacl_rule_add_batch", {"count": len(kwargs["rules"])}))
        return SimpleNamespace(retval=0, n_added=len(kwargs["rules"]))

    api.fastacl_rule_add_batch = add_batch

    def del_rule(**kwargs):
        idx = kwargs["rule_index"]
        api.calls.append(("fastacl_rule_del", {"rule_index": idx}))
        if idx == 1 and del_rule.refusals:
            del_rule.refusals -= 1
            return SimpleNamespace(retval=-5)  # exists but the plugin refuses
        if not any(r.rule_index == idx for r in dumped):
            return SimpleNamespace(retval=-2)
        dumped[:] = [r for r in dumped if r.rule_index != idx]
        return SimpleNamespace(retval=0)

    del_rule.refusals = 1
    api.fastacl_rule_del = del_rule
    backend = VPPBackend(vpp_client=SimpleNamespace(api=api))

    specs = [
        RuleSpec.from_dict({"order": 10, "match": {"dst": "192.0.2.0/24", "proto": 17,
                                                   "dst_port": [53, 55]},
                            "action": {"type": "police", "rate_pps": 500}}),
        RuleSpec.from_dict({"order": 20, "match": {"dst": "2001:db8::/32"},
                            "action": {"type": "drop"}}),
    ]
    res = backend.add_rules_batch(specs)
    assert res == {"requested": 2, "added": 2, "skipped_duplicates": 0}

    listed = backend.list_rules()
    v4 = next(r for r in listed if r.order == 10)
    # MatchSpec/ActionSpec.from_vpp_api decoded the papi structs.
    assert v4.match.dst == "192.0.2.0/24" and v4.match.proto == 17
    assert v4.match.dst_port == (53, 55)
    assert v4.action.type == "police" and v4.action.rate_pps == 500
    v6 = next(r for r in listed if r.order == 20)
    assert v6.match.is_ip6 and v6.match.dst == "2001:db8::/32"
    assert v6.stats.remaining_ttl_sec == 42 and v6.stats.generation == 2

    # Deleting an absent index reports NotFound, a plugin refusal reports BackendError.
    with pytest.raises(NotFoundError, match="Rule #99 not found"):
        backend.delete_rule(99)
    with pytest.raises(BackendError, match=r"fastacl_rule_del\(1\) failed"):
        backend.delete_rule(1)
    backend.delete_rule(0)
    assert [r.rule_index for r in backend.list_rules()] == [1]

    bulk = backend.delete_rules_bulk([0, 99, 1])
    assert bulk == {"deleted": [1], "not_found": [0, 99]}
    assert backend.list_rules() == []

    def del_all(**_):
        api.calls.append(("fastacl_rule_del_all", {}))
        return SimpleNamespace(retval=0)

    api.fastacl_rule_del_all = del_all
    dumped.append(_vpp_rule_record(0, {}, {}))
    backend.delete_all_rules()
    assert ("fastacl_rule_del_all", {}) in api.calls


def test_discover_fastacl_api_json_precedence(tmp_path, monkeypatch):
    explicit = tmp_path / "explicit.api.json"
    explicit.write_text("{}")
    assert _discover_fastacl_api_json(str(explicit)) == explicit
    with pytest.raises(BackendError, match="not found at"):
        _discover_fastacl_api_json(str(tmp_path / "missing.api.json"))

    env_json = tmp_path / "env.api.json"
    env_json.write_text("{}")
    monkeypatch.setenv("FASTACL_API_JSON", str(env_json))
    assert _discover_fastacl_api_json(None) == env_json

    monkeypatch.setenv("FASTACL_API_JSON", str(tmp_path / "nope.json"))
    monkeypatch.delenv("FASTACL_BUILD_DIR", raising=False)
    # No build/ dir, no system install, invalid env path: discovery must fail loudly.
    with pytest.raises(BackendError, match="Could not locate fastacl.api.json"):
        _discover_fastacl_api_json(None)


# ---------------------------------------------------------------------------
# MockBackend psample switch (route-level coverage lives in test_coverage_routes)
# ---------------------------------------------------------------------------

def test_mock_set_psample_flips_engine_status():
    backend = MockBackend()
    assert backend.get_engine_status()["psample_enabled"] is False
    assert backend.get_engine_status()["psample_group_id"] == 0
    backend.set_psample(True)
    status = backend.get_engine_status()
    assert status["psample_enabled"] is True and status["psample_group_id"] == 1
    backend.set_psample(False)
    assert backend.get_engine_status()["psample_enabled"] is False
