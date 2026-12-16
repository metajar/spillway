# SPDX-License-Identifier: Apache-2.0
"""FastACL control-plane validation and documented CLI coverage."""

from pathlib import Path

import pytest
from scapy.all import IP, UDP
from vpp_papi.vpp_papi import VPPIOError
from vpp_papi.vpp_serializer import BaseTypes, String

from test_hardening_rules import SmallMainHeapVPP
from vpp_harness import ACTION_DROP, make_api_action, make_api_match


@pytest.mark.parametrize("overrides,action", [
    ({"dst": "192.0.2.0/24", "is_ip6": True}, {}),
    ({"src": "2001:db8::/32", "is_ip6": False}, {}),
    ({"dst_port": (90, 80)}, {}),
    ({"src_port": (90, 80)}, {}),
    ({"either_port": (90, 80)}, {}),
    ({"pkt_len": (100, 90)}, {}),
    ({"dscp": 64}, {}),
    ({"fragment": 16}, {}),
    ({"extra_flags": 1 << 31}, {}),
    ({"negate_flags": 1 << 31}, {}),
    ({"offsets": [{}] * 5}, {}),
    ({"offsets": [{"base": 255}]}, {}),
    ({"offsets": [{"bit_len": 65}]}, {}),
    ({"dst_ipset_id": 99999}, {}),
    ({}, {"type": 255}),
    ({}, {"type": 2, "redirect_sw_if_index": 99999}),
    ({}, {"shadow": 2}),
    ({}, {"set_dscp_valid": 2}),
])
def test_invalid_rule_single_and_batch(vpp_default, overrides, action):
    vpp = vpp_default
    good = {"order": 1, "match": make_api_match(proto=17), "action": make_api_action(ACTION_DROP)}
    assert vpp.api.fastacl_rule_add(**good).retval == 0
    bad = {"order": 2, "match": make_api_match(**overrides),
           "action": {**make_api_action(ACTION_DROP), **action}}
    assert vpp.api.fastacl_rule_add(**bad).retval != 0
    assert [r.order for r in vpp.dump_rules()] == [1]

    reply = vpp.api.fastacl_rule_add_batch(count=2, rules=[dict(good, order=3), bad])
    assert reply.retval != 0
    assert reply.n_added == 0
    assert [r.order for r in vpp.dump_rules()] == [1]


def test_invalid_api_address_family(vpp_default):
    vpp = vpp_default
    addr = {"af": 99, "un": {"ip4": b"\xc0\x00\x02\x00"}}
    match = dict(make_api_match(dst="192.0.2.0/24"), dst_addr=addr)
    assert vpp.add_rule(1, match, make_api_action(ACTION_DROP)) != 0
    assert vpp.dump_rules() == []

    set_id = vpp.api.fastacl_ipset_create(name="v4", is_ip6=False).set_id
    reply = vpp.api.fastacl_ipset_entry_add_del(set_id=set_id, is_add=True,
                                               prefix={"address": addr, "len": 24})
    assert reply.retval != 0
    assert vpp.api.fastacl_ipset_dump()[0].n_entries == 0


def test_batch_count_exceeds_payload(vpp_default):
    vpp = vpp_default
    assert vpp.add_rule(1, make_api_match(proto=17), make_api_action(ACTION_DROP)) == 0
    # VPP rejects a short VLA before dispatching the plugin handler, so there is no reply.
    try:
        with pytest.raises(VPPIOError, match="read failed"):
            vpp.api.fastacl_rule_add_batch(count=2, rules=[], _timeout=0.2)
    finally:
        vpp.vpp.transport.resume()
    assert [r.order for r in vpp.dump_rules()] == [1]


def test_ipset_unterminated_name(vpp_default, monkeypatch):
    pack = String.pack

    def pack_unterminated(self, value, *args):
        if self.name == "name" and value == "x" * 64:
            return value.encode("ascii")
        return pack(self, value, *args)

    monkeypatch.setattr(String, "pack", pack_unterminated)
    assert vpp_default.api.fastacl_ipset_create(name="x" * 64, is_ip6=False).retval != 0
    assert vpp_default.api.fastacl_ipset_dump() == []


@pytest.mark.parametrize("message,field", [
    ("interface_enable_disable", "enable_disable"),
    ("interface_scrub_set", "scrub_enable"),
    ("psample_enable", "enable"),
    ("rule_stats_set", "enable"),
    ("ipset_create", "is_ip6"),
    ("ipset_entry_add_del", "is_add"),
    ("scrub_config_set", "syn_cookie_enabled"),
    ("scrub_config_set", "dns_tc_enabled"),
    ("scrub_config_set", "udp_knock_enabled"),
    ("scrub_config_set", "tunnel_decap_enabled"),
])
def test_invalid_api_booleans(vpp_default, monkeypatch, message, field):
    vpp = vpp_default
    api = vpp.api
    index = vpp.pg0.sw_if_index
    set_id = api.fastacl_ipset_create(name="keep", is_ip6=False).set_id
    assert api.fastacl_interface_enable_disable(sw_if_index=index, enable_disable=False).retval == 0
    assert api.fastacl_interface_scrub_set(sw_if_index=index, scrub_enable=False).retval == 0
    assert api.fastacl_rule_stats_set(enable=False).retval == 0
    cfg = dict(syn_cookie_enabled=False, dns_tc_enabled=False, udp_knock_enabled=False,
               tunnel_decap_enabled=False, verified_ttl_sec=10, syn_dst_ipset_id=0xFFFFFFFF,
               dns_dst_ipset_id=0xFFFFFFFF, udp_knock_dst_ipset_id=0xFFFFFFFF,
               udp_knock_window_ms=100)
    assert api.fastacl_scrub_config_set(**cfg).retval == 0
    before = {cmd: vpp.cli(cmd) for cmd in ("show fastacl interface", "show fastacl sampling",
                                           "fastacl per-rule-stats", "show fastacl ipsets")}
    pack = BaseTypes.pack

    def pack_invalid_bool(self, value, *args):
        if self._type == "bool" and value == 2:
            return b"\x02"
        return pack(self, value, *args)

    monkeypatch.setattr(BaseTypes, "pack", pack_invalid_bool)
    args = {
        "interface_enable_disable": {"sw_if_index": index},
        "interface_scrub_set": {"sw_if_index": index},
        "ipset_create": {"name": "other"},
        "ipset_entry_add_del": {"set_id": set_id, "prefix": "192.0.2.0/24"},
        "scrub_config_set": {**cfg, "verified_ttl_sec": 11},
    }.get(message, {})
    reply = getattr(api, "fastacl_" + message)(**{**args, field: 2})
    assert reply.retval == -7  # VNET_API_ERROR_INVALID_VALUE (not a kernel psample error)
    assert {cmd: vpp.cli(cmd) for cmd in before} == before
    after = api.fastacl_scrub_config_get()
    assert {k: getattr(after, k) for k in cfg} == cfg


def test_invalid_api_indices_and_ipsets(vpp_default):
    vpp = vpp_default
    api = vpp.api
    bad = 99999
    interface = vpp.pg0.sw_if_index
    assert api.fastacl_interface_scrub_set(sw_if_index=interface, scrub_enable=False).retval == 0
    assert api.fastacl_interface_enable_disable(sw_if_index=bad, enable_disable=True).retval != 0
    assert api.fastacl_interface_scrub_set(sw_if_index=bad, scrub_enable=True).retval != 0
    reply = api.fastacl_interface_scrub_get(sw_if_index=bad)
    assert reply.retval != 0 and not reply.scrub_enable
    assert not api.fastacl_interface_scrub_get(sw_if_index=interface).scrub_enable
    assert "pg0" in vpp.cli("show fastacl interface")

    assert vpp.add_rule(1, make_api_match(proto=17), make_api_action(ACTION_DROP)) == 0
    assert api.fastacl_rule_del(rule_index=bad).retval != 0
    assert [r.order for r in vpp.dump_rules()] == [1]

    name = "x" * 63
    assert api.fastacl_ipset_create(name="", is_ip6=False).retval != 0
    created = api.fastacl_ipset_create(name=name, is_ip6=False)
    assert created.retval == 0
    assert api.fastacl_ipset_create(name=name, is_ip6=False).retval != 0
    set_id = created.set_id
    assert api.fastacl_ipset_del(set_id=bad).retval != 0
    assert api.fastacl_ipset_clear(set_id=bad).retval != 0
    assert api.fastacl_ipset_entry_add_del(set_id=bad, is_add=True, prefix="192.0.2.0/24").retval != 0
    assert api.fastacl_ipset_entry_add_del(set_id=set_id, is_add=True, prefix="2001:db8::/32").retval != 0
    prefix = {"address": "192.0.2.0", "len": 33}
    assert api.fastacl_ipset_entry_add_del(set_id=set_id, is_add=True, prefix=prefix).retval != 0
    assert [(s.set_id, s.name, s.n_entries) for s in api.fastacl_ipset_dump()] == [(set_id, name, 0)]

    fields = ("syn_cookie_enabled", "dns_tc_enabled", "udp_knock_enabled", "tunnel_decap_enabled",
              "verified_ttl_sec", "syn_dst_ipset_id", "dns_dst_ipset_id", "udp_knock_dst_ipset_id",
              "udp_knock_window_ms")
    previous = api.fastacl_scrub_config_get()
    cfg = {k: getattr(previous, k) for k in fields}
    for field in ("syn_dst_ipset_id", "dns_dst_ipset_id", "udp_knock_dst_ipset_id"):
        assert api.fastacl_scrub_config_set(**{**cfg, field: bad, "verified_ttl_sec": 42}).retval != 0
        after = api.fastacl_scrub_config_get()
        assert {k: getattr(after, k) for k in fields} == cfg


@pytest.mark.parametrize("predicate", [
    "dst 192.0.2.0/24 src6 2001:db8::/32", "src6 2001:db8::/32 dst 192.0.2.0/24",
    "dst6 2001:db8::/32 dst 192.0.2.0/24", "proto 256", "proto 4294967296",
    "dst-port 65536", "src-port 65536", "either-port 65536", "pkt-len 65536",
    "dst-port 90-80", "icmp-type 256", "icmp-code 256", "tcp-flags value 0x100 mask 0xff",
    "tcp-flags value 0 mask 0x100", "dscp 64", "ttl 256", "ip-id 65536", "vlan 65536",
    "substr example depth 65536", "fragment 0x101", "fragment flags 1 mask 0x101",
    "fragment 0x10", "fragment flags 17 mask 0xff",
    "offset l3 0 bytes 536870913 value 0", "offset payload 0 bytes 1 value 0x10000000000000000",
    "rate-pps 18446744073709551616", "rate-bps 18446744073709551616",
    "burst-pkts 4294967296", "burst-bytes 4294967296", "per-src-pps 4294967296",
    "per-src-burst 4294967296", "sample 4294967296", "ttl-sec 4294967296",
    "not action drop",
])
def test_cli_invalid_rule_leaves_state_unchanged(vpp_default, predicate):
    vpp = vpp_default
    rv, _ = vpp.cli_raw(f"fastacl rule add order 1 {predicate} action drop")
    assert rv != 0
    assert vpp.dump_rules() == []


@pytest.mark.parametrize("command", [
    "fastacl ipset create other typo",
    "fastacl ipset del keep typo",
    "fastacl ipset entry add keep 192.0.2.0/24 typo",
    "fastacl ipset entry add keep 192.0.2.0/256",
    "fastacl rule del all typo",
    "fastacl rule del {index} typo",
    "fastacl rule del {overflow_index}",
    "fastacl per-rule-stats disable typo",
])
def test_cli_invalid_suffix_and_ipset_prefix(vpp_default, command):
    vpp = vpp_default
    vpp.cli("fastacl ipset create keep  ")
    vpp.cli("fastacl rule add order 1 dst 192.0.2.0/24 action drop")
    index = vpp.dump_rules()[0].rule_index
    assert vpp.cli_raw(command.format(index=index, overflow_index=(1 << 32) + index))[0] != 0
    assert [r.rule_index for r in vpp.dump_rules()] == [index]
    assert [(s.name, s.n_entries) for s in vpp.api.fastacl_ipset_dump()] == [("keep", 0)]
    assert "enabled" in vpp.cli("fastacl per-rule-stats")


def test_cli_invalid_clear_preserves_counters(vpp_default):
    vpp = vpp_default
    vpp.send_and_capture([IP(src="198.18.0.1", dst="192.0.2.1") / UDP()])
    assert vpp.get_counters().total_processed == 1
    assert vpp.cli_raw("clear fastacl counters typo")[0] != 0
    assert vpp.get_counters().total_processed == 1


def test_cli_show_complete_rule(vpp_default):
    vpp = vpp_default
    vpp.cli("fastacl ipset create allowlist ip6")
    prefix = "2001:db8:1234:5678:9abc:def0:1234:5678/128"
    vpp.cli(f"fastacl rule add order 1 dst6 {prefix} not dst-set allowlist "
            "dst-port 1000-65535 src-port 1000-65535 offset payload 42 bytes 1 value 0xfe "
            "action redirect shadow set-dscp 63")
    shown = vpp.cli("show fastacl rules")
    assert prefix in shown
    assert "!@allowlist" in shown
    assert "off=payload+42/1B=0xfe" in shown
    assert "redirect(S)/d63" in shown


def test_cli_show_wide_values_not_truncated(vpp_default):
    """VPP's format() truncates to the field width: show output must pad instead."""
    vpp = vpp_default
    vpp.cli("fastacl ipset create an-ipset-name-thirty-characters-long")
    vpp.cli("fastacl rule add order 4294967295 dst 192.0.2.0/24 action permit sample 10000000 "
            "group 4294967295")
    rules = vpp.cli("show fastacl rules")
    assert "4294967295" in rules
    assert "an-ipset-name-thirty-characters-long" in vpp.cli("show fastacl ipsets")
    sampling = vpp.cli("show fastacl sampling")
    assert "1:10000000" in sampling
    assert "4294967295" in sampling


def test_documented_cli_examples(vpp_default):
    vpp = vpp_default
    doc = Path(__file__).resolve().parents[1] / "src/plugins/fastacl/fastacl.rst"
    commands = [line.strip().removeprefix("vpp# ") for line in doc.read_text().splitlines()
                if line.strip().startswith("vpp# ")]
    bridged = [vpp.cli("create loopback interface").strip() for _ in range(2)]
    routed = vpp.cli("create loopback interface").strip()
    on_bridged_ports = True
    for template in commands:
        if template.startswith("set interface ip address"):
            on_bridged_ports = False
        ports = bridged if on_bridged_ports else (routed, bridged[1])
        cmd = template.replace("TenGigabitEthernet0/0/0", ports[0])
        cmd = cmd.replace("TenGigabitEthernet0/0/1", ports[1])
        if cmd == "fastacl psample enable":
            rv, out = vpp.cli_raw(cmd)
            if rv:
                assert "psample netlink family not found" in out
        else:
            vpp.cli(cmd)


def test_batch_refused_for_memory_reports_table_too_big():
    """A batch that crosses the heap budget returns TABLE_TOO_BIG, and n_added
    still says how many entries went in."""
    table_too_big = -99  # VNET_API_ERROR_TABLE_TOO_BIG
    vpp = SmallMainHeapVPP(main_heap_size='192M', fastacl_stanza='tuple-merge off')
    vpp.start()
    try:
        # With tuple-merge off every prefix length needs a tuple of its own.
        entries = [dict(order=10, match=make_api_match(dst=f'10.0.0.0/{plen}'),
                        action=make_api_action(ACTION_DROP)) for plen in range(1, 33)]
        reply = vpp.api.fastacl_rule_add_batch(count=len(entries), rules=entries)
        assert reply.retval == table_too_big, reply
        assert 0 < reply.n_added < len(entries), reply
        added = sorted(r.match.dst_prefix_len for r in vpp.dump_rules())
        assert added == list(range(1, reply.n_added + 1))

        # Duplicates alone are not a memory refusal.
        reply2 = vpp.api.fastacl_rule_add_batch(count=2, rules=entries[:2])
        assert reply2.retval == 0 and reply2.n_added == 0, reply2

        # A refusal is reported even when other entries are duplicates or fit.
        fitting = dict(entries[0], order=20)
        reply3 = vpp.api.fastacl_rule_add_batch(count=3, rules=[entries[0], entries[-1], fitting])
        assert reply3.retval == table_too_big and reply3.n_added == 1, reply3
        assert len(vpp.dump_rules()) == len(added) + 1
    finally:
        vpp.stop()
