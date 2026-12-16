# SPDX-License-Identifier: Apache-2.0
"""Active scrub scope follows ingress, independently of fastacl rule filtering."""

from __future__ import annotations

from random import Random

import pytest
from scapy.all import Ether, IP, Raw, TCP, UDP

from vpp_harness import (
    ACTION_DROP,
    IPSET_NONE,
    L2_BRIDGE_DOMAIN,
    L2_DST_MAC,
    L2_SRC_MAC,
    L3_NEXTHOP_MAC,
    L3_SRC_MAC,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def _configure_scrub(vpp: VPPInstance, *, syn_cookie: bool = False, udp_knock: bool = False):
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=syn_cookie,
        dns_tc_enabled=False,
        udp_knock_enabled=udp_knock,
        tunnel_decap_enabled=False,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0


@pytest.mark.parametrize(
    "mode,scrub_enable,client",
    [
        pytest.param("l3", False, "192.0.2.20", id="l3-clean-scrub-off"),
        pytest.param("l3", True, "192.0.2.21", id="l3-default-scrub-on"),
        pytest.param("l2-xconnect", False, "192.0.2.24", id="l2-xconnect-clean-scrub-off"),
        pytest.param("l2", False, "192.0.2.22", id="l2-clean-scrub-off"),
    ],
)
def test_scrub_direction_tcp(vpp: VPPInstance, mode: str, scrub_enable: bool, client: str):
    if mode != "l2-xconnect":
        _check_tcp(vpp, mode, scrub_enable, client)
        return

    try:
        # Leave the bridge and re-arm fastacl after the mode change, which clears L2 feature bits.
        vpp.cli("set interface fastacl pg2 disable")
        vpp.cli("set interface l3 pg2")
        vpp.cli("set interface l3 pg3")
        vpp.cli("set interface l2 xconnect pg2 pg3")
        vpp.cli("set interface l2 xconnect pg3 pg2")
        vpp.cli("set interface fastacl pg2 enable")
        _check_tcp(vpp, "l2", scrub_enable, client)
    finally:
        vpp.cli("set interface fastacl pg2 disable")
        vpp.cli("set interface fastacl pg3 disable")
        vpp.cli(f"set interface l2 bridge pg2 {L2_BRIDGE_DOMAIN}")
        vpp.cli(f"set interface l2 bridge pg3 {L2_BRIDGE_DOMAIN}")
        vpp.cli(f"l2fib add {L2_DST_MAC} {L2_BRIDGE_DOMAIN} pg3 static")
        vpp.cli("set interface fastacl pg2 enable")
        vpp.cli("set interface fastacl pg3 scrub on")


def _check_tcp(vpp: VPPInstance, mode: str, scrub_enable: bool, client: str):
    server = "10.80.0.20"
    dirty, clean = (vpp.pg0, vpp.pg1) if mode == "l3" else (vpp.pg2, vpp.pg3)
    assert dirty is not None and clean is not None
    if mode == "l3":
        vpp.cli(f"set ip neighbor static {dirty.name} {client} {L3_SRC_MAC}")
        src_mac, dst_mac = L3_NEXTHOP_MAC, clean.mac
    else:
        src_mac, dst_mac = L2_DST_MAC, L2_SRC_MAC

    suffix = "" if scrub_enable else " scrub off"
    vpp.cli(f"set interface fastacl {clean.name} enable{suffix}")
    _configure_scrub(vpp, syn_cookie=True)

    syn = IP(src=client, dst=server) / TCP(sport=40000, dport=443, flags="S", seq=1000)
    [cookie] = vpp.send_and_capture([syn], mode=mode, capture_if=dirty.name)
    assert cookie[IP].src == server and cookie[IP].dst == client
    assert cookie[TCP].flags == "SA"
    assert cookie[TCP].ack == 1001

    ack = IP(src=client, dst=server) / TCP(
        sport=40000, dport=443, flags="A", seq=1001, ack=(cookie[TCP].seq + 1) & 0xFFFFFFFF
    )
    [rst] = vpp.send_and_capture([ack], mode=mode, capture_if=dirty.name)
    assert rst[TCP].flags & 0x04
    assert vpp.get_counters().syn_cookies_passed == 1

    # The verification RST is intentional; the client's next connection reaches the server.
    new_syn = IP(src=client, dst=server) / TCP(sport=40001, dport=443, flags="S", seq=2000)
    [forwarded] = vpp.send_and_capture([new_syn], mode=mode)
    assert forwarded[IP].dst == server
    assert forwarded[TCP].flags == "S" and forwarded[TCP].sport == 40001

    def send_return(flags, seq, payload=b""):
        packet = Ether(src=src_mac, dst=dst_mac) / IP(src=server, dst=client) / TCP(
            sport=443, dport=40001, flags=flags, seq=seq, ack=2001
        )
        if payload:
            packet /= Raw(payload)
        return vpp.send_and_capture([packet], mode=mode, in_if=clean.name, capture_if=dirty.name)

    failed_before = vpp.get_counters().syn_cookies_failed
    [synack] = send_return("SA", 3000)
    assert synack[IP].dst == client and synack[TCP].flags == "SA"

    if scrub_enable:
        # With the default scope, the server's plain ACK is mistaken for a cookie ACK.
        assert send_return("A", 3001) == []
        assert vpp.get_counters().syn_cookies_failed == failed_before + 1
        return

    client_data = IP(src=client, dst=server) / TCP(
        sport=40001, dport=443, flags="PA", seq=2001, ack=3001
    ) / Raw(b"client data")
    [forwarded] = vpp.send_and_capture([client_data], mode=mode)
    assert forwarded[IP].dst == server and bytes(forwarded[TCP].payload) == b"client data"

    [server_ack] = send_return("A", 3001)
    assert server_ack[IP].dst == client and server_ack[TCP].flags == "A"
    [server_data] = send_return("PA", 3001, b"server data")
    assert server_data[IP].dst == client and server_data[TCP].flags == "PA"
    assert bytes(server_data[TCP].payload) == b"server data"
    assert vpp.get_counters().syn_cookies_failed == failed_before


def test_scrub_direction_dirty_ingress_remains_protected(vpp: VPPInstance):
    assert vpp.pg0 is not None
    vpp.cli("set interface fastacl pg1 enable scrub off")
    _configure_scrub(vpp, syn_cookie=True)
    server = "10.80.0.30"
    clients = [f"198.18.0.{host}" for host in Random(0).sample(range(1, 255), 5)]
    syns = [
        IP(src=client, dst=server) / TCP(sport=41000, dport=443, flags="S", seq=1000)
        for client in clients
    ]

    assert vpp.send_and_capture(syns) == []
    cookies = vpp.send_and_capture(syns, capture_if=vpp.pg0.name)
    assert len(cookies) == len(clients)
    assert {p[IP].dst for p in cookies} == set(clients)
    assert all(p[IP].src == server and p[TCP].flags == "SA" and p[TCP].ack == 1001 for p in cookies)

    cookie = cookies[0]
    bad_ack = IP(src=cookie[IP].dst, dst=server) / TCP(
        sport=41000, dport=443, flags="A", seq=1001, ack=(cookie[TCP].seq + 99) & 0xFFFFFFFF
    )
    assert vpp.send_and_capture([bad_ack]) == []
    assert vpp.get_counters().syn_cookies_failed == 1


def test_scrub_direction_cli_and_api(vpp_default: VPPInstance):
    vpp = vpp_default
    assert vpp.pg1 is not None
    sw_if_index = vpp.pg1.sw_if_index

    def check_scrub(enabled):
        reply = vpp.api.fastacl_interface_scrub_get(sw_if_index=sw_if_index)
        assert reply.retval == 0 and reply.scrub_enable == enabled

    def shown_interfaces():
        states = {}
        for line in vpp.cli("show fastacl interface").splitlines():
            if line.strip() == "scrub off":
                states[name] = "off"
            else:
                name = line.strip()
                states[name] = "on"
        return states

    check_scrub(True)
    vpp.cli("set interface fastacl pg1 scrub off")
    assert "pg1" not in shown_interfaces()
    check_scrub(False)
    vpp.cli("set interface fastacl pg1 enable")
    assert shown_interfaces()["pg1"] == "off"
    vpp.cli("set interface fastacl pg1 scrub on")
    check_scrub(True)
    assert shown_interfaces()["pg1"] == "on"
    vpp.cli("set interface fastacl pg1 enable scrub off")
    check_scrub(False)
    assert shown_interfaces()["pg1"] == "off"
    vpp.cli("set interface fastacl pg1 disable")
    assert "pg1" not in shown_interfaces()
    vpp.cli("set interface fastacl pg1")
    assert shown_interfaces()["pg1"] == "off"

    for enabled in (True, False):
        reply = vpp.api.fastacl_interface_scrub_set(sw_if_index=sw_if_index, scrub_enable=enabled)
        assert reply.retval == 0
        check_scrub(enabled)
    assert vpp.api.fastacl_interface_scrub_set(sw_if_index=99999, scrub_enable=False).retval != 0
    assert vpp.api.fastacl_interface_scrub_get(sw_if_index=99999).retval != 0


def test_scrub_direction_interface_delete_clears_override(vpp_default: VPPInstance):
    api = vpp_default.api
    original = api.create_loopback(mac_address="00:00:00:00:00:00")
    assert original.retval == 0
    try:
        assert api.fastacl_interface_scrub_set(
            sw_if_index=original.sw_if_index, scrub_enable=False
        ).retval == 0
    finally:
        assert api.delete_loopback(sw_if_index=original.sw_if_index).retval == 0

    replacement = api.create_loopback(mac_address="00:00:00:00:00:00")
    assert replacement.retval == 0
    try:
        assert replacement.sw_if_index == original.sw_if_index
        reply = api.fastacl_interface_scrub_get(sw_if_index=replacement.sw_if_index)
        assert reply.retval == 0 and reply.scrub_enable
    finally:
        assert api.delete_loopback(sw_if_index=replacement.sw_if_index).retval == 0


def test_scrub_direction_udp_reply_and_rule_filtering(vpp: VPPInstance):
    assert vpp.pg0 is not None and vpp.pg1 is not None
    client = "192.0.2.23"
    vpp.cli(f"set ip neighbor static pg0 {client} {L3_SRC_MAC}")
    vpp.cli("set interface fastacl pg1 enable scrub off")
    _configure_scrub(vpp, udp_knock=True)

    reply = Ether(src=L3_NEXTHOP_MAC, dst=vpp.pg1.mac) / IP(src="10.80.0.40", dst=client) / UDP(
        sport=27015, dport=42000
    ) / Raw(b"udp reply")
    [forwarded] = vpp.send_and_capture([reply], in_if=vpp.pg1.name, capture_if=vpp.pg0.name)
    assert forwarded[IP].dst == client and bytes(forwarded[UDP].payload) == b"udp reply"
    assert vpp.get_counters().udp_knock_dropped == 0

    assert vpp.add_rule(10, make_api_match(dst=f"{client}/32"), make_api_action(ACTION_DROP)) == 0
    assert vpp.send_and_capture([reply], in_if=vpp.pg1.name, capture_if=vpp.pg0.name) == []
