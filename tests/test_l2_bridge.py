# SPDX-License-Identifier: Apache-2.0
"""L2 bridged datapath tests (l2-input-ip4 / l2-input-ip6 -> fastacl-filter-l2)."""

from __future__ import annotations

from scapy.all import ARP, Ether, IP, IPv6, Raw, TCP, UDP

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    L2_DST_MAC,
    L2_SRC_MAC,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def test_l2_bridge_ipv4_and_ipv6_filtering(vpp: VPPInstance):
    # Drop IPv4 to 10.80.0.0/24 except .10 (permit)
    assert vpp.add_rule(10, make_api_match(dst="10.80.0.10/32"), make_api_action(ACTION_PERMIT)) == 0
    assert vpp.add_rule(20, make_api_match(dst="10.80.0.0/24"), make_api_action(ACTION_DROP)) == 0

    # Drop IPv6 TCP SYN to 2001:db8:l2 -> use valid hex 2001:db8:1200::/48
    assert vpp.add_rule(
        20,
        make_api_match(dst="2001:db8:1200::/48", proto=6, tcp_flags=(0x02, 0x02)),
        make_api_action(ACTION_DROP),
    ) == 0

    # Family-agnostic UDP/53 drop in L2 bridge
    assert vpp.add_rule(
        30,
        make_api_match(proto=17, dst_port=53),
        make_api_action(ACTION_DROP),
    ) == 0

    pkts = [
        IP(src="192.168.1.1", dst="10.80.0.10", ttl=64, id=1) / UDP(sport=1000, dport=80) / Raw(b"ok"),      # permit
        IP(src="192.168.1.1", dst="10.80.0.20", ttl=64, id=2) / UDP(sport=1000, dport=80) / Raw(b"drop"),    # drop
        IP(src="192.168.1.1", dst="10.81.0.1", ttl=64, id=3) / UDP(sport=1000, dport=53) / Raw(b"dns4"),     # drop (agnostic)
        IP(src="192.168.1.1", dst="10.81.0.1", ttl=64, id=4) / UDP(sport=1000, dport=80) / Raw(b"pass4"),    # pass
        IPv6(src="2001:db8:1::1", dst="2001:db8:1200::1", hlim=64, fl=5) / TCP(sport=1000, dport=443, flags="S"),  # drop
        IPv6(src="2001:db8:1::1", dst="2001:db8:1200::1", hlim=64, fl=6) / TCP(sport=1000, dport=443, flags="A"),  # pass
        IPv6(src="2001:db8:1::1", dst="2001:db8:9999::1", hlim=64, fl=7) / UDP(sport=1000, dport=53) / Raw(b"dns6"),  # drop
        # Non-IP Ethernet frame (ARP) -> must pass through L2 bridge untouched
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / ARP(psrc="10.80.0.20", pdst="10.80.0.1"),
    ]

    out = vpp.send_and_capture(pkts, mode="l2")

    v4_ids = [p[IP].id for p in out if IP in p]
    v6_fls = [p[IPv6].fl for p in out if IPv6 in p]
    arp_cnt = sum(1 for p in out if ARP in p)

    assert v4_ids == [1, 4]
    assert v6_fls == [6]
    assert arp_cnt == 1

    # Bridged frames must preserve original L2 MACs and TTL!
    for p in out:
        assert p[Ether].src == L2_SRC_MAC
        assert p[Ether].dst == L2_DST_MAC
        if IP in p:
            assert p[IP].ttl == 64


def test_l2_interface_disable_and_reenable(vpp: VPPInstance):
    assert vpp.add_rule(10, make_api_match(dst="10.82.0.0/24"), make_api_action(ACTION_DROP)) == 0

    pkt = IP(src="192.168.1.1", dst="10.82.0.1", ttl=64, id=1) / UDP(sport=1000, dport=80) / Raw(b"x")

    # Enabled -> dropped
    assert len(vpp.send_and_capture([pkt], mode="l2")) == 0

    # Disable via CLI -> passes through L2 bridge
    vpp.cli("set interface fastacl pg2 disable")
    assert len(vpp.send_and_capture([pkt], mode="l2")) == 1

    # Re-enable via CLI -> dropped again
    vpp.cli("set interface fastacl pg2 enable")
    assert len(vpp.send_and_capture([pkt], mode="l2")) == 0
