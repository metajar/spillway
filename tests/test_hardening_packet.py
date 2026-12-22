# SPDX-License-Identifier: Apache-2.0
"""Packet-path hardening tests: truncated/malformed frames stay safe, no rule bypass."""

from __future__ import annotations

import re
import time

import pytest
from scapy.all import (
    DNS,
    DNSQR,
    Dot1Q,
    Ether,
    GRE,
    ICMPv6MLReport2,
    IP,
    IPv6,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    Raw,
    TCP,
    UDP,
    VXLAN,
    rdpcap,
    wrpcap,
)

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    ACTION_POLICE,
    IPSET_NONE,
    L2_DST_MAC,
    L2_SRC_MAC,
    VPPInstance,
    make_api_action,
    make_api_match,
)


def _node_error_count(vpp: VPPInstance, node: str, reason: str, exact: bool = False) -> int:
    """Read one aggregate error counter of a fastacl node via `show errors`.

    `show errors` truncates long reasons at the column width, so pass a prefix
    short enough to survive it (or exact=True for short reasons).
    """
    for line in vpp.cli("show errors").splitlines():
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) >= 3 and parts[1] == node and (
            parts[2] == reason if exact else parts[2].startswith(reason)
        ):
            return int(parts[0])
    return 0


def _unparseable(vpp: VPPInstance, node: str = "fastacl-filter-l2") -> int:
    return _node_error_count(vpp, node, "packets passed (IP version not")


def _scrub_config(
    vpp: VPPInstance,
    *,
    syn_cookie: bool = False,
    dns_tc: bool = False,
    tunnel_decap: bool = False,
):
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=syn_cookie,
        dns_tc_enabled=dns_tc,
        udp_knock_enabled=False,
        tunnel_decap_enabled=tunnel_decap,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0


def _truncated(frame_l3: bytes, n: int) -> Ether:
    return Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x86DD) / Raw(frame_l3[:n])


def test_l2_truncated_ipv6_header_is_unparseable(vpp: VPPInstance):
    """IPv6 with fewer than 40 L3 bytes must not be parsed (addresses are past the end)."""
    assert vpp.add_rule(10, make_api_match(dst="2001:db8:dead::/48"), make_api_action(ACTION_DROP)) == 0

    full = IPv6(src="2001:db8:1::1", dst="2001:db8:dead::1", hlim=64) / TCP(
        sport=1000, dport=443, flags="S"
    )
    raw6 = bytes(full[IPv6])
    assert len(raw6) == 60

    before = _unparseable(vpp)
    # A complete IPv6 packet to the blocked prefix is dropped...
    out = vpp.send_and_capture([Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / full], mode="l2")
    assert len(out) == 0
    assert vpp.get_counters().total_dropped == 1
    # ...but 20..39-byte truncations of the very same packet stay unparsed: they
    # must never classify against stale buffer bytes as a fake IPv6 header.
    truncs = [_truncated(raw6, n) for n in (20, 28, 39)]
    out = vpp.send_and_capture(truncs, mode="l2", filter_mac=False)
    assert len(out) == 3
    assert _unparseable(vpp) - before == 3
    assert vpp.get_counters().total_dropped == 1

    # VPP is healthy afterwards.
    good = IPv6(src="2001:db8:1::1", dst="2001:db8:9999::1", hlim=64, fl=7) / UDP(
        sport=1000, dport=99
    )
    assert len(vpp.send_and_capture([good], mode="l2")) == 1


def test_l2_short_ipv4_frames_are_unparseable(vpp: VPPInstance):
    """IPv4 shorter than 20 bytes (including an empty L3 payload) never reaches the parser."""
    before = _unparseable(vpp)
    short = Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x0800) / Raw(b"\x45\x00\x00" + b"A" * 15)
    empty = Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x0800)
    out = vpp.send_and_capture([short, empty], mode="l2", filter_mac=False)
    assert len(out) == 2
    assert _unparseable(vpp) - before == 2
    assert vpp.get_counters().total_dropped == 0


def test_dscp_remark_skipped_on_oversized_ihl(vpp: VPPInstance):
    """A 20-byte IPv4 header claiming IHL=60 must not have its checksum rewritten."""
    assert vpp.add_rule(
        10, make_api_match(dst="10.84.0.5/32", proto=17), make_api_action(ACTION_PERMIT, set_dscp=46)
    ) == 0
    assert vpp.add_rule(
        20, make_api_match(dst="10.84.0.6/32", proto=17), make_api_action(ACTION_PERMIT, set_dscp=46)
    ) == 0

    # IHL=15 (60 bytes) but only 20 bytes actually present; dst is inside the real bytes.
    ihl60 = bytes(
        [0x4F, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 1, 0, 1, 10, 84, 0, 5]
    )
    control = IP(src="10.1.0.1", dst="10.84.0.6", tos=0x00) / UDP(sport=1111, dport=2222)

    out = vpp.send_and_capture(
        [Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x0800) / Raw(ihl60), control],
        mode="l2",
        filter_mac=False,
    )
    assert len(out) == 2
    # The truncated header keeps its original TOS: rewriting its 60-byte checksum
    # would read 40 bytes past the frame. Identify it by its raw version/IHL/TOS bytes.
    trunc = [p for p in out if bytes(p)[14:16] == b"\x4f\x00"]
    assert len(trunc) == 1
    assert bytes(trunc[0])[15] == 0x00  # tos unchanged
    # The well-formed control packet is remarked normally.
    ctrl = [p for p in out if IP in p and p[IP].dst == "10.84.0.6"][0]
    assert (ctrl[IP].tos >> 2) == 46


def _bridged(l3: bytes, ethertype: int = 0x0800) -> Ether:
    return Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=ethertype) / Raw(l3)


def _encap_ip(outer_proto: int, shim: bytes = b""):
    return lambda inner: _bridged(
        bytes(IP(src="10.1.1.1", dst="10.2.2.2", proto=outer_proto) / Raw(shim + inner))
    )


def _encap_vxlan(inner: bytes) -> Ether:
    return _bridged(
        bytes(
            IP(src="10.1.1.1", dst="10.2.2.2")
            / UDP(sport=55555, dport=4789)
            / VXLAN(vni=42)
            / Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=0x0800)
            / Raw(inner)
        )
    )


def _encap_ip6(inner: bytes) -> Ether:
    return _bridged(
        bytes(IPv6(src="2001:db8:1::1", dst="2001:db8:2::2", nh=4) / Raw(inner)), 0x86DD
    )


# Encapsulation -> inner bytes present. The inner header claims 60 bytes (IHL=15), so the
# bug needs inner_avail < 60 <= outer L3 length. The inner parser follows the inner version
# nibble, so "6in4" (protocol 41) can carry this IPv4 header; a real inner IPv6 header has a
# fixed length and never uses l3_avail.
_OVERSIZED_IHL_TUNNELS = {
    "vxlan": (_encap_vxlan, 20),
    "ipip": (_encap_ip(4), 44),
    "6in4": (_encap_ip(41), 44),
    "gre": (_encap_ip(47, b"\x00\x00\x08\x00"), 40),
    "gre-key": (_encap_ip(47, b"\x20\x00\x08\x00\x00\x00\x00\x2a"), 36),
    "ipv4-in-ipv6": (_encap_ip6, 20),
}


@pytest.mark.parametrize("tunnel", _OVERSIZED_IHL_TUNNELS)
def test_dscp_remark_skipped_on_decapped_oversized_ihl(vpp: VPPInstance, tunnel: str):
    """The IHL bound of a decapped packet is the inner length, not the outer one."""
    encap, present = _OVERSIZED_IHL_TUNNELS[tunnel]
    for order, dst in ((10, "10.84.0.5/32"), (20, "10.84.0.6/32")):
        assert vpp.add_rule(
            order, make_api_match(dst=dst, proto=17), make_api_action(ACTION_PERMIT, set_dscp=46)
        ) == 0
    _scrub_config(vpp, tunnel_decap=True)

    truncated = bytes(
        [0x4F, 0x00, 0x00, present, 0, 0, 0, 0, 64, 17, 0, 0, 10, 1, 0, 1, 10, 84, 0, 5]
    ) + b"\x01" * (present - 20)
    # Control: the same IHL=15, but all 60 header bytes are present.
    complete = bytes(
        IP(src="10.1.0.1", dst="10.84.0.6", options=[b"\x01" * 40])
        / UDP(sport=1111, dport=2222)
    )
    assert complete[0] == 0x4F
    sent = [encap(truncated), encap(complete)]
    assert len(sent[0]) - 14 >= 60

    out = [bytes(p) for p in vpp.send_and_capture(sent, mode="l2", filter_mac=False)]
    assert len(out) == 2
    # Both inner packets were peeled and matched their rule.
    assert [r.packet_count for r in vpp.dump_rules()] == [1, 1]
    # The truncated one is forwarded byte for byte.
    assert out[0] == bytes(sent[0])
    remarked = IP(out[1][-len(complete):])
    assert remarked.dst == "10.84.0.6" and remarked.tos >> 2 == 46
    checksum = remarked.chksum
    del remarked.chksum
    assert IP(bytes(remarked)).chksum == checksum


def test_decapped_ipv6_ext_header_walk_stops_at_inner_length(vpp: VPPInstance):
    """Bytes after the end of the outer packet never classify the inner IPv6 packet."""
    assert vpp.add_rule(
        10, make_api_match(proto=17, is_ip6=True), make_api_action(ACTION_DROP)
    ) == 0
    _scrub_config(vpp, tunnel_decap=True)

    def ip6(payload_length: int) -> bytes:
        return bytes(
            IPv6(src="2001:db8:1::1", dst="2001:db8:2::1", plen=payload_length)
            / IPv6ExtHdrHopByHop()
            / UDP(sport=1000, dport=53)
        )

    def sixin4(inner_len: int) -> Ether:
        # The inner header always claims 16 payload bytes and the frame carries them, but
        # the outer packet ends after inner_len bytes.
        return _bridged(
            bytes(IP(src="10.1.1.1", dst="10.2.2.2", proto=41, len=20 + inner_len) / Raw(ip6(16)))
        )

    # Only the hop-by-hop header is inside the packet: the UDP header is trailing junk.
    out = vpp.send_and_capture([_bridged(ip6(8), 0x86DD)], mode="l2", filter_mac=False)
    assert len(out) == 1  # the same packet without a tunnel
    out = vpp.send_and_capture([sixin4(48)], mode="l2", filter_mac=False)
    assert len(out) == 1
    # Controls: with the whole packet inside, both forms match.
    complete = [_bridged(ip6(16), 0x86DD), sixin4(56)]
    assert len(vpp.send_and_capture(complete, mode="l2", filter_mac=False)) == 0


def test_decapped_ipv6_short_first_header_has_no_ports(vpp: VPPInstance):
    """A UDP header cut short by the packet length is not parsed, tunnelled or not."""
    assert vpp.add_rule(
        10, make_api_match(proto=17, dst_port=53, is_ip6=True), make_api_action(ACTION_DROP)
    ) == 0
    _scrub_config(vpp, tunnel_decap=True)

    def ip6(payload_length: int) -> bytes:
        return bytes(
            IPv6(src="2001:db8:1::1", dst="2001:db8:2::1", plen=payload_length)
            / UDP(sport=1000, dport=53)
        )

    def sixin4(inner_len: int) -> Ether:
        return _bridged(
            bytes(IP(src="10.1.1.1", dst="10.2.2.2", proto=41, len=20 + inner_len) / Raw(ip6(8)))
        )

    out = vpp.send_and_capture([_bridged(ip6(4), 0x86DD)], mode="l2", filter_mac=False)
    assert len(out) == 1
    out = vpp.send_and_capture([sixin4(44)], mode="l2", filter_mac=False)
    assert len(out) == 1
    complete = [_bridged(ip6(8), 0x86DD), sixin4(48)]
    assert len(vpp.send_and_capture(complete, mode="l2", filter_mac=False)) == 0


@pytest.mark.parametrize("inner_version", (4, 6))
def test_decapped_chained_packet_length_match(vpp: VPPInstance, inner_version: int):
    """A pkt-len rule sees the full inner length when the packet spans several buffers."""
    if inner_version == 4:
        inner = IP(src="10.1.0.1", dst="10.84.0.5")
    else:
        inner = IPv6(src="2001:db8:1::1", dst="2001:db8:2::1")
    inner = bytes(inner / UDP(sport=1111, dport=2222) / Raw(b"z" * 3000))
    assert vpp.add_rule(
        10,
        make_api_match(proto=17, pkt_len=len(inner), is_ip6=inner_version == 6),
        make_api_action(ACTION_DROP),
    ) == 0
    _scrub_config(vpp, tunnel_decap=True)

    native = _bridged(inner, 0x0800 if inner_version == 4 else 0x86DD)
    assert len(vpp.send_and_capture([native], mode="l2", filter_mac=False)) == 0
    tunnelled = _encap_ip(4 if inner_version == 4 else 41)(inner)
    assert len(vpp.send_and_capture([tunnelled], mode="l2", filter_mac=False)) == 0
    assert vpp.get_counters().total_dropped == 2


@pytest.mark.parametrize("ip_version", (4, 6))
def test_syn_cookie_replies_to_chained_packets_carry_no_payload(vpp: VPPInstance, ip_version: int):
    """Challenge and RST replies end after the TCP header even for multi-buffer packets."""
    _scrub_config(vpp, syn_cookie=True)
    if ip_version == 4:
        ip = IP(src="10.60.0.9", dst="10.80.0.1")
    else:
        ip = IPv6(src="2001:db8:aa::1", dst="2001:db8:bb::1")
    reply_len = 14 + len(ip) + 20
    payload = Raw(b"y" * 3000)

    syn = ip / TCP(sport=40000, dport=443, flags="S", seq=1000) / payload
    replies = vpp.send_and_capture([syn], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(replies) == 1
    assert replies[0][TCP].flags == 0x12 and replies[0][TCP].ack == 1001
    assert len(bytes(replies[0])) == reply_len

    ack = ip / TCP(
        sport=40000, dport=443, flags="A", seq=1001, ack=replies[0][TCP].seq + 1
    ) / payload
    rsts = vpp.send_and_capture([ack], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(rsts) == 1
    assert rsts[0][TCP].flags & 0x04
    assert len(bytes(rsts[0])) == reply_len


@pytest.mark.parametrize("ip_version", (4, 6))
def test_dns_tc_reply_to_chained_query_is_well_formed(vpp: VPPInstance, ip_version: int):
    """A TC reply to a multi-buffer query has consistent lengths and a valid checksum."""
    _scrub_config(vpp, dns_tc=True)
    if ip_version == 4:
        ip = IP(src="10.60.0.9", dst="10.80.0.1")
    else:
        ip = IPv6(src="2001:db8:aa::1", dst="2001:db8:bb::1")
    query = ip / UDP(sport=40000, dport=53) / DNS(id=7, qd=DNSQR(qname="a.example")) / Raw(
        b"y" * 3000
    )
    replies = vpp.send_and_capture([query], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(replies) == 1
    reply = bytes(replies[0])
    l3 = replies[0].payload
    assert l3.src == ip.dst and l3.dst == ip.src
    assert l3[DNS].id == 7 and l3[DNS].qr == 1 and l3[DNS].tc == 1
    # Every length field agrees with the bytes sent.
    assert (l3.len if ip_version == 4 else 40 + l3.plen) == len(reply) - 14
    assert l3[UDP].len == len(reply) - 14 - len(ip)
    if ip_version == 6:
        checksum = l3[UDP].chksum
        rebuilt = IPv6(reply[14:])
        del rebuilt[UDP].chksum
        assert IPv6(bytes(rebuilt))[UDP].chksum == checksum
    else:
        assert l3[UDP].chksum == 0


@pytest.mark.parametrize("tunnel", ("ipip", "vxlan"))
@pytest.mark.parametrize("feature", ("syn-cookie", "dns-tc"))
def test_scrub_challenge_skips_tunnelled_packets(vpp: VPPInstance, feature: str, tunnel: str):
    """Tunnelled packets get no stateless reply: they are forwarded or follow their rule."""
    encap = {"ipip": _encap_ip(4), "vxlan": _encap_vxlan}[tunnel]
    _scrub_config(
        vpp, syn_cookie=feature == "syn-cookie", dns_tc=feature == "dns-tc", tunnel_decap=True
    )
    assert vpp.add_rule(
        10, make_api_match(dst="10.80.0.2/32"), make_api_action(ACTION_DROP)
    ) == 0

    def inner(dst: str) -> list[bytes]:
        ip = IP(src="10.60.0.9", dst=dst)
        if feature == "dns-tc":
            return [bytes(ip / UDP(sport=40000, dport=53) / DNS(id=7, qd=DNSQR(qname="a.example")))]
        # The ACK of a connection that was never challenged must not be dropped either.
        return [
            bytes(ip / TCP(sport=40000, dport=443, flags=flags, seq=1000, ack=ack))
            for flags, ack in (("S", 0), ("A", 5000))
        ]

    reason = "scrub challenge skipped"
    skipped = _node_error_count(vpp, "fastacl-filter-l2", reason)
    sent = [encap(packet) for packet in inner("10.80.0.1")]
    out = vpp.send_and_capture(sent, mode="l2", filter_mac=False)
    assert [bytes(p) for p in out] == [bytes(p) for p in sent]
    assert _node_error_count(vpp, "fastacl-filter-l2", reason) - skipped == len(sent)
    # Nothing is sent back to the client side.
    assert vpp.pg2 is not None
    assert vpp.send_and_capture(sent, mode="l2", capture_if=vpp.pg2.name, filter_mac=False) == []

    # A rule on the inner destination still decides.
    blocked = [encap(packet) for packet in inner("10.80.0.2")]
    assert vpp.send_and_capture(blocked, mode="l2", filter_mac=False) == []
    c = vpp.get_counters()
    assert c.total_dropped == len(blocked)
    assert c.syn_challenges_sent == c.syn_cookies_failed == c.dns_tc_sent == 0

    # Control: the same packet without a tunnel is still challenged.
    native = [_bridged(inner("10.80.0.1")[0])]
    replies = vpp.send_and_capture(native, mode="l2", capture_if=vpp.pg2.name, filter_mac=False)
    assert len(replies) == 1
    assert replies[0][IP].src == "10.80.0.1" and replies[0][IP].dst == "10.60.0.9"


def _checksummed_tunnel(tunnel: str, inner: bytes, ethertype: int) -> Ether:
    """Encapsulate with a valid outer UDP or GRE checksum."""
    l2 = Ether(src=L2_SRC_MAC, dst=L2_DST_MAC)
    if tunnel == "gre":
        return l2 / IP(src="10.1.1.1", dst="10.2.2.2") / GRE(
            chksum_present=1, proto=ethertype
        ) / Raw(inner)
    if tunnel == "vxlan-ipv6":
        outer = IPv6(src="2001:db8:a::1", dst="2001:db8:a::2")
    else:
        outer = IP(src="10.1.1.1", dst="10.2.2.2")
    return (
        l2
        / outer
        / UDP(sport=55555, dport=4789)
        / VXLAN(vni=42)
        / Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=ethertype)
        / Raw(inner)
    )


def _outer_checksum(frame: bytes) -> tuple[int, int]:
    """Return (checksum in the frame, checksum scapy computes for it)."""
    layer = GRE if GRE in Ether(frame) else UDP
    sent = Ether(frame)[layer].chksum
    rebuilt = Ether(frame)
    del rebuilt[layer].chksum
    return sent, Ether(bytes(rebuilt))[layer].chksum


def _remark_tunnelled(vpp: VPPInstance, tunnel: str, inner: bytes, is_ip6: bool) -> bytes:
    assert vpp.add_rule(
        10, make_api_match(proto=17, is_ip6=is_ip6), make_api_action(ACTION_PERMIT, set_dscp=46)
    ) == 0
    _scrub_config(vpp, tunnel_decap=True)
    frame = bytes(_checksummed_tunnel(tunnel, inner, 0x86DD if is_ip6 else 0x0800))
    sent, expected = _outer_checksum(frame)
    assert sent == expected != 0
    out = vpp.send_and_capture([Ether(frame)], mode="l2", filter_mac=False)
    assert len(out) == 1
    assert [r.packet_count for r in vpp.dump_rules()] == [1]
    result = bytes(out[0])
    assert len(result) == len(frame)
    remarked = result[-len(inner):]
    dscp = IPv6(remarked).tc >> 2 if is_ip6 else IP(remarked).tos >> 2
    assert dscp == 46
    return result


@pytest.mark.parametrize("tunnel", ("vxlan-ipv4", "vxlan-ipv6", "gre"))
@pytest.mark.parametrize("inner", ("ipv6", "ipv4-bad-checksum"))
def test_inner_dscp_remark_keeps_outer_checksum_valid(vpp: VPPInstance, tunnel: str, inner: str):
    """Remarking an inner header updates the outer UDP or GRE checksum that covers it.

    A valid inner IPv4 header is neutral by itself: its own checksum absorbs the change.
    """
    if inner == "ipv6":
        ip = IPv6(src="2001:db8:1::1", dst="2001:db8:2::1", tc=0x05, fl=0x12345)
    else:
        ip = IP(src="10.1.0.1", dst="10.84.0.5", tos=0x05, chksum=0x1234)
    packet = bytes(ip / UDP(sport=1111, dport=2222) / Raw(b"odd"))
    result = _remark_tunnelled(vpp, tunnel, packet, inner == "ipv6")
    sent, expected = _outer_checksum(result)
    assert sent == expected


def test_inner_dscp_remark_never_clears_outer_udp_checksum(vpp: VPPInstance):
    """An updated UDP checksum of zero is sent as 0xffff: zero would mean "none"."""

    def packet(tc: int, filler: int) -> bytes:
        return bytes(
            IPv6(src="2001:db8:1::1", dst="2001:db8:2::1", tc=tc)
            / UDP(sport=1111, dport=2222, chksum=1)
            / Raw(filler.to_bytes(2, "big"))
        )

    # Put the checksum of the remarked packet into the payload: the sum becomes zero.
    remarked = bytes(_checksummed_tunnel("vxlan-ipv4", packet(46 << 2, 0), 0x86DD))
    filler = _outer_checksum(remarked)[0]
    result = _remark_tunnelled(vpp, "vxlan-ipv4", packet(0, filler), True)
    assert _outer_checksum(result) == (0xFFFF, 0xFFFF)


def test_ipv6_claimed_length_does_not_wrap(vpp: VPPInstance):
    """IPv6 payload_length=65535 must not wrap pkt_len to 39 and hide the L4 header."""
    assert vpp.add_rule(10, make_api_match(proto=17, dst_port=53), make_api_action(ACTION_DROP)) == 0

    claimed = IPv6(src="2001:db8:1::9", dst="2001:db8:2::9", plen=65535) / UDP(
        sport=1000, dport=53
    ) / Raw(b"qqqq")
    honest = IPv6(src="2001:db8:1::9", dst="2001:db8:2::9", plen=12) / UDP(
        sport=1000, dport=53
    ) / Raw(b"qqqq")

    out = vpp.send_and_capture(
        [Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / claimed, Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / honest],
        mode="l2",
        filter_mac=False,
    )
    # The wrapped claim used to make pkt_len=39 < 40: no L4 parse, no match, and the
    # blocked UDP/53 packet leaked through the bridge.
    assert len(out) == 0
    c = vpp.get_counters()
    assert c.total_dropped == 2


def test_syn_cookie_ipv6_ext_header_reply(vpp: VPPInstance):
    """IPv6 SYN-cookie replies must be well-formed when the SYN carried extension headers."""
    _scrub_config(vpp, syn_cookie=True)

    syn = (
        IPv6(src="2001:db8:aa::1", dst="2001:db8:bb::1", hlim=64)
        / IPv6ExtHdrHopByHop()
        / TCP(sport=40000, dport=443, flags="S", seq=1000)
    )
    replies = vpp.send_and_capture([syn], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(replies) == 1
    synack = replies[0]
    # The reply must carry the TCP header directly after the fixed header: nh=TCP,
    # plen=20, no echoed extension headers (the old reply kept them and set plen=20,
    # so every real client parsed the ext header as TCP and dropped the challenge).
    assert IPv6ExtHdrHopByHop not in synack
    assert synack[IPv6].nh == 6
    assert synack[IPv6].plen == 20
    assert len(bytes(synack)) == 14 + 40 + 20
    assert synack[IPv6].src == "2001:db8:bb::1" and synack[IPv6].dst == "2001:db8:aa::1"
    assert synack[TCP].flags == 0x12 and synack[TCP].ack == 1001
    cookie = synack[TCP].seq
    assert vpp.get_counters().syn_challenges_sent == 1

    # Complete the challenge: the ACK validates the cookie and gets an RST back.
    ack = IPv6(src="2001:db8:aa::1", dst="2001:db8:bb::1", hlim=64) / TCP(
        sport=40000, dport=443, flags="A", seq=1001, ack=cookie + 1
    )
    rst_replies = vpp.send_and_capture([ack], mode="l3", capture_if=vpp.pg0.name, filter_mac=False)
    assert len(rst_replies) == 1
    rst = rst_replies[0]
    assert IPv6ExtHdrHopByHop not in rst
    assert rst[IPv6].nh == 6 and rst[IPv6].plen == 20
    assert rst[TCP].flags & 0x04
    assert vpp.get_counters().syn_cookies_passed == 1

    # The now-verified source reaches the protected server directly.
    syn2 = IPv6(src="2001:db8:aa::1", dst="2001:db8:bb::1", hlim=64) / TCP(
        sport=40001, dport=443, flags="S", seq=2000
    )
    forwarded = vpp.send_and_capture([syn2])
    assert len(forwarded) == 1
    assert forwarded[0][TCP].sport == 40001 and forwarded[0][TCP].flags == 0x02


def test_syn_cookie_reply_on_vlan_subinterface():
    """L3 challenge replies must rewind the full L2 header (eth + VLAN tag) on dot1q subifs."""
    inst = VPPInstance()
    inst.start()
    try:
        assert inst.pg0 is not None
        assert inst.cli_raw("create sub-interfaces pg0 10 dot1q 10 exact-match")[0] == 0
        inst.cli("set interface state pg0.10 up")
        inst.cli("set interface ip address pg0.10 192.0.3.1/24")
        out = inst.cli("show interface")
        m = re.search(r"^pg0\.10\s+(\d+)\s+up", out, re.M)
        assert m, out
        subif = int(m.group(1))

        r = inst.api.fastacl_interface_enable_disable(sw_if_index=subif, enable_disable=True)
        assert r.retval == 0
        _scrub_config(inst, syn_cookie=True)

        client_mac = "02:fe:aa:bb:cc:dd"
        tagged_syn = (
            Ether(src=client_mac, dst=inst.pg0.mac, type=0x8100)
            / Dot1Q(vlan=10)
            / IP(src="10.11.0.9", dst="10.80.0.7")
            / TCP(sport=40000, dport=443, flags="S", seq=1000)
        )
        replies = inst.send_and_capture(
            [tagged_syn], mode="l3", capture_if=inst.pg0.name, filter_mac=False
        )
        assert len(replies) == 1
        reply = replies[0]
        # The old code rewound exactly 14 bytes, so the reply was built from the middle
        # of the (18-byte) L2 header: garbage MACs and no usable VLAN tag.
        assert Dot1Q in reply and reply[Dot1Q].vlan == 10
        assert reply[Ether].dst == client_mac
        assert reply[Ether].src == inst.pg0.mac.lower()
        assert reply[IP].src == "10.80.0.7" and reply[IP].dst == "10.11.0.9"
        assert reply[TCP].flags == 0x12 and reply[TCP].ack == 1001
        cookie = reply[TCP].seq
        assert inst.get_counters().syn_challenges_sent == 1

        tagged_ack = (
            Ether(src=client_mac, dst=inst.pg0.mac, type=0x8100)
            / Dot1Q(vlan=10)
            / IP(src="10.11.0.9", dst="10.80.0.7")
            / TCP(sport=40000, dport=443, flags="A", seq=1001, ack=cookie + 1)
        )
        rsts = inst.send_and_capture(
            [tagged_ack], mode="l3", capture_if=inst.pg0.name, filter_mac=False
        )
        assert len(rsts) == 1
        assert Dot1Q in rsts[0] and rsts[0][Dot1Q].vlan == 10
        assert rsts[0][TCP].flags & 0x04
        assert inst.get_counters().syn_cookies_passed == 1

        # Verified source: the next tagged SYN is forwarded to pg1.
        tagged_syn2 = (
            Ether(src=client_mac, dst=inst.pg0.mac, type=0x8100)
            / Dot1Q(vlan=10)
            / IP(src="10.11.0.9", dst="10.80.0.7")
            / TCP(sport=40001, dport=443, flags="S", seq=2000)
        )
        forwarded = inst.send_and_capture(
            [tagged_syn2], mode="l3", capture_if=inst.pg1.name, filter_mac=False
        )
        assert len(forwarded) == 1
        assert forwarded[0][TCP].sport == 40001
    finally:
        inst.stop()


def test_gre_routing_bit_is_not_peeled(vpp: VPPInstance):
    """GRE with the routing bit set carries SREs of unknown length: never peel it."""
    assert vpp.add_rule(10, make_api_match(dst="10.70.0.0/24"), make_api_action(ACTION_DROP)) == 0
    _scrub_config(vpp, tunnel_decap=True)

    # GRE flags 0x4000 (routing present). The 4 bytes after the GRE header are SRE
    # bytes crafted to look like an IPv4 header to the blocked prefix; the real inner
    # packet (also to the blocked prefix) follows after them.
    fake_inner = bytes(
        [0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 70, 0, 9, 10, 70, 0, 1]
    )
    real_inner = bytes(
        IP(src="10.70.0.1", dst="10.70.0.9") / UDP(sport=1111, dport=2222) / Raw(b"inner")
    )
    gre_routing = IP(src="198.18.0.1", dst="10.0.0.9", proto=47) / Raw(
        b"\x40\x00\x08\x00" + fake_inner + real_inner
    )
    # Control: plain GRE (no routing bit) with the same real inner packet.
    gre_plain = IP(src="198.18.0.1", dst="10.0.0.9", proto=47) / Raw(
        b"\x00\x00\x08\x00" + real_inner
    )
    # The outer dst does not match the rule: the routing-GRE packet must not be
    # peeled into the fake SRE "header" (which the old code dropped on).
    out = vpp.send_and_capture([gre_routing, gre_plain])
    assert len(out) == 1
    assert IP in out[0] and out[0][IP].dst == "10.0.0.9"
    c = vpp.get_counters()
    assert c.total_dropped == 1
    assert c.total_processed == 2


def _dest_opt(next_header: int, size: int = 8) -> bytes:
    return bytes([next_header, size // 8 - 1, 1, size - 4]) + bytes(size - 4)


def _ip6_behind(n_headers: int, next_header: int, rest: bytes, fl: int, size: int = 8) -> IPv6:
    chain = b"".join(
        _dest_opt(60 if i < n_headers - 1 else next_header, size) for i in range(n_headers)
    )
    return IPv6(src="2001:db8:1::1", dst="2001:db8:e1::1", hlim=64, nh=60, fl=fl) / Raw(chain + rest)


def _ip6_fragment(next_header: int, data: bytes, fl: int, more: int = 1) -> IPv6:
    header = IPv6ExtHdrFragment(nh=next_header, offset=0, m=more, id=fl)
    return IPv6(src="2001:db8:1::1", dst="2001:db8:e1::1", hlim=64, fl=fl) / header / Raw(data)


def test_ipv6_transport_header_out_of_reach_is_dropped(vpp: VPPInstance):
    """A header chain longer than the parser follows never hides a packet from the rules."""
    assert vpp.add_rule(
        10, make_api_match(proto=17, dst_port=53, is_ip6=True), make_api_action(ACTION_DROP)
    ) == 0
    # A wide rule behind the port rule must not let the hidden port through either.
    assert vpp.add_rule(
        20, make_api_match(dst="2001:db8:e1::/48"), make_api_action(ACTION_PERMIT)
    ) == 0
    dns = bytes(UDP(sport=1000, dport=53) / Raw(b"dns-query"))
    web = bytes(UDP(sport=1000, dport=80) / Raw(b"web-query"))
    first_fragment = bytes([17, 0, 0, 1, 0, 0, 0, 7])
    later_fragment = bytes([17, 0, 0, 65, 0, 0, 0, 7])
    reason = "packets dropped (IPv6"

    hidden = [
        _ip6_behind(4, 17, dns, 1),
        _ip6_behind(7, 17, dns, 2),
        _ip6_behind(1, 17, dns, 3, size=240),
        _ip6_behind(3, 44, first_fragment + dns, 4),
        _ip6_behind(4, 17, web, 5),
        # First fragments that end before the ports, or inside the TCP header.
        _ip6_fragment(60, _dest_opt(17), 6),
        _ip6_fragment(60, _dest_opt(17, 128)[:16], 7),
        _ip6_fragment(6, bytes(TCP(sport=1000, dport=80, flags="S"))[:16], 8),
        # A jumbogram length with the data still there.
        IPv6(src="2001:db8:1::1", dst="2001:db8:e1::1", nh=0, plen=0, fl=9) / Raw(_dest_opt(17) + dns),
    ]
    before = _node_error_count(vpp, "fastacl-filter", reason)
    assert len(vpp.send_and_capture(hidden)) == 0
    assert _node_error_count(vpp, "fastacl-filter", reason) - before == len(hidden)
    assert vpp.get_counters().total_dropped == len(hidden)

    reachable = [
        _ip6_behind(3, 17, web, 11),
        _ip6_behind(1, 17, web, 12, size=128),
        _ip6_behind(3, 44, later_fragment + web, 13),  # no fragment but the first has ports
        _ip6_behind(4, 59, b"", 14),  # no next header
        _ip6_behind(4, 59, b"trailing", 15),
        _ip6_behind(1, 50, b"encrypted-payload", 16),
        _ip6_fragment(17, web, 17),
        _ip6_fragment(60, _dest_opt(6) + bytes(TCP(sport=1000, dport=80)), 18),
        _ip6_fragment(17, web, 19, more=0),
        _ip6_behind(1, 17, b"", 20),  # ends where the UDP header would start
    ]
    assert [p[IPv6].fl for p in vpp.send_and_capture(reachable)] == list(range(11, 21))
    assert len(vpp.send_and_capture([_ip6_behind(3, 17, dns, 31)])) == 0


def test_ipv6_header_chain_does_not_evade_syn_cookies_or_decap(vpp: VPPInstance):
    _scrub_config(vpp, syn_cookie=True, tunnel_decap=True)
    syn = bytes(TCP(sport=40000, dport=443, flags="S", seq=1000))
    assert len(vpp.send_and_capture([_ip6_behind(4, 6, syn, 1)])) == 0
    tunnelled = IP(src="10.1.1.1", dst="10.2.2.2", proto=41) / Raw(bytes(_ip6_behind(4, 6, syn, 2)))
    assert len(vpp.send_and_capture([tunnelled])) == 0


def test_malformed_packet_zoo_stays_up_and_blocks(vpp: VPPInstance):
    """One of every malformed class at once: no crash, blocked traffic never leaks."""
    assert vpp.add_rule(10, make_api_match(proto=17, dst_port=53), make_api_action(ACTION_DROP)) == 0
    assert vpp.add_rule(20, make_api_match(dst="10.90.0.0/24"), make_api_action(ACTION_DROP)) == 0

    raw6 = bytes(
        IPv6(src="2001:db8:1::1", dst="2001:db8:9999::1", hlim=64) / UDP(sport=1000, dport=99)
    )
    # IPv6 + HopByHop claiming a 2048-byte header but carrying almost nothing.
    hbh_huge = raw6[:4] + b"\x00\x10\x00" + raw6[7:40] + b"\x11\xff" + b"\x00" * 5
    # IPv4 with real 40 bytes of options.
    with_opts = Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / IP(
        src="10.91.0.1", dst="10.91.0.9", options=[b"\x01" + b"\x00" * 38]
    ) / UDP(sport=1234, dport=99)
    pkts = [
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x0800) / Raw(b"\x45\x00\x00" + b"A" * 16),  # 19B v4
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x0800),  # empty L3
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x0800) / Raw(  # IHL=60, 20B present
            bytes([0x4F, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 91, 0, 1, 10, 91, 0, 9])
        ),
        with_opts,  # valid IPv4 + 40B options
        _truncated(raw6, 39),  # truncated IPv6
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x86DD) / Raw(hbh_huge),  # ext chain overrun
        Ether(src=L2_SRC_MAC, dst=L2_DST_MAC, type=0x88A8)  # QinQ + inner IPv4
        / Dot1Q(vlan=100)
        / Dot1Q(vlan=200)
        / IP(src="10.92.0.1", dst="10.92.0.9")
        / UDP(sport=1234, dport=99),
        IP(src="10.93.0.1", dst="10.93.0.9", flags="MF", frag=8) / Raw(b"fragpayload"),  # non-first frag
        # Blocked controls: must never leak through any malformed path.
        IP(src="10.94.0.1", dst="10.90.0.9") / UDP(sport=1000, dport=99) / Raw(b"blocked-dst"),
        IPv6(src="2001:db8:1::1", dst="2001:db8:9999::1", hlim=64) / UDP(sport=1000, dport=53),
    ]

    before = _unparseable(vpp)
    out = vpp.send_and_capture(pkts, mode="l2", filter_mac=False)
    # 8 malformed/benign frames pass through the bridge; both blocked controls are dropped.
    assert len(out) == 8
    assert sum(1 for p in out if IP in p and p[IP].dst == "10.90.0.9") == 0
    assert sum(1 for p in out if UDP in p and p[UDP].dport == 53) == 0
    assert _unparseable(vpp) - before == 3  # 19B v4, empty L3, 39B v6
    c = vpp.get_counters()
    assert c.total_processed == 10
    assert c.total_dropped == 2

    # VPP is still healthy.
    good = IP(src="10.95.0.1", dst="10.95.0.9") / UDP(sport=1000, dport=99) / Raw(b"alive")
    assert len(vpp.send_and_capture([good], mode="l2")) == 1


def test_drop_paths_count_exactly_one_error(vpp: VPPInstance):
    """Each drop path increments exactly one node error counter via error-drop.

    The policer, per-source RL and scrub drop paths used to count their error
    twice: once through b->error/error-drop and once through an explicit
    vlib_node_increment_counter.
    """
    node = "fastacl-filter"

    # Rule drop: exactly one "packets dropped" count per packet.
    assert vpp.add_rule(10, make_api_match(dst="10.96.0.9/32"), make_api_action(ACTION_DROP)) == 0
    dropped = _node_error_count(vpp, node, "packets dropped", exact=True)
    pkts = [IP(src=f"10.1.1.{i}", dst="10.96.0.9") / UDP(sport=1, dport=2) for i in (1, 2)]
    assert len(vpp.send_and_capture(pkts)) == 0
    assert _node_error_count(vpp, node, "packets dropped", exact=True) - dropped == 2
    vpp.reset_fastacl()

    # Police drop: one POLICED count per dropped packet, and no extra "dropped" count.
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.96.0.10/32", proto=17),
        make_api_action(ACTION_POLICE, rate_pps=1, burst_packets=1),
    ) == 0
    policed = _node_error_count(vpp, node, "packets dropped by rate policer")
    dropped = _node_error_count(vpp, node, "packets dropped", exact=True)
    pkts = [IP(src="10.1.1.1", dst="10.96.0.10") / UDP(sport=1, dport=2) for _ in range(4)]
    out = vpp.send_and_capture(pkts)
    assert 1 <= len(out) <= 2
    assert _node_error_count(vpp, node, "packets dropped by rate policer") - policed == 4 - len(out)
    assert _node_error_count(vpp, node, "packets dropped", exact=True) - dropped == 0
    vpp.reset_fastacl()

    # Per-source RL drop: one PER_SRC_RL count per dropped packet.
    assert vpp.add_rule(
        10,
        make_api_match(dst="10.96.0.11/32", proto=17),
        make_api_action(ACTION_PERMIT, per_src_pps=1, per_src_burst=1),
    ) == 0
    per_src = _node_error_count(vpp, node, "packets dropped by per-source rate")
    pkts = [IP(src="10.1.9.9", dst="10.96.0.11") / UDP(sport=1, dport=2) for _ in range(4)]
    out = vpp.send_and_capture(pkts)
    assert 1 <= len(out) <= 2
    assert _node_error_count(vpp, node, "packets dropped by per-source rate") - per_src == 4 - len(out)
    vpp.reset_fastacl()

    # Scrub knock drop: one SCRUB_DROPPED count per dropped packet.
    r = vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=False,
        dns_tc_enabled=False,
        udp_knock_enabled=True,
        tunnel_decap_enabled=False,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    )
    assert r.retval == 0
    scrub_dropped = _node_error_count(vpp, node, "packets dropped by active scrub cha")
    knock = IP(src="10.13.7.7", dst="10.96.0.12") / UDP(sport=33333, dport=27015) / Raw(b"knock")
    assert len(vpp.send_and_capture([knock])) == 0
    assert _node_error_count(vpp, node, "packets dropped by active scrub cha") - scrub_dropped == 1


def _send_and_capture_worker(
    inst: VPPInstance, frames: list, worker: int, in_if: str, capture_if: str, timeout: float = 5.0
) -> list:
    """Send pre-built frames on a worker-pinned pg stream and capture on one interface."""
    inst._stream_seq += 1
    name = f"w{inst._stream_seq}"
    in_pcap = inst.tmpdir / f"{name}_in.pcap"
    out_pcap = inst.tmpdir / f"{name}_out.pcap"
    if out_pcap.exists():
        out_pcap.unlink()
    wrpcap(str(in_pcap), frames)
    inst.cli(f"packet-generator capture {capture_if} pcap {out_pcap}")
    inst.cli(
        f"packet-generator new {{ name {name} worker {worker} limit {len(frames)} "
        f"interface {in_if} node ethernet-input pcap {in_pcap} }}"
    )
    inst.cli(f"packet-generator enable-stream {name}")

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = next(
            (ln for ln in inst.cli("show packet-generator").splitlines() if ln.strip().startswith(name + " ")),
            "",
        )
        parts = line.split()
        if not line or (len(parts) >= 3 and parts[1].lower() in ("no", "disabled") and int(parts[2]) >= len(frames)):
            break
        time.sleep(0.005)
    else:
        raise RuntimeError(f"Timed out waiting for pg stream {name}")

    time.sleep(0.02)
    inst.cli(f"packet-generator capture {capture_if} disable")
    inst.cli(f"packet-generator delete {name}")
    if not out_pcap.exists() or out_pcap.stat().st_size == 0:
        return []
    # VPP reports its own IPv6 multicast groups (MLDv2) soon after an interface comes up.
    return [p for p in rdpcap(str(out_pcap)) if Ether in p and ICMPv6MLReport2 not in p]


def test_scrub_challenge_flow_on_worker_thread():
    """Per-worker scrub state (SYN cookie + verified table) works on a worker thread."""
    import os

    n_workers = 2 if (os.cpu_count() or 1) >= 3 else 1
    inst = VPPInstance(workers=n_workers)
    inst.start()
    try:
        assert inst.pg0 is not None and inst.pg1 is not None
        if n_workers >= 2:
            assert "vpp_wk_1" in inst.cli("show threads")
        _scrub_config(inst, syn_cookie=True)
        worker = 1  # first worker thread (thread index 1)

        syn = IP(src="10.60.0.7", dst="10.80.0.1") / TCP(sport=41000, dport=443, flags="S", seq=500)
        replies = _send_and_capture_worker(
            inst, [inst.wrap_l3(syn)], worker, inst.pg0.name, inst.pg0.name
        )
        assert len(replies) == 1
        assert replies[0][TCP].flags == 0x12 and replies[0][TCP].ack == 501
        cookie = replies[0][TCP].seq
        assert inst.get_counters().syn_challenges_sent == 1

        ack = IP(src="10.60.0.7", dst="10.80.0.1") / TCP(
            sport=41000, dport=443, flags="A", seq=501, ack=cookie + 1
        )
        rsts = _send_and_capture_worker(inst, [inst.wrap_l3(ack)], worker, inst.pg0.name, inst.pg0.name)
        assert len(rsts) == 1
        assert rsts[0][TCP].flags & 0x04
        assert inst.get_counters().syn_cookies_passed == 1

        syn2 = IP(src="10.60.0.7", dst="10.80.0.1") / TCP(sport=41001, dport=443, flags="S", seq=600)
        forwarded = _send_and_capture_worker(
            inst, [inst.wrap_l3(syn2)], worker, inst.pg0.name, inst.pg1.name
        )
        assert len(forwarded) == 1
        assert forwarded[0][TCP].sport == 41001
        c = inst.get_counters()
        assert c.syn_challenges_sent == 1
        assert c.syn_cookies_passed == 1
        assert c.syn_cookies_failed == 0
    finally:
        inst.stop()
