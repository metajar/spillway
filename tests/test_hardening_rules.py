# SPDX-License-Identifier: Apache-2.0
"""Differential and lifecycle tests for the rule and IP-set tables."""

from __future__ import annotations

import random
import re
import time
from collections import Counter
from dataclasses import dataclass
from functools import cmp_to_key
from ipaddress import ip_address, ip_network

import pytest
from scapy.all import IP, IPv6, Raw, TCP, UDP, rdpcap, wrpcap

from vpp_harness import (
    ACTION_DROP, ACTION_PERMIT, ACTION_POLICE, ACTION_REDIRECT, IPSET_NONE, MATCH_DST_IPSET,
    MATCH_DST_PORT, MATCH_DST_PREFIX, MATCH_PROTO, MATCH_SRC_IPSET, MATCH_SRC_PORT,
    MATCH_SRC_PREFIX, VPPInstance, make_api_action, make_api_match,
)


def _cmp(a, b):
    return (a > b) - (a < b)


def _prefix_cmp(a, b):
    """fastacl_fs_prefix_cmp: order by the shared bits, then longer prefix first."""
    a, b = ip_network(a), ip_network(b)
    common = min(a.prefixlen, b.prefixlen)
    shift = a.max_prefixlen - common
    return (_cmp(int(a.network_address) >> shift, int(b.network_address) >> shift)
            or _cmp(b.prefixlen, a.prefixlen))


@dataclass(frozen=True)
class IPSet:
    set_id: int
    is_ip6: bool
    prefixes: tuple[str, ...]

    def __contains__(self, addr):
        return any(ip_address(addr) in ip_network(prefix) for prefix in self.prefixes)


@dataclass(frozen=True)
class Rule:
    order: int
    dst: str | None
    src: str | None
    proto: int | None
    port: tuple[int, int] | None
    action: int
    sport: tuple[int, int] | None = None
    dst_set: IPSet | None = None
    src_set: IPSet | None = None
    negate: int = 0

    def api_rule(self):
        return dict(
            order=self.order,
            match=make_api_match(
                dst=self.dst, src=self.src, proto=self.proto, dst_port=self.port,
                src_port=self.sport, negate_flags=self.negate, is_ip6=self.is_v6(),
                dst_ipset_id=self.dst_set and self.dst_set.set_id,
                src_ipset_id=self.src_set and self.src_set.set_id),
            action=make_api_action(self.action),
        )

    def is_v6(self):
        return (any(prefix and ':' in prefix for prefix in (self.dst, self.src))
                or any(s and s.is_ip6 for s in (self.dst_set, self.src_set)))

    def matches(self, dst, src, proto, sport, dport):
        # The family gate comes before any negation: a rule with addresses or
        # IP sets never matches the other family, however its fields are negated.
        if any((self.dst, self.src, self.dst_set, self.src_set)) and self.is_v6() != (':' in dst):
            return False

        def field(value, bit, test):
            return value is None or test() != bool(self.negate & bit)

        # sport/dport are None for packets without readable ports: the port test
        # is then false, so its negation is true.
        return (
            field(self.dst, MATCH_DST_PREFIX, lambda: ip_address(dst) in ip_network(self.dst))
            and field(self.src, MATCH_SRC_PREFIX, lambda: ip_address(src) in ip_network(self.src))
            and field(self.proto, MATCH_PROTO, lambda: proto == self.proto)
            and field(self.port, MATCH_DST_PORT,
                      lambda: dport is not None and self.port[0] <= dport <= self.port[1])
            and field(self.sport, MATCH_SRC_PORT,
                      lambda: sport is not None and self.sport[0] <= sport <= self.sport[1])
            and field(self.dst_set, MATCH_DST_IPSET, lambda: dst in self.dst_set)
            and field(self.src_set, MATCH_SRC_IPSET, lambda: src in self.src_set)
        )


def _precedence_cmp(a, b):
    """The plugin's order: fastacl_rule_precedence_cmp / fastacl_flowspec_cmp."""
    c = _cmp(a.order, b.order) or _cmp(a.is_v6(), b.is_v6()) or _cmp(a.negate, b.negate)
    for name, compare in (
        ('dst', _prefix_cmp), ('src', _prefix_cmp), ('proto', _cmp), ('port', _cmp),
        ('sport', _cmp), ('dst_set', lambda x, y: _cmp(x.set_id, y.set_id)),
        ('src_set', lambda x, y: _cmp(x.set_id, y.set_id)),
    ):
        x, y = getattr(a, name), getattr(b, name)
        # A rule that has the component sorts before one that does not.
        c = c or _cmp(x is None, y is None) or (0 if x is None else compare(x, y))
    return c


def _packet(dst, src, proto, port, packet_id, sport=12345, truncated=False):
    v6 = ':' in dst
    ip = IPv6(src=src, dst=dst, fl=packet_id) if v6 else IP(src=src, dst=dst, id=packet_id)
    if proto in (6, 17) and not truncated:
        return ip / (UDP if proto == 17 else TCP)(sport=sport, dport=port) / Raw(b'fastacl')
    if v6:
        ip.nh = proto
    else:
        ip.proto = proto
    # Too short to hold the two ports when truncated.
    return ip / Raw(b'fa' if truncated else b'fastacl!')


def _packet_id(packet):
    return packet[IP].id if IP in packet else packet[IPv6].fl


def _create_ipsets(vpp):
    """Two sets per family with overlapping, mixed-length entries."""
    sets = {False: [], True: []}
    for is_ip6, prefixes in (
        (False, ('10.90.0.0/30', '10.90.0.6/32', '198.18.0.2/31')),
        (False, ('10.90.0.4/31', '10.90.0.8/29', '10.90.0.1/32', '198.18.0.0/30', '198.18.0.5/32')),
        (True, ('2001:db8:90::/126', '2001:db8:90::6/128', '2001:db8:91::2/127')),
        (True, ('2001:db8:90::4/127', '2001:db8:90::8/125', '2001:db8:90::1/128',
                '2001:db8:91::/126', '2001:db8:91::5/128')),
    ):
        created = vpp.api.fastacl_ipset_create(name=f'diff{int(is_ip6)}-{len(sets[is_ip6])}', is_ip6=is_ip6)
        assert created.retval == 0
        for prefix in prefixes:
            assert vpp.api.fastacl_ipset_entry_add_del(
                set_id=created.set_id, is_add=True, prefix=prefix).retval == 0
        sets[is_ip6].append(IPSet(created.set_id, is_ip6, prefixes))
    return sets


def _random_rule(rng, destinations, sources, ipsets):
    family = rng.randrange(2)

    def address(prefixes):
        kind = rng.choices(('prefix', 'set', 'both'), (6, 3, 1))[0]
        return (rng.choice(prefixes[family]) if kind != 'set' else None,
                rng.choice(ipsets[bool(family)]) if kind != 'prefix' else None)

    dst, dst_set = address(destinations)
    src, src_set = address(sources)
    proto = rng.choice((None, 6, 17))
    port = rng.choice((None, None, (53, 53), (53, 80), (443, 443)))
    sport = rng.choice((None, None, None, (53, 53), (1000, 2000), (12345, 12345)))
    negate = 0
    for value, bit in ((dst, MATCH_DST_PREFIX), (src, MATCH_SRC_PREFIX), (proto, MATCH_PROTO),
                       (port, MATCH_DST_PORT), (sport, MATCH_SRC_PORT),
                       (dst_set, MATCH_DST_IPSET), (src_set, MATCH_SRC_IPSET)):
        if value is not None and rng.random() < 0.3:
            negate |= bit
    return Rule(rng.choice((10, 20, 30)), dst, src, proto, port,
                rng.choice((ACTION_DROP, ACTION_PERMIT)), sport, dst_set, src_set, negate)


@pytest.mark.parametrize('seed', [0xFA57AC1, 0x25A2606, 0x0DDF00D5, 0x5A2C0DE])
def test_randomized_rule_verdicts(vpp: VPPInstance, seed):
    """25 rule sets per seed/mode with 12 packets per set: 2,400 packets over
    200 random rule sets, kept well below the tuple-heap headroom limit."""
    rng = random.Random(seed)
    destinations = [
        [None, '10.90.0.0/24', '10.90.0.0/30', '10.90.0.2/32', '10.90.0.4/30', '10.90.0.7/32'],
        [None, '2001:db8:90::/64', '2001:db8:90::/126', '2001:db8:90::2/128',
         '2001:db8:90::4/126', '2001:db8:90::7/128'],
    ]
    sources = [
        [None, '198.18.0.0/24', '198.18.0.0/30', '198.18.0.2/32'],
        [None, '2001:db8:91::/64', '2001:db8:91::/126', '2001:db8:91::2/128'],
    ]
    ipsets = _create_ipsets(vpp)
    negated_winners, portless_negated_winners = 0, 0
    for round_num in range(25):
        assert vpp.api.fastacl_rule_del_all().retval == 0
        rules = []
        while len(rules) < 16:
            rule = _random_rule(rng, destinations, sources, ipsets)
            if all(_precedence_cmp(rule, other) for other in rules):
                rules.append(rule)

        batch = [rule.api_rule() for rule in rules]
        if round_num % 2:
            reply = vpp.api.fastacl_rule_add_batch(count=len(batch), rules=batch)
            assert reply.retval == 0 and reply.n_added == len(batch)
        else:
            for rule in batch:
                assert vpp.api.fastacl_rule_add(**rule).retval == 0

        packets, passed, decisions = [], [], []
        winner_counts = Counter()
        precedence = sorted(rules, key=cmp_to_key(_precedence_cmp))
        for packet_id in range(1, 13):
            is_v6 = packet_id % 2
            d, s = rng.randint(1, 9), rng.randint(1, 6)
            dst, src = (f'2001:db8:90::{d}', f'2001:db8:91::{s}') if is_v6 else (f'10.90.0.{d}', f'198.18.0.{s}')
            proto = rng.choice((6, 17, 6, 17, 47, 58 if is_v6 else 1))
            sport, port = rng.choice((53, 1024, 12345)), rng.choice((53, 80, 443, 8080))
            truncated = proto == 17 and rng.random() < 0.2
            packets.append(_packet(dst, src, proto, port, packet_id, sport, truncated))
            ports = (sport, port) if proto in (6, 17) and not truncated else (None, None)
            winner = next((rule for rule in precedence if rule.matches(dst, src, proto, *ports)), None)
            decisions.append((packet_id, dst, src, proto, *ports, winner))
            if winner is not None:
                winner_counts[winner] += 1
                negated_winners |= winner.negate
                if ports[0] is None:
                    portless_negated_winners |= winner.negate & (MATCH_DST_PORT | MATCH_SRC_PORT)
            if winner is None or winner.action == ACTION_PERMIT:
                passed.append(packet_id)

        scenario = f'seed={seed:#x}, rule set={round_num}'
        captured = sorted(map(_packet_id, vpp.send_and_capture(packets)))
        dumped = sorted(vpp.dump_rules(), key=lambda rule: rule.rule_index)
        counts = [(r, winner_counts[r], d.packet_count) for r, d in zip(rules, dumped, strict=True)]
        assert captured == passed, (scenario, [d for d in decisions if d[0] in set(captured) ^ set(passed)],
                                    [(r, n) for r, _, n in counts if n])
        mismatched = [(r, expected, actual) for r, expected, actual in counts if expected != actual]
        assert not mismatched, (scenario, mismatched, [d for d in decisions if any(d[-1] == m[0] for m in mismatched)])

    # The random draw really did decide packets through every negated field,
    # including negated ports on packets that have none.
    assert negated_winners == (MATCH_DST_PREFIX | MATCH_SRC_PREFIX | MATCH_PROTO | MATCH_DST_PORT
                               | MATCH_SRC_PORT | MATCH_DST_IPSET | MATCH_SRC_IPSET)
    assert portless_negated_winners == MATCH_DST_PORT | MATCH_SRC_PORT


@pytest.mark.parametrize('scope', ['syn', 'dns', 'udp_knock'])
def test_ipset_delete_rejects_scrub_reference(vpp_default: VPPInstance, scope):
    vpp = vpp_default
    created = vpp.api.fastacl_ipset_create(name='scrub_scope', is_ip6=False)
    assert created.retval == 0
    config = dict(
        syn_cookie_enabled=False, dns_tc_enabled=False, udp_knock_enabled=False,
        tunnel_decap_enabled=False, verified_ttl_sec=300, syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE, udp_knock_dst_ipset_id=IPSET_NONE, udp_knock_window_ms=5000,
    )
    try:
        config[f'{scope}_dst_ipset_id'] = created.set_id
        assert vpp.api.fastacl_scrub_config_set(**config).retval == 0
        assert vpp.api.fastacl_ipset_del(set_id=created.set_id).retval != 0
        assert any(s.set_id == created.set_id for s in vpp.api.fastacl_ipset_dump())
    finally:
        config[f'{scope}_dst_ipset_id'] = IPSET_NONE
        assert vpp.api.fastacl_scrub_config_set(**config).retval == 0
        vpp.api.fastacl_ipset_del(set_id=created.set_id)


def test_redirect_target_does_not_follow_reused_interface_index(vpp: VPPInstance):
    original = vpp.api.create_loopback()
    assert original.retval == 0
    index = original.sw_if_index
    replacement = None
    try:
        assert vpp.add_rule(10, make_api_match(dst='10.90.0.1/32'),
                            make_api_action(ACTION_REDIRECT, redirect_sw_if_index=index)) == 0
        assert vpp.api.delete_loopback(sw_if_index=index).retval == 0
        replacement = vpp.api.create_loopback()
        assert replacement.retval == 0 and replacement.sw_if_index == index
        rule, = vpp.dump_rules()
        assert rule.action.type == ACTION_DROP
        before = vpp.get_counters().total_dropped
        assert not vpp.send_and_capture([_packet('10.90.0.1', '198.18.0.1', 17, 53, 1)])
        assert vpp.get_counters().total_dropped == before + 1
    finally:
        if replacement is not None and replacement.retval == 0:
            vpp.api.delete_loopback(sw_if_index=replacement.sw_if_index)


def test_reused_rule_slot_has_fresh_per_source_bucket(vpp_default: VPPInstance):
    vpp = vpp_default
    match = make_api_match(dst='10.90.0.1/32')
    police = make_api_action(ACTION_POLICE, per_src_pps=1, per_src_burst=1)
    packets = [_packet('10.90.0.1', '198.18.0.1', 17, 53, i) for i in (1, 2)]
    assert vpp.add_rule(10, match, police) == 0
    assert list(map(_packet_id, vpp.send_and_capture(packets))) == [1]
    old, = vpp.dump_rules()
    assert vpp.api.fastacl_rule_del(rule_index=old.rule_index).retval == 0
    assert vpp.add_rule(20, match, police) == 0
    new, = vpp.dump_rules()
    assert new.rule_index == old.rule_index and new.generation != old.generation
    assert new.packet_count == 0
    assert list(map(_packet_id, vpp.send_and_capture(packets))) == [1]

    # The same must hold when the slot is recycled via rule_del_all.
    assert vpp.api.fastacl_rule_del_all().retval == 0
    assert vpp.add_rule(30, match, police) == 0
    again, = vpp.dump_rules()
    assert again.rule_index == new.rule_index and again.generation != new.generation
    assert list(map(_packet_id, vpp.send_and_capture(packets))) == [1]


def test_batch_add_validates_and_normalizes_like_single_adds(vpp: VPPInstance):
    """Batch entries get the same validation and IS_IP6 normalization as single adds."""
    created = vpp.api.fastacl_ipset_create(name='v6-members', is_ip6=True)
    assert created.retval == 0
    try:
        assert vpp.api.fastacl_ipset_entry_add_del(
            set_id=created.set_id, is_add=True, prefix='2001:db8:42::/64').retval == 0

        member = _packet('2001:db8:42::1', '2001:db8:91::1', 17, 53, 1)
        outsider = _packet('2001:db8:90::1', '2001:db8:91::1', 17, 53, 2)
        ipset_rule = dict(order=10, match=make_api_match(dst_ipset_id=created.set_id),
                          action=make_api_action(ACTION_PERMIT))
        catchall = dict(order=20, match=make_api_match(), action=make_api_action(ACTION_DROP))

        # An entry a single add would reject (bad prefix length, nonexistent IP
        # set) is rejected, and nothing from the batch may be half-applied.
        bad_plen = dict(order=30, match=make_api_match(dst='2001:db8:42::/64', dst_prefix_len=200),
                        action=make_api_action(ACTION_PERMIT))
        bad_ipset = dict(order=30, match=make_api_match(dst_ipset_id=4242),
                         action=make_api_action(ACTION_PERMIT))
        for bad in (bad_plen, bad_ipset):
            reply = vpp.api.fastacl_rule_add_batch(count=3, rules=[ipset_rule, catchall, bad])
            assert reply.retval != 0, reply
            assert not vpp.dump_rules()

        # Duplicate detection must see the normalized family: the second copy of
        # the same rule is rejected exactly like a second single add.
        reply = vpp.api.fastacl_rule_add_batch(count=2, rules=[ipset_rule, dict(ipset_rule)])
        assert reply.retval == 0 and reply.n_added == 1
        assert len(vpp.dump_rules()) == 1
        assert vpp.api.fastacl_rule_del_all().retval == 0

        # A normalized rule added by batch matches the same packets as when
        # the identical rules are added one by one.
        reply = vpp.api.fastacl_rule_add_batch(count=2, rules=[ipset_rule, catchall])
        assert reply.retval == 0 and reply.n_added == 2
        batch_passed = list(map(_packet_id, vpp.send_and_capture([member, outsider])))
        batch_counts = sorted(r.packet_count for r in vpp.dump_rules())
        assert vpp.api.fastacl_rule_del_all().retval == 0

        for rule in (ipset_rule, catchall):
            assert vpp.add_rule(**rule) == 0
        single_passed = list(map(_packet_id, vpp.send_and_capture([member, outsider])))
        single_counts = sorted(r.packet_count for r in vpp.dump_rules())

        # The set member is permitted; the catch-all drops everything else.
        assert batch_passed == single_passed == [1]
        assert batch_counts == single_counts == [1, 1]
    finally:
        assert vpp.api.fastacl_rule_del_all().retval == 0
        vpp.api.fastacl_ipset_del(set_id=created.set_id)


def test_table_capacity_rejection_is_atomic():
    vpp = VPPInstance(fastacl_stanza='tuple-merge off\n  max-rules 3\n  max-tuples 2\n  max-ipset-entries 2')
    vpp.start()
    try:
        drop = make_api_action(ACTION_DROP)
        ipv4 = make_api_match(dst='10.90.0.0/24')
        agnostic = make_api_match(proto=17)
        assert vpp.add_rule(10, ipv4, drop) == 0
        # A family-neutral rule would need two new tuples. Neither may be installed.
        assert vpp.add_rule(20, agnostic, drop) != 0
        assert 'tuples: 1' in vpp.cli('show fastacl tuples')
        assert [r.order for r in vpp.dump_rules()] == [10]
        assert vpp.api.fastacl_rule_del_all().retval == 0
        assert vpp.add_rule(20, agnostic, drop) == 0
        assert 'tuples: 2' in vpp.cli('show fastacl tuples')
        assert vpp.add_rule(30, agnostic, drop) == 0
        assert vpp.add_rule(40, agnostic, drop) == 0
        assert vpp.add_rule(50, agnostic, drop) != 0
        assert len(vpp.dump_rules()) == 3
        rule = next(r for r in vpp.dump_rules() if r.order == 20)
        assert vpp.api.fastacl_rule_del(rule_index=rule.rule_index).retval == 0
        assert vpp.add_rule(50, agnostic, drop) == 0

        for is_ip6, prefixes in [(False, ['10.0.0.1/32', '10.0.0.2/32', '10.0.0.3/32']),
                                 (True, ['2001:db8::1/128', '2001:db8::2/128', '2001:db8::3/128'])]:
            created = vpp.api.fastacl_ipset_create(name=f'limited{int(is_ip6)}', is_ip6=is_ip6)
            assert created.retval == 0

            def update(prefix, is_add=True):
                return vpp.api.fastacl_ipset_entry_add_del(
                    set_id=created.set_id, is_add=is_add, prefix=prefix,
                ).retval

            assert update(prefixes[0]) == update(prefixes[1]) == 0
            assert update(prefixes[0]) == 0  # Adding an existing entry is still idempotent.
            assert update(prefixes[2]) != 0
            assert update(prefixes[0], is_add=False) == 0
            assert update(prefixes[2]) == 0
            assert vpp.api.fastacl_ipset_clear(set_id=created.set_id).retval == 0
            assert update(prefixes[0]) == 0
            assert vpp.api.fastacl_ipset_del(set_id=created.set_id).retval == 0
    finally:
        vpp.stop()


class SmallMainHeapVPP(VPPInstance):
    """VPP with a reduced main heap, to drive the tuple headroom check."""

    def __init__(self, *, main_heap_size: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.main_heap_size = main_heap_size

    def _write_config(self) -> None:
        super()._write_config()
        text = self.vpp_conf.read_text()
        patched = text.replace('main-heap-size 256M', f'main-heap-size {self.main_heap_size}')
        assert patched != text
        self.vpp_conf.write_text(patched)


def test_tuple_bihash_heap_exhaustion_fails_cleanly():
    """Rule adds must stop with TABLE_TOO_BIG, not kill VPP, when the main heap
    cannot fit another tuple's bihash bucket array, and VPP must stay alive
    through later deletes and re-adds."""
    vpp = SmallMainHeapVPP(main_heap_size='192M', fastacl_stanza='tuple-merge off')
    vpp.start()
    try:
        table_too_big = -99  # VNET_API_ERROR_TABLE_TOO_BIG
        drop = make_api_action(ACTION_DROP)

        # One distinct dst prefix length per rule; with tuple-merge off each
        # creates its own compact (8_8) tuple, ~7.5 MiB of main heap apiece
        # at the default 65536 bihash buckets.
        added, rejected = [], None
        for plen in range(1, 33):
            rv = vpp.add_rule(10, make_api_match(dst=f'10.0.0.0/{plen}'), drop)
            if rv == 0:
                added.append(plen)
            else:
                rejected = (plen, rv)
                break
        assert rejected is not None, 'the heap fits every distinct mask: shrink main-heap-size'
        assert rejected[1] == table_too_big, rejected
        assert len(added) >= 4, added
        # The refused rule left the tables unchanged.
        assert len(vpp.dump_rules()) == len(added)

        # A batch entry that would need a new tuple is refused the same way, and
        # the reply says so; entries that fit an existing tuple are still added.
        fitting = dict(order=20, match=make_api_match(dst=f'10.0.0.0/{added[-1]}'), action=drop)
        refused = dict(order=20, match=make_api_match(dst=f'10.0.0.0/{rejected[0]}'), action=drop)
        reply = vpp.api.fastacl_rule_add_batch(count=2, rules=[fitting, refused])
        assert reply.retval == table_too_big and reply.n_added == 1, reply
        assert len(vpp.dump_rules()) == len(added) + 1

        # VPP is alive and the rules added before the refusal still match.
        assert vpp.proc is not None and vpp.proc.poll() is None
        dropped = _packet('10.0.0.1', '198.18.0.1', 17, 53, 1)   # inside 10.0.0.0/<plen>
        passed = _packet('203.0.113.5', '198.18.0.1', 17, 53, 2)   # no rule matches
        assert list(map(_packet_id, vpp.send_and_capture([dropped, passed]))) == [2]
        counters = vpp.get_counters()
        assert counters.total_processed == 2 and counters.total_dropped == 1

        # After deleting rules, adds needing a new tuple may succeed or fail
        # cleanly (freed buckets may not be reusable as one block), but VPP
        # must survive either way; an add into an existing tuple always works.
        deleted = sorted(vpp.dump_rules(), key=lambda r: r.rule_index)[:3]
        for rule in deleted:
            assert vpp.api.fastacl_rule_del(rule_index=rule.rule_index).retval == 0
        n_readded = 0
        for order, plen in [(10, rejected[0]), (10, deleted[0].match.dst_prefix_len), (30, added[-1])]:
            rv = vpp.add_rule(order, make_api_match(dst=f'10.0.0.0/{plen}'), drop)
            assert rv in (0, table_too_big), (plen, rv)
            assert vpp.proc.poll() is None
            n_readded += rv == 0
        assert rv == 0
        assert len(vpp.dump_rules()) == len(added) + 1 - 3 + n_readded

        dropped2 = _packet('10.0.0.1', '198.18.0.1', 17, 53, 3)
        passed2 = _packet('203.0.113.5', '198.18.0.1', 17, 53, 4)
        assert list(map(_packet_id, vpp.send_and_capture([dropped2, passed2]))) == [4]
        counters = vpp.get_counters()
        assert counters.total_processed == 4 and counters.total_dropped == 2
    finally:
        vpp.stop()


def test_tuple_heap_accounting_does_not_leak():
    """Freed tuples must return their bytes to the tuple budget: after delete-all
    or per-index deletes, exactly as many distinct tuples fit as before."""
    vpp = SmallMainHeapVPP(main_heap_size='192M', fastacl_stanza='tuple-merge off')
    vpp.start()
    try:
        table_too_big = -99  # VNET_API_ERROR_TABLE_TOO_BIG
        drop = make_api_action(ACTION_DROP)

        def fill():
            for plen in range(1, 33):
                rv = vpp.add_rule(10, make_api_match(dst=f'10.0.0.0/{plen}'), drop)
                if rv != 0:
                    assert rv == table_too_big, (plen, rv)
                    assert len(vpp.dump_rules()) == plen - 1
                    return plen - 1
            pytest.fail('the tuple budget fits every distinct mask: shrink main-heap-size')

        def delete_by_index():
            for rule in vpp.dump_rules():
                assert vpp.api.fastacl_rule_del(rule_index=rule.rule_index).retval == 0

        def delete_all():
            assert vpp.api.fastacl_rule_del_all().retval == 0

        fits = fill()
        assert fits >= 4, fits
        for delete in [delete_all, delete_by_index] * 3:
            delete()
            assert not vpp.dump_rules()
            assert fill() == fits, delete.__name__
        assert vpp.proc is not None and vpp.proc.poll() is None
    finally:
        vpp.stop()


def test_rule_fill_is_refused_before_the_main_heap_runs_out():
    """Rules count against the same heap budget as tuples: filling one tuple
    ends in TABLE_TOO_BIG, a rule needing a new tuple is then refused too, and
    deleting the rules makes room again."""
    vpp = SmallMainHeapVPP(main_heap_size='160M', fastacl_stanza='tuple-merge off')
    vpp.start()
    try:
        table_too_big = -99  # VNET_API_ERROR_TABLE_TOO_BIG
        drop = make_api_action(ACTION_DROP)
        new_tuple = make_api_match(dst='10.0.0.0/8')

        def fill():
            added = 0
            for batch in range(100):
                rules = [
                    dict(order=10, match=make_api_match(dst=f'11.{batch}.{i >> 8}.{i & 255}/32'), action=drop)
                    for i in range(1000)
                ]
                reply = vpp.api.fastacl_rule_add_batch(count=len(rules), rules=rules, _timeout=60)
                # The entries are all distinct, so only a full table leaves one out.
                assert reply.retval == (table_too_big if reply.n_added < len(rules) else 0), reply
                added += reply.n_added
                if reply.n_added < len(rules):
                    return added
            pytest.fail(f'{added} rules fit: shrink main-heap-size')

        fits = fill()
        assert fits >= 10000, fits
        assert vpp.add_rule(10, new_tuple, drop) == table_too_big
        assert vpp.add_rule(20, make_api_match(dst='11.0.0.1/32'), drop) == table_too_big
        assert vpp.proc is not None and vpp.proc.poll() is None

        # Single deletes keep the rule pool, so only part of the budget returns.
        for rule_index in range(fits):
            assert vpp.api.fastacl_rule_del(rule_index=rule_index).retval == 0
        assert vpp.add_rule(10, new_tuple, drop) == 0
        assert vpp.api.fastacl_rule_del_all().retval == 0
        assert fill() == fits

        for rule_index in range(fits):
            assert vpp.api.fastacl_rule_del(rule_index=rule_index).retval == 0
        assert fill() == fits
        assert vpp.proc.poll() is None
    finally:
        vpp.stop()


def test_ipset_entries_count_against_the_tuple_heap_budget():
    """A heap budget taken up by IP set entries refuses a rule needing a new
    tuple; flushing or deleting the set makes room again."""
    vpp = SmallMainHeapVPP(main_heap_size='128M', fastacl_stanza='tuple-merge off')
    vpp.start()
    try:
        table_too_big = -99  # VNET_API_ERROR_TABLE_TOO_BIG
        drop = make_api_action(ACTION_DROP)
        new_tuple = make_api_match(dst='10.0.0.0/8')
        created = vpp.api.fastacl_ipset_create(name='filler', is_ip6=False)
        assert created.retval == 0

        def load(lo, hi):
            # One API round trip per entry is too slow for this many.
            commands = vpp.tmpdir / 'ipset.cli'
            commands.write_text(''.join(
                f'fastacl ipset entry add filler 11.{i >> 16}.{(i >> 8) & 255}.{i & 255}/32\n'
                for i in range(lo, hi)
            ))
            assert vpp.api.cli_inband(cmd=f'exec {commands}', _timeout=120).retval == 0
            entries = {s.set_id: s.n_entries for s in vpp.api.fastacl_ipset_dump()}
            assert entries[created.set_id] == hi

        def admitted():
            rv = vpp.add_rule(10, new_tuple, drop)
            assert rv in (0, table_too_big), rv
            assert vpp.proc is not None and vpp.proc.poll() is None
            if rv == 0:
                assert vpp.api.fastacl_rule_del_all().retval == 0
            return rv == 0

        # An entry counts 192 bytes when a rule is added, but only 128 when entries
        # are: 10% more than the budget holds at 192 still fit.
        budget = re.search(r'main-heap budget: \d+ of (\d+) bytes', vpp.cli('show fastacl memory'))
        n_filler = int(budget[1]) * 11 // 10 // 192
        assert n_filler > 20000

        load(0, 20000)
        assert admitted()
        load(20000, n_filler)
        assert not admitted()

        assert vpp.api.fastacl_ipset_clear(set_id=created.set_id).retval == 0
        assert admitted()

        load(0, n_filler)
        assert not admitted()
        assert vpp.api.fastacl_ipset_del(set_id=created.set_id).retval == 0
        assert admitted()
    finally:
        vpp.stop()


class AllPluginsVPP(SmallMainHeapVPP):
    """Every packaged plugin beside fastacl, as the shipped startup.conf loads."""

    def _write_config(self) -> None:
        super()._write_config()
        text = self.vpp_conf.read_text()
        patched = text.replace('  plugin default { disable }\n', '').replace(
            f'path {self.plugin_dir}',
            f'path /usr/lib/x86_64-linux-gnu/vpp_plugins:{self.plugin_dir}',
        )
        assert patched.count('vpp_plugins:') == 1 and 'default { disable }' not in patched
        self.vpp_conf.write_text(patched)


def test_tuple_budget_allows_for_other_plugins():
    """The budget comes from the heap VPP really has left: with all packaged
    plugins loaded, filling it with tuples ends in TABLE_TOO_BIG, not a panic."""
    vpp = AllPluginsVPP(main_heap_size='512M', fastacl_stanza='tuple-merge off')
    vpp.start(timeout=60)
    try:
        table_too_big = -99  # VNET_API_ERROR_TABLE_TOO_BIG
        drop = make_api_action(ACTION_DROP)
        assert 'heap budget' in vpp.cli('show logging')

        prefixes = [f'10.0.0.0/{plen}' for plen in range(1, 33)]
        prefixes += [f'2001:db8::/{plen}' for plen in range(1, 129)]
        added = 0
        for prefix in prefixes:
            rv = vpp.add_rule(10, make_api_match(dst=prefix), drop)
            assert vpp.proc is not None and vpp.proc.poll() is None, (added, prefix)
            if rv != 0:
                break
            added += 1
        assert rv == table_too_big, (added, rv)
        assert added > 0
        assert len(vpp.dump_rules()) == added
    finally:
        vpp.stop()


def _stream_counts(vpp, names):
    rows = (line.split() for line in vpp.cli('show packet-generator').splitlines())
    return {row[0]: int(row[2]) for row in rows if row and row[0] in names}


def test_two_worker_rule_churn():
    """Replay continuously on both workers while main-thread API changes reuse rule slots."""
    vpp = VPPInstance(workers=2)
    vpp.start()
    try:
        assert 'vpp_wk_1' in vpp.cli('show threads')
        matches = [make_api_match(dst='10.90.0.1/32'), make_api_match(dst='10.90.0.2/32')]
        actions = [make_api_action(ACTION_PERMIT), make_api_action(ACTION_DROP)]
        for match, action in zip(matches, actions):
            assert vpp.add_rule(20, match, action) == 0
        assert vpp.add_rule(25, make_api_match(dst='10.90.0.3/32'), actions[0]) == 0
        assert vpp.api.fastacl_counters_clear().retval == 0
        assert vpp.add_rule(5, matches[1], make_api_action(ACTION_DROP, ttl_sec=1)) == 0

        capture = vpp.tmpdir / 'churn-out.pcap'
        vpp.cli(f'packet-generator capture pg1 pcap {capture}')
        stream_names = ('churn0', 'churn1')
        limit = 1800
        for worker, name in enumerate(stream_names):
            pcap = vpp.tmpdir / f'{name}.pcap'
            packets = [_packet(f'10.90.0.{i}', '198.18.0.1', 17, 53, 100 * worker + i) for i in (1, 2, 3)]
            wrpcap(str(pcap), [vpp.wrap_l3(p) for p in packets])
            vpp.cli(f'packet-generator new {{ name {name} worker {worker} rate 600 limit {limit} '
                    f'interface pg0 node ethernet-input pcap {pcap} }}')
            vpp.cli(f'packet-generator enable-stream {name}')

        initial = _stream_counts(vpp, stream_names)
        fillers = [dict(order=40, match=make_api_match(dst=f'10.91.0.{i}/32'), action=actions[1])
                   for i in range(128)]
        added = vpp.api.fastacl_rule_add_batch(count=len(fillers), rules=fillers)
        assert added.retval == 0 and added.n_added == len(fillers)
        for cycle in range(24):
            for order in (10, 30):
                # Same verdict throughout, but the winner changes as the transient
                # rules are reinstalled at new orders and reuse freed indices.
                transient = []
                for i, action in enumerate(('permit', 'drop'), start=1):
                    out = vpp.cli(f'fastacl rule add order {order} dst 10.90.0.{i}/32 action {action}')
                    match = re.search(r'rule index (\d+) added', out)
                    assert match, out
                    transient.append(int(match[1]))
                for index in transient:
                    assert vpp.api.fastacl_rule_del(rule_index=index).retval == 0
            if cycle == 3:
                progress = _stream_counts(vpp, stream_names)
                assert all(initial[name] < progress[name] < limit for name in stream_names), (initial, progress)

        deadline = time.monotonic() + 5
        while _stream_counts(vpp, stream_names) != dict.fromkeys(stream_names, limit):
            assert time.monotonic() < deadline
            time.sleep(0.01)
        rules = vpp.dump_rules()
        assert all(rule.order != 5 for rule in rules)
        canary = next(rule for rule in rules if rule.order == 25)
        assert canary.packet_count == 2 * limit // 3
        counters = vpp.get_counters()
        assert counters.total_processed == 2 * limit
        assert counters.total_dropped == 2 * limit // 3
        vpp.cli('packet-generator capture pg1 disable')
        assert Counter(p[IP].id for p in rdpcap(str(capture)) if IP in p) == dict.fromkeys((1, 3, 101, 103), limit // 3)
    finally:
        vpp.stop()


def test_two_worker_ipset_churn():
    """Churn IP-set entries while both workers match packets against the same hash."""
    vpp = VPPInstance(workers=2)
    vpp.start()
    try:
        assert 'vpp_wk_1' in vpp.cli('show threads')
        created = vpp.api.fastacl_ipset_create(name='churn-set', is_ip6=False)
        assert created.retval == 0

        def entry(prefix, is_add=True):
            return vpp.api.fastacl_ipset_entry_add_del(
                set_id=created.set_id, is_add=is_add, prefix=prefix).retval

        assert entry('10.90.0.1/32') == 0
        # Membership in the set permits; anything else falls through to the catch-all drop.
        assert vpp.add_rule(10, make_api_match(dst_ipset_id=created.set_id),
                            make_api_action(ACTION_PERMIT)) == 0
        assert vpp.add_rule(20, make_api_match(), make_api_action(ACTION_DROP)) == 0

        limit = 1800
        names = ('churn0', 'churn1')
        for worker, name in enumerate(names):
            pcap = vpp.tmpdir / f'{name}.pcap'
            packets = [_packet('10.90.0.1', '198.18.0.1', 17, 53, 100 * worker + i) for i in (1, 2)]
            wrpcap(str(pcap), [vpp.wrap_l3(p) for p in packets])
            vpp.cli(f'packet-generator new {{ name {name} worker {worker} rate 600 limit {limit} '
                    f'interface pg0 node ethernet-input pcap {pcap} }}')
            vpp.cli(f'packet-generator enable-stream {name}')

        # Grow and shrink unrelated /32s in the same hash the workers keep
        # matching against: resizes and pair frees must stay worker-safe.
        for cycle in range(6):
            for i in range(100):
                assert entry(f'10.90.1.{i}/32') == 0
            for i in range(100):
                assert entry(f'10.90.1.{i}/32', is_add=False) == 0

        deadline = time.monotonic() + 10
        while _stream_counts(vpp, names) != dict.fromkeys(names, limit):
            assert time.monotonic() < deadline
            time.sleep(0.01)
        counters = vpp.get_counters()
        assert counters.total_processed == 2 * limit
        assert counters.total_dropped == 0
    finally:
        vpp.stop()


def test_tuple_split_respects_max_tuples():
    """Chain splits must stop at the configured tuple budget instead of exceeding it."""
    vpp = VPPInstance(fastacl_stanza='tuple-merge on\n  max-tuples 3')
    vpp.start()
    try:
        # Five prefix-length classes sharing one masked key: the chain grows past the
        # split threshold and would keep spawning finer tuples without the cap.
        port = 100
        for plen in (24, 26, 28, 30, 32):
            for _ in range(8):
                assert vpp.add_rule(10, make_api_match(dst=f'10.90.0.0/{plen}', dst_port=(port, port)),
                                    make_api_action(ACTION_DROP)) == 0
                port += 1
        assert len(vpp.dump_rules()) == 40

        table = vpp.cli('show fastacl tuples')
        n_tuples = int(re.search(r'tuples: (\d+)', table).group(1))
        depths = [int(row.split()[9]) for row in table.splitlines() if re.match(r'\d+\s+0x', row)]
        assert n_tuples <= 3, table
        # The cap must actually have engaged: a chain deeper than the split threshold
        # had to be left unsplit.
        assert max(depths) > 16, table

        dropped = _packet('10.90.0.1', '198.18.0.1', 17, 105, 1)   # /24 rule
        dropped2 = _packet('10.90.0.0', '198.18.0.1', 17, 139, 2)  # /32 rule (dst is the /32 itself)
        passed = _packet('10.90.0.1', '198.18.0.1', 17, 999, 3)    # no rule matches
        assert list(map(_packet_id, vpp.send_and_capture([dropped, dropped2, passed]))) == [3]
    finally:
        vpp.stop()
