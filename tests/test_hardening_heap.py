# SPDX-License-Identifier: Apache-2.0
"""Heap limits: tables, rules and IP sets end in TABLE_TOO_BIG, never in a VPP
panic, whatever was added and deleted before."""

from __future__ import annotations

import random
import re
import resource
import time
from pathlib import Path

import pytest
from scapy.all import IP, UDP, wrpcap
from vpp_papi import VPPApiClient

from vpp_harness import (
    ACTION_DROP,
    ACTION_PERMIT,
    MATCH_IS_IP6,
    VPPInstance,
    make_api_action,
    make_api_match,
)

TABLE_TOO_BIG = -99  # VNET_API_ERROR_TABLE_TOO_BIG
DROP = make_api_action(ACTION_DROP)
# With tuple-merge off every entry is a tuple of its own: 64 tables of about
# 7.6 MiB (IPv4) and 128 of 6.6 MiB (IPv6).
V4_SHAPES = [{side: f'10.0.0.0/{plen}'} for side in ('dst', 'src') for plen in range(1, 33)]
V6_SHAPES = [{'dst': f'2001:db8::/{plen}'} for plen in range(1, 129)]


class HeapVPP(VPPInstance):
    """VPP with a given main heap (and stats segment) size."""

    def __init__(self, main_heap_size: str, *, statseg_size: str = '64M', **kwargs) -> None:
        super().__init__(**kwargs)
        self.main_heap_size = main_heap_size
        self.statseg_size = statseg_size

    def _write_config(self) -> None:
        super()._write_config()
        text = self.vpp_conf.read_text()
        assert 'main-heap-size 256M' in text and 'size 64M' in text
        text = text.replace('  size 64M', f'  size {self.statseg_size}')
        self.vpp_conf.write_text(text.replace('main-heap-size 256M', f'main-heap-size {self.main_heap_size}'))

    def add_shape(self, shape: dict) -> int:
        rv = self.add_rule(10, make_api_match(**shape), DROP)
        assert rv in (0, TABLE_TOO_BIG), (shape, rv)
        return rv

    def add_rules(self, n: int, first: int = 0) -> int:
        """Batch-add /32 rules first..n-1, all in one tuple, until refused."""
        added = first
        while added < n:
            rules = [
                dict(order=10, match=make_api_match(dst=f'11.{i >> 16}.{(i >> 8) & 255}.{i & 255}/32'), action=DROP)
                for i in range(added, min(n, added + 1000))
            ]
            reply = self.api.fastacl_rule_add_batch(count=len(rules), rules=rules, _timeout=60)
            added += reply.n_added
            if reply.retval:
                assert reply.retval == TABLE_TOO_BIG and reply.n_added < len(rules), reply
                break
            assert reply.n_added == len(rules), reply
        return added

    def entries(self, op: str, name: str, prefixes) -> int:
        """Run one `fastacl ipset entry` command per prefix, up to the first error."""
        commands = self.tmpdir / 'entries.cli'
        commands.write_text(''.join(f'fastacl ipset entry {op} {name} {p}\n' for p in prefixes))
        reply = self.api.cli_inband(cmd=f'exec {commands}', _timeout=300)
        return reply.retval

    def n_entries(self) -> dict[str, int]:
        return {s.name: s.n_entries for s in self.api.fastacl_ipset_dump()}

    def n_rules(self) -> int:
        """Rules per `show fastacl tuples`; a dump of a full table is too big."""
        rows = [line.split() for line in self.cli('show fastacl tuples').splitlines()]
        header = next(row for row in rows if row[:1] == ['id'])
        return sum(int(row[header.index('rules')]) for row in rows if row and row[0].isdigit())

    def add_cli(self, rule: str) -> int | None:
        """Add a rule on the CLI, which tells its index; None when it is refused."""
        rv, out = self.cli_raw(f'fastacl rule add {rule}')
        if rv:
            assert 'returned -99' in out, (rule, rv, out)
            return None
        return int(re.search(r'rule index (\d+) added', out)[1])

    def memory(self) -> dict[str, int]:
        """The figures of `show fastacl memory`, and what VPP really uses."""
        out = self.cli('show fastacl memory')
        found = re.search(
            r'tuple memory: (\d+) of (\d+) bytes used, (\d+) tuples, (\d+) mappings\s+'
            r'main-heap budget: (\d+) of (\d+) bytes used, (\d+) rules, (\d+) IP set entries', out)
        assert found, out
        names = ('used', 'limit', 'tuples', 'mappings', 'heap_used', 'heap_limit', 'rules', 'entries')
        status = Path(f'/proc/{self.proc.pid}/status').read_text()
        return dict(zip(names, map(int, found.groups())),
                    rss=int(re.search(r'VmRSS:\s+(\d+) kB', status)[1]) << 10,
                    main_heap=self.main_heap_used())

    def main_heap_used(self) -> int:
        value, unit = re.search(r'used: ([\d.]+)([KMG])', self.cli('show memory main-heap')).groups()
        return int(float(value) * (1 << {'K': 10, 'M': 20, 'G': 30}[unit]))

    def assert_filters(self) -> None:
        """The table still drops what a rule matches and passes the rest."""
        def packet(dst):
            return IP(src='198.18.0.1', dst=dst) / UDP(dport=53) / b'x'

        before = self.get_counters()
        out = self.send_and_capture([packet('11.0.0.1'), packet('203.0.113.5')])
        after = self.get_counters()
        assert [p[IP].dst for p in out] == ['203.0.113.5']
        assert after.total_dropped - before.total_dropped == 1


def _start(*args, **kwargs) -> HeapVPP:
    vpp = HeapVPP(*args, **kwargs)
    vpp.start(timeout=60)
    return vpp


def _v4(i: int) -> str:
    return f'12.{i >> 16}.{(i >> 8) & 255}.{i & 255}/32'


def _v6(i: int) -> str:
    return f'2001:db8:{i >> 16:x}:{i & 0xffff:x}::/64'


def test_freed_tables_make_room_for_tables_of_another_size():
    """IPv4 and IPv6 tables alternate, the IPv6 ones are deleted, and
    IPv4 tables take the bytes. No hole is as large as an IPv4 table."""
    vpp = _start('512M', fastacl_stanza='tuple-merge off')
    try:
        pairs = 0
        while vpp.add_shape(V4_SHAPES[pairs]) == 0 and vpp.add_shape(V6_SHAPES[pairs]) == 0:
            pairs += 1
        assert pairs >= 20, pairs
        deleted = [r for r in vpp.dump_rules() if r.match.flags & MATCH_IS_IP6]
        for rule in deleted:
            assert vpp.api.fastacl_rule_del(rule_index=rule.rule_index).retval == 0

        first = len(vpp.dump_rules())
        added = 0
        for shape in V4_SHAPES[first:]:
            if vpp.add_shape(shape):
                break
            added += 1
        # 6.5 MiB per table came back and 7.7 MiB is needed for each new one.
        assert added >= len(deleted) * 65 // 77, (added, len(deleted))
        assert len(vpp.dump_rules()) == first + added
    finally:
        vpp.stop()


@pytest.mark.parametrize('heap,cycles', [('256M', 40), ('512M', 20), ('1G', 12)])
def test_tuple_shape_churn(heap, cycles):
    """Fill with distinct shapes until refused, delete all, some or most
    of them in random order, and repeat, with IP sets coming and going. Then
    tables of one size take the place of another's. The capacity stays the same
    to the end."""
    rng = random.Random(1)
    vpp = _start(heap, fastacl_stanza='tuple-merge off')
    shapes = V4_SHAPES[:32] + V6_SHAPES

    def fill(order):
        for n, shape in enumerate(order):
            if vpp.add_rule(10, make_api_match(**shape), DROP) == TABLE_TOO_BIG:
                return n
        pytest.fail('every shape fits: shrink main-heap-size')

    try:
        capacity = fill(shapes)
        assert vpp.api.fastacl_rule_del_all().retval == 0
        for cycle in range(cycles):
            order = shapes[:]
            rng.shuffle(order)
            for n, shape in enumerate(order):
                # Shapes left by the last cycle answer ENTRY_ALREADY_EXISTS.
                if vpp.add_rule(10, make_api_match(**shape), DROP) == TABLE_TOO_BIG:
                    break
                if rng.random() < 0.3:
                    vpp.api.fastacl_ipset_create(name=f's{cycle}-{n}', is_ip6=False)
            rules = vpp.dump_rules()
            assert len(rules) >= capacity * 8 // 10
            rng.shuffle(rules)
            if cycle % 4 == 0:
                assert vpp.api.fastacl_rule_del_all().retval == 0
            else:
                for rule in rules[: len(rules) if cycle % 4 == 1 else len(rules) * 2 // 3]:
                    assert vpp.api.fastacl_rule_del(rule_index=rule.rule_index).retval == 0
            for ipset in vpp.api.fastacl_ipset_dump():
                if rng.random() < 0.7:
                    assert vpp.api.fastacl_ipset_del(set_id=ipset.set_id).retval == 0
        assert vpp.api.fastacl_rule_del_all().retval == 0

        # The holes the IPv6 tables leave among the IPv4 ones hold no IPv4 table.
        for _ in range(8):
            first = [shape for pair in zip(V4_SHAPES[:20], V6_SHAPES) for shape in pair]
            for shape in first + V4_SHAPES[20:]:
                if vpp.add_shape(shape):
                    break
            for rule in vpp.dump_rules():
                if rule.match.flags & MATCH_IS_IP6:
                    assert vpp.api.fastacl_rule_del(rule_index=rule.rule_index).retval == 0
            for shape in V4_SHAPES[len(vpp.dump_rules()):]:
                if vpp.add_shape(shape):
                    break
            assert vpp.api.fastacl_rule_del_all().retval == 0
        assert fill(shapes) == capacity
        assert vpp.proc is not None and vpp.proc.poll() is None
    finally:
        vpp.stop()


def _churn_commands(first: int, cycles: int, n_kept: int) -> str:
    """CLI commands that add and delete four tuples per cycle, one of each key
    width, with ports, TTLs and per-source limits. The deletes free the rule
    slots in an order that gives the next cycle the same indices."""
    lines = []
    for c in range(first, first + cycles):
        v4, v6, proto = 8 + c % 25, 16 + c % 113, 6 if c % 2 else 17
        lines += [
            f'fastacl rule add order 50 dst 10.{c % 250}.0.0/{v4} proto {proto} dst-port {1 + c % 60000} '
            'action drop ttl-sec 3600',
            f'fastacl rule add order 50 dst6 2001:db8:{c % 9999:x}::/{v6} action police rate-pps 100 per-src-pps 5',
            f'fastacl rule add order 50 src 10.0.{c % 250}.0/{v4} dst 10.1.0.0/{40 - v4} proto {proto} action drop',
            f'fastacl rule add order 50 src6 2001:db8::/{v6} dst6 2001:db8:1::/{144 - v6} action drop ttl-sec 3600',
        ]
        lines += [f'fastacl rule del {n_kept + i}' for i in (3, 2, 1, 0)]
    return '\n'.join(lines) + '\n'


@pytest.mark.parametrize('workers', [0, 2])
def test_memory_is_flat_over_thousands_of_tuple_cycles(workers):
    """2000 cycles of four tuples each, and every 250 cycles a fill with tables
    of two sizes until refused. Neither the main heap nor the mappings
    nor VPP's resident memory grow after the first round."""
    vpp = _start('512M', workers=workers, fastacl_stanza='tuple-merge off')
    try:
        assert vpp.api.fastacl_ipset_create(name='kept', is_ip6=False).retval == 0
        assert vpp.entries('add', 'kept', map(_v4, range(20000))) == 0
        for rule in (
            'order 10 dst 11.0.0.1/32 action drop',
            'order 20 dst-set kept action drop',
            'order 30 dst 10.99.0.0/16 action police rate-pps 1000 per-src-pps 10 ttl-sec 3600',
        ):
            vpp.cli(f'fastacl rule add {rule}')
        kept = len(vpp.dump_rules())

        def fill() -> int:
            """IPv4 and IPv6 tables alternate, the IPv6 ones go, IPv4 ones take
            their place. Returns how many tables fit."""
            def add(shapes):
                indices = []
                for shape in shapes:
                    (side, prefix), = shape.items()
                    index = vpp.add_cli(f"order 60 {side}{'6' if ':' in prefix else ''} {prefix} action drop")
                    if index is None:
                        break
                    indices.append(index)
                return indices

            # No /16: the kept police rule has that shape.
            v4 = [shape for shape in V4_SHAPES if shape != {'dst': '10.0.0.0/16'}]
            first = add([shape for pair in zip(v4[:20], V6_SHAPES) for shape in pair])
            second = add(v4[20:])
            for index in sorted(first[1::2], reverse=True):
                assert vpp.api.fastacl_rule_del(rule_index=index).retval == 0
            third = add(v4[20 + len(second):])
            total = len(first) + len(second) + len(third)
            for index in sorted(set(first[::2] + second + third), reverse=True):
                assert vpp.api.fastacl_rule_del(rule_index=index).retval == 0
            return total

        rounds = []
        commands = vpp.tmpdir / 'churn.cli'
        for first in range(0, 2000, 250):
            fits = fill()
            commands.write_text(_churn_commands(first, 250, kept))
            assert vpp.api.cli_inband(cmd=f'exec {commands}', _timeout=120).retval == 0
            assert len(vpp.dump_rules()) == kept
            rounds.append((fits, vpp.memory()))
        print(f'\n## workers {workers}: first {rounds[0]} last {rounds[-1]}')

        fits, start = rounds[0]
        for n, now in rounds[1:]:
            assert n == fits
            for figure in ('used', 'mappings', 'heap_used', 'rules', 'entries'):
                assert now[figure] == start[figure], (figure, start, now)
            assert abs(now['main_heap'] - start['main_heap']) < 1 << 20, (start, now)
            assert abs(now['rss'] - start['rss']) < 8 << 20, (start, now)
        vpp.assert_filters()
    finally:
        vpp.stop()


def test_full_tuple_memory_refuses_rules_and_keeps_filtering():
    """tuple-memory ends new tuples and more rules in a tuple alike, whatever the
    main heap has left, and the rules installed before still match packets."""
    vpp = _start('512M', fastacl_stanza='tuple-merge off\n  tuple-memory 64M')

    def assert_tables(plens):
        before = vpp.get_counters().total_dropped
        sent = [IP(src='198.18.0.1', dst=f'{plen}.0.0.1') / UDP(dport=53) / b'x' for plen in plens]
        passed = IP(src='198.18.0.1', dst='203.0.113.5') / UDP(dport=53) / b'x'
        assert [p[IP].dst for p in vpp.send_and_capture([*sent, passed])] == ['203.0.113.5']
        assert vpp.get_counters().total_dropped - before == len(plens)

    def add(plen):
        rv = vpp.add_rule(10, make_api_match(dst=f'{plen}.0.0.0/{plen}'), DROP)
        assert rv in (0, TABLE_TOO_BIG), rv
        return rv == 0

    try:
        plens = [plen for plen in range(24, 10, -1) if add(plen)]
        assert 4 <= len(plens) < 14, plens
        full = vpp.memory()
        assert full['limit'] == 64 << 20 and full['tuples'] == len(plens)
        assert_tables(plens)

        # What is left holds no table, but it does hold rules of a known shape.
        added = 0
        while True:
            rules = [dict(order=20, match=make_api_match(dst=f'100.{i >> 8}.{i & 255}.0/24'), action=DROP)
                     for i in range(added, added + 1000)]
            reply = vpp.api.fastacl_rule_add_batch(count=len(rules), rules=rules)
            added += reply.n_added
            if reply.retval:
                assert reply.retval == TABLE_TOO_BIG
                break
        now = vpp.memory()
        assert added > 1000 and now['limit'] - 1024 < now['used'] <= now['limit'], (added, now)
        assert now['heap_used'] < now['heap_limit'] // 2
        assert not add(9)
        assert vpp.add_rule(20, make_api_match(dst='99.0.0.0/24'), DROP) == TABLE_TOO_BIG
        assert_tables(plens)

        # A freed tuple makes room for another one.
        gone = plens.pop()
        index = next(d.rule_index for d in vpp.dump_rules() if d.match.dst_prefix_len == gone)
        assert vpp.api.fastacl_rule_del(rule_index=index).retval == 0
        assert vpp.memory()['used'] < now['used']
        assert add(gone)
        assert_tables([*plens, gone])
        assert vpp.api.fastacl_rule_del_all().retval == 0
        assert vpp.memory()['used'] == 0
    finally:
        vpp.stop()


def test_tuples_are_freed_and_reused_under_traffic():
    """Two workers search the tables while tuples go in every way there is: rule
    delete, TTL expiry, interface delete and delete-all, and adds are refused.
    The verdicts stay right throughout."""
    vpp = _start('512M', workers=2, fastacl_stanza='tuple-merge off\n  tuple-memory 64M')
    permit = make_api_action(ACTION_PERMIT)
    names = ('reuse0', 'reuse1')

    def sent() -> dict[str, int]:
        rows = (line.split() for line in vpp.cli('show packet-generator').splitlines())
        return {row[0]: int(row[2]) for row in rows if row and row[0] in names}

    try:
        assert 'vpp_wk_1' in vpp.cli('show threads')
        assert vpp.add_rule(10, make_api_match(dst='10.90.0.1/32'), permit) == 0
        assert vpp.add_rule(10, make_api_match(dst='10.90.0.2/32'), DROP) == 0
        for worker, name in enumerate(names):
            pcap = vpp.tmpdir / f'{name}.pcap'
            wrpcap(str(pcap), [
                vpp.wrap_l3(IP(src='198.18.0.1', dst=f'10.90.0.{i}') / UDP(dport=53) / b'x') for i in (1, 2)])
            vpp.cli(f'packet-generator new {{ name {name} worker {worker} rate 20000 limit 10000000 '
                    f'interface pg0 node ethernet-input pcap {pcap} }}')
            vpp.cli(f'packet-generator enable-stream {name}')
        start = sent()

        # Every transient tuple covers the packets, so the workers search it.
        def churn(seconds):
            refused = cycles = 0
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                cycles += 1
                loop = vpp.api.create_loopback(mac_address='02:fe:00:00:00:01').sw_if_index
                actions = ('action drop', 'action drop ttl-sec 1', 'action redirect redirect-if loop0')
                indices = []
                for n in range(12):
                    plen = 9 + (cycles + n) % 23
                    # The order tells apart rules of one shape that overlap in time.
                    index = vpp.add_cli(f'order {100 + cycles} dst 10.90.0.0/{plen} {actions[n % 3]}')
                    if index is None:
                        refused += 1
                    else:
                        indices.append((index, n % 3))
                # Turns the redirects into drops: takes each out of its tuple and back.
                assert vpp.api.delete_loopback(sw_if_index=loop).retval == 0
                for index, kind in indices:
                    if kind != 1:  # the others are left to expire
                        assert vpp.api.fastacl_rule_del(rule_index=index).retval == 0
            return cycles, refused

        cycles, refused = churn(8)
        assert cycles > 20 and refused, (cycles, refused)
        now = sent()
        assert all(now[name] - start[name] > 10000 for name in names), (start, now)
        for name in names:
            vpp.cli(f'packet-generator disable-stream {name}')
        time.sleep(0.2)
        counters = vpp.get_counters()
        total = sent()
        assert counters.total_processed == sum(total.values())
        # Each stream alternates, the permitted packet first.
        assert counters.total_dropped == sum(n // 2 for n in total.values()), total
        deadline = time.monotonic() + 10
        while len(vpp.dump_rules()) > 2:
            assert time.monotonic() < deadline, 'rules were not reaped'
            time.sleep(0.2)
        assert vpp.memory()['tuples'] == 1

        # Delete-all takes the permit and drop rules too, so no verdicts here.
        for name in names:
            vpp.cli(f'packet-generator enable-stream {name}')
        for _ in range(100):
            for plen in range(26, 33):
                assert vpp.add_rule(40, make_api_match(dst=f'10.90.0.0/{plen}'), DROP) in (0, TABLE_TOO_BIG)
            assert vpp.api.fastacl_rule_del_all().retval == 0
        assert vpp.memory()['tuples'] == vpp.memory()['used'] == 0
        assert vpp.proc is not None and vpp.proc.poll() is None
    finally:
        vpp.stop()


def test_ipset_entries_are_refused_when_the_budget_is_full():
    """After rules filled the budget, IPv4 and IPv6 entry adds end in
    TABLE_TOO_BIG on the CLI and the API, and what was installed still works."""
    vpp = _start('256M')
    try:
        sets = {
            name: vpp.api.fastacl_ipset_create(name=name, is_ip6=is_ip6).set_id
            for name, is_ip6 in (('late4', False), ('late6', True))
        }
        rules = vpp.add_rules(200000)
        assert 10000 <= rules < 200000, rules
        # Deleting rules leaves room for some entries, but not for a million.
        for rule_index in range(rules - 5000, rules):
            assert vpp.api.fastacl_rule_del(rule_index=rule_index).retval == 0

        for name, prefix in (('late6', _v6), ('late4', _v4)):
            added = 0
            for lo in range(0, 1 << 20, 100000):
                rv = vpp.entries('add', name, map(prefix, range(lo, lo + 100000)))
                assert vpp.proc is not None and vpp.proc.poll() is None
                added = vpp.n_entries()[name]
                if added < lo + 100000:
                    break
            else:
                pytest.fail('a million entries fit: shrink main-heap-size')
            assert rv != 0
            rv, out = vpp.cli_raw(f'fastacl ipset entry add {name} {prefix(added)}')
            assert rv != 0 and 'returned -99' in out, (rv, out)
            if name == 'late6':
                assert added > 1000, added

            def entry(i, is_add):
                return vpp.api.fastacl_ipset_entry_add_del(
                    set_id=sets[name], is_add=is_add, prefix=prefix(i)
                ).retval

            assert entry(added, True) == TABLE_TOO_BIG
            assert vpp.n_entries()[name] == added
            if added:
                assert entry(added - 1, True) == 0, 'a duplicate needs no room'
                assert entry(added - 1, False) == 0
                assert entry(added - 1, True) == 0

        assert vpp.n_rules() == rules - 5000
        vpp.assert_filters()

        # Everything comes back: the sets can be emptied entry by entry.
        n6 = vpp.n_entries()['late6']
        assert vpp.entries('del', 'late6', map(_v6, range(n6))) == 0
        assert vpp.n_entries()['late6'] == 0
        assert vpp.api.fastacl_ipset_del(set_id=sets['late6']).retval == 0
        assert vpp.api.fastacl_rule_del_all().retval == 0
        assert vpp.add_rules(200000) >= rules
    finally:
        vpp.stop()


def test_ipset_resize_is_refused_when_both_tables_do_not_fit():
    """Doubling an entry hash needs the old and the new table at once: a set
    stops growing at the doubling (3/4 of a power of two), not in a panic."""
    vpp = _start('160M')
    try:
        assert vpp.api.fastacl_ipset_create(name='big', is_ip6=False).retval == 0
        for lo in range(0, 1 << 20, 100000):
            if vpp.entries('add', 'big', map(_v4, range(lo, lo + 100000))):
                break
        n = vpp.n_entries()['big']
        rv, out = vpp.cli_raw(f'fastacl ipset entry add big {_v4(n)}')
        assert rv != 0 and 'returned -99' in out, (rv, out)
        assert any(abs(n - 3 * (1 << k)) <= 2 for k in range(14, 20)), n
        assert vpp.api.fastacl_ipset_clear(set_id=0).retval == 0
        assert vpp.entries('add', 'big', map(_v4, range(lo + 100000))) != 0
        assert vpp.n_entries()['big'] == n
    finally:
        vpp.stop()


def test_rules_are_refused_when_the_stats_segment_is_full():
    """Per-rule counters live in the stats segment, which has its own size: a
    small one ends the rule adds cleanly, and the rules added still count."""
    vpp = _start('512M', statseg_size='4M')
    try:
        rules = vpp.add_rules(200000)
        assert 1000 <= rules < 200000, rules
        assert vpp.add_rule(10, make_api_match(dst='12.0.0.1/32'), DROP) == TABLE_TOO_BIG
        assert vpp.n_rules() == rules
        vpp.assert_filters()
        assert vpp.api.fastacl_rule_del(rule_index=rules - 1).retval == 0
        assert vpp.add_rule(10, make_api_match(dst='12.0.0.1/32'), DROP) == 0
    finally:
        vpp.stop()


def test_tuple_is_refused_when_its_memory_cannot_be_mapped():
    """A tuple table is mapped outside the main heap; if the system refuses the
    mapping, so does the rule add."""
    vpp = _start('256M', fastacl_stanza='tuple-merge off')
    try:
        assert vpp.add_rules(10) == 10
        status = Path(f'/proc/{vpp.proc.pid}/status').read_text()
        in_use = int(re.search(r'VmSize:\s+(\d+) kB', status).group(1)) << 10
        _, hard = resource.prlimit(vpp.proc.pid, resource.RLIMIT_AS)
        resource.prlimit(vpp.proc.pid, resource.RLIMIT_AS, (in_use + (16 << 20), hard))
        assert vpp.add_shape(V4_SHAPES[0]) == TABLE_TOO_BIG
        assert vpp.add_rules(20, first=10) == 20, 'an existing table takes rules'
        vpp.assert_filters()
        resource.prlimit(vpp.proc.pid, resource.RLIMIT_AS, (hard, hard))
        assert vpp.add_shape(V4_SHAPES[0]) == 0
    finally:
        vpp.stop()


EAGAIN = -165  # VNET_API_ERROR_EAGAIN


def get_rules(vpp) -> tuple[list[int], int]:
    """Rule indices from fastacl_rule_get, and the number of batches."""
    indices, cursor, batches = [], 0, 0
    while True:
        reply, details = vpp.api.fastacl_rule_get(cursor=cursor)
        indices += [d.rule_index for d in details]
        batches += 1
        if reply.retval != EAGAIN:
            assert reply.retval == 0, reply
            return indices, batches
        cursor = reply.cursor


def test_rule_get_on_an_empty_and_a_shrinking_table():
    vpp = _start('512M')
    try:
        reply, details = vpp.api.fastacl_rule_get(cursor=0)
        assert (reply.retval, details) == (0, [])
        assert vpp.add_rules(3) == 3
        assert len(get_rules(vpp)[0]) == 3
        reply, details = vpp.api.fastacl_rule_get(cursor=3)
        assert details == [] and reply.retval < 0 and reply.retval != EAGAIN
        assert vpp.cli('show fastacl rules start 1 count 1').count('\n') >= 2
        assert 'no rules from 3 on' in vpp.cli('show fastacl rules start 3')
        for count in (0, 10001):
            rv, out = vpp.cli_raw(f'show fastacl rules count {count}')
            assert rv != 0 and 'count must be 1 to 10000' in out, (rv, out)
    finally:
        vpp.stop()


def test_dumps_do_not_leak_api_messages():
    """Each reply is allocated once and freed when sent. A second allocation
    filled VPP's 16 MiB API segment after about 41000 rule details."""
    vpp = _start('512M')

    def api_segment_used() -> float:
        used = re.search(r'used: ([\d.]+)M', vpp.cli('show memory api-segment'))
        assert used
        return float(used[1])

    try:
        assert vpp.add_rules(1000) == 1000
        for i in range(200):
            assert vpp.api.fastacl_ipset_create(name=f's{i}', is_ip6=False).retval == 0
        before = api_segment_used()
        for _ in range(50):
            assert len(vpp.api.fastacl_ipset_dump()) == 200
        assert api_segment_used() - before < 0.1
        for _ in range(10):
            assert len(vpp.dump_rules()) == 1000
        assert api_segment_used() - before < 0.1
    finally:
        vpp.stop()


class StalledClient:
    """A socket API client that sends requests and never reads the replies."""

    def __init__(self, vpp):
        self.client = VPPApiClient(
            apifiles=vpp.vpp.apifiles, server_address=str(vpp.api_sock))
        self.client.connect('stalled')
        self.transport = self.client.transport
        self.transport.sque.put(True)  # ends the thread that reads
        self.transport.message_thread.join(10)
        assert not self.transport.message_thread.is_alive()

    def send(self, name: str, **fields) -> None:
        message = self.client.messages[name]
        self.transport.write(message.pack({
            '_vl_msg_id': self.transport.get_msg_index(f'{name}_{message.crc[2:]}'),
            'client_index': self.transport.socket_index, 'context': 7, **fields}))

    def close(self) -> None:
        self.transport.socket.close()


def test_listing_a_full_table_keeps_vpp_alive():
    """Replies and CLI output queue in the main heap, which the rules filled."""
    vpp = _start('256M', fastacl_stanza='tuple-merge off')
    try:
        n = vpp.add_rules(200000)
        assert 70000 < n < 200000, n

        shown = vpp.cli('show fastacl rules').splitlines()
        assert len(shown) == 1 + 10000 + 1
        assert f'{n - 10000} more rules' in shown[-1]
        assert len(vpp.cli(f'show fastacl rules start {n - 5} count 10').splitlines()) == 1 + 5

        indices, batches = get_rules(vpp)
        assert batches > 1
        assert len(indices) == len(set(indices)) == n

        dumped = [d.rule_index for d in vpp.dump_rules()]
        assert len(dumped) == len(set(dumped)) <= n
        cut_short = vpp.cli('show logging').count('rule dump cut short')
        assert cut_short == (len(dumped) < n)

        # Clients that never read: their dumps end early and say so in the log,
        # their batches stay empty, and other clients are still served. With the
        # queues nearly full, even a small reply must not make one grow unasked.
        stalled = [StalledClient(vpp) for _ in range(2)]
        for client in stalled:
            for _ in range(6):
                client.send('fastacl_rule_dump')
        assert vpp.n_rules() == n
        assert vpp.cli('show logging').count('rule dump cut short') > cut_short
        for _ in range(5000):
            for client in stalled:
                client.send('fastacl_rule_get', cursor=0)
        reply, details = vpp.api.fastacl_rule_get(cursor=0)
        assert reply.retval == EAGAIN and details and vpp.n_rules() == n
        for client in stalled:
            client.close()
        vpp.assert_filters()
    finally:
        vpp.stop()
