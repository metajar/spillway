# SPDX-License-Identifier: Apache-2.0
"""SYN cookies are a keyed hash of the whole connection address."""

import re
import socket
import struct
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from scapy.all import IP, TCP, IPv6, Packet

from vpp_harness import IPSET_NONE, VPPInstance

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "plugins"

# SipHash-2-4 of the bytes 00 01 02 ... under the key 00 01 ... 0f, for 0, 8, 16 ... 56
# bytes: from the reference implementation's vectors, also what OpenSSL computes.
SIPHASH_VECTORS = (
    "310e0edd47db6f72",
    "6224939a79f5f593",
    "db9bc2577fcc2a3f",
    "94af49f6c650adb8",
    "ce7cf2722f512771",
    "d0a704536ba93e0e",
    "51a9cb9ecba312e6",
    "bd838d3aafbf8db7",
)

SIPHASH_MAIN = """
#include <stdio.h>
#include <fastacl/fastacl_siphash.h>
int main (void)
{
  union { u8 b[64]; u64 w[8]; } key, data;
  for (int i = 0; i < 64; i++)
    key.b[i] = data.b[i] = i;
  for (u32 n = 0; n < 8; n++)
    {
      union { u64 w; u8 b[8]; } h = { fastacl_siphash24 (key.w, data.w, n) };
      for (int i = 0; i < 8; i++)
        printf ("%02x", h.b[i]);
      printf ("\\n");
    }
  return 0;
}
"""

# getrandom () of a kernel that has not gathered entropy yet, while the file exists.
NO_ENTROPY = """
#define _GNU_SOURCE
#include <errno.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
ssize_t getrandom (void *buf, size_t len, unsigned flags)
{
  if (access ("%s", F_OK) == 0)
    {
      errno = EAGAIN;
      return -1;
    }
  return syscall (SYS_getrandom, buf, len, flags);
}
"""

# getrandom () that always gives the first bytes of KNOWN_KEY, as many as were asked for.
KNOWN_KEY = bytes.fromhex("8d1f6ab35ce2470991f4382e7bc65da3")
KNOWN_RANDOM = """
#include <sys/types.h>
static const unsigned char key[] = { %s };
ssize_t getrandom (void *buf, size_t len, unsigned flags)
{
  for (size_t i = 0; i < len; i++)
    ((unsigned char *) buf)[i] = key[i %% sizeof (key)];
  return len;
}
""" % ", ".join(map(str, KNOWN_KEY))

EPOCH_SEC = 30
MASK64 = (1 << 64) - 1


def _siphash24(key: bytes, data: bytes) -> int:
    """SipHash-2-4 as its paper describes it, independent of the plugin's C code."""

    def rotl(x: int, bits: int) -> int:
        return (x << bits | x >> (64 - bits)) & MASK64

    def rounds(n: int) -> None:
        nonlocal v0, v1, v2, v3
        for _ in range(n):
            v0 = (v0 + v1) & MASK64
            v2 = (v2 + v3) & MASK64
            v1 = rotl(v1, 13) ^ v0
            v3 = rotl(v3, 16) ^ v2
            v0 = rotl(v0, 32)
            v2 = (v2 + v1) & MASK64
            v0 = (v0 + v3) & MASK64
            v1 = rotl(v1, 17) ^ v2
            v3 = rotl(v3, 21) ^ v0
            v2 = rotl(v2, 32)

    k0, k1 = struct.unpack("<QQ", key)
    v0, v1 = k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D
    v2, v3 = k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573
    data += bytes(7 - len(data) % 8) + bytes([len(data) & 0xFF])
    for (word,) in struct.iter_unpack("<Q", data):
        v3 ^= word
        rounds(2)
        v0 ^= word
    v2 ^= 0xFF
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


def _expected_cookie(ip: Packet, sport: int, dport: int, epoch: int) -> int:
    """The cookie of a connection under KNOWN_KEY."""
    is_ip6 = IPv6 in ip
    family = socket.AF_INET6 if is_ip6 else socket.AF_INET
    src, dst = (socket.inet_pton(family, a) for a in (ip.src, ip.dst))
    data = struct.pack("!HHB3x", dport, sport, is_ip6) + struct.pack("<Q", epoch)
    data += src + dst if is_ip6 else dst + src
    return _siphash24(KNOWN_KEY, data) & 0xFFFFFFFF or 1


def _epoch(vpp: VPPInstance) -> int:
    clock = re.search(r"Time now ([0-9.]+)", vpp.cli("show clock"))
    assert clock
    return int(float(clock[1]) / EPOCH_SEC)


def _in_one_epoch(vpp: VPPInstance, send: Callable[[int], list]) -> list:
    """Run send (epoch), again if the epoch changed meanwhile."""
    for _ in range(5):
        epoch = _epoch(vpp)
        result = send(epoch)
        if _epoch(vpp) == epoch:
            return result
    raise AssertionError(f"one exchange takes longer than {EPOCH_SEC} s")


def _start_with_preload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str) -> VPPInstance:
    source, shim = tmp_path / "shim.c", tmp_path / "shim.so"
    source.write_text(code)
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", shim, source], check=True, timeout=60)
    vpp = VPPInstance()
    with monkeypatch.context() as env:
        env.setenv("LD_PRELOAD", str(shim))
        vpp.start()
    return vpp


def _scrub(vpp: VPPInstance, *, syn_cookie: bool) -> int:
    return vpp.api.fastacl_scrub_config_set(
        syn_cookie_enabled=syn_cookie,
        dns_tc_enabled=False,
        udp_knock_enabled=False,
        tunnel_decap_enabled=False,
        verified_ttl_sec=300,
        syn_dst_ipset_id=IPSET_NONE,
        dns_dst_ipset_id=IPSET_NONE,
        udp_knock_dst_ipset_id=IPSET_NONE,
        udp_knock_window_ms=5000,
    ).retval


def _cookies(vpp: VPPInstance, connections: list) -> list[int]:
    syns = [ip / TCP(sport=sport, dport=443, flags="S", seq=1000) for ip, sport in connections]
    replies = vpp.send_and_capture(syns, capture_if=vpp.pg0.name)
    assert [r[TCP].flags for r in replies] == ["SA"] * len(syns)
    assert [r[TCP].dport for r in replies] == [sport for _, sport in connections]
    return [r[TCP].seq for r in replies]


def test_siphash_matches_the_published_vectors(tmp_path: Path) -> None:
    source, binary = tmp_path / "siphash.c", tmp_path / "siphash"
    source.write_text(SIPHASH_MAIN)
    subprocess.run(["gcc", "-O2", f"-I{SRC_DIR}", "-o", binary, source], check=True, timeout=60)
    out = subprocess.run([binary], check=True, capture_output=True, text=True, timeout=10).stdout
    assert tuple(out.split()) == SIPHASH_VECTORS

    key = bytes(range(16))
    ours = (_siphash24(key, bytes(range(n))).to_bytes(8, "little").hex() for n in range(0, 64, 8))
    assert tuple(ours) == SIPHASH_VECTORS


@pytest.mark.parametrize(
    "connections",
    (
        [
            (IPv6(src="2001:db8:0:1:2001:db8:0:2", dst="2001:db8:ffff::1"), 40000),
            (IPv6(src="2001:db8:0:2:2001:db8:0:1", dst="2001:db8:ffff::1"), 40000),
            (IPv6(src="2001:db8:0:1:2001:db8:0:2", dst="2001:db8:ffff::2"), 40000),
        ],
        [
            (IP(src="10.11.22.33", dst="10.80.0.2"), 40000),
            (IP(src="10.11.22.33", dst="10.80.0.3"), 40001),
        ],
    ),
    ids=("ipv6", "ipv4"),
)
def test_each_connection_has_its_own_cookie(vpp: VPPInstance, connections: list) -> None:
    """A cookie is good for one connection only."""
    assert _scrub(vpp, syn_cookie=True) == 0
    cookies = _cookies(vpp, connections)
    assert len(set(cookies)) == len(connections)

    # The first connection's cookie does not verify the source of another one.
    ip, sport = connections[1]
    ack = ip / TCP(sport=sport, dport=443, flags="A", seq=1001, ack=(cookies[0] + 1) & 0xFFFFFFFF)
    assert vpp.send_and_capture([ack], capture_if=vpp.pg0.name) == []
    c = vpp.get_counters()
    assert (c.syn_cookies_passed, c.syn_cookies_failed) == (0, 1)


def test_cookie_outlives_clear_and_reconfiguration(vpp: VPPInstance) -> None:
    """Clients in the middle of a handshake are not turned away."""
    assert _scrub(vpp, syn_cookie=True) == 0
    ip = IP(src="10.11.22.34", dst="10.80.0.2")
    [cookie] = _cookies(vpp, [(ip, 40000)])

    assert vpp.api.fastacl_counters_clear().retval == 0
    assert _scrub(vpp, syn_cookie=False) == 0
    assert _scrub(vpp, syn_cookie=True) == 0

    ack = ip / TCP(sport=40000, dport=443, flags="A", seq=1001, ack=(cookie + 1) & 0xFFFFFFFF)
    [reset] = vpp.send_and_capture([ack], capture_if=vpp.pg0.name)
    assert reset[TCP].flags == "R"
    assert vpp.get_counters().syn_cookies_passed == 1


def test_syn_cookies_stay_off_without_a_random_key(tmp_path: Path, monkeypatch) -> None:
    """No guessable key instead: enabling is refused, and works once the kernel is ready."""
    not_ready = tmp_path / "not-ready"
    not_ready.touch()
    vpp = _start_with_preload(tmp_path, monkeypatch, NO_ENTROPY % not_ready)
    try:
        assert _scrub(vpp, syn_cookie=True) < 0
        rv, out = vpp.cli_raw("fastacl scrub syn-cookie on verified-ttl 77")
        assert rv != 0 and "no random key" in out, (rv, out)
        assert "SYN cookies stay off" in vpp.cli("show logging")
        cfg = vpp.api.fastacl_scrub_config_get()
        assert (cfg.syn_cookie_enabled, cfg.verified_ttl_sec) == (False, 300)

        # The rest of active scrubbing does not need the key.
        assert "udp-knock=on" in vpp.cli("fastacl scrub udp-knock on")
        assert "udp-knock=off" in vpp.cli("fastacl scrub udp-knock off")

        not_ready.unlink()
        assert _scrub(vpp, syn_cookie=True) == 0
        assert len(_cookies(vpp, [(IP(src="10.11.22.35", dst="10.80.0.2"), 40000)])) == 1
    finally:
        vpp.stop()


def test_cookie_is_the_keyed_hash_of_connection_and_epoch(tmp_path: Path, monkeypatch) -> None:
    """The whole kernel key, the family, both addresses, both ports and the epoch count."""
    connections = [
        (IP(src="10.11.22.33", dst="10.80.7.2"), 40001, 443),
        (IPv6(src="2001:db8:a:1:2:3:4:5", dst="2001:db8:ffff:6:7:8:9:a"), 50002, 8443),
    ]
    vpp = _start_with_preload(tmp_path, monkeypatch, KNOWN_RANDOM)
    try:
        assert _scrub(vpp, syn_cookie=True) == 0
        # Epoch 0 would hide a missing epoch, and has no two epochs before it.
        while _epoch(vpp) < 2:
            time.sleep(0.5)

        def syns(epoch: int) -> list:
            replies = vpp.send_and_capture(
                [ip / TCP(sport=sport, dport=dport, flags="S") for ip, sport, dport in connections],
                capture_if=vpp.pg0.name,
            )
            got = {(r[TCP].dport, r[TCP].sport): r[TCP].seq for r in replies}
            return [got, {(s, d): _expected_cookie(ip, s, d, epoch) for ip, s, d in connections}]

        got, expected = _in_one_epoch(vpp, syns)
        assert got == expected

        for ip, sport, dport in connections:
            for age, accepted in ((-1, False), (2, False), (1, True), (0, True)):

                def ack(epoch: int) -> list:
                    # Also forgets the sources that were verified before.
                    assert vpp.api.fastacl_counters_clear().retval == 0
                    cookie = _expected_cookie(ip, sport, dport, epoch - age)
                    segment = TCP(sport=sport, dport=dport, flags="A", ack=(cookie + 1) & 0xFFFFFFFF)
                    replies = vpp.send_and_capture([ip / segment], capture_if=vpp.pg0.name)
                    c = vpp.get_counters()
                    return [len(replies), c.syn_cookies_passed, c.syn_cookies_failed]

                want = [1, 1, 0] if accepted else [0, 0, 1]
                assert _in_one_epoch(vpp, ack) == want, (ip.src, f"cookie {age} epochs old")
    finally:
        vpp.stop()


def test_each_start_has_its_own_key() -> None:
    """The kernel's own getrandom (): two VPPs give one connection different cookies."""
    connection = [(IP(src="10.11.22.36", dst="10.80.0.2"), 40000)]
    vpps = [VPPInstance(), VPPInstance()]
    try:
        for vpp in vpps:
            vpp.start()
            assert _scrub(vpp, syn_cookie=True) == 0
        # Cookies of different epochs differ under one key too.
        deadline = time.monotonic() + 2 * EPOCH_SEC
        while True:
            before = [_epoch(vpp) for vpp in vpps]
            cookies = [_cookies(vpp, connection)[0] for vpp in vpps]
            if len({*before, *(_epoch(vpp) for vpp in vpps)}) == 1:
                break
            assert time.monotonic() < deadline, "the two VPPs never shared an epoch"
            time.sleep(0.5)
        assert cookies[0] != cookies[1]
    finally:
        for vpp in vpps:
            vpp.stop()
