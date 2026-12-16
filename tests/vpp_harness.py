# SPDX-License-Identifier: Apache-2.0
"""Reusable VPP process & packet-generator harness for Spillway tests."""

from __future__ import annotations

import glob
import ipaddress
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from scapy.all import Ether, Packet, rdpcap, wrpcap
from vpp_papi import VPPApiClient
from vpp_papi.vpp_stats import VPPStats

# Match flags matching src/plugins/fastacl/fastacl_types.h
MATCH_DST_PREFIX = 1 << 0
MATCH_SRC_PREFIX = 1 << 1
MATCH_PROTO = 1 << 2
MATCH_DST_PORT = 1 << 3
MATCH_SRC_PORT = 1 << 4
MATCH_EITHER_PORT = 1 << 5
MATCH_ICMP_TYPE = 1 << 6
MATCH_ICMP_CODE = 1 << 7
MATCH_TCP_FLAGS = 1 << 8
MATCH_PKT_LEN = 1 << 9
MATCH_DSCP = 1 << 10
MATCH_FRAGMENT = 1 << 11
MATCH_OFFSET = 1 << 12
MATCH_DST_IPSET = 1 << 13
MATCH_SRC_IPSET = 1 << 14
MATCH_IS_IP6 = 1 << 15
MATCH_TTL = 1 << 16
MATCH_IP_ID = 1 << 17
MATCH_VLAN = 1 << 18
MATCH_SUBSTR = 1 << 19

IPSET_NONE = 0xFFFFFFFF
SW_IF_NONE = 0xFFFFFFFF

# Offset base anchors matching fastacl_types.h / fastacl.api
OFFSET_BASE_L3 = 0
OFFSET_BASE_L4 = 1
OFFSET_BASE_PAYLOAD = 2
MAX_OFFSET_TERMS = 4
SUBSTR_MAX_LEN = 32

# Fragment flag bits matching fastacl_types.h
FRAG_DF = 1 << 0
FRAG_ISF = 1 << 1
FRAG_FF = 1 << 2
FRAG_LF = 1 << 3

# Action enum values matching fastacl.api
ACTION_DROP = 0
ACTION_POLICE = 1
ACTION_REDIRECT = 2
ACTION_PERMIT = 3

# Default L2/L3 test topology MACs and addresses
L3_SRC_MAC = "02:fe:00:00:00:01"
L3_NEXTHOP_MAC = "02:fe:00:00:00:02"
L3_INGRESS_IP4 = "192.0.2.1"
L3_EGRESS_IP4 = "198.51.100.1"
L3_NEXTHOP_IP4 = "198.51.100.2"
L3_INGRESS_IP6 = "2001:db8:1::1"
L3_EGRESS_IP6 = "2001:db8:2::1"
L3_NEXTHOP_IP6 = "2001:db8:2::2"

L2_SRC_MAC = "02:fe:00:00:01:01"
L2_DST_MAC = "02:fe:00:00:01:02"
L2_BRIDGE_DOMAIN = 10

# Sanitizer support. Enabled by FASTACL_SANITIZE=1 in the
# environment (set by tests/entrypoint.sh, which also passes
# -DFASTACL_SANITIZE=ON to CMake). The plugin is then built with
# AddressSanitizer+UBSan and this harness runs the VPP subprocess with
# libasan preloaded plus the VA-layout workarounds a non-ASan VPP binary
# needs: VPP's physmem pool is moved via a "physmem { base-addr }" config
# stanza, and VPP's fixed SVM global region (0x130000000, inside the ASan
# shadow gap) is moved by a preloaded interposition shim to 0x200000000000,
# the same address VPP's own ASan builds use. The shim also unpoisons VPP's
# mmap'd regions and disables the manual-poison API so VPP's heap stays
# invisible to ASan (see _SVM_SHIM_SOURCE for details).


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "0").strip().lower() in ("1", "true", "yes", "on")


SANITIZER_RUN = _env_flag("FASTACL_SANITIZE")

# VPP allocates its physmem page pool at a fixed VA that lands inside the
# AddressSanitizer shadow gap; move it into free high VA space instead.
SANITIZER_PHYSMEM_BASE_ADDR = "0x300000000000"
# Memory caps for sanitizer runs. Uncapped, the ASan VPP reached about 15 GB RSS
# (ASan shadow for VPP's large mappings) and exhausted the host. With these caps
# the suite passes under "docker run --memory 8g". A test that sets its own
# max-rules keeps it.
SANITIZER_PHYSMEM_MAX_SIZE = "1G"
SANITIZER_MAX_RULES = 200000
# ASan options for the VPP subprocess only (leaks off: LSan needs ptrace and
# VPP intentionally never frees; link-order check off: vpp is not ASan-built).
# Stack-use-after-return off: VPP 25.10's process stack switch hands
# &vm->asan_stack_save to __sanitizer_finish_switch_fiber, so ASan adopts a
# word inside the main heap as the fake stack and every fake frame corrupts
# dlmalloc metadata (tests/test_hardening_ttl_heap.py).
SANITIZER_ASAN_OPTIONS = "detect_leaks=0:verify_asan_link_order=0:detect_stack_use_after_return=0"
SANITIZER_UBSAN_OPTIONS = "print_stacktrace=1"

# Log lines that indicate a sanitizer report; used to fail tests instead of
# silently losing the report in vpp.log.
SANITIZER_REPORT_MARKERS = (
    "ERROR: AddressSanitizer",
    "SUMMARY: AddressSanitizer",
    "ERROR: LeakSanitizer",
    "runtime error:",
)

_SVM_SHIM_SOURCE = """\
#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stddef.h>
#include <stdint.h>

/* Interposition shim for running a non-ASan-built VPP with
 * libasan preloaded. Three jobs:
 *
 * 1. Move VPP's SVM global region from its fixed 0x130000000 base (inside the
 *    ASan shadow gap) to 0x200000000000, the base VPP's own ASan builds use.
 *
 * 2. Unpoison the shadow for memory VPP maps itself. VPP allocates its heaps,
 *    buffer pools and shared segments with mmap and never frees them; when
 *    built with CLIB_SANITIZE_ADDR it unpoisons each mapping itself, but the
 *    packaged VPP cannot. If ASan previously had a poisoned (freed) mapping
 *    at a virtual address the kernel later hands to VPP, the stale shadow
 *    makes ASan report false "unknown-crash" errors on VPP-heap memory.
 *    Interposing mmap and unpoisoning successful mappings fixes that.
 *
 * 3. Disable the public manual-poison API (__asan_poison_memory_region) for
 *    this process. Compiling the plugin with -fsanitize=address makes gcc
 *    define __SANITIZE_ADDRESS__, which auto-enables CLIB_SANITIZE_ADDR in
 *    VPP's inline headers compiled into the plugin: vec/pool code then
 *    poisons the tails of vector allocations and freed pool slots. The
 *    matching unpoison lives in libvppinfra, which the packaged build
 *    compiles without sanitizers, so stale poison builds up and ASan aborts
 *    on legitimate writes into the VPP heap. With poison disabled, VPP's
 *    heap is invisible to ASan (stack, globals and libc malloc are still
 *    fully checked), which is the documented model for this setup.
 *
 * mmap is resolved through the raw syscall so this never recurses into
 * dlsym, and the unpoison is skipped for ranges outside the ASan
 * application memory (writing the shadow gap would fault).
 */
extern void __asan_unpoison_memory_region (void *p, unsigned long size)
  __attribute__ ((weak));

void __asan_poison_memory_region (void *p, unsigned long size)
{
  (void) p;
  (void) size;
}

static int
asan_app_memory (void *p, size_t len)
{
  uintptr_t a = (uintptr_t) p, b = a + (uintptr_t) len;
  if (b < a)
    return 0; /* wrapped */
  if (b <= 0x00007fff7fffUL) /* LowMem */
    return 1;
  if (a >= 0x10007fff8000UL && b <= 0x7fffffffffffUL) /* HighMem */
    return 1;
  return 0;
}

void *
mmap (void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
  void *p = (void *) syscall (SYS_mmap, addr, len, prot, flags, fd, off);
  if (p != MAP_FAILED && __asan_unpoison_memory_region
      && asan_app_memory (p, len))
    __asan_unpoison_memory_region (p, len);
  return p;
}

unsigned long svm_get_global_region_base_va (void) { return 0x200000000000UL; }
"""


def _gcc_print_file_name(name: str) -> str | None:
    """Return gcc's absolute path for a runtime library, or None."""
    try:
        r = subprocess.run(
            ["gcc", f"-print-file-name={name}"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    path = r.stdout.strip() if r.returncode == 0 else ""
    return path if path and os.path.isfile(path) else None


_svm_shim_dir: Path | None = None
_svm_shim_file: str | None = None


def _svm_shim_path() -> str | None:
    """Build (once per process) and return the SVM base-address interposition shim."""
    global _svm_shim_dir, _svm_shim_file
    if _svm_shim_file is not None:
        return _svm_shim_file or None
    _svm_shim_file = ""
    if shutil.which("gcc") is None:
        return None
    _svm_shim_dir = Path(tempfile.mkdtemp(prefix="fastacl-svm-shim-"))
    src = _svm_shim_dir / "svm_shim.c"
    obj = _svm_shim_dir / "svm_shim.so"
    src.write_text(_SVM_SHIM_SOURCE, encoding="utf-8")
    try:
        r = subprocess.run(
            ["gcc", "-shared", "-fPIC", "-o", str(obj), str(src)],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0 or not obj.is_file():
        return None
    _svm_shim_file = str(obj)
    return _svm_shim_file


def find_build_dir() -> Path:
    """Locate the CMake build directory containing fastacl_plugin.so and fastacl.api.json."""
    env_dir = os.environ.get("FASTACL_BUILD_DIR")
    if env_dir:
        p = Path(env_dir)
        if p.is_dir():
            return p
    repo_root = Path(__file__).resolve().parent.parent
    default = repo_root / "build"
    if default.is_dir():
        return default
    raise RuntimeError(
        "Could not locate fastacl build directory. Set FASTACL_BUILD_DIR or build into ./build."
    )


def find_plugin_dir(build_dir: Path) -> Path:
    env_plugin = os.environ.get("FASTACL_PLUGIN_PATH")
    if env_plugin:
        p = Path(env_plugin)
        if (p / "fastacl_plugin.so").is_file():
            return p
    candidate = build_dir / "lib" / "vpp_plugins"
    if (candidate / "fastacl_plugin.so").is_file():
        return candidate
    raise RuntimeError(f"fastacl_plugin.so not found under {build_dir}")


def find_fastacl_api_json(build_dir: Path) -> Path:
    matches = list(build_dir.rglob("fastacl.api.json"))
    if not matches:
        raise RuntimeError(f"fastacl.api.json not found under {build_dir}")
    return matches[0]


def make_api_match(
    *,
    dst: str | None = None,
    src: str | None = None,
    proto: int | None = None,
    dst_port: int | tuple[int, int] | None = None,
    src_port: int | tuple[int, int] | None = None,
    either_port: int | tuple[int, int] | None = None,
    icmp_type: int | None = None,
    icmp_code: int | None = None,
    tcp_flags: tuple[int, int] | None = None,
    pkt_len: int | tuple[int, int] | None = None,
    dscp: int | None = None,
    fragment: int | tuple[int, int] | None = None,
    offsets: Sequence[dict] | None = None,
    dst_ipset_id: int | None = None,
    src_ipset_id: int | None = None,
    ttl: int | tuple[int, int] | None = None,
    ip_id: int | tuple[int, int] | None = None,
    vlan: int | None = None,
    substr: bytes | str | None = None,
    substr_max_depth: int = 0,
    negate_flags: int = 0,
    is_ip6: bool | None = None,
    dst_prefix_len: int | None = None,
    src_prefix_len: int | None = None,
    extra_flags: int = 0,
) -> dict:
    """Build a vl_api_fastacl_match_t dict suitable for vpp_papi."""
    flags = extra_flags
    dst_addr = "0.0.0.0"
    src_addr = "0.0.0.0"
    dplen = 0
    splen = 0
    detected_ip6: bool | None = None

    if dst is not None:
        net = ipaddress.ip_network(dst, strict=False)
        detected_ip6 = net.version == 6
        dst_addr = str(net.network_address)
        dplen = net.prefixlen if dst_prefix_len is None else dst_prefix_len
        flags |= MATCH_DST_PREFIX

    if src is not None:
        net = ipaddress.ip_network(src, strict=False)
        if detected_ip6 is not None and (net.version == 6) != detected_ip6:
            raise ValueError("Cannot mix IPv4 and IPv6 in one match")
        detected_ip6 = net.version == 6
        src_addr = str(net.network_address)
        splen = net.prefixlen if src_prefix_len is None else src_prefix_len
        flags |= MATCH_SRC_PREFIX

    use_ip6 = is_ip6 if is_ip6 is not None else bool(detected_ip6)
    if use_ip6:
        flags |= MATCH_IS_IP6
        if dst is None:
            dst_addr = "::"
        if src is None:
            src_addr = "::"

    if dst_prefix_len is not None:
        dplen = dst_prefix_len
    if src_prefix_len is not None:
        splen = src_prefix_len

    def _range(val: int | tuple[int, int] | None) -> tuple[int, int]:
        if val is None:
            return (0, 0)
        if isinstance(val, tuple):
            return val
        return (val, val)

    dp_min, dp_max = _range(dst_port)
    if dst_port is not None:
        flags |= MATCH_DST_PORT

    sp_min, sp_max = _range(src_port)
    if src_port is not None:
        flags |= MATCH_SRC_PORT

    ep_min, ep_max = _range(either_port)
    if either_port is not None:
        flags |= MATCH_EITHER_PORT

    if proto is not None:
        flags |= MATCH_PROTO

    if icmp_type is not None:
        flags |= MATCH_ICMP_TYPE

    if icmp_code is not None:
        flags |= MATCH_ICMP_CODE

    tcp_val, tcp_mask = (0, 0)
    if tcp_flags is not None:
        tcp_val, tcp_mask = tcp_flags
        flags |= MATCH_TCP_FLAGS

    plen_min, plen_max = _range(pkt_len)
    if pkt_len is not None:
        flags |= MATCH_PKT_LEN

    if dscp is not None:
        flags |= MATCH_DSCP

    frag_flags, frag_mask = (0, 0)
    if fragment is not None:
        if isinstance(fragment, tuple):
            frag_flags, frag_mask = fragment
        else:
            frag_flags, frag_mask = (fragment, fragment)
        flags |= MATCH_FRAGMENT

    empty_term = {
        "base": OFFSET_BASE_L3,
        "bit_offset": 0,
        "bit_len": 0,
        "byte_offset": 0,
        "value": 0,
        "mask": 0,
    }
    offset_terms = [dict(empty_term) for _ in range(MAX_OFFSET_TERMS)]
    n_offset_terms = 0
    if offsets is not None:
        n_offset_terms = len(offsets)
        if n_offset_terms > 0:
            flags |= MATCH_OFFSET
        for idx, term in enumerate(offsets[:MAX_OFFSET_TERMS]):
            offset_terms[idx] = {
                "base": int(term.get("base", OFFSET_BASE_PAYLOAD)),
                "bit_offset": int(term.get("bit_offset", 0)),
                "bit_len": int(term.get("bit_len", 8)),
                "byte_offset": int(term.get("byte_offset", 0)),
                "value": int(term.get("value", 0)),
                "mask": int(term.get("mask", 0)),
            }

    if dst_ipset_id is not None:
        flags |= MATCH_DST_IPSET
    if src_ipset_id is not None:
        flags |= MATCH_SRC_IPSET

    ttl_min, ttl_max = _range(ttl)
    if ttl is not None:
        flags |= MATCH_TTL

    ipid_min, ipid_max = _range(ip_id)
    if ip_id is not None:
        flags |= MATCH_IP_ID

    if vlan is not None:
        flags |= MATCH_VLAN

    substr_bytes = b""
    if substr is not None:
        substr_bytes = substr.encode("utf-8") if isinstance(substr, str) else bytes(substr)
        flags |= MATCH_SUBSTR
    substr_len = len(substr_bytes)
    substr_padded = (substr_bytes[:SUBSTR_MAX_LEN]).ljust(SUBSTR_MAX_LEN, b"\x00")

    return {
        "flags": flags,
        "negate_flags": negate_flags,
        "dst_addr": dst_addr,
        "src_addr": src_addr,
        "dst_prefix_len": dplen,
        "src_prefix_len": splen,
        "proto": proto or 0,
        "dst_port_min": dp_min,
        "dst_port_max": dp_max,
        "src_port_min": sp_min,
        "src_port_max": sp_max,
        "either_port_min": ep_min,
        "either_port_max": ep_max,
        "icmp_type": icmp_type or 0,
        "icmp_code": icmp_code or 0,
        "tcp_flags_value": tcp_val,
        "tcp_flags_mask": tcp_mask,
        "pkt_len_min": plen_min,
        "pkt_len_max": plen_max,
        "dscp": dscp or 0,
        "fragment_flags": frag_flags,
        "fragment_mask": frag_mask,
        "n_offset_terms": n_offset_terms,
        "offset_terms": offset_terms,
        "dst_ipset_id": IPSET_NONE if dst_ipset_id is None else dst_ipset_id,
        "src_ipset_id": IPSET_NONE if src_ipset_id is None else src_ipset_id,
        "ttl_min": ttl_min,
        "ttl_max": ttl_max,
        "ip_id_min": ipid_min,
        "ip_id_max": ipid_max,
        "vlan_id": vlan or 0,
        "substr_len": substr_len,
        "substr_max_depth": substr_max_depth,
        "substr": substr_padded,
    }


def make_api_action(
    action_type: int = ACTION_DROP,
    *,
    shadow: bool = False,
    set_dscp: int | None = None,
    sample_ratio: int = 0,
    sample_group: int = 0,
    rate_pps: int = 0,
    rate_bps: int = 0,
    burst_packets: int = 0,
    burst_bytes: int = 0,
    per_src_pps: int = 0,
    per_src_burst: int = 0,
    redirect_sw_if_index: int | None = None,
    ttl_sec: int = 0,
) -> dict:
    """Build a vl_api_fastacl_action_t dict suitable for vpp_papi."""
    return {
        "type": action_type,
        "shadow": 1 if shadow else 0,
        "set_dscp_valid": 1 if set_dscp is not None else 0,
        "set_dscp": 0 if set_dscp is None else set_dscp,
        "sample_ratio": sample_ratio,
        "sample_group": sample_group,
        "rate_pps": rate_pps,
        "rate_bps": rate_bps,
        "burst_packets": burst_packets,
        "burst_bytes": burst_bytes,
        "per_src_pps": per_src_pps,
        "per_src_burst": per_src_burst,
        "redirect_sw_if_index": SW_IF_NONE if redirect_sw_if_index is None else redirect_sw_if_index,
        "ttl_sec": ttl_sec,
    }


@dataclass
class PGInterface:
    name: str
    sw_if_index: int
    mac: str


class VPPInstance:
    """Manages an isolated VPP daemon with fastacl_plugin.so loaded."""

    def __init__(
        self,
        *,
        fastacl_stanza: str = "",
        workers: int = 0,
        setup_topology: bool = True,
        build_dir: Path | None = None,
    ) -> None:
        self.build_dir = build_dir or find_build_dir()
        self.plugin_dir = find_plugin_dir(self.build_dir)
        self.fastacl_api_json = find_fastacl_api_json(self.build_dir)
        self.fastacl_stanza = fastacl_stanza
        self.workers = workers
        self.setup_topology = setup_topology

        self.tmpdir = Path(tempfile.mkdtemp(prefix="fastacl-vpp-"))
        self.cli_sock = self.tmpdir / "cli.sock"
        self.api_sock = self.tmpdir / "api.sock"
        self.stats_sock = self.tmpdir / "stats.sock"
        self.vpp_log = self.tmpdir / "vpp.log"
        self.vpp_conf = self.tmpdir / "vpp.conf"

        self.proc: subprocess.Popen | None = None
        self.vpp: VPPApiClient | None = None
        self.stats: VPPStats | None = None

        # Byte offset in vpp.log already inspected for sanitizer reports.
        self._log_scan_pos = 0

        self.pg0: PGInterface | None = None
        self.pg1: PGInterface | None = None
        self.pg2: PGInterface | None = None
        self.pg3: PGInterface | None = None
        self._stream_seq = 0

    @property
    def api(self):
        assert self.vpp is not None
        return self.vpp.api

    def _write_config(self) -> None:
        cpu_stanza = f"cpu {{\n  workers {self.workers}\n}}\n" if self.workers > 0 else ""
        fastacl_stanza = self.fastacl_stanza
        if SANITIZER_RUN and "max-rules" not in fastacl_stanza:
            fastacl_stanza += f"\n  max-rules {SANITIZER_MAX_RULES}"
        fastacl_block = f"fastacl {{\n{fastacl_stanza}\n}}\n" if fastacl_stanza else ""
        # Under ASan, VPP's default physmem base (0x1000000000) sits inside the
        # shadow gap; the reservation silently fails and the buffer pools then
        # map at 0x0 and die. Move the pool to free high VA space instead.
        physmem_block = (
            f"physmem {{\n  base-addr {SANITIZER_PHYSMEM_BASE_ADDR}\n  max-size {SANITIZER_PHYSMEM_MAX_SIZE}\n}}\n"
            if SANITIZER_RUN
            else ""
        )
        conf = f"""\
unix {{
  nodaemon
  cli-listen {self.cli_sock}
  runtime-dir {self.tmpdir / "run"}
  gid {os.getgid()}
}}
socksvr {{
  socket-name {self.api_sock}
}}
statseg {{
  socket-name {self.stats_sock}
  size 64M
}}
memory {{
  main-heap-size 256M
}}
buffers {{
  buffers-per-numa 16384
}}
{cpu_stanza}{physmem_block}{fastacl_block}plugins {{
  path {self.plugin_dir}
  plugin default {{ disable }}
  plugin fastacl_plugin.so {{ enable }}
}}
"""
        self.vpp_conf.write_text(conf, encoding="utf-8")

    def _sanitizer_vpp_env(self) -> dict[str, str] | None:
        """Environment for the VPP subprocess when the sanitizer build is selected.

        The preload and sanitizer options are passed to the vpp process only,
        never to pytest itself.
        """
        if not SANITIZER_RUN:
            return None
        env = os.environ.copy()
        preloads = []
        shim = _svm_shim_path()
        if not shim:
            raise RuntimeError(
                "FASTACL_SANITIZE=1 but the ASan interposition shim could not "
                "be built (is gcc available?); VPP cannot start under ASan "
                "without it"
            )
        preloads.append(shim)
        libasan = os.environ.get("FASTACL_LIBASAN") or _gcc_print_file_name("libasan.so")
        if libasan:
            preloads.append(libasan)
        if env.get("LD_PRELOAD"):
            preloads.append(env["LD_PRELOAD"])
        env["LD_PRELOAD"] = ":".join(preloads)
        env.setdefault("ASAN_OPTIONS", SANITIZER_ASAN_OPTIONS)
        env.setdefault("UBSAN_OPTIONS", SANITIZER_UBSAN_OPTIONS)
        return env

    def start(self, timeout: float = 15.0) -> None:
        self._write_config()
        # Under the sanitizers VPP startup (libasan init, workers) can be
        # several times slower, especially with other Docker test suites
        # loading the host; give the socket wait extra headroom then.
        if SANITIZER_RUN:
            timeout = max(timeout, 45.0)
        log_fh = open(self.vpp_log, "wb")
        self.proc = subprocess.Popen(
            ["vpp", "-c", str(self.vpp_conf)],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            env=self._sanitizer_vpp_env(),
        )
        log_fh.close()

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"VPP exited prematurely (rc={self.proc.returncode}):\n{self.read_log()}"
                )
            if self.api_sock.exists() and self.cli_sock.exists() and self.stats_sock.exists():
                break
            time.sleep(0.05)
        else:
            self.stop()
            raise RuntimeError(f"Timed out waiting for VPP sockets:\n{self.read_log()}")

        jsonfiles = sorted(glob.glob("/usr/share/vpp/api/core/*.api.json")) + [
            str(self.fastacl_api_json)
        ]
        self.vpp = VPPApiClient(apifiles=jsonfiles, server_address=str(self.api_sock))
        self.vpp.connect("fastacl-pytest")

        self.stats = VPPStats(str(self.stats_sock))
        self.stats.connect()

        if self.setup_topology:
            self._configure_topology()

    def stop(self) -> None:
        if self.stats is not None:
            try:
                self.stats.disconnect()
            except Exception:
                pass
            self.stats = None

        if self.vpp is not None:
            try:
                self.vpp.disconnect()
            except Exception:
                pass
            self.vpp = None

        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5.0)
            self.proc = None

        # Scan the log for reports written since the last check before the
        # tmpdir (and with it vpp.log) is deleted.
        final_reports = self.new_sanitizer_reports()

        shutil.rmtree(self.tmpdir, ignore_errors=True)

        if final_reports:
            raise AssertionError(final_reports)

    def new_sanitizer_reports(self) -> str:
        """Return a description of sanitizer reports added to vpp.log since the
        last call (empty string when none). Advances the scan position, so
        successive calls only report new output."""
        if not self.vpp_log.exists():
            return ""
        data = self.vpp_log.read_bytes()
        fresh = data[self._log_scan_pos :]
        self._log_scan_pos = len(data)
        if not fresh:
            return ""
        lines = fresh.decode("utf-8", errors="replace").splitlines()
        excerpts = []
        for i, line in enumerate(lines):
            if any(marker in line for marker in SANITIZER_REPORT_MARKERS):
                excerpts.append("\n".join(lines[max(0, i - 2) : i + 9]))
        if not excerpts:
            return ""
        return f"sanitizer report(s) in {self.vpp_log}:\n" + "\n---\n".join(excerpts)

    def check_sanitizer_reports(self) -> None:
        """Raise AssertionError if vpp.log gained sanitizer output since the last check."""
        reports = self.new_sanitizer_reports()
        if reports:
            raise AssertionError(reports)

    def read_log(self) -> str:
        if self.vpp_log.exists():
            return self.vpp_log.read_text(encoding="utf-8", errors="replace")
        return ""

    def cli(self, cmd: str, check: bool = True) -> str:
        """Execute a VPP CLI command via binary API cli_inband."""
        r = self.api.cli_inband(cmd=cmd)
        if check and r.retval != 0:
            raise RuntimeError(f"CLI command failed (rv={r.retval}): {cmd!r}\n{r.reply}")
        return r.reply

    def cli_raw(self, cmd: str) -> tuple[int, str]:
        """Execute a VPP CLI command and return (retval, reply)."""
        r = self.api.cli_inband(cmd=cmd)
        return r.retval, r.reply

    def _create_pg(self, name: str) -> PGInterface:
        self.cli(f"create packet-generator interface {name}")
        self.cli(f"set interface state {name} up")
        out = self.cli(f"show hardware-interfaces {name}")
        m_idx = re.search(rf"{re.escape(name)}\s+(\d+)\s+", out)
        m_mac = re.search(r"Ethernet address\s+([0-9a-fA-F:]+)", out)
        if not m_idx or not m_mac:
            raise RuntimeError(f"Could not parse pg interface {name}:\n{out}")
        return PGInterface(name=name, sw_if_index=int(m_idx.group(1)), mac=m_mac.group(1))

    def _configure_topology(self) -> None:
        # L3 routed pair: pg0 (ingress) -> pg1 (egress)
        self.pg0 = self._create_pg("pg0")
        self.pg1 = self._create_pg("pg1")

        self.cli(f"set interface ip address pg0 {L3_INGRESS_IP4}/24")
        self.cli(f"set interface ip address pg1 {L3_EGRESS_IP4}/24")
        self.cli(f"set interface ip address pg0 {L3_INGRESS_IP6}/64")
        self.cli(f"set interface ip address pg1 {L3_EGRESS_IP6}/64")

        self.cli(f"set ip neighbor static pg1 {L3_NEXTHOP_IP4} {L3_NEXTHOP_MAC}")
        self.cli(f"set ip neighbor static pg1 {L3_NEXTHOP_IP6} {L3_NEXTHOP_MAC}")
        self.cli(f"ip route add 0.0.0.0/0 via {L3_NEXTHOP_IP4} pg1")
        self.cli(f"ip route add ::/0 via {L3_NEXTHOP_IP6} pg1")

        # L2 bridged pair: pg2 (ingress) -> pg3 (egress) in BD 10
        self.pg2 = self._create_pg("pg2")
        self.pg3 = self._create_pg("pg3")

        self.cli(f"set interface l2 bridge pg2 {L2_BRIDGE_DOMAIN}")
        self.cli(f"set interface l2 bridge pg3 {L2_BRIDGE_DOMAIN}")
        self.cli(f"l2fib add {L2_DST_MAC} {L2_BRIDGE_DOMAIN} pg3 static")

        # Enable fastacl on both ingress interfaces
        r0 = self.api.fastacl_interface_enable_disable(
            sw_if_index=self.pg0.sw_if_index, enable_disable=True
        )
        assert r0.retval == 0
        r2 = self.api.fastacl_interface_enable_disable(
            sw_if_index=self.pg2.sw_if_index, enable_disable=True
        )
        assert r2.retval == 0

    def reset_fastacl(self) -> None:
        """Reset all rules, counters, stats toggle, and interface bindings."""
        r = self.api.fastacl_rule_del_all()
        assert r.retval == 0
        r = self.api.fastacl_scrub_config_set(
            syn_cookie_enabled=False,
            dns_tc_enabled=False,
            udp_knock_enabled=False,
            tunnel_decap_enabled=False,
            verified_ttl_sec=300,
            syn_dst_ipset_id=IPSET_NONE,
            dns_dst_ipset_id=IPSET_NONE,
            udp_knock_dst_ipset_id=IPSET_NONE,
            udp_knock_window_ms=5000,
        )
        assert r.retval == 0
        for s in list(self.api.fastacl_ipset_dump()):
            self.api.fastacl_ipset_del(set_id=s.set_id)
        r = self.api.fastacl_counters_clear()
        assert r.retval == 0
        r = self.api.fastacl_rule_stats_set(enable=True)
        assert r.retval == 0
        self.api.fastacl_psample_enable(enable=False)
        for pg, enable in ((self.pg0, True), (self.pg1, False), (self.pg2, True), (self.pg3, False)):
            if pg is None:
                continue
            r = self.api.fastacl_interface_enable_disable(
                sw_if_index=pg.sw_if_index, enable_disable=enable
            )
            assert r.retval == 0
            r = self.api.fastacl_interface_scrub_set(sw_if_index=pg.sw_if_index, scrub_enable=True)
            assert r.retval == 0

    def wrap_l3(self, pkt: Packet) -> Packet:
        """Wrap an L3 packet (IP/IPv6) with Ethernet headers addressed to pg0."""
        assert self.pg0 is not None
        if Ether in pkt:
            return pkt
        return Ether(src=L3_SRC_MAC, dst=self.pg0.mac) / pkt

    def wrap_l2(self, pkt: Packet) -> Packet:
        """Wrap an L3 packet with Ethernet headers bridged from pg2 to pg3."""
        if Ether in pkt:
            return pkt
        return Ether(src=L2_SRC_MAC, dst=L2_DST_MAC) / pkt

    def send_and_capture(
        self,
        packets: Sequence[Packet] | Iterable[Packet],
        *,
        mode: str = "l3",
        in_if: str | None = None,
        capture_if: str | None = None,
        filter_mac: bool = True,
        trace: bool = False,
        timeout: float = 5.0,
    ) -> list[Packet]:
        """Inject on pg0/pg2 and capture on pg1/pg3 by default.

        Supply complete Ethernet frames when overriding the ingress interface.
        """
        pkt_list = list(packets)
        if not pkt_list:
            return []

        if mode == "l3":
            assert self.pg0 is not None and self.pg1 is not None
            in_if, out_if = in_if or self.pg0.name, capture_if or self.pg1.name
            expected_dst_mac = L3_NEXTHOP_MAC.lower() if capture_if is None else None
            frames = [self.wrap_l3(p) for p in pkt_list]
        elif mode == "l2":
            assert self.pg2 is not None and self.pg3 is not None
            in_if, out_if = in_if or self.pg2.name, capture_if or self.pg3.name
            expected_dst_mac = L2_DST_MAC.lower() if capture_if is None else None
            frames = [self.wrap_l2(p) for p in pkt_list]
        else:
            raise ValueError(f"Unknown mode: {mode!r}")

        self._stream_seq += 1
        stream_name = f"s{self._stream_seq}"
        in_pcap = self.tmpdir / f"{stream_name}_in.pcap"
        out_pcap = self.tmpdir / f"{stream_name}_out.pcap"
        if out_pcap.exists():
            out_pcap.unlink()

        wrpcap(str(in_pcap), frames)

        if trace:
            self.cli("clear trace")
            self.cli(f"trace add pg-input {max(len(frames) + 4, 16)}")

        self.cli(f"packet-generator capture {out_if} pcap {out_pcap}")
        self.cli(
            f"packet-generator new {{ name {stream_name} limit {len(frames)} "
            f"interface {in_if} node ethernet-input pcap {in_pcap} }}"
        )
        self.cli(f"packet-generator enable-stream {stream_name}")

        # Wait for stream to complete (VPP marks Enabled="No" and Count == limit).
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            out = self.cli("show packet-generator")
            line = next((ln for ln in out.splitlines() if ln.strip().startswith(stream_name + " ")), "")
            if not line:
                break
            parts = line.split()
            if len(parts) >= 3 and parts[1].lower() in ("no", "disabled") and int(parts[2]) >= len(frames):
                break
            time.sleep(0.005)
        else:
            raise RuntimeError(
                f"Timed out waiting for pg stream {stream_name} to finish:\n"
                f"{self.cli('show packet-generator')}"
            )

        # Give VPP worker/main loop a brief settle tick to flush TX capture buffer.
        time.sleep(0.02)
        self.cli(f"packet-generator capture {out_if} disable")
        self.cli(f"packet-generator delete {stream_name}")

        if not out_pcap.exists() or out_pcap.stat().st_size == 0:
            return []
        # Filter out VPP-originated background control frames (e.g. IPv6 MLDv2 / ND multicast).
        pkts = list(rdpcap(str(out_pcap)))
        if filter_mac and expected_dst_mac is not None:
            return [
                p
                for p in pkts
                if Ether in p and p[Ether].dst.lower() == expected_dst_mac
            ]
        return [
            p
            for p in pkts
            if Ether in p and not p[Ether].dst.lower().startswith("33:33:") and p[Ether].dst.lower() != "ff:ff:ff:ff:ff:ff"
        ]

    def add_rule(self, order: int, match: dict, action: dict) -> int:
        r = self.api.fastacl_rule_add(order=order, match=match, action=action)
        return r.retval

    def dump_rules(self) -> list:
        return list(self.api.fastacl_rule_dump())

    def get_counters(self):
        return self.api.fastacl_counters_get()
