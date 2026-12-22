# Spillway

A high-performance inline packet-filtering plugin and DDoS scrubber control plane
for [FD.io VPP](https://fd.io/). Spillway implements the [RFC
8955](https://www.rfc-editor.org/rfc/rfc8955) (IPv4) and [RFC
8956](https://www.rfc-editor.org/rfc/rfc8956) (IPv6) FlowSpec match model as a VPP
feature-arc node, designed to act as a scrubbing data plane driven by its built-in
Web UI, GoBGP, or an external detection system (for example FastNetMon) over VPP's
CLI and binary API.

Spillway is built on the `fastacl` data-plane primitives from
[FastACL — Community Edition](https://github.com/FastNetMon/FastACL-Community)
and is released under the **Apache License 2.0** — the same license as VPP itself.
For drop-in compatibility, it keeps the `fastacl` VPP plugin filename
(`fastacl_plugin.so`), CLI commands, binary API, stats paths, and startup
configuration stanza.

Plugin documentation in VPP's own format, covering the classifier architecture,
is at [`src/plugins/fastacl/fastacl.rst`](src/plugins/fastacl/fastacl.rst) — the
location VPP expects a plugin's docs, so it works unchanged if the plugin is
built inside a VPP tree.

**Spillway 1.0 has not been tested on physical NICs.** Read the
[known limits of 1.0](https://spillway.henrynetworks.com/docs/reference.html#known-limits)
before you put it into production, and the
[upgrade notes](webui/README.md#upgrade-and-rollback) if you already run an earlier version.

## Features

- **All 12 RFC 8955/8956 match types**, IPv4 and IPv6 (dual-stack): destination
  and source prefix, IP protocol, destination/source/either port ranges, ICMP
  type and code, TCP flags (value + bitmask), packet length, DSCP, and fragment
  flags.
- **`drop` and `permit` actions**, with the action type carried in the classifier
  result so the fast path never dereferences the rule pool to discard a packet.
  `permit` matches and forwards unchanged, which is what makes a sample-only rule
  possible; an action is mandatory, because type 0 is `drop` and an omitted one
  would silently discard the traffic a tap rule was added to observe.
- **Per-rule traffic sampling** — an exact (not statistical) 1-in-N ratio per
  rule, with the copy taken *before* the action is applied, so a rule can show
  what it discarded. Delivery is over the kernel
  [psample](https://www.kernel.org/doc/html/latest/networking/index.html)
  netlink channel, readable by any ordinary Linux program.
- **TSS classifier** (Tuple Space Search): rules are grouped by mask shape into
  per-shape VPP bihash tables, so lookup cost scales with the number of *distinct
  mask shapes* rather than the number of rules. Keys narrow to a compact 8-byte
  (IPv4) or 16-byte (IPv6) form when the mask allows.
- **Rule ordering** following RFC 8955 §5.1 component-wise precedence, with
  single and batch rule installation.
- **Dual-stack scoping that follows the rule, not the family.** A rule applies
  to the family its addresses name, and to *both* when it names no address —
  so `proto 17 dst-port 53 action drop` filters IPv4 and IPv6, rather than
  silently exempting IPv6.
- **Per-rule and aggregate counters**, including packet/byte totals and
  rate telemetry (pps, L3 bps, and L1 bps accounting for framing overhead).
- **Routed and bridged operation** from one datapath: the filter attaches to the
  `ip4-unicast` / `ip6-unicast` arcs and to `l2-input-ip4` / `l2-input-ip6`.
- **VPP binary API and CLI** for every operation.

## Building

The plugin builds out-of-tree against installed VPP development packages.

```sh
# Prerequisites: VPP 25.10 or 26.06 dev packages (vpp-dev, libvppinfra-dev)
#                libnl-3 headers (libnl-3-dev, libnl-genl-3-dev) for psample
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
make -C build -j"$(nproc)"
```

The result is `build/lib/vpp_plugins/fastacl_plugin.so`. Copy it into VPP's plugin
directory, or add its directory in `startup.conf`. Use `add-path`: `path` replaces
VPP's own plugin directory, which hides all other plugins, DPDK included.

```
plugins {
  add-path /path/to/build/lib/vpp_plugins
  plugin fastacl_plugin.so { enable }
}
dpdk { no-pci }
```

Replace `/path/to/build` with your build directory. If VPP does not find the plugin
there, it rejects a `fastacl { }` stanza with ``unknown input `fastacl ...'`` and exits.

**Never start VPP with the DPDK plugin and without a `dpdk` stanza: it then takes
every NIC of the host that is down away from Linux.** `no-pci` leaves all NICs alone.
To use NICs, replace it with a stanza that names them, as in [Tuning](#tuning).

## Testing

An end-to-end integration test suite under [`tests/`](tests/) builds the plugin,
launches real VPP instances with `fastacl_plugin.so` loaded, injects crafted
IPv4/IPv6/L2 traffic via VPP's packet-generator (`pg`) interfaces, and verifies
all 12 RFC 8955/8956 match types, `drop`/`permit` precedence, TupleMerge and
plain TSS modes, L2 bridging, binary API (`vpp_papi`), CLI, stat-segment
counters, packet tracing, startup configuration, and multi-worker aggregation.

Run it with Docker (no local VPP install or special container privileges needed):

```sh
# Test against VPP 25.10 (default)
./tests/run.sh

# Test against VPP 26.06
./tests/run.sh --vpp 2606

# Forward extra arguments to pytest
./tests/run.sh -- -k test_match_ipv6
```

If VPP, `vpp-dev`, `python3-vpp-api`, `python3-scapy`, and `python3-pytest` are
already installed locally, run natively without Docker. Run it as root: a test creates
a virtual network link.

```sh
./tests/run.sh --native
```

To run the suite against a plugin built with AddressSanitizer and
UndefinedBehaviorSanitizer, set `FASTACL_SANITIZE=1` inside the test container.
The build is off by default, and a full run needs about 15 GB of memory:

```sh
# Uses the image that ./tests/run.sh builds
docker run --rm --cap-add NET_ADMIN --cap-add IPC_LOCK \
  -e FASTACL_SANITIZE=1 -v "$PWD:/src:ro" fastacl-vpp-test:2510
```

## Web UI

A zero-dependency browser-based management console under [`webui/`](webui/)
provides username/password authentication, visual RFC 8955/8956 rule creation,
DDoS mitigation templates, CLI script & bulk CIDR batch import, hitless
drag-and-drop rule reordering, live counter sparklines, interface toggles, and
TSS/TupleMerge classifier inspection. The CLI starts a background scheduler for
per-VIP anomaly detection and auto-mitigation, and refreshes enabled threat feeds
according to each feed's `interval_sec`. It runs every 10 seconds by default; set
`--automation-interval SECONDS` or `FASTACL_UI_AUTOMATION_INTERVAL` to change it
(`0` disables scheduling).

```sh
# Connect to a live VPP instance
FASTACL_UI_USER=admin FASTACL_UI_PASS=replace-with-strong-password \
  python3 -m webui --backend vpp --host 127.0.0.1 --api-socket /run/vpp/api.sock

# Or launch the built-in simulator with live demo traffic (no VPP needed)
python3 -m webui --backend mock --demo --host 127.0.0.1 --user admin --password changeme
```

Without `--host 127.0.0.1` the UI is reachable from the network over plain HTTP. To use it
from elsewhere, put a TLS proxy in front.

The Docker images refuse to start without a strong password or password hash,
except in demo mode with the mock backend. See [`webui/README.md`](webui/README.md)
for CLI flags, environment variables, credentials, request limits, the reverse
proxy setup, and recovery after a VPP restart.

## Optional monitoring

Run `./monitoring/up` on the Linux scrubber host with a viewer API token to
start Prometheus, Grafana and the read-only collector. See the
[monitoring guide](monitoring/README.md) for per-worker stats, NIC counters,
legitimate goodput and processing latency. The application runs independently.

For a dedicated Intel X710 test link, see the [Flow Director lab](hardware/README.md).
The optional host service verifies a single exact UDP drop and exposes hardware
counters to the monitoring stack. It is disabled by default.

## Quick start

Enable the filter on an interface, then install rules:

```
set interface fastacl TenGigabitEthernet0/0/0

# Drop UDP/53 to a prefix
fastacl rule add order 10 dst 10.0.0.0/24 proto 17 dst-port 53 action drop

# Tap: match and forward, sampling 1 packet in 1000 (pass/accept also work)
fastacl rule add order 15 dst 10.0.0.0/24 action permit sample 1000

# Drop TCP SYN to an IPv6 prefix, sampling 1 packet in 100 before the drop
fastacl rule add order 20 dst6 2001:db8::/32 proto 6 \
    tcp-flags value 0x02 mask 0x02 action drop sample 100

show fastacl rules
show fastacl aggregate-counters
show fastacl tuples

# Per-rule counters are exact and on by default; turn the counter write off
fastacl per-rule-stats disable
fastacl per-rule-stats            # no argument reports the current state
```

`show fastacl tuples` reports how many distinct mask shapes are active — the
quantity that actually drives per-packet classification cost — along with
`chains` / `chained` / `deepest`, which say how many rules share a key and how
long the resulting walk can get.

To read sampled packets, enable the psample channel and attach any psample
consumer:

```
fastacl psample enable
show fastacl sampling
```

### Tuning

`tss-bihash-buckets` sizes the classifier's hash tables. It is allocated per rule
*shape*, so raise it for large rule sets. The maximum is `1048576`: VPP does not
start with a higher value. Values below `1024` are clamped up.

```
fastacl {
  tss-bihash-buckets 1048576
}
```

This is only the `fastacl` stanza; keep your `dpdk` stanza.

TupleMerge is on by default with no configuration; `tuple-merge off` in the same
stanza selects plain Tuple Space Search instead. TupleMerge
lets rules with nearby prefix lengths share one tuple, so `show fastacl tuples`
reports far fewer tuples for the same rule set; verdicts are identical.

The same stanza takes four limits. None of them accepts `0`:

| Setting | Default | Limits |
| --- | --- | --- |
| `max-rules` | `1048576` | Installed rules |
| `max-tuples` | `256` | Tuples; with TupleMerge one can hold several mask shapes |
| `max-ipset-entries` | `1048576` | Entries in all IP sets together |
| `tuple-memory` | the main-heap budget | Memory for all tuple hash tables, e.g. `2G` |

Rules and IP sets share a budget in the VPP main heap, measured once at startup:
the heap size less what VPP already uses, 32 MB for growth, and a reserve of
32 MB or one eighth of the heap, whichever is larger. The tuple hash tables live
outside the main heap and are limited by `tuple-memory`.

A rule or IP set entry that does not fit is refused with `TABLE_TOO_BIG` (-99);
what is already installed keeps matching. `show fastacl memory` prints both
memory limits and what is used. To make room, raise the limit or heap in
`startup.conf` and restart VPP, or delete all rules of a tuple (`show fastacl
tuples` lists them; with TupleMerge a tuple can hold several mask shapes).
Deleting single rules frees only part of their memory: a tuple stays charged for
the most rules it has held.

(`tss-bihash-memory-mb` is still parsed so old configurations start, but it does
nothing. Use `tuple-memory` instead.)

The settings outside the `fastacl` stanza matter as much as the one inside it. The
values below are from the [FastACL — Community
Edition](https://github.com/FastNetMon/FastACL-Community) documentation, which
reports them for a 32-worker ConnectX-7 host with a million rules at 100 GbE.
Spillway has not tested them on physical NICs. Add them to the packaged
`startup.conf` as a starting point. The `dpdk` stanza names each NIC that VPP may
take; remove `dpdk { no-pci }` if you had it, and never leave the stanza out (see
[Building](#building)):

```
memory  { main-heap-size 12G  main-heap-page-size 2M }
statseg { size 12G }
buffers { buffers-per-numa 2097152 }
cpu     { main-core 0  corelist-workers 1-31 }
dpdk {
  dev 0000:81:00.0 {
    num-rx-queues 32  num-tx-queues 32
    num-rx-desc 4096  num-tx-desc 4096
    rss { ipv4 ipv6 l3-src-only }
  }
}
```

- `num-rx-desc` is the one that surprises people. Large RX buffers evict the
  rule table from the last-level cache and every per-rule counter write becomes
  a cache miss; FastACL reports an order of magnitude less ingress loss with 4096
  than with 8192 at a million rules. Nothing in the plugin sets it.
- `statseg size` has to cover the per-rule counters —
  `rules x (workers + 1) x 16` bytes, times 2.5 because the counters are copied
  as they grow.
- `main-heap-size` has to cover the rules and IP sets. The default `max-rules`
  needs about 2 GB without workers and 7 GB with 31. 2 MB pages are worth setting.
- Size the host for `main-heap-size` plus `tuple-memory`, and leave
  `vm.overcommit_memory` at `0` or `1`. With 2 MB heap pages the tuple tables ask
  for transparent huge pages, so set
  `/sys/kernel/mm/transparent_hugepage/enabled` to `madvise` or `always`.
- `rss { ipv4 ipv6 }` is not optional for dual-stack work. Without `ipv6` in the
  list the NIC hashes the whole family to one queue, and one worker.
- Disable `api-trace` in production (the stock `startup.conf` enables it; the
  all-in-one image removes it). VPP keeps a copy of every binary API message in
  the main heap, and rule batches eventually exhaust it.

## Performance notes

Classification cost is a function of the number of **distinct mask shapes**, not the
number of rules, as long as the hash key covers the whole match. Rules with the same
key, such as many port rules for one host, are checked one by one: use a port range
or an IP set instead. `deepest` in `show fastacl tuples` shows the longest such
chain. Very large tables also cost more, because they outgrow the CPU caches. A rule
set spread across many shapes costs proportionally more, because each shape is a
separate hash probe. When sizing a deployment, count shapes with `show fastacl
tuples` rather than counting rules.

In containers on a shared virtual machine, VPP 25.10 dropped 10.1, 19.7 and 36.2
million packets per second with 1, 2 and 4 workers and 10,000 rules. VPP's own packet
generator made the packets, so no NIC was involved.

High packet rates require the usual VPP data-plane hygiene: multiple worker threads
each pinned to a dedicated core, RSS spreading traffic across as many receive queues
as there are workers, isolated cores (`isolcpus`, `nohz_full`, `rcu_nocbs`), and
C-states limited.

## Attribution and license

Spillway is derived from
[FastACL — Community Edition](https://github.com/FastNetMon/FastACL-Community)
(Copyright (c) 2026 FastNetMon, fastnetmon.com), licensed under the Apache
License 2.0. This document has been modified from the original
FastACL — Community Edition README for Spillway. Spillway is an
independent project and is not affiliated with or endorsed by FastNetMon.

Licensed under the Apache License 2.0 — see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
