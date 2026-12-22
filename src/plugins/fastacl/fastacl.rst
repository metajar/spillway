.. SPDX-License-Identifier: Apache-2.0
.. Based on FastACL-Community — Copyright (c) 2026 FastNetMon (fastnetmon.com)
.. Modified for Spillway: updated project title and lineage note.

.. _fastacl_plugin_doc:

.. toctree::

Spillway Packet Filter (fastacl)
================================

Overview
________

Spillway (built on the ``fastacl`` primitives from FastACL — Community Edition
under the Apache License 2.0, retaining the ``fastacl`` VPP plugin/CLI/API
interface) filters packets against an RFC 8955/8956 FlowSpec rule set. It is
built for volumetric DDoS mitigation, where the rule count is large, the rules
change while traffic is running, and the interesting decision is almost always
"drop this".

Rules are classified by Tuple Space Search, so per-packet cost scales with the
number of distinct *mask shapes* in the rule set rather than with the number of
rules, as long as the hash key covers the whole match: such rules that share two
shapes cost two hash probes, however many there are. The filter runs on both the
routed and the bridged path from a single datapath, and matched packets can be
mirrored to Linux over the kernel psample channel before the action is applied,
so a rule can show what it dropped.

Maturity level
______________

Release 1.0, not yet tested on physical NICs. The FastACL — Community Edition
documentation reports 100 GbE line rate with a million rules for the original plugin;
Spillway has not repeated that. In containers on a shared virtual machine, VPP 25.10
dropped 10.1, 19.7 and 36.2 million packets per second with 1, 2 and 4 workers and
10,000 rules, with packets from VPP's own packet generator.

Features
________

-  All 12 RFC 8955/8956 match types, IPv4 and IPv6: destination and source
   prefix, IP protocol, destination/source/either port ranges, ICMP type and
   code, TCP flags with a bitmask, packet length, DSCP, fragment flags
-  ``drop`` and ``permit`` actions, with the action carried in the classifier
   result so discarding a packet never dereferences the rule pool
-  Exact (not statistical) 1-in-N per-rule sampling to the kernel psample
   channel, taken before the action
-  Rule ordering by RFC 8955 §5.1 component-wise precedence, with single and
   batch installation
-  Dual-stack scoping that follows the rule: a rule applies to the family its
   addresses name, and to both families when it names no address
-  Per-rule and aggregate counters in the VPP stats segment, including pps,
   L3 bps and L1 bps
-  Routed and bridged operation from one datapath
-  Full CLI and binary API

Architecture
____________

Classification: Tuple Space Search
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A rule's *mask shape* is which fields it constrains plus the prefix lengths it
uses — not the values. Rules sharing a shape go into one VPP bihash keyed on
the masked packet fields, and that bihash is a *tuple*. Lookup masks the packet
once per tuple and probes it, so the cost is O(distinct shapes), not O(rules).

``show fastacl tuples`` reports the live shapes, the key width each one chose
and how many rules it holds. Shape count is the number to watch when tuning a
rule set: adding rules to an existing shape is close to free, while each new
shape adds a probe to every packet.

It also reports ``chains``, ``chained`` and ``deepest``. Rules whose key fully
determines the match resolve in the probe alone; rules that produce the same
key -- same prefix and protocol, differing only in port ranges, TCP flags,
pkt-len, DSCP or fragment bits -- form a chain that a matching packet walks,
re-checking those fields per member. ``deepest`` is the worst-case walk length
for that shape, and the number to watch once shape count is under control. Port rules for
one host form such a chain, so use one rule with a port range where you can.

TupleMerge
~~~~~~~~~~

By default the classifier runs TupleMerge (Daly and Torng, IEEE/ACM ToN 2019)
on top of the same tuples. A rule joins the most specific existing tuple whose
mask is no more specific than its own on any field; otherwise it creates a
relaxed tuple. Relaxing drops the shorter address when the source and
destination prefix lengths differ by more than 4 bits, then shortens each IPv4
prefix as VPP's ACL plugin does (/32 to /26, /25-/31 by 5 bits, /17-/24 by 4,
/9-/16 by 2) and each IPv6 prefix (/128 to /64, /64-/127 to /56). Members of a
merged tuple are always re-checked against the packet, so verdicts are
identical to plain Tuple Space Search. A chain longer than 16 is split as the
ACL plugin splits one: the prefix field whose lengths spread most among the
chain's rules is set halfway between their shortest and longest, or, when they
all share one mask, that mask is relaxed by a smaller step (/32 to /29, /25-/31
by 2, /9-/24 by 1); the rules it covers move to that tuple, and a split that
would not tighten the tuple is skipped. Many /128 rules in one IPv6 /64 cannot be split
this way and stay one chain: use an IP set, or ``tuple-merge off``. A chain that stays
long is re-examined
only each time its length past 16 doubles, so inserts stay cheap. Tuples are
probed in order of the best rule each holds, and the probe stops once the
current match outranks every remaining tuple.

TupleMerge is on by default and needs no configuration; ``show fastacl tuples``
reports the mode in use.

Key narrowing
~~~~~~~~~~~~~

A tuple whose mask permits it drops from the wide 24-byte (IPv4) or 40-byte
(IPv6) key to a compact 8-byte or 16-byte one. The compact forms fit
``bihash_8_8`` and ``bihash_16_8``, whose bucket and key-value pair share a
cache line, so a probe costs one dependent memory access instead of two. On a
working-set-bound lookup that is the difference that matters, rather than the
byte count itself.

Verdict in the hash value
~~~~~~~~~~~~~~~~~~~~~~~~~

The 8-byte bihash value carries the rule index, the action type, and a bit
recording whether the key covered the rule completely. When it did, no field
outside the key needs re-checking, so the verdict is the probe's own. The
datapath still reads the matched rule out of the pool, because the action
parameters and the trace live there. Rules that constrain fields outside the key — port ranges, TCP flags,
packet length, DSCP, fragment flags — are re-verified against the candidate
after the probe.

Chains and precedence
~~~~~~~~~~~~~~~~~~~~~

Several rules can share one masked key; those form a chain held in precedence
order, so the walk stops at the first rule that both outranks the current best
and matches. Precedence is rule order first, then RFC 8955 §5.1 component-wise
comparison, then the rule index as a final tiebreak. The result does not depend
on the order tuples are probed in, which is what allows tuples to be added and
removed while traffic runs.

Datapath placement
~~~~~~~~~~~~~~~~~~

The filter is one node per path, attached as a feature:

-  ``fastacl-filter`` on the ``ip4-unicast`` and ``ip6-unicast`` arcs
-  ``fastacl-filter-l2`` on the ``l2-input-ip4`` and ``l2-input-ip6`` arcs

Both share the same classifier and rule set; only packet parsing differs. The
node prefetches the next packet's headers and its TSS bucket while classifying
the current one. The node is built per CPU variant through
``MULTIARCH_SOURCES``, so VPP selects the best instruction set at runtime.

Enabling the filter on an interface arms all four arcs at once; there is no
mode to select in the plugin. Which node a packet reaches is decided by how
the interface is configured in VPP itself, and that configuration differs
between the two modes.

Bridged -- the interface is in a bridge domain or a cross-connect, so packets
traverse ``l2-input-ip4``/``l2-input-ip6`` and ``fastacl-filter-l2`` runs:

::

    vpp# set interface l2 xconnect TenGigabitEthernet0/0/0 TenGigabitEthernet0/0/1
    vpp# set interface l2 xconnect TenGigabitEthernet0/0/1 TenGigabitEthernet0/0/0
    vpp# set interface state TenGigabitEthernet0/0/0 up
    vpp# set interface state TenGigabitEthernet0/0/1 up
    vpp# set interface fastacl TenGigabitEthernet0/0/0 enable scrub on
    vpp# set interface fastacl TenGigabitEthernet0/0/1 enable scrub off

Routed -- the interface carries an IP address, so packets traverse
``ip4-unicast``/``ip6-unicast`` and ``fastacl-filter`` runs:

::

    vpp# set interface ip address TenGigabitEthernet0/0/0 10.0.0.1/24
    vpp# set interface state TenGigabitEthernet0/0/0 up
    vpp# set interface fastacl TenGigabitEthernet0/0/0

Both paths use ``set interface fastacl <interface> [enable|disable] [scrub {on|off}]``.
The scrub flag defaults to on and controls active challenges on received packets,
not rule filtering. In a two-port setup, set ``scrub off`` on the server-facing
port to keep filtering return traffic without challenging it. The scrub option
alone changes only that flag; with neither option, the command enables fastacl.
Save the interface commands in your VPP startup exec script to reapply the flags
on restart. While the web UI has an interface switched on, it undoes
``set interface fastacl <interface> disable`` within about 2 seconds; switch the
interface off in the web UI instead.

With ``tunnel-decap`` on, packets whose inner headers were classified are not
answered with SYN cookies or DNS truncation: a reply would rewrite only the inner
headers and could not reach a tunnelled client. They go to the rules instead and
are counted as "scrub challenge skipped (tunnelled)". UDP knock, which sends
nothing back, still applies to them.

IPv6 packets are dropped before the rules when they go on behind the part of the
extension header chain that VPP follows: 4 headers or 256 bytes, counted from the
fixed header. Their ports are unknown, so no rule or challenge could be trusted
with them. The same goes for first fragments that end before the end of the TCP, UDP
or ICMPv6 header, and for jumbograms. A permit rule does not exempt them. They are counted as "packets dropped
(IPv6 header chain too long)".

SYN cookies are keyed with random bytes that the kernel gives when they are first
enabled, and which are kept until VPP exits. If the kernel cannot give any yet,
early after boot, enabling SYN cookies fails with an error and changes nothing.
VPP stops a startup exec script at the first line that fails, so put
``fastacl scrub syn-cookie on`` last, after the rules and interfaces.

On ``AF_PACKET`` host interfaces the kernel drops packets when VPP does not empty the
receive ring in time. The filter never sees them. The plugin reads their number once
a second and adds it to ``rx-miss`` in ``show interface`` and ``/if/rx-miss``. Losses
within about a second of switching the interface up or down are left out. The kernel
resets its count with each read, so another reader of ``PACKET_STATISTICS`` on VPP's
socket takes packets away from ``rx-miss``.

Set the L2 mode before enabling fastacl. If you change the L2 mode later,
disable and re-enable fastacl on the interface to restore the L2 feature.

Configuration
_____________

::

    fastacl {
      tss-bihash-buckets 65536
    }

TupleMerge is the default; ``tuple-merge off`` selects plain Tuple Space Search. ``tss-bihash-buckets`` is allocated per rule shape, so raise it for very large
rule sets; the maximum is ``1048576``. Values below ``1024`` are
clamped up.

The settings outside the ``fastacl`` stanza matter as much as the ones inside
it. The values below are from the FastACL — Community Edition documentation, which
reports them for a 32-worker ConnectX-7 host with a million rules at 100 GbE.
Spillway has not tested them on physical NICs:

::

    memory {
      main-heap-size       12G
      main-heap-page-size  2M
    }
    statseg {
      size 12G
    }
    buffers {
      buffers-per-numa 2097152
    }
    cpu {
      main-core        0
      corelist-workers 1-31
    }
    dpdk {
      no-multi-seg
      no-tx-checksum-offload
      dev 0000:81:00.0 {
        num-rx-queues 32  num-tx-queues 32
        num-rx-desc   4096  num-tx-desc 4096
        rss { ipv4 ipv6 l3-src-only }
      }
    }

``num-rx-desc`` matters more than it looks. Large RX buffers evict the rule
table from the last-level cache, which turns every per-rule counter write into
a cache miss; FastACL reports an order of magnitude less ingress loss with 4096 than
with 8192 at a million rules, and the same with 2048 as with 4096 but less burst
headroom. This is a recommendation, not a plugin default -- nothing in the
plugin sets it.

``statseg`` holds the per-rule counters, so ``size`` must cover
``rules x (workers + 1) x 16`` bytes. The counters grow by half at a time and are
copied, so allow 2.5 times that; a rule whose counters do not fit is refused with
``TABLE_TOO_BIG``.

Leave ``api-trace`` off in production: remove the ``api-trace { on }`` stanza that
VPP's packaged ``startup.conf`` carries. While it is on, VPP keeps a copy of every
binary API message in the main heap, so automation that adds and deletes rules
in batches fills the heap the classifier's budget was measured against: about
3,000 batches of 1,000 rules fill a 1 GB heap. With tracing off the heap stays
flat.

The classifier has two memory limits, one per kind of memory. Whatever does not
fit is refused with ``TABLE_TOO_BIG`` and changes nothing; what was installed
before keeps matching. ``show fastacl memory`` prints both limits and what is used.

**The main heap** holds the rules and the IP sets. They share a budget measured
once at startup: ``main-heap-size`` less what VPP already uses, 32 MB for later
growth, and a floor of 32 MB or one eighth of the heap, whichever is larger. It
therefore depends on the other plugins loaded and the worker count, and is logged
(``show logging``, "heap budget"). Routes added later are not counted, so size
the heap for a large FIB on top.

Each rule counts 1536 bytes plus 128 per thread (workers plus one), and each
tuple about 3 KB beside its table. An IP set entry counts 128 bytes when entries
are added and 192 when rules are, plus 2 KB for each prefix length in a set. A
set's hash doubles when it is three quarters full, and the old and new tables
exist at once, so the entry that triggers it also needs room for the new table:
32 bytes per slot of the old one, for example 32 MB at 786,432 entries of one
prefix length. Deleting single rules returns only part of their charge; deleting
all rules returns all of it.

**The tuple tables** live outside the main heap, each in a mapping of its own,
because freed tables would fragment a shared heap until no table fits. All of
them together may take ``tuple-memory`` bytes:

::

    fastacl {
      tuple-memory 2G
    }

The default is as much again as the main-heap budget, so it grows with
``main-heap-size``. Allow for both when sizing a host or a container: VPP can use
up to ``main-heap-size`` plus ``tuple-memory``. Each tuple counts its hash table
(about 7.6 MB for an IPv4 single-prefix shape at the default 65536 buckets) and
128 to 384 bytes per rule, for the most rules it has held. Memory is only taken as
a table is written, and returned when the tuple goes.

The mappings are large in address space, so leave ``vm.overcommit_memory`` at 0 or
1; where the system refuses a mapping, the rule is refused with
``TABLE_TOO_BIG``. 2 MB pages are worth having; 4 KB pages cost measurably more
TLB pressure on a table this size. With ``main-heap-page-size 2M`` the tables ask
for transparent huge pages, which needs
``/sys/kernel/mm/transparent_hugepage/enabled`` at ``madvise`` or ``always``; they
take none of the pages reserved in ``vm.nr_hugepages``.

As an example, with only fastacl loaded, the default ``tuple-memory`` and
``tuple-merge off``, a 256 MB heap holds about 97,000 rules in one tuple, or 20
single-prefix tuples, without workers; with 2 workers, 72,000 rules or 17 tuples.
Before any IP sets, the default ``max-rules`` of 1048576 needs a main heap of
about 2 GB without workers and 7 GB with 31.

``rss { ipv4 ipv6 }`` is not optional for dual-stack work. Without ``ipv6`` in
the list the NIC hashes IPv6 to a single queue and the whole family lands on
one worker.

A batch add installs every entry it can. If any entry is refused because the
rule or tuple tables are full, the reply is ``TABLE_TOO_BIG`` and ``n_added``
counts the rules installed. Duplicate entries are skipped with ``retval`` 0 and a
short ``n_added``.

Rules with a TTL are removed by a sweep that runs once a second. Each sweep stops
the workers once, however many rules expire in it, and clears the per-source
rate-limit buckets once if any expired rule used them.

CLI configuration
_________________

VPP's CLI dispatcher holds the worker barrier while it runs a command that is
not marked mp-safe, and none of the ``fastacl`` commands are, so the mutating
commands are synchronized against the worker threads, like the binary API
handlers. Automation should still prefer the binary API. The ``show`` commands
are read-only and safe at any time.

Arm the filter on an interface, then add rules:

::

    vpp# set interface fastacl TenGigabitEthernet0/0/0 enable

    vpp# fastacl rule add order 10 dst 203.0.113.0/24 proto 17 dst-port 53 action drop
    vpp# fastacl rule add order 20 dst6 2001:db8::/32 proto 6 tcp-flags value 0x02 mask 0x02 action drop

    vpp# fastacl rule add order 30 dst 203.0.113.0/24 action permit sample 1000

    vpp# fastacl rule del 0
    vpp# fastacl rule del all

``permit`` matches and forwards unchanged, which is what makes a sample-only
rule possible. An action is mandatory: action type 0 is ``drop``, so an omitted
action would silently discard the traffic a tap rule was added to observe.

A rule that names no address applies to both families, so the following filters
IPv4 and IPv6 rather than exempting IPv6:

::

    vpp# fastacl rule add order 40 proto 17 dst-port 53 action drop

Sampling
________

Mirroring matched packets requires the kernel ``psample`` module. Sampling is
per rule, and the ratio is exact rather than probabilistic:

::

    vpp# fastacl psample enable
    vpp# show fastacl sampling

Operational data
________________

::

    vpp# show fastacl rules
    vpp# show fastacl rules start 10000 count 500
    vpp# show fastacl aggregate-counters
    vpp# show fastacl memory
    vpp# show fastacl tuples
    vpp# show fastacl interface
    vpp# clear fastacl counters

``show fastacl rules`` prints at most 10000 rules, in match order, and then says
how many are left and how to show them: ``start`` is a position in that order,
from 0. ``show fastacl sampling`` stops after 10000 rules as well.

Over the binary API, list the rules with ``fastacl_rule_get``: send cursor 0,
then the cursor of each reply for as long as it returns ``EAGAIN`` (-165). Rules
added or deleted between two calls may or may not be seen. ``fastacl_rule_dump``
sends every rule at once, and what the client has not read yet queues in the main
heap. If that would leave less than 16 MB in one block, the dump ends early, and
only a warning in ``show logging`` says so; do not use it for large tables.

Per-rule counters are exported through the stats segment, so an external
collector can read them without the binary API or CLI scraping:

-  ``/fastacl/rule`` — packets and bytes per rule, a counter-pair vector shaped
   ``[thread][rule_index]``
-  ``/fastacl/rule/gen`` — the allocation generation of each rule index. Rule
   indices come from a pool that recycles freed slots, so this is how a
   collector detects that an index changed hands: an odd value means the slot
   holds a live rule, and any change means a cached ``rule_index`` to rule
   mapping must be re-resolved

Per-rule counting is exact and enabled by default. At a very large rule count
it is a scattered write per packet, so it can be switched off:

::

    vpp# fastacl per-rule-stats disable
    vpp# fastacl per-rule-stats enable

Aggregate counters are always exact regardless of this setting.
