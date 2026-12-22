# Intel X710 lab offload

This optional host service demonstrates one exact UDP/IPv4 drop on a dedicated i40e port. Keep the port isolated. Flow Director acts before Linux and VPP, including on traffic that might otherwise reach the host. Use an empty table with no other writers. The controller reserves location 0 and requires the tested ethtool readback format. It cannot arbitrate concurrent changes.

## Tested layout

| Endpoint | Address | Interface |
| --- | --- | --- |
| Scrubber Linux | 198.18.0.1/30 | ens16np0 |
| Server Linux | 198.18.0.2/30 and 198.18.0.6/30 | eno2 |
| Scrubber VPP | 198.18.0.5/30 | host-ens16np0 |

The two subnets share one direct 10 Gb/s link. Keep management on separate interfaces. Persist Linux addresses in Netplan without a gateway on this link. Create the VPP AF_PACKET interface with the physical port MAC, enable FastACL and set the neighbor using the server port MAC. Update that entry if the server NIC changes.

```text
create host-interface name ens16np0 hw-addr 58:47:ca:7a:98:a2
set interface ip address host-ens16np0 198.18.0.5/30
set interface fastacl host-ens16np0 enable
set interface state host-ens16np0 up
set ip neighbor host-ens16np0 198.18.0.6 ec:f4:bb:ec:c2:92 static
```

## Enable on the lab host

1. Check `ethtool -i ens16np0`, `ethtool -k ens16np0` and `sudo ethtool -u ens16np0`. Require i40e, ntuple filters enabled and zero rules. Check that `sudo ethtool -S ens16np0` exposes `port.fdir_sb_match`.
2. Use the current web UI on loopback port 8080 with mock GoBGP and the [monitoring stack](../monitoring/README.md). Bind mount `/opt/spillway/monitoring/runtime/inputs:/run/spillway-offload:ro` in the UI container. Configure the collector for ens16np0 and map VPP thread IDs to cores from `show threads`.
3. Place the hardware and webui packages under `/opt/spillway`. Set User in the example unit to the service account. Give it read access to the packages and a private viewer API token in `/opt/spillway/viewer`, and write access to `/opt/spillway/status` and `/opt/spillway/monitoring/runtime/inputs`. Restrict writers to these directories and the service code. The service uses CAP_NET_ADMIN.
4. Install the edited unit in `/etc/systemd/system/`, run `sudo systemctl daemon-reload` and `sudo systemctl enable --now spillway-x710`. Check `journalctl -u spillway-x710` and `ethtool -u ens16np0`.
5. In Spillway create a single manual drop from 198.18.0.6/32 port 49870 to 198.18.0.5/32 port 49871, protocol UDP. Leave all other matches and action options unset. Request promotion for host-ens16np0. Confirm the driver lists exactly this drop and the UI reports hardware confirmation. The software rule stays installed.

The controller polls every second. A fresh receipt confirms driver readback for the requested rule generation. Hardware changes are asynchronous. The port-wide sideband counter includes historical matches. Use deltas only while the controller is the exclusive writer. The driver reports table capacity, which does not guarantee that many usable entries.

Demote first, verify zero rules with `sudo ethtool -u ens16np0`, then remove the software policy. Disable with `sudo systemctl disable --now spillway-x710`. A clean stop attempts removal. Abrupt termination, conflicting entries or driver failures can leave a drop installed. Inspect the table and ownership file before any manual cleanup. Clear pending requests before restarting.

## Lab results on 2026-12-22

VPP 25.10 with one processing thread, AF_PACKET and regular pages. The server sent 128-byte UDP payloads at 2,000 packets/s while pinging the VPP address once per second.

| Phase | Sent | VPP drops | X710 match delta | Ping replies |
| --- | ---: | ---: | ---: | ---: |
| Software | 120,000 | 120,000 | 0 | 60/60 |
| Promoted | 120,000 | 0 | 120,000 | 60/60 |
| Demoted | 10,000 | 10,000 | 0 | 5/5 |

An earlier software run lost one ping and recorded an ARP lookup. The table shows the repeat with the static neighbor configured. This verifies counter attribution and fallback at a fixed rate. Line rate, inline forwarding, legitimate receiver goodput and processing latency remain untested.

## Wireblast comparison on 2026-12-22

The Dell used [Wireblast](https://github.com/atoonk/wireblast) 0.6.1 with a single AF_XDP zero-copy queue on eno2. The release archive matched the published checksum. Locked memory was raised to 64 MiB for the process only. Each load sample used the same single UDP flow and 1,518-byte frames for eight seconds. Rates are Wireblast's L1 averages. The scrubber used its original 512-entry RX ring.

| Filtering | L1 Gb/s | FastACL drops | Flow Director matches | New RX misses | In-run ping replies |
| --- | ---: | ---: | ---: | ---: | ---: |
| Software | 0.999 | 638,382 | 0 | 11,901 | 35/35 |
| X710 | 0.999 | 0 | 650,240 | 0 | 35/35 |
| X710 | 5.00 | 0 | 3,250,684 | 0 | 35/35 |
| X710 | 9.89 | 0 | 6,436,343 | 0 | 35/35 |

With the hardware rule active, changing only the destination port to 49872 resulted in zero policy hits. VPP reported all 325 control packets at UDP lookup with no listener. This confirms the packets passed filtering. No application received them.

Attaching and detaching native XDP on the Dell reset carrier on the direct link. The first ping sample lost 19 of 20 replies during attachment. The table excludes those transitions. Each run waited for connectivity before launch and started its ping sample after Wireblast indicated transmission had started. Keep this generator off management and shared links.

The hardware trial measures a single exact drop with large frames. It does not establish sustained capacity, small-frame performance, mixed-flow behavior or forwarded goodput.

Two additional software runs at 1 Gb/s with 4,096 RX descriptors recorded 650,297 and 650,209 FastACL drops with zero new NIC misses. After restoring 512 descriptors the same test recorded 648,360 FastACL drops and 1,927 additional misses. The larger ring is a candidate for further validation. The original setting was restored. Track the delta of `spillway_linux_rx_missed_errors_total` separately from policy drops.

## Extended matching and load checks, 2026-12-22

The software offset checks used the Spillway API and real UDP packets from the Dell. Each positive sample had to increment the exact FastACL rule counter. Each control had to reach VPP UDP lookup. There was no UDP application listening. The X710 sideband counter stayed flat in all eight cases.

| Field | Expected drops observed | Expected passes observed |
| --- | ---: | ---: |
| IPv4 TTL at L3 byte 8 | 5 | 5 |
| UDP length at L4 byte 4 | 5 | 5 |
| Masked upper nibble at payload byte 3 | 10 | 10 |
| Payload byte 0, bit 7 | 5 | 10 |
| Five bits starting at payload byte 2, bit 6 | 5 | 10 |
| 64 bits starting at payload byte 16, bit 7 | 5 | 10 |
| TTL, UDP length and payload suffix together | 5 | 15 |
| Payload byte 1471 at MTU 1500 | 5 | 10 |

The isolated VPP suites also cover all 512 combinations of bit offsets 0–7 and widths 1–64. Each has an exact match, a one-bit mismatch and a one-byte truncation. A separate scale test loads 4,096 software rules and checks a match and a neighboring port for every destination. Both tests run with TupleMerge enabled and disabled. The physical controller supports one exact UDP rule and does not offload arbitrary offsets.

A four-flow live check varied both UDP ports. Each phase sent 400 packets after the policy had settled. One approved rule produced 100 NIC matches and 300 packets at UDP lookup. Adding a second rule removed the NIC entry, gave each software rule 100 hits and passed 200 packets. Removing the second rule restored hardware filtering. Stopping the controller moved the first rule to software with 100 hits and 300 passes. Restarting restored offload. These samples do not measure transition time or packets in flight during changes.

### Receive loss and attribution

Each row uses one fixed flow. RX misses are deltas of `rx_missed_errors`. A miss occurs before policy evaluation and cannot be credited as a successful filter decision.

| Frame bytes | Target Mb/s | Seconds | RX descriptors | FastACL drops | Sideband matches | RX misses |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 50 | 12 | 512 | 890,874 | 0 | 2,011 |
| 64 | 50 | 12 | 4,096 | 892,942 | 0 | 0 |
| 64 | 50 | 12 | 512 | 0 | 892,896 | 0 |
| 512 | 500 | 15 | 512 | 1,617,906 | 0 | 144,356 |
| 512 | 500 | 15 | 4,096 | 1,728,284 | 0 | 34,048 |
| 512 | 500 | 15 | 512 | 0 | 1,762,104 | 0 |
| 512 | 500 | 15 | 8,160 | 1,762,317 | 0 | 0 |
| 512 | 500 | 15 | 8,160 | 1,762,334 | 0 | 0 |

RX queue 2 gained exactly 3,524,651 packets across the two 8,160-descriptor runs, equal to the combined software drops. This is a single-flow workload on one queue. Both runs received all 70 ping replies. The maximum ring is worth evaluating for latency and sustained mixed traffic before changing defaults. The lab was returned to 512 descriptors.

Two 120-second hardware runs averaged 9 Gb/s with 1,518-byte frames. Neither showed new Linux receive misses or matching FastACL drops. The first run recorded 88,624,470 sideband matches against only 87,830,386 port unicast arrivals. That discrepancy is unresolved. The 595-ping sample lasted 121.3 seconds and overlapped link teardown, with seven lost replies. During this run a separate TCP probe on the Linux addresses received all 6,000 ordered 12,500-byte records over 60 seconds at 10 Mb/s. Its application acknowledgement P99 was 4.88 ms. This probe bypassed VPP and cannot establish inline goodput or VPP processing latency.

The repeat omitted the TCP probe and ended ping sampling before teardown. All 525 pings returned. Sideband matches increased by 87,775,883 and unicast arrivals by 87,776,527. Use the X710 metric as an estimate until verified independently. The data does not establish exact lossless throughput, long-duration stability, multi-rule NIC capacity or small-frame line rate.

## Sustained and routed checks, 2026-12-22

The scrubber is a 16-vCPU KVM guest with no CPU pinning on a shared host. These runs used 8,160 RX descriptors, set live. A reboot restores 512. All software rows are one 500 Mb/s flow of 512-byte frames for 60 seconds. Every run received all 270 ping replies.

| Guest CPU type | RX coalescing | FastACL drops | NIC RX misses | Steal on the VPP CPU |
| --- | --- | ---: | ---: | ---: |
| x86-64-v2-AES | adaptive | 7,045,774 | 3,173 | not recorded |
| x86-64-v2-AES | fixed 20 µs | 7,028,647 | 20,239 | not recorded |
| x86-64-v2-AES | adaptive | 7,048,915 | 0 | 17% |
| x86-64-v2-AES | adaptive | 7,048,930 | 0 | 11% |
| host | adaptive | 7,048,947 | 0 | 8% |

A 30-second run of 64-byte frames at 50 Mb/s also recorded 2,232,212 drops and no misses. The fixed 20 µs run overlapped a CI run on a workstation VM that probably shares the host, so it does not show that adaptive coalescing is better. The cause of the NIC misses is unproven.

The routed check sent paired 1,000-byte UDP records over IPv4 and IPv6 through physical ingress, VPP and a veth egress to a receiver in a network namespace. A rule on payload byte 7, bit 7 blocked half. Each family offered 10,000 clean records over 20 seconds, about 4 Mb/s. The background was 500 Mb/s of IMIX UDP in 16 flows, all dropped by a second software rule. Latency runs from the kernel timestamp at physical ingress to the receiver.

| Guest CPU type | Background | Clean received, IPv4 / IPv6 | Blocked received | P99 ms, IPv4 / IPv6 | Max ms | Steal on the VPP CPU |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| x86-64-v2-AES | none | 10,000 / 10,000 | 0 | 1.99 / 2.02 | 5.0 | 10% |
| x86-64-v2-AES | 500 Mb/s | 10,000 / 10,000 | 0 | 4.83 / 3.90 | 23.0 | 22% |
| host | none | 10,000 / 10,000 | 0 | 3.84 / 3.95 | 15.1 | 14% |
| host | 500 Mb/s | 9,963 / 9,967 | 0 | 91.3 / 91.3 | 187.1 | 37% |

In the last run every record reached the physical interface and the NIC reported no misses. FastACL counted 9,963 and 9,967 matching drops, so the missing packets were lost before the filter. The likely point is the AF_PACKET ring while VPP was not scheduled. A 1 ms timer on the VPP CPU recorded stalls up to 55 ms. **No exported loss counter moved.** The NIC, Linux and VPP receive loss series all stayed at zero. The [ring loss counter](#ring-loss-counter-2026-12-22) was added afterwards to report this loss.

Host load was not controlled and each routed case ran once. The results do not show that the CPU type caused the difference. Repeat with dedicated physical cores.

VPP has no `main-core` setting here and starts on a different CPU each time, so the lab leaves `cores` unmapped. RSS placement also changed across the reboot. The same flow moved from queue 2 to queue 7.

One cold start of the VM restored the containers, FastACL, the static neighbor and an empty NIC table without intervention. The offload controller failed once before the API was ready and systemd restarted it. No saved policy was present, so policy recovery was not tested.

`port.fdir_sb_match` and `port.rx_unicast` are now exported from one ethtool snapshot. In a 20-second run at 9 Gb/s the port counted 14,628,934 unicast arrivals and 14,628,801 matches. Samples every 0.25 seconds never diverged by more than 1,000 packets. The earlier overcount did not recur and remains unexplained.

### Ring loss counter, 2026-12-22

VPP does not report packets that the kernel drops when its AF_PACKET ring is full. The kernel's `ss` drop count stays at zero too. FastACL now adds them to the interface's `rx-miss`. Two runs of 512-byte frames checked the accounting.

| Case | NIC packets | VPP received | NIC misses | `rx-miss` |
| --- | ---: | ---: | ---: | ---: |
| 500 Mb/s, VPP stopped for one second | 704,926 | 597,002 | 0 | 107,926 |
| 3 Gb/s for four seconds, before the counter existed | 2,713,963 | 2,713,965 | 30,617 | 0 read from the socket |

The totals agree within two packets, the skew between the snapshots. The first case fired the VPP alert in Grafana within about 40 seconds. In the second case the NIC lost the packets before Linux received them, so watch both counters. The loaded routed run was [repeated on a quieter host](#quiet-host-and-pinned-cpus-2026-12-22).

### Quiet host and pinned CPUs, 2026-12-22

The routed check and a capacity ladder ran on a quieter Proxmox host with two VM layouts. Both used CPU type `host`, 8,160 RX descriptors, one VPP thread and an image with the IPv6 fix and the ring loss counter.

- **16 vCPUs, unpinned.** The layout of the earlier runs.
- **8 vCPUs, pinned.** One socket with affinity to host threads 4-11, which are performance cores. The affinity covers the VM as a whole. It does not reserve the threads against other VMs.

Each loaded routed run offered 20,000 clean records with 500 Mb/s of IMIX to drop.

| Layout | Loaded runs | Clean lost | Blocked received | P99 ms | Max ms | Steal on the VPP CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 vCPUs, unpinned | 3 | 0 of 60,000 | 0 | 3.8 to 6.9 | 27.6 to 55.0 | 4% to 12% |
| 8 vCPUs, pinned | 3 | 0 of 60,000 | 0 | 1.2 to 3.3 | 16.5 to 25.1 | 1% to 2% |

The capacity runs lasted 10 seconds each, and one rule dropped all traffic. IMIX used 16 flows, the other rows one flow. Lost packets are NIC misses plus `rx-miss`. Every arriving packet was a FastACL drop, a NIC miss or a ring miss.

| Traffic | Packets/s | Lost, unpinned | Lost, pinned |
| --- | ---: | ---: | ---: |
| 1 Gb/s IMIX | 327,000 | 0 | 0 |
| 2 Gb/s IMIX | 650,000 | 0.0002% | 0.07%, 0.004%, 0.14% |
| 2.5 Gb/s IMIX | 818,000 | not run | 0.20% |
| 3 Gb/s IMIX | 980,000 | 12.1% | 0.04%, 0.17%, 0.29% |
| 4 Gb/s IMIX | 1,310,000 | 12.4% | 2.8% |
| 1 Gb/s, 512 bytes | 227,000 | 0.004%, 0% | 0% |
| 2 Gb/s, 512 bytes | 468,000 | 0.55% | 0.50% |
| 3 Gb/s, 512 bytes | 705,000 | 1.5% | 3.8% |
| 4 Gb/s, 512 bytes | 940,000 | 3.8% | 1.9% |
| 1 Gb/s, 64 bytes | 1,490,000 | 36.7% | 15.0% |

Unpinned IMIX losses were mostly ring misses, so VPP fell behind. All pinned losses were NIC misses. Pinning did not remove the small losses from 2 Gb/s up, and single-flow results did not improve consistently. One flow uses one RX queue.

The highest rate without loss in every run was 1 Gb/s of IMIX. Several values changed at once between the layouts, including the vCPU and queue count, so the gain is not proof that pinning alone caused it. The quiet host lost no clean records in either layout. This supports host contention as the cause of the earlier loss of 70 records but does not prove it.

Two pinned runs stopped before sending records because the sender had no route. Starting the generator resets the sender's link, at times twice, which removes the test route. Both runs were repeated.

The driver starts with 512 RX descriptors after each boot. The lab host now sets 8,160 with an enabled oneshot unit, `spillway-rx-ring.service`, that runs `ethtool -G ens16np0 rx 8160` and is ordered before `docker.service`. After a reboot of the lab VM the NIC had 8,160 descriptors, and the containers, FastACL, the static neighbor and telemetry recovered unaided with an empty rule table.

## Reboot with saved policy, 2026-12-22

The lab VM was rebooted with 24 saved rules, three IP sets, SYN cookies, three peers in mock mode and one announced prefix. The Dell sent 500 UDP packets/s throughout, all of which a saved rule drops. One rule was added just before the reboot, and another expired during it.

| Build | Reboots | Packets at the filter | Passed | Policy and peers | Announced prefix |
| --- | ---: | ---: | ---: | --- | --- |
| Interfaces created before the rules | 1 | 22,228 | 375 | Same as before | Lost |
| Rules loaded before the interfaces | 3 | 17,536 | 0 | Same as before | Back with its next hop, community and target peer |

The web UI was healthy 14 to 16 seconds after the reboot command. A prefix withdrawn before the reboot stayed withdrawn. The hardware rule table stayed empty.

With a saved state that could not be loaded, a container restart left the port out of VPP, 0 of 4 pings were answered and the prefix was not announced. After the state was saved again, the unreadable one discarded and the container restarted, 4 of 4 pings were answered and the prefix was announced.

These were clean reboots. The peers were simulated, so they say nothing about real BGP sessions.

## Scrubbing correctness, 2026-12-22

The Dell injected handcrafted attack and clean packets together at 300 to 2,000 packets/s. Each packet was tracked at the physical ingress and again at the namespace receiver, so loss before the filter could not count as a successful drop. All packets reached the ingress. These runs test verdicts, not capacity.

| Traffic | Protection | Attack passed | Clean delivered |
| --- | --- | ---: | ---: |
| 20 malformed or spoofed classes together | 19 explicit drop rules | 0 of 400 | 64 of 64 |
| 12 built-in drop templates, one at a time | The template | 0 | All |
| Single UDP source, 1,500 packets | Per-source policer, 50 pps, burst 50 | 103, about 100 expected | 100 of 100 |
| ICMP echo flood, 1,500 packets | Policer, 100 pps, burst 100 | 203, about 200 expected | 60 of 60 |
| Blocklisted IPv4 and IPv6 sources | IP sets | 0 of 470 | 74 of 74 |
| SYN and forged ACK floods, IPv4 and IPv6 | SYN cookies | 0 of 1,600 | 180 of 180 |
| DNS query flood | DNS TC=1 | 0 of 400 | 60 of 60 |
| One-shot spoofed UDP flood | UDP knock | 0 of 1,000 | 20 of 20 |
| Attack inside GRE, GRE with key, IPIP and VXLAN | Decapsulation and a port rule | 0 of 100 | 100 of 100 |
| Combined attack, 5,600 packets | Rules, SYN cookies and DNS TC=1 | 0 | See below |

During the combined attack a real client completed 30 of 30 UDP exchanges and 9 of 10 TCP connections. The first connection was reset, as SYN cookies require. UDP knock dropped the first packet from each of 30 clients and delivered every retry.

The `low-ttl-spoof`, `allow-only-https` and `payload-substr-sig` templates ship in shadow mode and drop nothing until enforced. Shadow was removed for these tests.

### Gaps found

- **IPv6 extension headers bypassed port rules and SYN cookies. Fixed.** Four or more extension headers, or a single options header of 240 bytes, hid the transport header. VPP's `ip6_ext_header_walk` stops at four headers and 256 bytes. First fragments that end before the ports and packets with a jumbogram length did the same. The filter now drops all of these before the rules and counts them as `packets dropped (IPv6 header chain too long)`.
- **Malformed transport packets are forwarded by default.** VPP rejects bad IPv4 checksums, versions and lengths, expired TTL, fragment offset 1 and all IPv4 options. Without rules, abnormal TCP flags, truncated TCP and UDP headers, port 0, LAND packets and loopback or multicast sources pass. The `malformed-packets` template drops these except LAND, which needs a rule for each protected address. No rule can check a transport checksum, a UDP length beyond the packet or a TCP data offset beyond the packet.
- **SYN cookies challenge only SYN and ACK packets.** SYN-ACK, RST, FIN, null and Xmas floods passed until flag rules were added. DNS TC=1 likewise ignores DNS responses.
- **`dns-amp` misses trailing fragments.** They carry no ports. Pair it with `ip-frag-flood`, which also drops legitimate fragments.
- **IPv4 TCP split inside its header skips SYN cookies.** A SYN whose first fragment holds only 16 bytes of the TCP header passed all 20 times with SYN cookies alone. The `malformed-packets` template dropped all 20.

### Repeat with the fix on the X710 link

The scrubber ran an image built from this checkout.

| Traffic | Protection | Attack passed | Clean delivered |
| --- | --- | ---: | ---: |
| 160 IPv6 packets with a hidden transport header, eight forms | A port rule followed by a permit rule for the whole address | 0 | 50 of 50 |
| The same 160 packets | SYN cookies only | 0 | 50 of 50 |
| 360 malformed packets | `malformed-packets` template | 0 | 132 of 132 |
| Combined attack, 2,580 packets | The template, SYN cookies and DNS TC=1 | 0 | 20 of 20 UDP, 5 of 6 TCP |

The clean IPv6 packets had up to three extension headers, a 128-byte options header, first and later fragments, and a chain without a next header. The failed TCP connection was the reset that SYN cookies require.
