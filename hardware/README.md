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
