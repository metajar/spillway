# Spillway monitoring

Two provisioned Grafana dashboards share a local Prometheus server. **Traffic and mitigation** compares software and hardware drops, inspected traffic, legitimate goodput, P99 latency, active incidents and recovery state. **Cores, queues and NICs** shows processing distribution, hardware table occupancy, Linux receive counters and VPP loss.

## Start on the scrubber host

Use Linux, Docker Compose v2, Python 3 and a running Spillway Web UI. As an admin, issue a dedicated **viewer** API token in the UI. From the repository root run

```sh
./monitoring/up
```

Paste the token at the hidden prompt. The first run builds the collector and waits for Grafana and both scrape targets. Sign in at [Grafana](http://127.0.0.1:3000) as `admin` with the initial password from `cat monitoring/runtime/admin`. Rotate it in Grafana. For remote access use an SSH tunnel such as `ssh -L 3000:127.0.0.1:3000 operator@scrubber`.

The services use Linux host networking and bind to loopback. Reserve ports 3000, 9090 and 9189. Prometheus and the collector accept unauthenticated local reads. Keep this on a trusted host. The collector runs without capabilities, with a read-only filesystem, no Docker API and no Spillway credentials.

- The app defaults to `127.0.0.1:8080`. For other ports export `SPILLWAY_PORT` before each run. Automation can supply `SPILLWAY_TOKEN`. Use it again to replace a revoked token.
- Credentials and generated files live under the private, ignored `monitoring/runtime/` directory. Keep its mode at 0700. Each container mounts only the files it needs. The Grafana database and Prometheus data use named volumes. Prometheus retention is 15 days or 5 GB, whichever limit arrives first. Reserve additional space for active data and the write-ahead log.
- Both jobs scrape every 30 seconds. Rates need at least two samples. The application still enumerates rules on each scrape. Prometheus discards per-rule series before storage. Measure scrape impact at production rule counts.
- Check [targets](http://127.0.0.1:9090/targets) and `docker compose -f monitoring/compose.yaml logs --tail=50`. Optional sources report 0 until available. A missing measurement is never substituted with zero.
- Re-run `./monitoring/up` to refresh the provisioned dashboards. Stop monitoring with `docker compose -f monitoring/compose.yaml down`. This leaves Spillway and the named volumes intact.

## Alerts

Grafana evaluates three provisioned rules every 30 seconds. See them under **Alerting**, folder **Spillway**.

| Alert | Fires when |
| --- | --- |
| VPP missed received packets | VPP lost any packet before the filter in the last five minutes. It needs no stats socket |
| NIC missed received packets | A NIC reported any receive miss in the last five minutes |
| Loss counters unavailable | For two minutes Spillway or the collector could not be scraped, or a collector input that worked in the last day stopped. An input you removed on purpose clears after a day |

**No alert is sent until you add a destination.** Grafana's default contact point is empty and sends nothing. Add yours under **Alerting > Contact points**, select it in the default notification policy and use **Test** to confirm delivery.

Any loss fires an alert. Attack traffic counts too, because nobody has classified a packet that was lost before the filter. On `AF_PACKET` interfaces NIC and VPP losses are separate packets. With DPDK, VPP takes its count from the NIC, so one loss can fire both. Some drivers report no misses at all. Losses while the counters are unavailable may never raise an alert.

Grafana reads alert rules only when it starts. After an update run `docker compose -f monitoring/compose.yaml restart grafana`.

## Enable VPP worker and receive counters

The base dashboards work without a VPP socket. To add one, plan a maintenance window. Changing VPP startup configuration restarts the dataplane. For the stock all-in-one image, **after the first monitoring start**, append the override to your existing Compose command. For example, with the NIC overlay already configured, run

```sh
docker compose -f docker-compose.yml -f docker-compose.nic.yml -f monitoring/vpp.yaml up -d
# Once monitoring/runtime/stats/stats.sock exists, pick up its group ID.
./monitoring/up
```

Keep the override in future app starts. It moves the stats socket into a dedicated directory. Update any other stats clients accordingly. It leaves the control and CLI sockets private.

For bare metal or a custom startup file, merge these lines into your existing `statseg` block, preserving its size. Create the dedicated directory first and make it reachable by VPP and the collector. In a custom container bind the directory into both environments.

```text
statseg {
  socket-name /run/spillway-stats/stats.sock
  per-node-counters on
}
```

Run `STATS_DIR=/run/spillway-stats VPP_REPO=2606 ./monitoring/up` for VPP 26.06. The default is 2510. The launcher reads the socket group automatically. Set `STATS_GID` if needed. Never mount the directory containing the control sockets. Supply the same environment on subsequent runs.

## Configure real measurements

The collector reloads `monitoring/runtime/inputs/config.json` at every scrape. Initial setup detects Linux devices with a sysfs device link. Review the list when NICs change. With pinned VPP threads, map the **ID** column of `show threads` to the **lcore** column. Omit mobile threads. Each packet visit to a filter node counts once.

```json
{
  "cores": {"1": 4, "2": 5},
  "interfaces": {
    "ens2f0": {
      "policy_drops_total": "example_acl_drops",
      "flow_entries": "example_active_flows",
      "flow_capacity": 65536
    }
  }
}
```

Replace the example names with exact `ethtool -S ens2f0` keys confirmed by the driver documentation. Capacity can also be a counter name. Map `rx_missed_total` to a driver receive-miss counter when available. Use `"ens2f0": {}` for Linux statistics and automatic queue detection only. Recognized names include `rx0_packets`, `rx_queue_0_packets` and `rx_packets_0`. Check `curl -s http://127.0.0.1:9189/metrics`. Generic RX drops, missed buffers and ACL offload requests cannot establish hardware filtering. Some drivers return zeros for unsupported Linux counters. VPP misses, Linux misses, errors and host drops can overlap.

The [X710 lab service](../hardware/README.md) supplies its own counter mapping. Leave its interface mapping empty to avoid duplicate metrics. Its port-wide sideband count exceeded the port unicast count in one sustained test. Treat this series as an estimate and verify deltas against independent sender and port counters.

### Traffic probes and NICs outside Linux

A receiver, hardware SDK or DPDK telemetry adapter can publish the optional fields below to **one** `monitoring/runtime/inputs/measurements.json`. This is the input contract, with illustrative values. No synthetic data is installed.

```json
{
  "legitimate_bytes_total": 12345678,
  "processing_seconds_bucket": {"0.00001": 950, "0.00005": 993, "0.0001": 999, "+Inf": 1000},
  "hardware": {
    "port0": {
      "policy_drops_total": 320,
      "rx_missed_total": 17,
      "flow_entries": 1024,
      "flow_capacity": 8192,
      "rx_queues": {"0": 52130, "1": 50912}
    }
  }
}
```

- Count verified legitimate payload bytes delivered downstream. Forwarded bytes may still contain unwanted traffic.
- Measure matched packet ingress and egress timestamps on the scrubber with a common clock. Supply cumulative counts by upper bound in seconds, including `+Inf`. Keep bounds fixed and bracket the expected P99 closely. Grafana estimates P99 from the rate of change of these buckets. End-to-end RTT measures a different path.
- Use monotonically increasing packet and byte counters across reports. Flow entries and capacity are current gauges from the same hardware table. Omit unavailable fields. Avoid publishing a series already supplied by the driver.
- Write a temporary file and atomically rename it into place every 30 seconds or faster. Make it readable to UID 65534. Snapshots over 1 MiB, stale after 60 seconds, malformed or conflicting are rejected. Historic samples remain visible within their query window.

Run `python3 -m unittest discover -s monitoring` to check mappings and provisioning. The VPP integration suite also compares worker packet totals with the live plugin.
