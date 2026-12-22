# SPDX-License-Identifier: Apache-2.0
"""Provision classic Grafana dashboards without maintaining repeated panel JSON."""
SOURCE = {"type": "prometheus", "uid": "spillway"}
TITLES = {"overview": "Traffic and mitigation", "capacity": "Cores, queues and NICs"}
RATE = "[$__rate_interval]"


def dashboard(key, rows):
    panels = []
    y = 0
    for row in rows:
        width = 24 // len(row)
        for index, panel in enumerate(row):
            height = 4 if panel["type"] == "stat" else 9
            panel.update(id=len(panels) + 1, gridPos=dict(x=index * width, y=y, w=width, h=height))
            panels.append(panel)
        y += height
    return {
        "uid": "spillway-" + key, "title": "Spillway · " + TITLES[key], "schemaVersion": 39,
        "refresh": "30s", "time": {"from": "now-1h", "to": "now"}, "tags": ["spillway"],
        "links": [{"type": "link", "title": title, "url": "/d/spillway-" + other,
                   "keepTime": True} for other, title in TITLES.items() if other != key],
        "panels": panels,
    }


def panel(title, unit, *queries, note="", stat=False):
    options = {"legend": {"displayMode": "table", "calcs": ["lastNotNull", "max"]},
               "tooltip": {"mode": "multi", "sort": "desc"}}
    defaults = {"unit": unit, "min": 0, "noValue": "Unavailable"}
    if stat:
        options = {"reduceOptions": {"calcs": ["lastNotNull"]}, "graphMode": "none"}
    else:
        defaults["custom"] = {"fillOpacity": 10, "lineWidth": 2, "spanNulls": False}
    return {
        "type": "stat" if stat else "timeseries", "title": title, "description": note,
        "datasource": SOURCE, "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": options,
        "targets": [{"refId": chr(65 + i), "datasource": SOURCE, "expr": expr,
                     "legendFormat": label, "instant": stat, "range": not stat}
                    for i, (label, expr) in enumerate(queries)],
    }


def dashboards():
    drops = f"rate(fastacl_packets_dropped_total{RATE})"
    hw = f"rate(spillway_nic_policy_drops_total{RATE})"
    unicast = f"rate(spillway_nic_rx_unicast_total{RATE})"
    queue = f"rate(spillway_rx_queue_packets_total{RATE})"
    latency = f"sum by (le) (rate(spillway_processing_seconds_bucket{RATE}))"
    overview = [
        [panel(title, unit, (title, expr), stat=True) for title, unit, expr in [
            ("Inspected", "pps", "fastacl_pps_total"), ("Wire rate", "bps", "fastacl_l1_bps_total"),
            ("Software drop share", "percentunit", "fastacl_drop_ratio"),
            ("Rules", "short", "fastacl_rules_installed"), ("Incidents", "short", "fastacl_incidents_active"),
            ("Unfiltered", "short", "sum(clamp_min(fastacl_interface_filter_wanted - fastacl_interface_filter_active, 0))"),
        ]],
        [panel("Traffic inspected by VPP", "pps", ("Inspected", "fastacl_pps_total"),
               ("Dropped", "fastacl_pps_dropped")),
         panel("Policy drops · hardware vs software", "pps", ("Software · VPP", drops),
               ("Hardware · {{device}}", hw),
               ("Port unicast RX · {{device}}", unicast),
               ("Excess matches · {{device}}", f"clamp_min({hw} - {unicast}, 0)"),
               note="X710 drops are estimated from sideband matches. Positive excess means matches exceed "
                    "port unicast arrivals. Check counter resets and sampling before trusting totals.")],
        [panel("Legitimate goodput", "bps", ("Verified payload", f"8 * rate(spillway_legitimate_bytes_total{RATE})"),
               note="Requires verified legitimate payload bytes received downstream. Forwarded traffic is not a substitute."),
         panel("P99 processing latency", "s", ("P99", f"histogram_quantile(0.99, {latency})"),
               note="Estimate from cumulative ingress-to-egress processing times in seconds. Requires a measured histogram.")],
        [panel("Scrubbing actions", "ops", ("{{kind}}", f"rate(fastacl_scrub_events_total{RATE})")),
         panel("VPP interface traffic", "pps", ("RX · {{interface}}", "fastacl_interface_rx_pps"),
               ("TX · {{interface}}", "fastacl_interface_tx_pps"))],
        [panel("Scrape and telemetry status · 1 = available", "short",
               ("Scrape · {{job}}", 'up{job=~"spillway|collector"}'), ("Input · {{source}}", "spillway_source_up"),
               note="Optional inputs show 0 until configured. A healthy scrape does not prove traffic crosses the filter."),
         panel("Configuration requiring attention", "short", ("Unapplied state", "fastacl_saved_state_unapplied"),
               ("Unfiltered · {{interface}}", "clamp_min(fastacl_interface_filter_wanted - fastacl_interface_filter_active, 0)"))],
    ]
    capacity = [
        [panel("Packets per pinned CPU", "pps",
               ("CPU {{core}}", f'sum by(core) (rate(spillway_worker_packets_total{{core!="unmapped"}}{RATE}))'),
               note="Only pinned logical CPUs mapped in config.json. Includes both L2 and L3 nodes."),
         panel("Packets per VPP thread", "pps",
               ("Thread {{thread}} · CPU {{core}}", f"sum by (thread,core) (rate(spillway_worker_packets_total{RATE}))"),
               note="Both filtering nodes. Map pinned threads to logical CPU IDs using show threads."),
        ],
        [panel("Packets per receive queue", "pps", ("{{device}} · Q{{queue}}", queue)),
         panel("RX queue distribution", "percentunit",
               ("{{device}} · Q{{queue}}", f"{queue} / on(device) group_left sum by(device) ({queue})"),
               note="Each queue's share of its device's reported RX packets. Idle queues have no share on an idle NIC.")],
        [panel("Hardware flow table utilization", "percentunit",
               ("{{device}}", "spillway_nic_flow_entries / (spillway_nic_flow_capacity > 0)"),
               note="Requires usage and capacity from the same hardware table. Software rule counts are excluded."),
         panel("Hardware flow entries", "short", ("Used · {{device}}", "spillway_nic_flow_entries"),
               ("Capacity · {{device}}", "spillway_nic_flow_capacity"))],
        [panel("NIC receive misses and errors", "pps",
               ("NIC · {{device}}", f"rate(spillway_nic_rx_missed_total{RATE})"),
               ("Linux missed · {{device}}", f"rate(spillway_linux_rx_missed_errors_total{RATE})"),
               ("Errors · {{device}}", f"rate(spillway_linux_rx_errors_total{RATE})"),
               ("Host drops · {{device}}", f"rate(spillway_linux_rx_dropped_total{RATE})"),
               note="Separate NIC and Linux counters. Driver accounting can overlap. Check support for missed errors on your NIC."),
         panel("VPP receive loss", "pps",
               ("{{interface}} · rx-miss", f"rate(fastacl_interface_rx_miss_total{RATE})"),
               ("{{interface}} · {{reason}}",
                f'sum by(interface,reason) (rate(spillway_vpp_rx_loss_total{{reason!="rx-miss"}}{RATE}))'),
               note="Packets lost between the NIC and the filter, and buffer exhaustion. AF_PACKET rings overflow "
                    "when VPP gets no CPU time. Do not add these to Linux or policy counters.")],
        [panel("Linux receive rate", "pps",
               ("{{device}}", f"rate(spillway_linux_rx_packets_total{RATE})")),
         panel("Collector inputs · 1 = available", "short", ("{{source}}", "spillway_source_up"))],
    ]
    return {"overview": dashboard("overview", overview), "capacity": dashboard("capacity", capacity)}
