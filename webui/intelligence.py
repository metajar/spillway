# SPDX-License-Identifier: Apache-2.0
"""Intelligence & automation: Prometheus /metrics, Threat Feeds, Anomaly/Incidents, BGP FlowSpec, Cluster Sync & NIC Offload."""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.request
from typing import Any

from .backend import BackendError, FastACLBackend
from .gobgp import GoBGPClient
from .models import ActionSpec, MatchSpec, RuleSpec, ValidationError
from .storage import ControlPlaneStore


# ---------------------------------------------------------------------------
# Prometheus / OpenMetrics Exporter
# ---------------------------------------------------------------------------

def _prom_escape(val: Any) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(backend: FastACLBackend, store: ControlPlaneStore) -> str:
    """Render full Spillway operational metrics in Prometheus text exposition format."""
    counters = backend.get_counters()
    engine = backend.get_engine_status()
    rules = backend.list_rules()
    ifaces = backend.list_interfaces()
    ipsets = backend.list_ipsets()
    vips = store.list_vips()
    incidents = store.list_incidents(limit=100)
    active_incidents = sum(1 for i in incidents if i["status"] == "active")

    lines: list[str] = [
        "# HELP fastacl_packets_processed_total Total packets inspected by Spillway.",
        "# TYPE fastacl_packets_processed_total counter",
        f"fastacl_packets_processed_total {counters['total_processed']}",
        "# HELP fastacl_packets_dropped_total Total packets dropped by Spillway.",
        "# TYPE fastacl_packets_dropped_total counter",
        f"fastacl_packets_dropped_total {counters['total_dropped']}",
        "# HELP fastacl_bytes_processed_total Total bytes inspected by Spillway.",
        "# TYPE fastacl_bytes_processed_total counter",
        f"fastacl_bytes_processed_total {counters['total_bytes_processed']}",
        "# HELP fastacl_bytes_dropped_total Total bytes dropped by Spillway.",
        "# TYPE fastacl_bytes_dropped_total counter",
        f"fastacl_bytes_dropped_total {counters['total_bytes_dropped']}",
        "# HELP fastacl_pps_total Current aggregate ingress packet rate (pps).",
        "# TYPE fastacl_pps_total gauge",
        f"fastacl_pps_total {counters['total_pps']}",
        "# HELP fastacl_pps_dropped Current aggregate drop packet rate (pps).",
        "# TYPE fastacl_pps_dropped gauge",
        f"fastacl_pps_dropped {counters['dropped_pps']}",
        "# HELP fastacl_l1_bps_total Current aggregate L1 wire bitrate (bps).",
        "# TYPE fastacl_l1_bps_total gauge",
        f"fastacl_l1_bps_total {counters['total_l1_bps']}",
        "# HELP fastacl_l1_bps_dropped Current aggregate L1 dropped bitrate (bps).",
        "# TYPE fastacl_l1_bps_dropped gauge",
        f"fastacl_l1_bps_dropped {counters['dropped_l1_bps']}",
        "# HELP fastacl_drop_ratio Fraction of inspected packets dropped (0..1).",
        "# TYPE fastacl_drop_ratio gauge",
        f"fastacl_drop_ratio {counters['drop_ratio']:.6f}",
        "# HELP fastacl_scrub_events_total Active scrubbing & advanced action counters.",
        "# TYPE fastacl_scrub_events_total counter",
    ]
    for k in (
        "total_policed",
        "total_per_src_rl",
        "total_shadow",
        "total_redirected",
        "syn_challenges_sent",
        "syn_cookies_passed",
        "syn_cookies_failed",
        "dns_tc_sent",
        "udp_knock_dropped",
        "udp_knock_verified",
    ):
        lines.append(f'fastacl_scrub_events_total{{kind="{k}"}} {counters.get(k, 0)}')

    lines.extend(
        [
            "# HELP fastacl_rules_installed Number of currently installed rules.",
            "# TYPE fastacl_rules_installed gauge",
            f"fastacl_rules_installed {len(rules)}",
            "# HELP fastacl_tss_tuples Number of active TSS classifier tuples.",
            "# TYPE fastacl_tss_tuples gauge",
            f"fastacl_tss_tuples {engine.get('tuples_count', 0)}",
            "# HELP fastacl_incidents_active Currently open DDoS incidents.",
            "# TYPE fastacl_incidents_active gauge",
            f"fastacl_incidents_active {active_incidents}",
            "# HELP fastacl_vips_monitored Total configured protected VIP profiles.",
            "# TYPE fastacl_vips_monitored gauge",
            f"fastacl_vips_monitored {len(vips)}",
            "# HELP fastacl_ipset_entries Prefix count per named IP set.",
            "# TYPE fastacl_ipset_entries gauge",
        ]
    )
    for s in ipsets:
        fam = "ipv6" if s["is_ip6"] else "ipv4"
        lines.append(
            f'fastacl_ipset_entries{{name="{_prom_escape(s["name"])}",family="{fam}"}} {s["n_entries"]}'
        )

    lines.extend(
        [
            "# HELP fastacl_interface_rx_pps Interface ingress packet rate.",
            "# TYPE fastacl_interface_rx_pps gauge",
            "# HELP fastacl_interface_tx_pps Interface egress packet rate.",
            "# TYPE fastacl_interface_tx_pps gauge",
        ]
    )
    for iface in ifaces:
        lbl = f'interface="{_prom_escape(iface["name"])}",role="{_prom_escape(iface.get("role", "idle"))}"'
        lines.append(f"fastacl_interface_rx_pps{{{lbl}}} {iface.get('rx_pps', 0.0)}")
        lines.append(f"fastacl_interface_tx_pps{{{lbl}}} {iface.get('tx_pps', 0.0)}")

    lines.extend(
        [
            "# HELP fastacl_rule_packets_total Per-rule matched packets.",
            "# TYPE fastacl_rule_packets_total counter",
            "# HELP fastacl_rule_pps Per-rule match rate (pps).",
            "# TYPE fastacl_rule_pps gauge",
        ]
    )
    for r in rules:
        lbl = (
            f'rule_index="{r.rule_index}",order="{r.order}",'
            f'action="{_prom_escape(r.action.type)}",shadow="{1 if r.action.shadow else 0}"'
        )
        lines.append(f"fastacl_rule_packets_total{{{lbl}}} {r.stats.packet_count}")
        lines.append(f"fastacl_rule_pps{{{lbl}}} {r.stats.pps}")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Threat Feed Parser & Sync
# ---------------------------------------------------------------------------

def parse_feed_prefixes(text: str, *, is_ip6: bool = False) -> list[str]:
    """Parse Spamhaus DROP, FireHOL netset, or plain IP/CIDR threat feeds."""
    want_ver = 6 if is_ip6 else 4
    seen: set[str] = set()
    out: list[str] = []
    for raw in text.splitlines():
        # Strip comments starting with #, ;, or //
        line = re.split(r"(#|;|//)", raw, maxsplit=1)[0].strip()
        if not line:
            continue
        for tok in re.split(r"[\s,]+", line):
            if not tok:
                continue
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if net.version != want_ver:
                continue
            norm = f"{net.network_address}/{net.prefixlen}"
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
    return out


def sync_threat_feed(
    feed: dict[str, Any], backend: FastACLBackend, store: ControlPlaneStore
) -> dict[str, Any]:
    """Download (or read inline) threat feed CIDRs and atomically populate its named IP set."""
    raw_text = str(feed.get("inline_cidrs") or "").strip()
    url = str(feed.get("url") or "").strip()
    if not raw_text and url:
        if not (url.startswith("http://") or url.startswith("https://")):
            raise ValidationError("Feed URL must start with http:// or https://")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Spillway/2.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw_text = resp.read(8 * 1024 * 1024).decode("utf-8", errors="replace")
        except Exception as exc:
            store.update_feed_sync(feed["id"], f"error: {exc}", 0)
            raise BackendError(f"Failed to fetch feed {feed['name']!r}: {exc}") from exc

    is_ip6 = bool(feed.get("is_ip6"))
    prefixes = parse_feed_prefixes(raw_text, is_ip6=is_ip6)

    # Ensure target IP set exists
    set_name = str(feed["ipset_name"])
    existing = {s["name"]: s for s in backend.list_ipsets()}
    if set_name in existing:
        set_id = int(existing[set_name]["set_id"])
        backend.clear_ipset(set_id)
    else:
        created = backend.create_ipset(set_name, is_ip6=is_ip6)
        set_id = int(created["set_id"])

    store.clear_ipset_entries(set_name)
    for pfx in prefixes:
        backend.ipset_entry_add_del(set_id, pfx, is_add=True)
        store.add_ipset_entry(set_name, pfx)

    store.update_feed_sync(feed["id"], "ok", len(prefixes))
    return {
        "feed_id": feed["id"],
        "ipset_id": set_id,
        "ipset_name": set_name,
        "synced_count": len(prefixes),
        "status": "ok",
    }


# ---------------------------------------------------------------------------
# Per-VIP Anomaly Detection & Autonomous Mitigation Engine
# ---------------------------------------------------------------------------

def evaluate_vip_anomalies(
    backend: FastACLBackend,
    store: ControlPlaneStore,
    *,
    gobgp: GoBGPClient | None = None,
    simulated_telemetry: dict[str, dict[str, float]] | None = None,
) -> dict[str, Any]:
    """Evaluate all configured VIPs against live (or simulated) traffic thresholds."""
    counters = backend.get_counters()
    rules = backend.list_rules()
    vips = store.list_vips()
    open_incidents = {i["vip_id"]: i for i in store.list_incidents(limit=100) if i["status"] == "active"}
    triggered: list[dict[str, Any]] = []

    for vip in vips:
        vip_net = ipaddress.ip_network(vip["cidr"], strict=False)
        if simulated_telemetry and vip["name"] in simulated_telemetry:
            tel = simulated_telemetry[vip["name"]]
            vip_pps = float(tel.get("pps", 0.0))
            vip_bps = float(tel.get("bps", 0.0))
            vip_drop_ratio = float(tel.get("drop_ratio", 0.0))
        else:
            # Estimate VIP traffic from rules matching this VIP's prefix, falling back to aggregate
            matched_rules = []
            for r in rules:
                if r.match.dst:
                    rnet = ipaddress.ip_network(r.match.dst, strict=False)
                    if rnet.version == vip_net.version and (rnet.subnet_of(vip_net) or vip_net.subnet_of(rnet)):  # type: ignore[arg-type]
                        matched_rules.append(r)
            if matched_rules:
                vip_pps = sum(r.stats.pps for r in matched_rules)
                vip_bps = sum(r.stats.l1_bps for r in matched_rules)
            else:
                vip_pps = float(counters["total_pps"])
                vip_bps = float(counters["total_l1_bps"])
            vip_drop_ratio = float(counters["drop_ratio"])

        reasons: list[str] = []
        if vip["pps_threshold"] > 0 and vip_pps >= vip["pps_threshold"]:
            reasons.append(f"pps {vip_pps:.0f} >= {vip['pps_threshold']:.0f}")
        if vip["bps_threshold"] > 0 and vip_bps >= vip["bps_threshold"]:
            reasons.append(f"bps {vip_bps:.0f} >= {vip['bps_threshold']:.0f}")
        if vip["drop_ratio_threshold"] > 0 and vip_drop_ratio >= vip["drop_ratio_threshold"]:
            reasons.append(f"drop_ratio {vip_drop_ratio:.2f} >= {vip['drop_ratio_threshold']:.2f}")

        if reasons:
            store.set_vip_status(vip["id"], "under_attack")
            if vip["id"] not in open_incidents:
                mit_actions: list[str] = []
                auto_rule_ids: list[int] = []
                if vip["auto_mitigate"]:
                    scrub_updates: dict[str, Any] = {}
                    if vip["syn_cookie_on_attack"]:
                        scrub_updates["syn_cookie_enabled"] = True
                        mit_actions.append("SYN Cookie enabled")
                    if vip["dns_tc_on_attack"]:
                        scrub_updates["dns_tc_enabled"] = True
                        mit_actions.append("DNS TC=1 enabled")
                    if vip["udp_knock_on_attack"]:
                        scrub_updates["udp_knock_enabled"] = True
                        mit_actions.append("UDP Knock enabled")
                    if scrub_updates:
                        backend.set_scrub_config(scrub_updates)

                    # Install a temporary per-source UDP rate limiter for the VIP (TTL 900s)
                    try:
                        spec = RuleSpec(
                            order=15,
                            match=MatchSpec(
                                ip_version=vip_net.version,
                                dst=str(vip_net),
                                proto=17,
                            ),
                            action=ActionSpec(
                                type="police",
                                per_src_pps=500,
                                per_src_burst=1000,
                                ttl_sec=900,
                            ),
                        )
                        rec = backend.add_rule(spec)
                        auto_rule_ids.append(rec.rule_index)
                        mit_actions.append(f"Auto per-src policer rule #{rec.rule_index} (TTL 900s)")
                    except Exception:
                        pass

                    if vip["bgp_divert_enabled"]:
                        peers = [p for p in store.list_bgp_peers() if p["enabled"]]
                        nh = peers[0]["next_hop"] if peers else "192.0.2.1"
                        comm = peers[0]["community"] if peers else "65001:666"
                        if gobgp is not None:
                            try:
                                gobgp.announce_prefix(vip["cidr"], nexthop=nh, community=comm)
                                mit_actions.append(f"GoBGP announced {vip['cidr']} (nh {nh}, comm {comm})")
                            except Exception as exc:
                                mit_actions.append(f"GoBGP announce failed: {exc}")
                        for peer in peers:
                            if vip["cidr"] not in peer["announced_prefixes"]:
                                store.update_bgp_announced(peer["id"], peer["announced_prefixes"] + [vip["cidr"]])
                                if gobgp is None:
                                    mit_actions.append(f"GoBGP divert recorded via {peer['name']}")

                inc = store.create_incident(
                    vip_id=vip["id"],
                    vip_name=vip["name"],
                    severity="critical" if len(reasons) >= 2 else "high",
                    trigger_metric="; ".join(reasons),
                    peak_pps=vip_pps,
                    peak_bps=vip_bps,
                    mitigation_summary=", ".join(mit_actions) if mit_actions else "Alert only (auto-mitigate off)",
                    auto_rule_indices=auto_rule_ids,
                )
                triggered.append(inc)
        else:
            if vip["status"] != "normal" and vip["id"] not in open_incidents:
                store.set_vip_status(vip["id"], "normal")

    return {
        "evaluated_vips": len(vips),
        "new_incidents": triggered,
        "active_incidents": [i for i in store.list_incidents(limit=100) if i["status"] == "active"],
    }


def resolve_incident_and_withdraw(
    incident_id: int,
    backend: FastACLBackend,
    store: ControlPlaneStore,
    *,
    gobgp: GoBGPClient | None = None,
) -> dict[str, Any]:
    """Resolve an incident, withdraw any auto-installed rules and GoBGP diversion prefixes."""
    inc = store.get_incident(incident_id)
    if inc is None:
        raise ValidationError(f"Incident #{incident_id} not found")

    removed_rules: list[int] = []
    for ri in inc.get("auto_rule_indices", []):
        try:
            backend.delete_rule(int(ri))
            removed_rules.append(int(ri))
        except Exception:
            pass

    withdrawn_prefix: str | None = None
    if inc.get("vip_id") is not None:
        vip = store.get_vip(int(inc["vip_id"]))
        if vip is not None:
            store.set_vip_status(vip["id"], "normal")
            if vip["bgp_divert_enabled"] and gobgp is not None:
                try:
                    gobgp.withdraw_prefix(vip["cidr"])
                    withdrawn_prefix = vip["cidr"]
                except Exception:
                    pass
            for peer in store.list_bgp_peers():
                if vip["cidr"] in peer["announced_prefixes"]:
                    new_list = [p for p in peer["announced_prefixes"] if p != vip["cidr"]]
                    store.update_bgp_announced(peer["id"], new_list)
                    withdrawn_prefix = vip["cidr"]

    resolved = store.resolve_incident(incident_id)
    return {"incident": resolved, "removed_rules": removed_rules, "withdrawn_prefix": withdrawn_prefix}


# ---------------------------------------------------------------------------
# GoBGP FlowSpec (RFC 8955/8956) Live RIB Sync & JSON Ingest
# ---------------------------------------------------------------------------


def sync_flowspec_from_gobgp(
    backend: FastACLBackend,
    gobgp: GoBGPClient,
    *,
    store: ControlPlaneStore | None = None,
    order_start: int = 90,
) -> dict[str, Any]:
    """Pull live RFC 8955/8956 FlowSpec routes from GoBGP RIB and install them into VPP FastACL."""
    rib_entries = gobgp.list_flowspec_rib()
    specs: list[RuleSpec] = []
    meta_list: list[dict[str, Any]] = []
    order = order_start
    for entry in rib_entries:
        raw_rule = entry.get("rule")
        if not raw_rule:
            continue
        rdict = dict(raw_rule)
        rdict["order"] = order
        spec = RuleSpec.from_dict(rdict)
        specs.append(spec)
        meta_list.append(
            {
                "afi": entry.get("afi", "ipv6-flowspec" if spec.match.is_ip6 else "ipv4-flowspec"),
                "nlri": entry.get("nlri", ""),
                "target_peer_ids": entry.get("target_peer_ids") or [],
            }
        )
        order += 1

    if not specs:
        return {"synced": 0, "skipped_duplicates": 0, "flowspec_count": 0, "rules": [], "rule_indices": []}

    res = backend.add_rules_batch(specs)
    live_rules = backend.list_rules()
    by_order_match = {(r.order, r.match): r.rule_index for r in live_rules}
    by_match = {r.match: r.rule_index for r in live_rules}
    rule_indices: list[int] = []
    for spec, meta in zip(specs, meta_list):
        ri = by_order_match.get((spec.order, spec.match))
        if ri is None:
            ri = by_match.get(spec.match)
        if ri is not None:
            rule_indices.append(ri)
            if store is not None:
                store.link_flowspec_rule(
                    ri,
                    spec.to_dict(),
                    afi=meta["afi"],
                    nlri=meta["nlri"],
                    target_peer_ids=meta["target_peer_ids"],
                )
    return {
        "synced": res["added"],
        "skipped_duplicates": res["skipped_duplicates"],
        "flowspec_count": len(specs),
        "rule_indices": rule_indices,
        "rules": [s.to_dict() for s in specs],
    }

def ingest_bgp_flowspec_json(
    payload: dict[str, Any],
    backend: FastACLBackend,
    *,
    store: ControlPlaneStore | None = None,
    target_peer_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Translate RFC 8955 BGP FlowSpec JSON announcement(s) into FastACL rules."""
    raw_items = payload.get("rules") if isinstance(payload.get("rules"), list) else [payload]
    specs: list[RuleSpec] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValidationError("FlowSpec entry must be a JSON object")
        match_in = item.get("match", item)
        m: dict[str, Any] = {}
        if match_in.get("destination") or match_in.get("dst"):
            m["dst"] = match_in.get("destination") or match_in.get("dst")
        if match_in.get("source") or match_in.get("src"):
            m["src"] = match_in.get("source") or match_in.get("src")
        if match_in.get("protocol") is not None or match_in.get("proto") is not None:
            m["proto"] = match_in.get("protocol", match_in.get("proto"))
        if match_in.get("destination-port") is not None or match_in.get("dst_port") is not None:
            m["dst_port"] = match_in.get("destination-port", match_in.get("dst_port"))
        if match_in.get("source-port") is not None or match_in.get("src_port") is not None:
            m["src_port"] = match_in.get("source-port", match_in.get("src_port"))
        if match_in.get("port") is not None or match_in.get("either_port") is not None:
            m["either_port"] = match_in.get("port", match_in.get("either_port"))
        if match_in.get("packet-length") is not None or match_in.get("pkt_len") is not None:
            m["pkt_len"] = match_in.get("packet-length", match_in.get("pkt_len"))
        if match_in.get("dscp") is not None:
            m["dscp"] = match_in["dscp"]
        if match_in.get("tcp-flags") is not None or match_in.get("tcp_flags") is not None:
            raw_tf = match_in.get("tcp-flags", match_in.get("tcp_flags"))
            if isinstance(raw_tf, str):
                s_tf = raw_tf.strip().upper()
                exact = s_tf.startswith("=")
                if exact:
                    s_tf = s_tf[1:]
                fmap = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20}
                bits = 0
                for ch in s_tf:
                    bits |= fmap.get(ch, 0)
                if bits:
                    m["tcp_flags"] = {"value": bits, "mask": 0x3F if exact else bits}
            else:
                m["tcp_flags"] = raw_tf

        raw_act = item.get("action", {"type": "drop"})
        if isinstance(raw_act, dict) and "rate-limit" in raw_act:
            rate_val = int(raw_act["rate-limit"])
            act_dict: dict[str, Any] = (
                {"type": "drop"} if rate_val == 0 else {"type": "police", "rate_bps": rate_val * 8}
            )
        elif isinstance(raw_act, dict) and raw_act.get("traffic-action") == "discard":
            act_dict = {"type": "drop"}
        else:
            act_dict = raw_act if isinstance(raw_act, dict) else {"type": str(raw_act)}

        if item.get("ttl_sec"):
            act_dict["ttl_sec"] = int(item["ttl_sec"])
        order = int(item.get("order", 100 + idx))
        specs.append(RuleSpec.from_dict({"order": order, "match": m, "action": act_dict}))

    res = backend.add_rules_batch(specs)
    live_rules = backend.list_rules()
    by_order_match = {(r.order, r.match): r.rule_index for r in live_rules}
    by_match = {r.match: r.rule_index for r in live_rules}
    rule_indices: list[int] = []
    t_ids = target_peer_ids if target_peer_ids is not None else payload.get("target_peer_ids")
    for spec in specs:
        ri = by_order_match.get((spec.order, spec.match))
        if ri is None:
            ri = by_match.get(spec.match)
        if ri is not None:
            rule_indices.append(ri)
            if store is not None:
                afi = "ipv6-flowspec" if spec.match.is_ip6 else "ipv4-flowspec"
                store.link_flowspec_rule(ri, spec.to_dict(), afi=afi, target_peer_ids=t_ids)
    return {
        "ingested": res["added"],
        "skipped_duplicates": res["skipped_duplicates"],
        "rule_indices": rule_indices,
        "rules": [s.to_dict() for s in specs],
    }


# ---------------------------------------------------------------------------
# Multi-Node Cluster Sync
# ---------------------------------------------------------------------------

def sync_cluster_fleet(backend: FastACLBackend, store: ControlPlaneStore) -> dict[str, Any]:
    """Push current ruleset, IP sets, and scrub config to all enabled cluster nodes."""
    ipset_entries_map = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
    state = backend.export_state(ipset_entries_map=ipset_entries_map)
    nodes = store.list_cluster_nodes_with_secrets()
    results: list[dict[str, Any]] = []

    for node in nodes:
        url = f"{node['url'].rstrip('/')}/api/cluster/receive"
        payload = json.dumps({"state": state}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if node.get("api_token"):
            headers["Authorization"] = f"Bearer {node['api_token']}"
        try:
            req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                status = f"ok ({body.get('restored_rules', 0)} rules)"
                store.update_cluster_node_status(node["id"], status)
                results.append({"node": node["name"], "ok": True, "status": status})
        except Exception as exc:
            status = f"error: {exc}"
            store.update_cluster_node_status(node["id"], status)
            results.append({"node": node["name"], "ok": False, "status": status})

    return {"pushed_nodes": len(results), "results": results}


# ---------------------------------------------------------------------------
# NIC Hardware Offload (rte_flow / vnet_flow) Eligibility & Promotion
# ---------------------------------------------------------------------------

def check_hw_offload_eligibility(rule: Any) -> tuple[bool, str, str]:
    """Check if a FastACL rule can be promoted to NIC rte_flow / VPP vnet_flow hardware offload."""
    m = rule.match
    a = rule.action
    if a.shadow:
        return False, "Shadow rules must stay in software to avoid dropping", ""
    if a.type not in ("drop", "redirect"):
        return False, "Only drop/redirect rules benefit from NIC rte_flow offload", ""
    if m.negate_flags != 0:
        return False, "Negated predicates are not supported by NIC rte_flow", ""
    if m.offsets or m.substr is not None:
        return False, "Arbitrary payload offsets/substrings require CPU inspection", ""
    if m.dst_ipset_id is not None or m.src_ipset_id is not None:
        return False, "Dynamic IP sets stay in VPP software hash tables", ""
    if m.dst is None and m.src is None and m.proto is None:
        return False, "Need at least L3 prefix or protocol for NIC flow match", ""

    # Generate VPP vnet_flow CLI command
    flow_type = "ip6" if m.is_ip6 else "ip4"
    if m.proto == 17:
        flow_type = "ip6-n-tuple" if m.is_ip6 else "ip4-n-tuple"
    elif m.proto == 6:
        flow_type = "ip6-n-tuple" if m.is_ip6 else "ip4-n-tuple"
    parts = ["test", "flow", "add", flow_type]
    if m.src:
        parts.extend(["src-ip", m.src])
    if m.dst:
        parts.extend(["dst-ip", m.dst])
    if m.proto is not None:
        parts.extend(["proto", str(m.proto)])
    if m.dst_port is not None:
        parts.extend(["dst-port", str(m.dst_port[0])])
    if m.src_port is not None:
        parts.extend(["src-port", str(m.src_port[0])])
    parts.append("drop" if a.type == "drop" else "mark 1")
    return True, "Eligible for NIC rte_flow hardware offload", " ".join(parts)
