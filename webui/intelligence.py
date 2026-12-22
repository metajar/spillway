# SPDX-License-Identifier: Apache-2.0
"""Intelligence & automation: Prometheus /metrics, Threat Feeds, Anomaly/Incidents, BGP FlowSpec, Cluster Sync & NIC Offload."""

from __future__ import annotations

import codecs
import http.client
import ipaddress
import json
import logging
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator, Sequence
from contextlib import nullcontext
from dataclasses import replace
from http import HTTPStatus
from typing import Any
from urllib.parse import urlsplit

from .backend import BackendError, DuplicateRuleError, FastACLBackend, NotFoundError, RecoveryRequiredError
from .gobgp import GoBGPClient, GoBGPError, normalize_peer_ids
from .models import (
    MATCH_DST_PREFIX,
    MATCH_PROTO,
    U32_MAX,
    U64_MAX,
    ActionSpec,
    MatchSpec,
    RuleRecord,
    RuleSpec,
    ValidationError,
    _parse_int,
    validate_outbound_url,
)
from .storage import ControlPlaneStore

_LOG = logging.getLogger(__name__)
FEED_FETCH_DEADLINE = 30  # seconds for the whole download
MAX_FEED_BYTES = 8 * 1024 * 1024
_COMPRESSIONS = {"gzip", "x-gzip", "deflate", "compress", "x-compress", "br", "zstd"}


class FeedRejectedError(BackendError):
    """The server answered, but not with a whole feed that can be used."""


# ---------------------------------------------------------------------------
# Prometheus / OpenMetrics Exporter
# ---------------------------------------------------------------------------

def _prom_escape(val: Any) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(
    backend: FastACLBackend, store: ControlPlaneStore, interface_toggles: dict[str, bool] | None = None,
    *, saved_state_unapplied: bool = False,
) -> str:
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
            "# HELP fastacl_interface_rx_miss_total Packets lost before the filter because VPP did not read them in time.",
            "# TYPE fastacl_interface_rx_miss_total counter",
        ]
    )
    for iface in ifaces:
        lbl = f'interface="{_prom_escape(iface["name"])}",role="{_prom_escape(iface.get("role", "idle"))}"'
        lines.append(f"fastacl_interface_rx_pps{{{lbl}}} {iface.get('rx_pps', 0.0)}")
        lines.append(f"fastacl_interface_tx_pps{{{lbl}}} {iface.get('tx_pps', 0.0)}")
        lines.append(f'fastacl_interface_rx_miss_total{{interface="{_prom_escape(iface["name"])}"}} {iface.get("rx_miss", 0)}')

    lines.extend(
        [
            "# HELP fastacl_interface_filter_wanted Whether the filter is switched on (1) or off (0) in the Web UI.",
            "# TYPE fastacl_interface_filter_wanted gauge",
            "# HELP fastacl_interface_filter_active Whether VPP filters the interface (0 also if it does not exist).",
            "# TYPE fastacl_interface_filter_active gauge",
        ]
    )
    wanted = interface_toggles or {}
    for name, on in wanted.items():
        lines.append(f'fastacl_interface_filter_wanted{{interface="{_prom_escape(name)}"}} {int(on)}')
    active = {**dict.fromkeys(wanted, False), **{i["name"]: i["fastacl_enabled"] for i in ifaces}}
    for name, on in active.items():
        lines.append(f'fastacl_interface_filter_active{{interface="{_prom_escape(name)}"}} {int(on)}')

    lines.extend(
        [
            "# HELP fastacl_saved_state_unapplied Whether saved rules or settings missing in VPP wait for an operator.",
            "# TYPE fastacl_saved_state_unapplied gauge",
            f"fastacl_saved_state_unapplied {int(saved_state_unapplied)}",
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

def _feed_lines(text: str) -> Iterator[str]:
    """The lines of a feed that have more than a comment, without their comments."""
    for raw in text.removeprefix("\ufeff").splitlines():  # a byte order mark is no text
        # Strip comments starting with #, ;, or //
        line = re.split(r"(#|;|//)", raw, maxsplit=1)[0].strip()
        if line:
            yield line


def parse_feed_prefixes(text: str, *, is_ip6: bool = False) -> list[str]:
    """Parse Spamhaus DROP, FireHOL netset, or plain IP/CIDR threat feeds."""
    want_ver = 6 if is_ip6 else 4
    seen: set[str] = set()
    out: list[str] = []
    for line in _feed_lines(text):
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


# ---------------------------------------------------------------------------
# Outbound HTTP policy (threat feeds, cluster sync)
# ---------------------------------------------------------------------------

class _OutboundRequest(urllib.request.Request):
    """Outbound request carrying the redirect policy for control-plane traffic."""

    redirect_policy = "same-host"

    def __init__(
        self, url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None,
        method: str | None = None, redirect_policy: str | None = None,
    ) -> None:
        super().__init__(url, data=data, headers=headers or {}, method=method)
        if redirect_policy is not None:
            self.redirect_policy = redirect_policy


class _OutboundRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirects stay on the original host with http/https; authorized requests never redirect.

    Private/RFC1918/loopback hosts are deliberately allowed: cluster nodes and
    internal feeds live there. Cluster pushes use policy "none", so a 3xx is an
    error and the Authorization header can never be replayed to another target.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if getattr(req, "redirect_policy", "same-host") != "same-host" or req.get_header("Authorization"):
            raise urllib.error.HTTPError(
                newurl, code, "outbound redirects are not allowed for this request", headers, fp
            )
        target, origin = urlsplit(newurl), urlsplit(req.full_url)
        if target.scheme not in ("http", "https") or target.hostname != origin.hostname:
            raise urllib.error.HTTPError(
                newurl, code, "redirect target must be HTTP(S) on the original host", headers, fp
            )
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.deadline = getattr(req, "deadline", None)
            # urllib drains the redirect body with an unbounded read() before
            # following it; requests use Connection: close, so close it unread.
            fp.close()
        return new


class _FetchDeadline:
    """Total time limit for one fetch, across redirect hops.

    Socket timeouts restart with every byte, so a dripped status line or header
    needs a timer that shuts the connection down under the blocked read.
    """

    def __init__(self, seconds: float) -> None:
        self.expires = time.monotonic() + seconds
        self._timers: list[threading.Timer] = []

    def connect(self, conn, connect) -> None:
        remaining = self.expires - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("fetch deadline exceeded")
        conn.timeout = min(conn.timeout, remaining)
        connect()
        timer = threading.Timer(max(0.0, self.expires - time.monotonic()), self._shutdown, (conn.sock,))
        timer.daemon = True
        timer.start()
        self._timers.append(timer)

    @staticmethod
    def _shutdown(sock: socket.socket) -> None:
        try:
            # The base method: SSLSocket.shutdown would drop the TLS state under the reader.
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass  # already closed

    def cancel(self) -> None:
        for timer in self._timers:
            timer.cancel()


class _DeadlineMixin:
    """Put the connections of a request that carries a deadline under it."""

    def do_open(self, http_class, req, **http_conn_args):
        deadline = getattr(req, "deadline", None)

        def open_connection(host, **kwargs):
            conn = http_class(host, **kwargs)
            if deadline is not None:
                connect = conn.connect
                conn.connect = lambda: deadline.connect(conn, connect)
            return conn

        return super().do_open(open_connection, req, **http_conn_args)


class _OutboundHTTPHandler(_DeadlineMixin, urllib.request.HTTPHandler):
    pass


class _OutboundHTTPSHandler(_DeadlineMixin, urllib.request.HTTPSHandler):
    pass


_OUTBOUND_OPENER = urllib.request.build_opener(
    _OutboundRedirectHandler, _OutboundHTTPHandler, _OutboundHTTPSHandler
)


def _open_outbound(req: urllib.request.Request, timeout: float):
    """Open an outbound request with restricted redirect handling.

    A module-level opener instead of install_opener: no process-global urllib
    state is mutated, and tests can intercept this single seam.
    """
    return _OUTBOUND_OPENER.open(req, timeout=timeout)


class _LastLine:
    """A response's stream that remembers the last line read from it.

    A chunked body ends with an empty line. http.client also accepts an answer that
    ends without one, and takes the cut size line "000" of a chunk for the last chunk.
    """

    def __init__(self, stream) -> None:
        self._stream = stream
        self.line = b""

    def readline(self, *args) -> bytes:
        self.line = self._stream.readline(*args)
        return self.line

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def _header_values(resp, name: str) -> set[str]:
    return {value.strip().lower() for line in resp.headers.get_all(name, []) for value in line.split(",")}


def fetch_threat_feed(feed: dict[str, Any]) -> list[str]:
    """Download (or read inline) threat feed CIDRs."""
    raw_text = str(feed.get("inline_cidrs") or "").strip()
    url = str(feed.get("url") or "").strip()
    if not raw_text and url:
        url = validate_outbound_url(url, field="Feed URL")
        deadline = _FetchDeadline(FEED_FETCH_DEADLINE)
        try:
            req = _OutboundRequest(url, headers={"User-Agent": "Spillway/2.0"})
            req.deadline = deadline
            body = bytearray()
            with _open_outbound(req, timeout=15) as resp:
                if resp.status == HTTPStatus.PARTIAL_CONTENT:
                    raise FeedRejectedError("feed is incomplete")
                if resp.status != HTTPStatus.OK:
                    raise FeedRejectedError(f"server answered with status {resp.status}")
                transfer = _header_values(resp, "Transfer-Encoding")
                if _COMPRESSIONS & (transfer | _header_values(resp, "Content-Encoding")):
                    raise FeedRejectedError("compressed answer not supported")
                if not resp.chunked and transfer - {"", "identity"}:
                    # http.client would hand out the chunk sizes as part of the body.
                    raise FeedRejectedError("transfer encoding not supported")
                if lengths := _header_values(resp, "Content-Length"):
                    length = lengths.pop()
                    if lengths or resp.chunked or not (length.isascii() and length.isdecimal()):
                        raise FeedRejectedError("server sent contradictory or unreadable lengths")
                    resp.length = int(length)  # http.client ignores "31, 31"
                if resp.chunked:
                    resp.fp = stream = _LastLine(resp.fp)
                while True:
                    # read1 returns after one socket read; read would block until the chunk fills.
                    chunk = resp.read1(64 * 1024)
                    if time.monotonic() >= deadline.expires:
                        raise TimeoutError(f"not complete within {FEED_FETCH_DEADLINE} s")
                    if not chunk:
                        break
                    body += chunk
                    if len(body) + (resp.length or 0) > MAX_FEED_BYTES:
                        raise FeedRejectedError(f"feed is larger than {MAX_FEED_BYTES // 1024 ** 2} MiB")
                # Part of a feed drops entries, and a cut within the last line can turn a /32
                # into a /3. Without a length only that cut shows, or one within the headers.
                framed = resp.length is not None or resp.chunked
                cut = stream.line not in (b"\r\n", b"\n") if resp.chunked else resp.length
                if cut or not framed and not body.endswith(b"\n"):
                    raise FeedRejectedError("feed is incomplete")
                if resp.headers.defects:
                    # Such a line hides those behind it, so a length can be missing.
                    raise FeedRejectedError("server sent an unreadable header")
                if body.startswith(b"\x1f\x8b"):
                    raise FeedRejectedError("compressed answer not supported")
            if body in (b"", codecs.BOM_UTF8):
                raise FeedRejectedError("empty answer")
            raw_text = body.decode("utf-8", errors="replace")
            prefixes = parse_feed_prefixes(raw_text, is_ip6=bool(feed.get("is_ip6")))
            if not prefixes:
                # Only a feed that says so may empty the set, and only if it is known to be whole.
                if lines := sum(1 for _ in _feed_lines(raw_text)):
                    raise FeedRejectedError(f"no valid entry among {lines} line{'s' if lines > 1 else ''}")
                if not framed:
                    raise FeedRejectedError("no entries, and the answer has no length to tell if it is complete")
            return prefixes
        except FeedRejectedError:
            raise
        except http.client.IncompleteRead as exc:
            raise FeedRejectedError("feed is incomplete") from exc
        except Exception as exc:
            raise BackendError(f"Failed to fetch feed {feed['name']!r}: {exc}") from exc
        finally:
            deadline.cancel()

    return parse_feed_prefixes(raw_text, is_ip6=bool(feed.get("is_ip6")))


def apply_threat_feed(
    feed: dict[str, Any], prefixes: list[str], backend: FastACLBackend, store: ControlPlaneStore
) -> dict[str, Any]:
    """Replace a feed's prefixes, preserving the old entries on failure."""
    is_ip6 = bool(feed.get("is_ip6"))
    set_name = str(feed["ipset_name"])
    normalized = set()
    for prefix in prefixes:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError as exc:
            raise ValidationError(f"Invalid CIDR prefix {prefix!r}") from exc
        if (net.version == 6) != is_ip6:
            raise ValidationError(f"Wrong address family for IP set {set_name!r}: {prefix!r}")
        normalized.add(str(net))
    entries = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
    with backend.configuration_transaction(ipset_entries_map=entries), store.transaction():
        existing = next((s for s in backend.list_ipsets() if s["name"] == set_name), None)
        if existing is not None:
            if bool(existing["is_ip6"]) != is_ip6:
                raise ValidationError(f"IP set {set_name!r} already exists with a different family")
        else:
            existing = backend.create_ipset(set_name, is_ip6=is_ip6)
        set_id = existing["set_id"]
        backend.replace_ipset_entries(existing, normalized, entries.get(set_name, []))
        store.replace_ipset_entries(set_name, sorted(normalized))
        store.update_feed_sync(feed["id"], "ok", len(normalized))
    return {
        "feed_id": feed["id"],
        "ipset_id": set_id,
        "ipset_name": set_name,
        "synced_count": len(normalized),
        "status": "ok",
    }


# ---------------------------------------------------------------------------
# Saved rule indices: VPP numbers rules again when they are re-added
# ---------------------------------------------------------------------------

def _find_rules(
    saved: list[tuple[int, RuleSpec | None, bool]], rules: list[RuleRecord]
) -> list[RuleRecord | None]:
    """The live rule of each saved (index, rule, search), never one rule for two of them.

    That is the rule at the index if it fits (saved rules with one index share it).
    With ``search`` it may otherwise be the one rule anywhere that fits.
    """
    by_index = {r.rule_index: r for r in rules}
    found: list[RuleRecord | None] = []
    for index, spec, _ in saved:
        rule = by_index.get(index)
        found.append(rule if rule is not None and spec is not None and rule.matches_spec(spec) else None)
    missing = {n for n, (_, spec, search) in enumerate(saved) if search and spec is not None and found[n] is None}
    if not missing:
        return found
    taken = {r.rule_index for r in found if r is not None}
    by_key: dict[tuple[int, MatchSpec], list[RuleRecord]] = {}
    for rule in rules:
        if rule.rule_index not in taken:
            by_key.setdefault((rule.order, rule.match), []).append(rule)
    for n in sorted(missing):
        spec = saved[n][1]
        assert spec is not None
        fitting = [r for r in by_key.get((spec.order, spec.match), [])
                   if r.matches_spec(spec)]
        if len(fitting) > 1:
            _LOG.warning("Rules %s fit a saved rule equally; using none", [r.rule_index for r in fitting])
        elif fitting:
            found[n] = fitting[0]
            del by_key[(spec.order, spec.match)]
    return found


def ipset_names(match: MatchSpec, set_names: dict[int, str]) -> dict[str, str]:
    """The names of the IP sets a match refers to, by field; their IDs change like rule indices."""
    ids = {field: getattr(match, field) for field in ("dst_ipset_id", "src_ipset_id")}
    return {field: set_names[sid] for field, sid in ids.items() if sid in set_names}


def linked_rules(
    store: ControlPlaneStore, table: str, rules: list[RuleRecord], set_names: dict[int, str], *, search: bool = False
) -> dict[int, RuleRecord]:
    """The live rule of each row of a table keyed by rule index, by the row's index."""
    by_index = {r.rule_index: r for r in rules}
    set_ids = {name: sid for sid, name in set_names.items()}
    saved: list[tuple[int, RuleSpec | None, bool]] = []
    for row in store.list_linked_rules(table):
        index, named = row["rule_index"], row["ipsets"]
        spec = None
        # Without a name an IP set may be another one by now.
        known = False
        if row["rule"] is not None:
            try:
                spec = RuleSpec.from_dict(row["rule"])
                known = all(getattr(spec.match, f) is None or f in named for f in ("dst_ipset_id", "src_ipset_id"))
                spec = replace(spec, match=replace(spec.match, **{f: set_ids.get(n, -1) for f, n in named.items()}))
            except ValueError:
                pass
        elif index in by_index and row["cli_cmd"] in ("", check_hw_offload_eligibility(by_index[index])[2]):
            spec = by_index[index].to_spec()
        saved.append((index, spec, search and known))
    return {index: rule for (index, _, _), rule in zip(saved, _find_rules(saved, rules)) if rule is not None}


def relink_rules(
    backend: FastACLBackend, store: ControlPlaneStore, policers: list[dict[str, Any]] | None = None
) -> None:
    """After rules were re-added, tie FlowSpec links, offload requests and incidents to their rules again.

    A row whose rule is not live gets a negative index, which no rule can have. ``policers``
    is what the restored state says about the incidents' rules, None if it says nothing.
    """
    try:
        tables = {t: rows for t in ("flowspec_rule_links", "hw_offload_rules") if (rows := store.list_linked_rules(t))}
        incidents = store.list_active_incidents()
        if not tables and not incidents:
            backend.rules_readded = False
            return
        rules = backend.list_rules()
        set_names = {s["set_id"]: s["name"] for s in backend.list_ipsets()}
        for table, rows in tables.items():
            found = linked_rules(store, table, rules, set_names, search=True)
            unused = min(0, *(row["rule_index"] for row in rows))
            moves: dict[int, tuple[int, dict[str, Any] | None, dict[str, str]]] = {}
            for row in rows:
                index, rule = row["rule_index"], found.get(row["rule_index"])
                if rule is not None:
                    moves[index] = (rule.rule_index, rule.to_spec().to_dict(), ipset_names(rule.match, set_names))
                elif index >= 0:
                    unused -= 1
                    moves[index] = (unused, row["rule"], row["ipsets"])
            store.move_linked_rules(table, moves)
        orders = {p["incident"]: p["order"] for p in policers or []}
        own = _incident_policers(incidents, store.list_vips(), rules, orders=orders)
        for inc in incidents:
            if policers is not None and inc["id"] not in orders:
                if inc["auto_rule_indices"] and inc["auto_rule_spec"] is not None:
                    _save_policer(store, inc, [], RuleSpec.from_dict(inc["auto_rule_spec"]))
            elif inc["id"] in own:
                spec, rule = own[inc["id"]]
                _save_policer(store, inc, [rule.rule_index], spec)
        backend.rules_readded = False
    except RecoveryRequiredError:
        raise
    except Exception as exc:
        # Rows with an outdated index are ignored wherever the index is used.
        backend.rules_readded = True
        _LOG.error("Could not update saved rule indices (%s)", type(exc).__name__)


# ---------------------------------------------------------------------------
# Per-VIP Anomaly Detection & Autonomous Mitigation Engine
# ---------------------------------------------------------------------------

_AUTO_SCRUB_MODES = {
    "syn_cookie_enabled": ("syn_cookie_on_attack", "SYN Cookie enabled"),
    "dns_tc_enabled": ("dns_tc_on_attack", "DNS TC=1 enabled"),
    "udp_knock_enabled": ("udp_knock_on_attack", "UDP Knock enabled"),
}


# Per-source limit of the automatic policer. Below this much traffic it could not
# limit anybody, so the drop ratio does not open an incident either.
AUTO_POLICER_PPS = 500
AUTO_POLICER_ORDER = 15

_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _auto_policer_spec(vip_net: _IPNetwork, order: int = AUTO_POLICER_ORDER) -> RuleSpec:
    return RuleSpec(
        order=order,
        match=MatchSpec(ip_version=vip_net.version, dst=str(vip_net), proto=17),
        action=ActionSpec(type="police", per_src_pps=AUTO_POLICER_PPS, per_src_burst=1000, ttl_sec=900),
    )


def _can_match_net(match: MatchSpec, net: _IPNetwork) -> bool:
    """Whether the rule's address family and dst prefix allow a packet to ``net``.

    An IP set is not looked into: its live entries may be unknown.
    """
    # VPP matches a rule without any address or IP set against both families.
    any_family = not match.is_ip6 and all(
        v is None for v in (match.dst, match.src, match.dst_ipset_id, match.src_ipset_id)
    )
    if match.ip_version != net.version and not any_family:
        return False
    if match.dst is None:
        return True
    dst = ipaddress.ip_network(match.dst, strict=False)
    if match.negate_flags & MATCH_DST_PREFIX:
        return not net.subnet_of(dst)  # type: ignore[arg-type]
    return dst.overlaps(net)


def _policer_order(rules: Sequence[RuleRecord | RuleSpec], net: _IPNetwork) -> int | None:
    """The order for an automatic policer behind every rule that restricts UDP to ``net``.

    The first match decides and the policer forwards what conforms, so in front of
    such a rule it would let in traffic the operator blocked. None if no order is left.
    """
    order = AUTO_POLICER_ORDER
    for rule in rules:
        action, match = rule.action, rule.match
        if rule.order < order or action.shadow or (action.type == "permit" and not action.per_src_pps):
            continue
        if match.proto is not None and (match.proto == 17) == bool(match.negate_flags & MATCH_PROTO):
            continue
        if _can_match_net(match, net):
            order = rule.order + 1
    return order if order <= U32_MAX else None


def _save_policer(store: ControlPlaneStore, inc: dict[str, Any], indices: list[int], spec: RuleSpec) -> None:
    """Save which rule is the incident's policer, if that changed."""
    if indices == inc["auto_rule_indices"] and spec.to_dict() == inc["auto_rule_spec"]:
        return
    inc.update(auto_rule_indices=indices, auto_rule_spec=spec.to_dict())
    store.update_incident_rules(inc["id"], indices, inc["auto_rule_spec"])


def _incident_policers(
    incidents: list[dict[str, Any]], vips: list[dict[str, Any]], rules: list[RuleRecord],
    *, orders: dict[int, int] | None = None,
) -> dict[int, tuple[RuleSpec, RuleRecord]]:
    """The saved and the live policer of each incident that has one, by incident.

    With ``orders``, right after rules were re-added, it may be at another index than the
    saved one, and at the order given there for the incident.
    """
    cidrs = {vip["id"]: vip["cidr"] for vip in vips}
    specs: dict[int, RuleSpec] = {}
    saved: list[tuple[int, RuleSpec | None, bool]] = []
    for inc in incidents:
        try:
            if not inc["auto_rule_indices"] and inc["id"] not in (orders or {}):
                continue
            if inc["auto_rule_spec"] is not None:
                spec = RuleSpec.from_dict(inc["auto_rule_spec"])
            elif inc["vip_id"] in cidrs:
                spec = _auto_policer_spec(ipaddress.ip_network(cidrs[inc["vip_id"]], strict=False))
            else:
                continue
        except ValueError:
            continue  # cidr stored by an older release without validation
        spec = specs[inc["id"]] = replace(spec, order=(orders or {}).get(inc["id"], spec.order))
        saved.append((int(inc["auto_rule_indices"][0]) if inc["auto_rule_indices"] else -1, spec, orders is not None))
    found = _find_rules(saved, rules)
    # With a longer TTL than any policer gets it is a limit the operator wants to keep.
    return {iid: (spec, rule) for (iid, spec), rule in zip(specs.items(), found)
            if rule is not None and rule.action.ttl_sec <= spec.action.ttl_sec}


def _check_policers_known(backend: FastACLBackend) -> None:
    """Refuse an export which would pass off an incident's policer as an operator's rule."""
    if backend.rules_readded:
        raise BackendError("Rules were re-added and the incidents' policers are not identified yet")


def operator_rules(backend: FastACLBackend, store: ControlPlaneStore) -> list[RuleRecord]:
    """The rules which are not an open incident's policer."""
    rules = backend.list_rules()
    _check_policers_known(backend)
    own = {rule.rule_index for _, rule in
           _incident_policers(store.list_active_incidents(), store.list_vips(), rules).values()}
    return [r for r in rules if r.rule_index not in own]


def remap_incident_policers(
    store: ControlPlaneStore, remapped: dict[int, int],
    before: dict[int, RuleRecord], after: dict[int, RuleRecord],
) -> None:
    """Keep an incident's policer its own when an operator gives it another order."""
    incidents = store.list_active_incidents()
    policers = _incident_policers(incidents, store.list_vips(), list(before.values()))
    with store.transaction():
        for inc in incidents:
            if inc["id"] not in policers:
                continue
            spec, rule = policers[inc["id"]]
            new = after.get(remapped.get(rule.rule_index, -1))
            if new is not None and new.matches_spec(replace(spec, order=new.order)):
                _save_policer(store, inc, [new.rule_index], replace(spec, order=new.order))


def _keep_policers_behind(
    backend: FastACLBackend, store: ControlPlaneStore, rules: list[RuleRecord],
    incidents: list[dict[str, Any]], vips: list[dict[str, Any]],
) -> tuple[list[RuleRecord], set[int], bool]:
    """Move the policer of each open incident behind the rules it must not bypass.

    Returns the rules no incident owns, the incidents with a live policer, and
    whether a rule changed. Incidents are updated in place.
    """
    by_id = {inc["id"]: inc for inc in incidents}
    own = {rule.rule_index: (by_id[iid], spec)
           for iid, (spec, rule) in reversed(_incident_policers(incidents, vips, rules).items())}
    others = [r for r in rules if r.rule_index not in own]
    live: set[int] = set()
    changed = False
    for rule in rules:
        if rule.rule_index not in own:
            continue
        inc, spec = own[rule.rule_index]
        index: int | None = rule.rule_index
        order = _policer_order(others, ipaddress.ip_network(str(spec.match.dst)))
        if order is None or order > spec.order:
            changed = True
            index = None
            if order is not None:
                # Moving is not renewing: keep the remaining lifetime.
                action = replace(rule.action, ttl_sec=max(1, rule.stats.remaining_ttl_sec))
                try:
                    index = backend.update_rule(
                        rule.rule_index, RuleSpec(order=order, match=rule.match, action=action)
                    ).rule_index
                    spec = replace(spec, order=order)
                except (DuplicateRuleError, NotFoundError):
                    # Expired just now, or a rule with the same match is already there
                    # and leaves nothing for this policer to match.
                    pass
            if index is None and backend.delete_rule_if_matches(rule.rule_index, spec):
                _LOG.warning("Incident #%s: removed its policer, no place behind the operator's rules", inc["id"])
        indices = [] if index is None else [index]
        if indices:
            live.add(inc["id"])
        _save_policer(store, inc, indices, spec)
    return others, live, changed


def _vip_traffic(
    counters: dict[str, Any], rules: list[RuleRecord], net: _IPNetwork
) -> tuple[float, float, float]:
    """Estimate a VIP's current pps, L1 bps and drop ratio from rule and box-wide rates."""
    possible: list[RuleRecord] = []
    foreign: list[RuleRecord] = []
    for rule in rules:
        (possible if _can_match_net(rule.match, net) else foreign).append(rule)
    total_pps = max(0.0, float(counters["total_pps"]) - sum(r.stats.pps for r in foreign))
    own = [r for r in possible if r.match.dst and not r.match.negate_flags & MATCH_DST_PREFIX]
    if own:
        pps = sum(r.stats.pps for r in own)
        bps = sum(r.stats.l1_bps for r in own)
    else:
        pps = total_pps
        bps = max(0.0, float(counters["total_l1_bps"]) - sum(r.stats.l1_bps for r in foreign))

    def drop_pps(group: list[RuleRecord], *, limiters: bool) -> float:
        return sum(
            r.stats.pps for r in group if not r.action.shadow
            and (r.action.type == "drop" or limiters and (r.action.type == "police" or r.action.per_src_pps))
        )

    # How much a policer dropped is not known per rule. Other prefixes' policers count as
    # dropping everything; what drop rules for this VIP dropped is certain all the same.
    dropped = max(
        drop_pps(possible, limiters=False),
        float(counters["dropped_pps"]) - drop_pps(foreign, limiters=True),
    )
    # A few dropped packets are no attack. What a general rule dropped may be this VIP's.
    return pps, bps, min(1.0, dropped / total_pps) if total_pps >= AUTO_POLICER_PPS else 0.0


def evaluate_vip_anomalies(
    backend: FastACLBackend,
    store: ControlPlaneStore,
    *,
    gobgp: GoBGPClient | None = None,
    simulated_telemetry: dict[str, dict[str, float]] | None = None,
    divert: bool = True,
) -> dict[str, Any]:
    """Evaluate VIPs, committing local state before attempting optional BGP diversion."""
    with backend.rule_transaction(scrub=True), store.transaction():
        result = _evaluate_vip_anomalies(backend, store, simulated_telemetry=simulated_telemetry)
    try:
        if divert:
            _retry_incident_diversion(store, gobgp, result)
    except Exception as exc:
        # The local changes are committed and the caller still has to persist
        # them; the next evaluation retries the diversion.
        _LOG.error("Incident diversion retry failed (%s)", type(exc).__name__)
    return result


def _evaluate_vip_anomalies(
    backend: FastACLBackend, store: ControlPlaneStore, *,
    simulated_telemetry: dict[str, dict[str, float]] | None = None,
) -> dict[str, Any]:
    counters = backend.get_counters()
    rules = backend.list_rules()
    vips = store.list_vips()
    incidents = store.list_active_incidents()
    open_incidents = {i["vip_id"]: i for i in incidents}
    triggered: list[dict[str, Any]] = []
    # True when this evaluation changed live state without necessarily opening
    # a new incident (rearm, move, scrub modes): the caller must persist, or recovery
    # would silently undo the change.
    other_rules, live_policers, changed_live_state = _keep_policers_behind(backend, store, rules, incidents, vips)

    for vip in vips:
        try:
            vip_net = ipaddress.ip_network(vip["cidr"], strict=False)
        except ValueError:
            # A row stored by an older release without cidr validation must not
            # stop evaluation (and mitigation) for every other VIP.
            _LOG.warning("Skipping VIP %r with invalid cidr", vip["name"])
            continue
        if simulated_telemetry and vip["name"] in simulated_telemetry:
            tel = simulated_telemetry[vip["name"]]
            vip_pps = float(tel.get("pps", 0.0))
            vip_bps = float(tel.get("bps", 0.0))
            vip_drop_ratio = float(tel.get("drop_ratio", 0.0)) if vip_pps >= AUTO_POLICER_PPS else 0.0
        else:
            vip_pps, vip_bps, vip_drop_ratio = _vip_traffic(counters, rules, vip_net)

        reasons: list[str] = []
        if vip["pps_threshold"] > 0 and vip_pps >= vip["pps_threshold"]:
            reasons.append(f"pps {vip_pps:.0f} >= {vip['pps_threshold']:.0f}")
        if vip["bps_threshold"] > 0 and vip_bps >= vip["bps_threshold"]:
            reasons.append(f"bps {vip_bps:.0f} >= {vip['bps_threshold']:.0f}")
        if 0 < vip["drop_ratio_threshold"] <= vip_drop_ratio:
            reasons.append(f"drop_ratio {vip_drop_ratio:.2f} >= {vip['drop_ratio_threshold']:.2f}")

        if reasons:
            store.set_vip_status(vip["id"], "under_attack")
            if vip["id"] not in open_incidents:
                mit_actions: list[str] = []
                auto_rule_ids: list[int] = []
                auto_rule_spec: dict[str, Any] | None = None
                auto_scrub_modes: list[str] = []
                if vip["auto_mitigate"]:
                    requested_modes = [mode for mode, (flag, _) in _AUTO_SCRUB_MODES.items() if vip[flag]]
                    if requested_modes:
                        scrub_config = backend.get_scrub_config()
                        auto_scrub_modes = [mode for mode in requested_modes if not scrub_config[mode]]
                        if auto_scrub_modes:
                            backend.set_scrub_config(dict.fromkeys(auto_scrub_modes, True))
                            changed_live_state = True
                            mit_actions.extend(_AUTO_SCRUB_MODES[mode][1] for mode in auto_scrub_modes)

                    # Install a temporary per-source UDP rate limiter for the VIP (TTL 900s)
                    order = _policer_order(other_rules, vip_net)
                    if order is None:
                        mit_actions.append("No auto policer: no rule order left behind the operator's rules")
                    else:
                        try:
                            spec = _auto_policer_spec(vip_net, order)
                            rec = backend.add_rule(spec)
                            changed_live_state = True
                            auto_rule_ids.append(rec.rule_index)
                            # The VIP's CIDR can change (or the VIP can be deleted) before resolve.
                            auto_rule_spec = spec.to_dict()
                            mit_actions.append(f"Auto per-src policer rule #{rec.rule_index} (TTL 900s)")
                        except DuplicateRuleError:
                            # Do not claim a matching rule installed by an operator or
                            # by a different VIP; only its owner may clean it up.
                            pass

                no_actions = "No mitigation applied" if vip["auto_mitigate"] else "Alert only (auto-mitigate off)"
                inc = store.create_incident(
                    vip_id=vip["id"],
                    vip_name=vip["name"],
                    severity="critical" if len(reasons) >= 2 else "high",
                    trigger_metric="; ".join(reasons),
                    peak_pps=vip_pps,
                    peak_bps=vip_bps,
                    mitigation_summary=", ".join(mit_actions) or no_actions,
                    auto_rule_indices=auto_rule_ids,
                    auto_scrub_modes=auto_scrub_modes,
                    auto_rule_spec=auto_rule_spec,
                )
                if vip["auto_mitigate"] and vip["bgp_divert_enabled"]:
                    store.save_kv(_diversion_key(inc["id"]), {"prefix": str(vip_net), "owned": False})
                triggered.append(inc)
            else:
                # An active, still-triggered incident may outlive its temporary
                # policer. Restore only an incident-owned mitigation, never adopt
                # an operator replacement at the same key.
                inc = open_incidents[vip["id"]]
                raw_spec = inc["auto_rule_spec"]
                if vip["auto_mitigate"] and raw_spec is not None and inc["id"] not in live_policers:
                    spec = RuleSpec.from_dict(raw_spec)
                    order = _policer_order(other_rules, vip_net)
                    if order is not None and spec == _auto_policer_spec(vip_net, spec.order) and not any(
                        r.order == spec.order and r.match == spec.match for r in other_rules
                    ):
                        spec = replace(spec, order=order)
                        try:
                            rec = backend.add_rule(spec)
                        except DuplicateRuleError:
                            pass
                        else:
                            changed_live_state = True
                            _save_policer(store, inc, [rec.rule_index], spec)
        else:
            if vip["status"] != "normal" and vip["id"] not in open_incidents:
                store.set_vip_status(vip["id"], "normal")

    return {
        "evaluated_vips": len(vips),
        "new_incidents": triggered,
        "active_incidents": store.list_active_incidents(),
        "changed_live_state": changed_live_state,
    }


def _diversion_key(incident_id: int) -> str:
    return f"incident_diversion:{incident_id}"


def incident_prefixes(store: ControlPlaneStore) -> set[str]:
    """The prefixes diverted for open incidents, which _retry_incident_diversion() announces."""
    intents = [store.load_kv(_diversion_key(inc["id"])) for inc in store.list_active_incidents()]
    return {intent["prefix"] for intent in intents if intent}


def _manual_prefixes(store: ControlPlaneStore) -> set[str]:
    """The manual announcements which incidents leave alone: they have their own next hop and peers.

    Not one whose peers are all gone or disabled, which would leave the prefix undiverted.
    """
    enabled = {p["id"] for p in store.list_bgp_peers() if p["enabled"]}
    return {prefix for prefix, route in store.list_announcements().items()
            if not route["target_peer_ids"] or enabled & set(route["target_peer_ids"])}


def _retry_incident_diversion(
    store: ControlPlaneStore, gobgp: GoBGPClient | None, result: dict[str, Any]
) -> None:
    intents = [(inc, store.load_kv(_diversion_key(inc["id"]))) for inc in result["active_incidents"]]
    if not any(intent for _, intent in intents):
        return
    list_rib = getattr(gobgp, "list_unicast_rib", None)
    try:
        live = {item["prefix"] for item in list_rib()} if list_rib else set()
    except (GoBGPError, OSError):
        return
    manual = _manual_prefixes(store)
    for inc, intent in intents:
        if not intent or intent["prefix"] in manual:
            continue
        prefix = intent["prefix"]
        # Do not take ownership of a route already present in GoBGP. Conversely,
        # the SQLite ledger alone does not prove an owned route survived a restart.
        if prefix in live or (not list_rib and intent["owned"]):
            continue
        peers = [p for p in store.list_bgp_peers() if p["enabled"]]
        if gobgp is not None:
            nh = peers[0]["next_hop"] if peers else "192.0.2.1"
            comm = peers[0]["community"] if peers else "65001:666"
            try:
                gobgp.announce_prefix(prefix, nexthop=nh, community=comm)
            except (GoBGPError, OSError):
                continue
        live.add(prefix)
        with store.transaction():
            store.save_kv(_diversion_key(inc["id"]), {**intent, "owned": True})
            for peer in store.list_bgp_peers():
                if peer["enabled"] and prefix not in peer["announced_prefixes"]:
                    store.update_bgp_announced(peer["id"], peer["announced_prefixes"] + [prefix])


def resolve_incident_and_withdraw(
    incident_id: int,
    backend: FastACLBackend,
    store: ControlPlaneStore,
    *,
    gobgp: GoBGPClient | None = None,
) -> dict[str, Any]:
    """Resolve an incident and undo its rules, BGP diversion and unshared scrub modes."""
    with backend.rule_transaction(scrub=True), store.transaction():
        return _resolve_incident_and_withdraw(incident_id, backend, store, gobgp=gobgp)


def _resolve_incident_and_withdraw(
    incident_id: int, backend: FastACLBackend, store: ControlPlaneStore, *, gobgp: GoBGPClient | None
) -> dict[str, Any]:
    inc = store.get_incident(incident_id)
    if inc is None:
        raise ValidationError(f"Incident #{incident_id} not found")

    if inc["status"] != "active":
        return {"incident": inc, "removed_rules": [], "skipped_rules": [], "withdrawn_prefix": None,
                "reverted_scrub": [], "kept_scrub": []}

    reverted_scrub: list[str] = []
    kept_scrub: list[str] = []
    # Resolved incidents retain their mode list as history, not ownership.
    vips = {vip["id"]: vip for vip in store.list_vips() if vip["auto_mitigate"]}
    active_others = [other for other in store.list_active_incidents() if other["id"] != incident_id]
    other_incidents = [other for other in active_others if other["vip_id"] in vips]
    # An unavailable GoBGP must not cause local rules to be deleted and then
    # reallocated during rollback, invalidating the incident's saved indices.
    withdrawn_prefix = _withdraw_incident_diversion(incident_id, active_others, store, gobgp)
    if inc["auto_scrub_modes"]:
        transfers: dict[int, list[str]] = {}
        for mode, (flag, _) in _AUTO_SCRUB_MODES.items():
            if mode not in inc["auto_scrub_modes"]:
                continue
            for other in other_incidents:
                if vips[other["vip_id"]][flag]:
                    modes = transfers.setdefault(other["id"], other["auto_scrub_modes"])
                    if mode not in modes:
                        modes.append(mode)
                    kept_scrub.append(mode)
                    break
            else:
                reverted_scrub.append(mode)

        if reverted_scrub:
            backend.set_scrub_config(dict.fromkeys(reverted_scrub, False))
        for other_id, modes in transfers.items():
            store.update_incident_scrub_modes(other_id, modes)

    vip = store.get_vip(int(inc["vip_id"])) if inc.get("vip_id") is not None else None
    policer = _incident_policers([inc], store.list_vips(), backend.list_rules()).get(incident_id)
    removed_rules: list[int] = []
    skipped_rules: list[str] = []
    for ri in inc.get("auto_rule_indices", []):
        if inc.get("auto_rule_spec") is not None:
            spec = RuleSpec.from_dict(inc["auto_rule_spec"])
        elif vip is not None:
            spec = _auto_policer_spec(ipaddress.ip_network(vip["cidr"], strict=False))
        else:
            skipped_rules.append(f"Auto rule #{ri} has no saved spec or VIP; not deleted")
            continue
        if policer is not None:
            ri = policer[1].rule_index
        sharing = next((
            other for other in other_incidents
            if not other["auto_rule_indices"] and
            _auto_policer_spec(ipaddress.ip_network(vips[other["vip_id"]]["cidr"], strict=False), spec.order) == spec
        ), None)
        if sharing is not None and policer is not None:
            _save_policer(store, sharing, [int(ri)], spec)
            continue
        if policer is not None and backend.delete_rule_if_matches(int(ri), spec):
            removed_rules.append(int(ri))
        else:
            skipped_rules.append(f"Auto rule #{ri} already expired or replaced; not deleted")

    if vip is not None:
        store.set_vip_status(vip["id"], "normal")
    store.delete_kv(_diversion_key(incident_id))
    resolved = store.resolve_incident(incident_id)
    return {
        "incident": resolved,
        "removed_rules": removed_rules,
        "skipped_rules": skipped_rules,
        "withdrawn_prefix": withdrawn_prefix,
        "reverted_scrub": reverted_scrub,
        "kept_scrub": kept_scrub,
    }


def _withdraw_incident_diversion(
    incident_id: int, active_others: list[dict[str, Any]], store: ControlPlaneStore, gobgp: GoBGPClient | None
) -> str | None:
    diversion = store.load_kv(_diversion_key(incident_id))
    if diversion and diversion["owned"]:
        prefix = diversion["prefix"]
        if prefix in _manual_prefixes(store):
            return None
        for other in active_others:
            key = _diversion_key(other["id"])
            secondary = store.load_kv(key)
            if secondary and secondary["prefix"] == prefix:
                store.save_kv(key, {**secondary, "owned": True})
                break
        else:
            if gobgp is not None:
                gobgp.withdraw_prefix(prefix)
            store.forget_announcement(prefix)
            return prefix
    return None


# Which rules of a saved state are incidents' policers. Snapshots and cluster payloads
# contain none and say so with an empty list; states of earlier releases say nothing.
INCIDENT_POLICERS = "incident_policers"
# Which scrub modes of a saved state open incidents had switched on. Not in cluster payloads.
INCIDENT_SCRUB = "incident_scrub"


def export_desired_state(backend: FastACLBackend, store: ControlPlaneStore) -> dict[str, Any]:
    entries = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
    state = backend.export_state(ipset_entries_map=entries)
    incidents = [inc for inc in store.list_active_incidents() if inc["auto_rule_indices"]]
    own = _incident_policers(incidents, store.list_vips(), backend.list_rules()) if incidents else {}
    state[INCIDENT_POLICERS] = [
        {"incident": iid, "order": rule.order, "match": rule.match.to_dict()} for iid, (_, rule) in own.items()]
    state[INCIDENT_SCRUB] = [{"incident": inc["id"], "modes": inc["auto_scrub_modes"]}
                             for inc in store.list_active_incidents() if inc["auto_scrub_modes"]]
    return state


def export_operator_state(backend: FastACLBackend, store: ControlPlaneStore) -> dict[str, Any]:
    """The state without the incidents' policers, which end with their incident."""
    state = export_desired_state(backend, store)
    _check_policers_known(backend)
    policers = state[INCIDENT_POLICERS]
    return {**state, "rules": [r for r in state["rules"] if not _is_listed(r, policers)], INCIDENT_POLICERS: []}


def _is_listed(rule: Any, policers: list[dict[str, Any]]) -> bool:
    return isinstance(rule, dict) and any(
        (rule.get("order"), rule.get("match")) == (p["order"], p["match"]) for p in policers)


def drop_refused_policers(rejected: list[dict[str, Any]], policers: list[dict[str, Any]]) -> int:
    """Keep refused policers out of the quarantine: a later retry would bring one back without its incident."""
    refused = [e for e in rejected if _is_listed(e["rule"], policers)]
    for entry in refused:
        _LOG.warning("An incident's policer was refused: %s", entry["error"])
        rejected.remove(entry)
    return len(refused)


def without_closed_incidents(state: dict[str, Any], store: ControlPlaneStore) -> dict[str, Any]:
    """The desired state without policers and scrub modes of incidents resolved after it was saved."""
    state = _without_closed_scrub(state, store)
    active = {inc["id"] for inc in store.list_active_incidents()}
    closed = [p for p in state.get(INCIDENT_POLICERS) or [] if p["incident"] not in active]
    if not closed:
        return state
    return {**state, "rules": [r for r in state["rules"] if not _is_listed(r, closed)],
            INCIDENT_POLICERS: [p for p in state[INCIDENT_POLICERS] if p not in closed]}


def _without_closed_scrub(state: dict[str, Any], store: ControlPlaneStore) -> dict[str, Any]:
    """The state with the scrub modes off which only incidents resolved since had switched on."""
    active = store.list_active_incidents()
    still_open = {inc["id"] for inc in active}
    closed = {mode for entry in state.get(INCIDENT_SCRUB) or [] if entry["incident"] not in still_open
              for mode in entry["modes"]} - {mode for inc in active for mode in inc["auto_scrub_modes"]}
    return {**state, "scrub": {**(state.get("scrub") or {}), **dict.fromkeys(closed, False)}} if closed else state


def _with_open_scrub(state: dict[str, Any], backend: FastACLBackend, store: ControlPlaneStore) -> dict[str, Any]:
    """The state with the scrub modes on which open incidents have switched on.

    One the state has on without an incident is the operator's, so it stays on afterwards.
    """
    live, scrub = backend.get_scrub_config(), state.get("scrub") or {}
    owned = {mode for entry in state.get(INCIDENT_SCRUB) or [] for mode in entry["modes"]}
    keep: set[str] = set()
    for inc in store.list_active_incidents():
        modes = [m for m in inc["auto_scrub_modes"] if INCIDENT_SCRUB not in state or m in owned or not scrub.get(m)]
        if modes != inc["auto_scrub_modes"]:
            store.update_incident_scrub_modes(inc["id"], modes)
        keep.update(mode for mode in modes if live[mode])
    return {**state, "scrub": {**scrub, **dict.fromkeys(keep, True)}} if keep else state


def _with_own_policers(
    state: dict[str, Any], backend: FastACLBackend, store: ControlPlaneStore, *, operator_state: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """A state saved earlier, or another node's, with the live policers of the incidents open here.

    Also returns the policers left out of a state which does not say whether it has any.
    Unless it is an ``operator_state``, it keeps its own policer of an open incident without a live one.
    """
    if not operator_state and not any(inc["auto_rule_indices"] for inc in store.list_active_incidents()):
        return state, []
    raw_rules = state.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValidationError("rules must be a list")
    current = export_desired_state(backend, store)
    saved = state.get(INCIDENT_POLICERS)
    live = {p["incident"] for p in current[INCIDENT_POLICERS]}
    kept: list[dict[str, Any]] = []
    if not operator_state:
        if not live:
            return state, []
        kept = [p for p in saved or [] if p["incident"] not in live]
        replaced = [p for p in saved or [] if p["incident"] in live]
        raw_rules = [raw for raw in raw_rules if not _is_listed(raw, replaced)]
    rules: list[Any] = []
    specs: list[RuleSpec] = []
    skipped: list[dict[str, Any]] = []
    for raw in raw_rules:
        try:
            spec = RuleSpec.from_dict(raw)
        except ValueError:
            rules.append(raw)  # refused or set aside when the state is applied
            continue
        if _is_listed(raw, kept):
            rules.append(raw)
            continue
        if (saved is None or operator_state and saved) and _is_auto_policer(spec):
            skipped.append({"order": spec.order, "error": "automatic policer of an incident; not restored"})
            continue
        rules.append(raw)
        specs.append(spec)
    policers = list(kept)
    for policer in current[INCIDENT_POLICERS]:
        raw = next(r for r in current["rules"] if _is_listed(r, [policer]))
        match = RuleSpec.from_dict(raw).match
        order = _policer_order(specs, ipaddress.ip_network(str(match.dst)))
        # Two VIPs can have the same prefix.
        while order is not None and _is_listed({**raw, "order": order}, policers):
            order = order + 1 if order < U32_MAX else None
        if order is None or any((s.order, s.match) == (order, match) for s in specs):
            _LOG.warning("Incident #%s: removed its policer, no place behind the operator's rules", policer["incident"])
            continue
        rules.append({**raw, "order": order})
        policers.append({**policer, "order": order})
    return {**state, "rules": rules, INCIDENT_POLICERS: policers}, skipped


def _is_auto_policer(spec: RuleSpec) -> bool:
    if spec.match.dst is None or not 0 < spec.action.ttl_sec <= 900:
        return False
    auto = _auto_policer_spec(ipaddress.ip_network(spec.match.dst, strict=False), spec.order)
    return spec == replace(auto, action=replace(auto.action, ttl_sec=spec.action.ttl_sec))


def keep_ipset_entries(state: dict[str, Any], store: ControlPlaneStore) -> None:
    """Record the IP set entries of a state VPP now has."""
    for sdef in state.get("ipsets", []):
        store.replace_ipset_entries(
            str(sdef["name"]).strip(), [str(p) for p in sdef.get("entries", [])]
        )


def apply_desired_state(
    state: dict[str, Any], backend: FastACLBackend, store: ControlPlaneStore,
    *, rejected: list[dict[str, Any]] | None = None, operator_state: bool = False,
) -> dict[str, Any]:
    """Restore a committed snapshot and mirror its IP set entries into the store.

    backend.restore_state converges the live backend but does not touch the store;
    callers that restore persisted or received state must also rewrite the store's
    ipset entries, or /api/ipsets, feed syncs and desired-state exports read the
    pre-restore entries until the next full sync. With ``rejected``, rules that
    cannot be installed are skipped and appended there instead of failing.
    Open incidents keep their live policers, behind the restored rules, and their scrub
    modes. ``operator_state`` is for a snapshot or another node's state, whose own
    policers belong to other incidents.
    """
    entries = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
    with backend.configuration_transaction(ipset_entries_map=entries), store.transaction():
        if operator_state:
            state = _without_closed_scrub(state, store)
        else:
            state = without_closed_incidents(state, store)
        state, skipped = _with_own_policers(state, backend, store, operator_state=operator_state)
        state = _with_open_scrub(state, backend, store)
        policers = state.get(INCIDENT_POLICERS)
        # Without the committed entries, sets VPP cannot dump are cleared and re-added.
        res = backend.restore_state(state, ipset_entries_map=entries, rejected=rejected)
        keep_ipset_entries(state, store)
        refused = drop_refused_policers(rejected or [], policers or [])
        if operator_state:
            res["restored_rules"] -= len(policers or []) - refused
        if skipped:
            res["skipped_policers"] = skipped
        relink_rules(backend, store, policers)
    return res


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

    res, rule_indices = _install_flowspec_rules(specs, meta_list, backend, store)
    return {
        "synced": res["added"],
        "skipped_duplicates": res["skipped_duplicates"],
        "flowspec_count": len(specs),
        "rule_indices": rule_indices,
        "rules": [s.to_dict() for s in specs],
    }


def _install_flowspec_rules(
    specs: list[RuleSpec], metadata: list[dict[str, Any]], backend: FastACLBackend, store: ControlPlaneStore | None
) -> tuple[dict[str, Any], list[int]]:
    indices = []
    with backend.rule_transaction(), (store.transaction() if store is not None else nullcontext()):
        previous = {(r.order, r.match) for r in backend.list_rules()}
        res = backend.add_rules_batch(specs)
        live = {(r.order, r.match): r for r in backend.list_rules()}
        linked = set()
        set_names = {s["set_id"]: s["name"] for s in backend.list_ipsets()}
        for spec, meta in zip(specs, metadata):
            key = (spec.order, spec.match)
            rec = live.get(key)
            if rec is None or not rec.matches_spec(spec):
                continue
            indices.append(rec.rule_index)
            # A duplicate may belong to an operator or a different announcement.
            # Do not attach a withdrawal handle to a rule we did not create.
            if store is not None and key not in previous and key not in linked:
                store.link_flowspec_rule(
                    rec.rule_index, spec.to_dict(), **meta, ipsets=ipset_names(spec.match, set_names))
                linked.add(key)
    return res, indices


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
        if not isinstance(match_in, dict):
            raise ValidationError("FlowSpec 'match' must be a JSON object")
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
            rate_val = _parse_int(raw_act["rate-limit"], "rate-limit", 0, U64_MAX // 8)
            act_dict: dict[str, Any] = (
                {"type": "drop"} if rate_val == 0 else {"type": "police", "rate_bps": rate_val * 8}
            )
        elif isinstance(raw_act, dict) and raw_act.get("traffic-action") == "discard":
            act_dict = {"type": "drop"}
        else:
            act_dict = dict(raw_act) if isinstance(raw_act, dict) else {"type": str(raw_act)}

        if item.get("ttl_sec"):
            act_dict["ttl_sec"] = _parse_int(item["ttl_sec"], "ttl_sec", 0, U32_MAX)
        order = _parse_int(item.get("order", 100 + idx), "order", 0, U32_MAX)
        specs.append(RuleSpec.from_dict({"order": order, "match": m, "action": act_dict}))

    t_ids = target_peer_ids if target_peer_ids is not None else payload.get("target_peer_ids")
    t_ids = normalize_peer_ids(t_ids)
    metadata = [{"afi": "ipv6-flowspec" if s.match.is_ip6 else "ipv4-flowspec", "target_peer_ids": t_ids}
                for s in specs]
    res, rule_indices = _install_flowspec_rules(specs, metadata, backend, store)
    return {
        "ingested": res["added"],
        "skipped_duplicates": res["skipped_duplicates"],
        "rule_indices": rule_indices,
        "rules": [s.to_dict() for s in specs],
    }


# ---------------------------------------------------------------------------
# Multi-Node Cluster Sync
# ---------------------------------------------------------------------------

def build_cluster_payload(backend: FastACLBackend, store: ControlPlaneStore) -> bytes:
    state = export_operator_state(backend, store)
    del state[INCIDENT_SCRUB]  # incident numbers mean nothing to another node
    return json.dumps({"state": state}).encode("utf-8")


def push_cluster_state(node: dict[str, Any], payload: bytes) -> dict[str, Any]:
    try:
        base_url = validate_outbound_url(node.get("url"), field="url")
    except ValidationError as exc:
        return {"node": node["name"], "ok": False, "status": f"error: {exc}"}
    url = f"{base_url.rstrip('/')}/api/cluster/receive"
    headers = {"Content-Type": "application/json"}
    if node.get("api_token"):
        headers["Authorization"] = f"Bearer {node['api_token']}"
    try:
        # Redirects are refused outright for pushes: a 3xx must not replay the
        # state (or the Authorization header) to any other target.
        req = _OutboundRequest(url, data=payload, headers=headers, method="POST", redirect_policy="none")
        with _open_outbound(req, timeout=10) as resp:
            status = getattr(resp, "status", None)
            if status is not None and not 200 <= status < 300:
                return {"node": node["name"], "ok": False, "status": f"error: unexpected status {status}"}
            body = resp.read(1024 * 1024)
            if resp.read(1):
                return {"node": node["name"], "ok": False, "status": "error: cluster response exceeds 1 MiB"}
        decoded = json.loads(body)
        if not isinstance(decoded, dict):
            return {"node": node["name"], "ok": False, "status": "error: unexpected cluster response"}
        return {"node": node["name"], "ok": True, "status": f"ok ({decoded.get('restored_rules', 0)} rules)"}
    except Exception as exc:
        return {"node": node["name"], "ok": False, "status": f"error: {exc}"}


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
