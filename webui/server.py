# SPDX-License-Identifier: Apache-2.0
"""Threaded HTTP server & JSON REST API for the Spillway Web UI (v2.0.0)."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import logging
import math
import mimetypes
import re
import secrets
import socket
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .auth import PASSWORD_WORKERS, AuthManager, AuthPrincipal, hash_password
from .backend import (
    BackendError,
    DuplicateRuleError,
    FastACLBackend,
    IncompleteBatchError,
    NotFoundError,
    RecoveryRequiredError,
    ipset_sizes,
)
from .gobgp import GoBGPClient, GoBGPError, MockGoBGPClient, build_gobgp_flowspec_args, normalize_peer_ids
from .intelligence import (
    INCIDENT_POLICERS,
    FeedRejectedError,
    apply_desired_state,
    apply_threat_feed,
    build_cluster_payload,
    check_hw_offload_eligibility,
    drop_refused_policers,
    evaluate_vip_anomalies,
    export_desired_state,
    export_operator_state,
    fetch_threat_feed,
    incident_prefixes,
    ingest_bgp_flowspec_json,
    ipset_names,
    keep_ipset_entries,
    linked_rules,
    operator_rules,
    push_cluster_state,
    relink_rules,
    remap_incident_policers,
    render_prometheus_metrics,
    resolve_incident_and_withdraw,
    sync_flowspec_from_gobgp,
    without_closed_incidents,
)
from .models import (
    RULE_TEMPLATES,
    U32_MAX,
    ActionSpec,
    RuleRecord,
    RuleSpec,
    ValidationError,
    _parse_bool,
    _parse_int,
    expand_cidr_list,
    format_cli_rule,
    parse_cli_script,
    validate_outbound_url,
)
from .playground import analyze_signature_diff, evaluate_packet
from .storage import VALID_ROLES, ControlPlaneStore

X710_STATUS = Path("/run/spillway-offload/x710.json")
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
REQUEST_TIMEOUT = 10  # seconds of socket inactivity; total for the headers, for a body, and for a login wait
# Open connections, each holding a thread. A browser opens about six per host, and a
# reverse proxy pools many from one address. The total stays well under 1024 open files.
MAX_CONNECTIONS_PER_SOURCE = 64
MAX_CONNECTIONS = 512
LOGIN_MAX_BODY_BYTES = 64 * 1024  # read before the client has authenticated
MAX_HEADER_BYTES = 64 * 1024  # request line and headers together, also unauthenticated
LOGIN_ATTEMPTS = 10  # failures per source and username in a window
LOGIN_WINDOW = 60  # seconds
MAX_LOGIN_SOURCES = 4096  # tracked (source, username) pairs
# Password checks one source may run at once: one worker is always left for other sources.
LOGIN_IN_FLIGHT = PASSWORD_WORKERS - 1
# Seconds an attempt waits its turn at its source. Behind a proxy that is every client,
# so refusing at once would let LOGIN_IN_FLIGHT connections lock out all logins.
LOGIN_WAIT = REQUEST_TIMEOUT
# Attempts one source may have waiting. Each holds a connection, so a reserve of its
# connection cap stays free for sessions, tokens and cached credentials.
LOGIN_WAITERS = MAX_CONNECTIONS_PER_SOURCE - 16
LOGIN_QUEUE = 4 * PASSWORD_WORKERS  # checks from all sources that may wait for a worker
LOGIN_AUDIT_ROWS = 10  # login.failed audit rows per source in a window
_LOG = logging.getLogger(__name__)
_AUTOMATION_PRINCIPAL = AuthPrincipal("system", role="system", auth_type="system")

# Node-local toggles (interface enable, engine switches) live only in VPP and
# are stored under their own kv key, keyed by interface NAME: sw_if_index is
# not stable across VPP restarts, and desired_state must stay portable
# between nodes (snapshots and cluster payloads) while interfaces are not.
NODE_STATE_KEY = "node_state"
_NODE_ENGINE_SETTERS = ("rule_stats", "psample")

# Rules recovery could not install. Kept apart from desired_state, which the next
# persist rewrites from the live rules.
QUARANTINE_KEY = "recovery_quarantine"
# A desired state recovery could not apply at all, kept for the same reason.
UNREADABLE_STATE_KEY = "recovery_unreadable_state"
# Set while the saved state waits for an operator's choice, see find_unapplied(). VPP can look
# complete before that, e.g. if an IP set was created again with fewer entries.
OPEN_CHOICE_KEY = "unapplied_state_open"
# The whole quarantine while the store has not taken it. Keyed by store, so that
# what startup could not save is held by the server which shares that store.
_UNSAVED_QUARANTINE: weakref.WeakKeyDictionary[ControlPlaneStore, list[dict[str, Any]]] = weakref.WeakKeyDictionary()
# Likewise an unreadable state; until it is saved, desired_state is not saved over it.
_UNSAVED_UNREADABLE: weakref.WeakKeyDictionary[ControlPlaneStore, dict[str, Any]] = weakref.WeakKeyDictionary()
RECOVERY_BACKOFF_MAX = 30.0  # seconds
# Seconds between checks that every interface switched on is filtered. One created again,
# or only after VPP started, passes traffic unfiltered until the next check.
NODE_STATE_INTERVAL = 2.0
INTERFACE_MISSING = "interface is not present in VPP"
NOT_RESTORED = "differs in VPP, and the web UI was started without restoring the saved state"


def find_unapplied(backend: FastACLBackend, store: ControlPlaneStore) -> dict[str, Any] | None:
    """What VPP lacks of the saved rules, IP sets and scrub settings, for a start which restores nothing.

    None if it has them all or nothing is saved. Never raises: what cannot be compared
    counts as not applied, so that it is not saved over. A choice an earlier start left open
    stays open until VPP has the saved number of entries in every IP set too.
    """
    try:
        saved = store.load_kv("desired_state")
        if not saved:
            return None
        still_open = bool(store.load_kv(OPEN_CHOICE_KEY))
        missing = backend.missing_from_live(saved, sizes=still_open)
        if still_open and not any(missing.values()):
            with store.transaction():
                for sdef in saved.get("ipsets", []):
                    known = {**sdef, "entries": store.list_ipset_entries(str(sdef["name"]).strip())}
                    if ipset_sizes({"ipsets": [known]}) != ipset_sizes({"ipsets": [sdef]}):
                        # Else the next change saves what the web UI knows, and the others are lost.
                        keep_ipset_entries({"ipsets": [sdef]}, store)
                store.delete_kv(OPEN_CHOICE_KEY)
    except Exception as exc:
        return {"rules": 0, "ipsets": 0, "scrub": 0, "error": f"{type(exc).__name__}: {exc}"}
    return {**missing, "error": None} if any(missing.values()) else None


def record_kept_live(store: ControlPlaneStore, result: dict[str, Any]) -> None:
    """Report saved rules left live although they cannot be applied again. Never raises."""
    kept = result.get("kept_live")
    if not kept:
        return
    for rule in kept:
        _LOG.warning("Recovery kept live rule order=%s: %s", rule["order"], rule["error"])
    try:
        store.record_audit(_AUTOMATION_PRINCIPAL.username, _AUTOMATION_PRINCIPAL.role,
                           "recovery.kept_live", details=kept)
    except Exception as exc:
        _LOG.warning("Could not audit the rules kept live (%s)", type(exc).__name__)


def interface_toggles(state: Any) -> dict[str, bool]:
    """The interface toggles in a saved node state, by interface name."""
    saved = state.get("interfaces") if isinstance(state, dict) else None
    return {name: bool(on) for name, on in saved.items()} if isinstance(saved, dict) else {}


def _toggle_error(
    backend: FastACLBackend, live: dict[str, tuple[int, bool]], name: str, enable: bool
) -> str | None:
    """Switch the filter of one interface on or off; return why it could not be done."""
    if name not in live:
        return INTERFACE_MISSING
    index, filtered = live[name]
    if filtered != enable:
        try:
            backend.set_interface(index, enable)
        except RecoveryRequiredError:
            raise
        except Exception as exc:
            return str(exc)
        _LOG.warning("Interface %r: filter switched %s, as saved", name, "on" if enable else "off")
    return None


def _toggle_due(
    live: dict[str, tuple[int, bool]], pending: dict[str, str | None], name: str, enable: bool
) -> bool:
    """Whether a saved toggle needs work.

    An interface which must be filtered does whenever it is not: one which was deleted and
    created again comes back unfiltered, often with the same index. One which must not be
    only does while that is pending, so that the filter stays on where somebody turned it
    on outside the web UI.
    """
    if name not in live:
        return pending.get(name) != INTERFACE_MISSING
    return name in pending or enable and not live[name][1]


def apply_interface_toggles(
    backend: FastACLBackend, toggles: dict[str, bool], pending: dict[str, str | None]
) -> dict[str, str | None]:
    """Apply the toggles which need it; return those still pending, with the reason."""
    live = backend.interface_filters()
    left: dict[str, str | None] = {}
    for name, enable in toggles.items():
        if not _toggle_due(live, pending, name, enable):
            if name in pending:
                left[name] = pending[name]
            continue
        error = _toggle_error(backend, live, name, enable)
        if error is None:
            continue
        left[name] = error
        if pending.get(name) != error:
            _LOG.warning("Interface %r: filter not %s yet: %s", name, "on" if enable else "off", error)
    return left


def apply_engine_switches(
    backend: FastACLBackend, state: dict[str, Any], pending: dict[str, str | None]
) -> dict[str, str | None]:
    """Apply the pending engine switches; return those still pending, with the reason."""
    setters = {"rule_stats": backend.set_rule_stats, "psample": backend.set_psample}
    left: dict[str, str | None] = {}
    for key, before in pending.items():
        try:
            setters[key](bool(state[key]))
        except RecoveryRequiredError:
            raise
        except Exception as exc:
            left[key] = str(exc)
            if before != left[key]:
                _LOG.warning("node_state: could not re-apply %s=%s yet: %s", key, state[key], exc)
        else:
            if before is not None:
                _LOG.warning("node_state: re-applied %s=%s", key, state[key])
    return left


def apply_node_state(
    backend: FastACLBackend, store: ControlPlaneStore, *, state: dict[str, Any] | None = None
) -> dict[str, dict[str, str | None]]:
    """Re-apply persisted node-local toggles (interface enable, engine switches).

    Used by recover_backend() and startup: after a VPP restart the recovered
    rules sit on no interface unless the enable is re-applied by name. Returns
    what it could not apply, which check_node_state() tries again; a failing
    switch never aborts the surrounding recovery.
    """
    if state is None:
        state = store.load_kv(NODE_STATE_KEY)
    if not isinstance(state, dict):
        state = {}
    toggles = interface_toggles(state)
    interfaces: dict[str, str | None] = dict.fromkeys(toggles)
    engine: dict[str, str | None] = {key: None for key in _NODE_ENGINE_SETTERS if state.get(key) is not None}
    try:
        interfaces = apply_interface_toggles(backend, toggles, interfaces)
    except Exception as exc:
        _LOG.error("node_state: cannot re-apply interface toggles yet (%s)", type(exc).__name__)
    try:
        engine = apply_engine_switches(backend, state, engine)
    except Exception as exc:
        _LOG.error("node_state: cannot re-apply engine switches yet (%s)", type(exc).__name__)
    return {"interfaces": interfaces, "engine": engine}

def load_quarantine(store: ControlPlaneStore) -> list[dict[str, Any]]:
    """The quarantine entries; any saved without an id is given one."""
    # Read and written back as one: GET /api/engine does not hold the mutation lock.
    with store.transaction():
        unsaved = _UNSAVED_QUARANTINE.get(store)
        if unsaved is not None:
            return list(unsaved)
        entries = store.load_kv(QUARANTINE_KEY) or []
        if any("id" not in e for e in entries):
            entries = [{"id": secrets.token_hex(4), **e} for e in entries]
            try:
                store.save_kv(QUARANTINE_KEY, entries)
            except Exception as exc:
                _LOG.error("Quarantine save failed (%s); retrying before the next mutation", type(exc).__name__)
                _UNSAVED_QUARANTINE[store] = entries
    return entries


def _audit_recovery(
    store: ControlPlaneStore, principal: AuthPrincipal, action: str, entry: dict[str, Any], **details: Any
) -> None:
    """Audit what happened to a quarantined rule; a failure must not abort the recovery."""
    try:
        store.record_audit(principal.username, principal.role, action, f"quarantine#{entry['id']}",
                           {**quarantine_summary(entry), **details})
    except Exception as exc:
        _LOG.error("Audit of %s failed (%s)", action, type(exc).__name__)


def _unreadable_summary(unreadable: dict[str, Any]) -> dict[str, Any]:
    """An unreadable state without its rules: for the audit log and GET /api/recovery."""
    state = unreadable["state"]
    rules = state.get("rules") if isinstance(state, dict) else None
    return {"error": unreadable["error"], "at": unreadable["at"],
            "rules": len(rules) if isinstance(rules, list) else 0}


def _save_quarantine(store: ControlPlaneStore, entries: list[dict[str, Any]]) -> None:
    """Save the quarantine, auditing the entries the store did not have yet."""
    saved = {e.get("id") for e in store.load_kv(QUARANTINE_KEY) or []}
    store.save_kv(QUARANTINE_KEY, entries)
    _UNSAVED_QUARANTINE.pop(store, None)
    for entry in entries:
        if entry["id"] not in saved:
            _audit_recovery(store, _AUTOMATION_PRINCIPAL, "recovery.quarantine.add", entry, error=entry["error"])


def flush_quarantine(store: ControlPlaneStore) -> None:
    """Save a quarantine the store has not taken yet; raises if it still cannot."""
    unsaved = _UNSAVED_QUARANTINE.get(store)
    if unsaved is not None:
        _save_quarantine(store, unsaved)


def _keep_quarantine(store: ControlPlaneStore, entries: list[dict[str, Any]]) -> None:
    """Save the quarantine, holding it in memory while the store cannot take it."""
    try:
        _save_quarantine(store, entries)
    except Exception as exc:
        _LOG.error("Quarantine save failed (%s); retrying before the next mutation", type(exc).__name__)
        _UNSAVED_QUARANTINE[store] = entries


def load_unreadable(store: ControlPlaneStore) -> dict[str, Any] | None:
    """The desired state recovery could not apply, including one the store has not taken yet."""
    unsaved = _UNSAVED_UNREADABLE.get(store)
    return unsaved if unsaved is not None else store.load_kv(UNREADABLE_STATE_KEY)


def keep_unreadable(store: ControlPlaneStore, state: Any, error: str) -> None:
    """Keep a state recovery could not apply, in memory while the store cannot take it."""
    record = {"state": state, "error": error, "at": time.time()}
    try:
        store.save_kv(UNREADABLE_STATE_KEY, record)
    except Exception as exc:
        _LOG.error("Unreadable state save failed (%s); retrying before the next mutation", type(exc).__name__)
        _UNSAVED_UNREADABLE[store] = record
    else:
        _UNSAVED_UNREADABLE.pop(store, None)


def flush_unreadable(store: ControlPlaneStore) -> None:
    """Save an unreadable state the store has not taken yet; raises if it still cannot."""
    unsaved = _UNSAVED_UNREADABLE.get(store)
    if unsaved is not None:
        store.save_kv(UNREADABLE_STATE_KEY, unsaved)
        _UNSAVED_UNREADABLE.pop(store, None)


def _rule_field(rule: Any, field: str) -> Any:
    """A field of a quarantined rule, which may be too malformed to have it."""
    return rule.get(field) if isinstance(rule, dict) else None


def quarantine_view(entry: dict[str, Any]) -> dict[str, Any]:
    """An entry as the API shows it, without IP set IDs which may since name other sets."""
    rule = entry["rule"]
    sets = entry.get("ipsets") or {}
    match = _rule_field(rule, "match")
    if isinstance(match, dict):
        rule = {**rule, "match": {k: None if k in sets else v for k, v in match.items()}}
    view = {"id": entry["id"], "rule": rule, "ipsets": sets, "error": entry["error"], "at": entry.get("at")}
    if entry.get("permanent"):
        view["permanent"] = True
    return view


def quarantine_summary(entry: dict[str, Any]) -> dict[str, Any]:
    """What the audit log records about a discarded entry."""
    view = quarantine_view(entry)
    return {"id": view["id"], "order": _rule_field(view["rule"], "order"),
            "match": _rule_field(view["rule"], "match"), "ipsets": view["ipsets"]}


def quarantine_rules(store: ControlPlaneStore, rejected: list[dict[str, Any]]) -> None:
    """Remember rejected rules, replacing older entries for the same rule."""
    if not rejected:
        return

    def key(entry: dict[str, Any]) -> tuple:
        rule = entry["rule"]
        # IP set IDs differ between recoveries; the names identify the sets.
        match = _rule_field(rule, "match")
        if isinstance(match, dict):
            match = {k: v for k, v in match.items() if k not in ("dst_ipset_id", "src_ipset_id")}
        else:
            match = rule  # malformed: only an identical rule is the same one
        return _rule_field(rule, "order"), match, entry.get("ipsets")

    for entry in rejected:
        _LOG.warning("Recovery rejected rule order=%s: %s", _rule_field(entry["rule"], "order"), entry["error"])
    new_keys = [key(e) for e in rejected]
    old = load_quarantine(store)
    kept = [e for e in old if key(e) not in new_keys]
    # A rule which is rejected again keeps its id.
    added = [{**entry, "id": next((e["id"] for e in old if key(e) == new_key), None) or secrets.token_hex(4)}
             for entry, new_key in zip(rejected, new_keys)]
    _keep_quarantine(store, kept + added)


def retry_quarantine(
    backend: FastACLBackend, store: ControlPlaneStore, persist: Callable[[], bool],
    principal: AuthPrincipal = _AUTOMATION_PRINCIPAL,
) -> dict[str, int]:
    """Retry quarantined rules, dropping those applied once ``persist`` has saved them.

    Returns how many were restored and dropped, and how many stay quarantined.
    """
    entries = load_quarantine(store)
    counts = {"restored": 0, "dropped": 0, "pending": len(entries)}
    retryable = [e for e in entries if not e.get("permanent")]
    if not retryable:
        return counts
    dropped: list[dict[str, Any]] = []
    pending = backend.retry_rules(retryable, dropped=dropped)
    if len(pending) < len(retryable):
        relink_rules(backend, store)
    if len(pending) < len(retryable) and not persist():
        return counts
    kept = [e for e in entries if e.get("permanent")] + pending
    _keep_quarantine(store, kept)
    gone = {e["id"] for e in pending} | {d["entry"]["id"] for d in dropped}
    restored = [e for e in retryable if e["id"] not in gone]
    for entry in restored:
        _audit_recovery(store, principal, "recovery.quarantine.restored", entry)
    for item in dropped:
        _audit_recovery(store, principal, "recovery.quarantine.dropped", item["entry"], reason=item["reason"])
    return {"restored": len(restored), "dropped": len(dropped), "pending": len(kept)}


CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "base-uri 'self'"
)


class _LoginLimited(Exception):
    pass


class _LoginBusy(Exception):
    pass


class _FeedFetchFailed(BackendError):
    pass


class _FilterStaysOn(RecoveryRequiredError):
    """VPP was lost while an interface was switched off: the recovery applies the saved "on"."""


def _origin(url: str, *, referer: bool = False) -> tuple[str, str, int] | None:
    if any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        return None
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None:
            return None
        if not referer and (parts.path or "?" in url or "#" in url):
            return None
        port = parts.port
        return parts.scheme, parts.hostname, port if port is not None else (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None


def _body_text(body: Any, field: str) -> str:
    """Read a text field from a JSON body: absent -> '', non-string -> 400."""
    if not isinstance(body, dict):
        return ""
    value = body.get(field, "")
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    return value


def _x710_receipt():
    """Only a recent driver readback can confirm an admin's request."""
    try:
        if 0 <= time.time() - X710_STATUS.stat().st_mtime <= 5:
            return json.loads(X710_STATUS.read_text())["request"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _decorate_rules(
    rules: list[Any],
    ipset_names: dict[int, str] | None = None,
    flowspec_links: dict[int, dict[str, Any]] | None = None,
    peer_names_by_id: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    """Serialize sorted rules and annotate precedence rank, FlowSpec tie-breaks, origin, and IP set names."""
    out = []
    fs_map = flowspec_links or {}
    p_names = peer_names_by_id or {}
    for r in rules:
        d = r.to_dict()
        d["cli"] = format_cli_rule(r.to_spec(), ipset_names=ipset_names)
        if ipset_names:
            if d["match"].get("dst_ipset_id") is not None:
                d["match"]["dst_ipset_name"] = ipset_names.get(d["match"]["dst_ipset_id"])
            if d["match"].get("src_ipset_id") is not None:
                d["match"]["src_ipset_name"] = ipset_names.get(d["match"]["src_ipset_id"])
        fs_link = fs_map.get(r.rule_index)
        if fs_link is not None:
            tids = fs_link.get("target_peer_ids") or []
            d["source"] = "flowspec"
            d["flowspec"] = {
                "afi": fs_link.get("afi", "ipv4-flowspec"),
                "nlri": fs_link.get("nlri", ""),
                "target_peer_ids": tids,
                "target_peer_names": [p_names.get(i, f"peer#{i}") for i in tids],
            }
        else:
            d["source"] = "manual"
            d["flowspec"] = None
        out.append(d)
    for idx, item in enumerate(out):
        item["rank"] = idx + 1
        prev_same = idx > 0 and out[idx - 1]["order"] == item["order"]
        next_same = idx + 1 < len(out) and out[idx + 1]["order"] == item["order"]
        item["order_tie"] = prev_same or next_same
    return out


class FastACLWebServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying shared backend, auth manager, and SQLite control-plane store."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128  # the default of 5 overflows in a flood before the connection caps apply

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        backend: FastACLBackend,
        auth: AuthManager,
        store: ControlPlaneStore | None = None,
        gobgp: GoBGPClient | None = None,
        secure_cookies: bool = False,
        static_dir: Path = STATIC_DIR,
        automation_interval: float = 0,
        node_state_interval: float = 0,
        unapplied_state: dict[str, Any] | None = None,
    ) -> None:
        self.backend = backend
        self.store = store if store is not None else ControlPlaneStore(":memory:")
        self.gobgp: GoBGPClient = gobgp if gobgp is not None else MockGoBGPClient()
        self.auth = auth
        self.auth.attach_store(self.store)
        self.secure_cookies = secure_cookies
        self.static_dir = static_dir.resolve()
        # Serialize compound backend/store updates across HTTP and automation.
        self.mutation_lock = threading.Lock()
        self.cluster_sync_lock = threading.Lock()
        self._connections_lock = threading.Lock()
        self._connections: dict[str, int] = {}  # source -> open connections
        self._connection_count = 0
        self._login_lock = threading.Lock()
        self._recovery_lock = threading.Lock()
        self._health_lock = threading.Lock()
        self._health_until = 0.0
        self._health_ok = False
        self._recovering = False
        self._recovery_delay = 0.0
        self._recovery_not_before = 0.0
        self._last_recovery_error: str | None = None
        # The container left the interfaces out of VPP, so diverted traffic would be lost.
        self.interfaces_held = False
        self._announcement_notes: list[str] = []
        # (source, username digest) -> [attempts, window end]
        self._login_attempts: dict[tuple[str, bytes], list[float]] = {}
        self._login_in_flight: dict[str, int] = {}  # source -> password checks
        self._login_waiting: dict[str, deque[threading.Event]] = {}  # source -> turns, oldest first
        # source -> [window end, rows written, rows suppressed], oldest window first
        self._login_audit: dict[str, list[float]] = {}
        self._automation_stop = threading.Event()
        self._automation_thread: threading.Thread | None = None
        self._node_state_thread: threading.Thread | None = None
        # desired_state authority bookkeeping: the last successfully
        # exported state is kept in memory with a dirty flag while the store
        # save keeps failing, so recovery never reverts to an older state.
        self._desired_state_dirty = False
        self._pending_desired_state: dict[str, Any] | None = None
        # Node-local toggles: in-memory copy of the node_state kv row.
        self._node_state_cache: dict[str, Any] | None = None
        self._node_state_dirty = False
        # The interface toggles this process keeps applied, and what it could not apply yet.
        # The dicts are replaced, not changed: the check reads them without the lock.
        self._interface_toggles: dict[str, bool] = {}
        self._interfaces_pending: dict[str, str | None] = {}
        self._engine_pending: dict[str, str | None] = {}
        # What VPP lacked of the saved state at a start which restored nothing. Until an
        # operator applies that state or keeps what VPP has, desired_state is not saved over
        # it: changes are live, and held in _pending_desired_state.
        self._unapplied_state = unapplied_state
        if unapplied_state is not None:
            self._note_open_choice()
        # See compare_ipsets(). The sizes are only used while _unapplied_state is set.
        self._saved_set_sizes: dict[str, int] | None = None
        self._replaced_ipsets: list[dict[str, Any]] = []
        # Likewise the saved toggles and engine switches VPP did not have, with the reason.
        self._interfaces_unapplied: dict[str, str] = {}
        self._engine_unapplied: dict[str, str] = {}
        host = server_address[0]
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, FastACLRequestHandler)
        if automation_interval > 0:
            self._automation_thread = threading.Thread(
                target=self._automation_loop,
                args=(automation_interval,),
                name="fastacl-webui-automation",
                daemon=True,
            )
            self._automation_thread.start()
        if node_state_interval > 0:
            self._node_state_thread = threading.Thread(
                target=self._node_state_loop,
                args=(node_state_interval,),
                name="fastacl-webui-node-state",
                daemon=True,
            )
            self._node_state_thread.start()

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

    def verify_request(self, request: Any, client_address: Any) -> bool:
        # Runs on the accept thread: a refused socket is closed without starting a thread.
        source = client_address[0]
        with self._connections_lock:
            held = self._connections.get(source, 0)
            if held >= MAX_CONNECTIONS_PER_SOURCE or self._connection_count >= MAX_CONNECTIONS:
                return False
            self._connections[source] = held + 1
            self._connection_count += 1
        return True

    def process_request(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread started to release the connection
            self._release_connection(client_address[0])
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_connection(client_address[0])

    def _release_connection(self, source: str) -> None:
        with self._connections_lock:
            self._connection_count -= 1
            self._connections[source] -= 1
            if not self._connections[source]:
                del self._connections[source]

    def verify_login(self, source: str, username: str, password: str) -> AuthPrincipal | None:
        # No per-source or shared failure budget: behind a reverse proxy every client has
        # one source, so either would let anonymous failures lock out other accounts. The
        # per-source and queue bounds below only count unfinished password checks.
        # The digest bounds the memory a client-chosen username can take.
        key = self._login_key(source, username)
        table = self._login_attempts
        with self._login_turn(source, key):
            with self._login_lock:
                # Waiters are not counted: one source must not fill the shared queue.
                if sum(self._login_in_flight.values()) > PASSWORD_WORKERS + LOGIN_QUEUE:
                    raise _LoginBusy(1)
                now = time.monotonic()
                entry = self._check_login_budget(key, now)
                if entry is None or now >= entry[1]:
                    if entry is None and len(table) >= MAX_LOGIN_SOURCES:
                        # Expired first, then the fewest attempts; a limited pair goes only if all are.
                        del table[min(table, key=lambda k: (
                            now < table[k][1], table[k][0] >= LOGIN_ATTEMPTS, table[k][0], table[k][1]))]
                    entry = table[key] = [0, now + LOGIN_WINDOW]
                entry[0] += 1
            principal = self.auth.verify_user(username, password)
        if principal is not None:
            with self._login_lock:
                # The entry may have expired or been evicted during the password check.
                if table.get(key) is entry:
                    entry[0] -= 1
                    if not entry[0]:
                        del table[key]
        return principal

    @staticmethod
    def _login_key(source: str, username: str) -> tuple[str, bytes]:
        return (source, hashlib.sha256(username.encode("utf-8", "surrogatepass")).digest())

    def check_login_budget(self, source: str, username: str) -> None:
        """Refuse with _LoginLimited if the pair's failure budget is spent."""
        with self._login_lock:
            self._check_login_budget(self._login_key(source, username), time.monotonic())

    def _check_login_budget(self, key: tuple[str, bytes], now: float) -> list[float] | None:
        """Return the pair's entry, or refuse it if its failure budget is spent. Needs _login_lock."""
        entry = self._login_attempts.get(key)
        if entry is not None and now < entry[1] and entry[0] >= LOGIN_ATTEMPTS:
            raise _LoginLimited(max(1, math.ceil(entry[1] - now)))
        return entry

    @contextmanager
    def _login_turn(self, source: str, key: tuple[str, bytes]) -> Iterator[None]:
        """Hold one of the source's LOGIN_IN_FLIGHT slots, waiting in arrival order."""
        in_flight = self._login_in_flight
        turn = None
        with self._login_lock:
            self._check_login_budget(key, time.monotonic())
            if in_flight.get(source, 0) < LOGIN_IN_FLIGHT:
                in_flight[source] = in_flight.get(source, 0) + 1
            elif len(self._login_waiting.get(source, ())) >= LOGIN_WAITERS:
                raise _LoginLimited(1)
            else:
                turn = threading.Event()
                self._login_waiting.setdefault(source, deque()).append(turn)
        if turn is not None and not turn.wait(LOGIN_WAIT):
            with self._login_lock:
                # A slot may have been handed over just as the wait ran out.
                if not turn.is_set():
                    queue = self._login_waiting[source]
                    queue.remove(turn)
                    if not queue:
                        del self._login_waiting[source]
                    raise _LoginLimited(1)
        try:
            yield
        finally:
            with self._login_lock:
                queue = self._login_waiting.get(source)
                if queue:
                    # Passed straight on, so a new arrival cannot overtake the queue.
                    queue.popleft().set()
                    if not queue:
                        del self._login_waiting[source]
                else:
                    in_flight[source] -= 1
                    if not in_flight[source]:
                        del in_flight[source]

    def record_login_failure(self, source: str, method: str) -> None:
        """Audit a failed login, summarising what exceeds the per-source row limit."""
        table = self._login_audit
        summaries = []
        with self._login_lock:
            now = time.monotonic()
            while table:
                oldest = next(iter(table))
                end, _, suppressed = table[oldest]
                if now < end and (source in table or len(table) < MAX_LOGIN_SOURCES):
                    break
                del table[oldest]
                if suppressed:
                    summaries.append((oldest, suppressed))
            entry = table.setdefault(source, [now + LOGIN_WINDOW, 0, 0])
            allowed = entry[1] < LOGIN_AUDIT_ROWS
            entry[1 if allowed else 2] += 1
        for other, count in summaries:
            self.store.record_audit("anonymous", "anonymous", "login.failed.suppressed", details={
                "source": other, "count": count, "window": LOGIN_WINDOW,
            })
        if allowed:
            self.store.record_audit("anonymous", "anonymous", "login.failed", details={
                "method": method, "source": source,
            })

    def startup_restore_failed(self, error: str) -> None:
        self._last_recovery_error = error

    def _announcements_wait(self) -> str | None:
        """Why traffic must not be attracted now, or None if it would be filtered."""
        if self.interfaces_held:
            return "the interfaces are held down"
        if self.backend.recovery_required or self.unapplied() or load_unreadable(self.store):
            return "the saved state is not in VPP"
        live = self.backend.interface_filters()
        if any(on and name in live and not live[name][1] for name, on in self._interface_toggles.items()):
            return "an interface is not filtered yet"
        return None

    def not_announced(self, rib: list[dict[str, Any]]) -> list[str]:
        """The recorded prefixes this node does not announce; a route learned from a peer does not count."""
        recorded = {p for peer in self.store.list_bgp_peers() for p in peer["announced_prefixes"]}
        return sorted((recorded | set(self.store.list_announcements())) - {r["prefix"] for r in rib if r["local"]})

    def announce_saved_prefixes(self, *, peer_id: int | None = None) -> None:
        """Announce the recorded prefixes GoBGP does not have, e.g. after a reboot. Never raises.

        Diverted traffic must not arrive before it is filtered, so nothing is announced while
        the saved state is not in VPP. With ``peer_id``, that peer was set up again: the
        prefixes for it are announced once more, since they may have been narrowed without it.
        """
        try:
            saved = self.store.list_announcements()
            if not saved and not any(p["announced_prefixes"] for p in self.store.list_bgp_peers()):
                return
            status = self.gobgp.get_status()
            missing = self.not_announced(status.get("unicast_rib") or [])
            again = [p for p in saved if p in missing or peer_id in saved[p]["target_peer_ids"]]
            unknown = [p for p in missing if p not in saved and p not in incident_prefixes(self.store)]
            notes = []
            if unknown:
                notes.append("Not announced again, since an earlier version did not save next hop, community and "
                             f"peers: {', '.join(unknown)}. Announce or withdraw them")
            wait = "GoBGP does not answer" if not status["connected"] else self._announcements_wait() if again else None
            if again and wait:
                notes.append(f"Saved prefixes are not announced, because {wait}: {', '.join(again)}")
            elif again:
                enabled = {p["id"] for p in self.store.list_bgp_peers() if p["enabled"]}
                for prefix in again:
                    route = saved[prefix]
                    # GoBGP refuses a scope with a peer that is gone. Without any peer left the
                    # route must not go to all of them.
                    targets = [i for i in route["target_peer_ids"] if i in enabled]
                    try:
                        if route["target_peer_ids"] and not targets:
                            raise GoBGPError("none of its peers is enabled")
                        self.gobgp.announce_prefix(prefix, **{**route, "target_peer_ids": targets})
                    except (GoBGPError, ValidationError, OSError) as exc:
                        notes.append(f"Could not announce saved prefix {prefix} again: {exc}")
                    else:
                        _LOG.warning("Announced saved prefix %s again", prefix)
            if notes != self._announcement_notes:  # automation asks in every cycle
                for note in notes:
                    _LOG.warning("%s", note)
            self._announcement_notes = notes
        except Exception as exc:
            _LOG.error("Could not announce saved prefixes again (%s)", type(exc).__name__)

    def clear_recovery_leftovers(self, *, restored: dict[str, Any] | None = None) -> dict[str, Any]:
        """Forget what recovery set aside, once an operator has replaced the rule set.

        With ``restored``, the saved state was re-applied rather than replaced: the
        quarantine stays, and so does an unreadable state unless it is that state.
        Returns audit details naming what was discarded.
        """
        details: dict[str, Any] = {}
        unreadable = load_unreadable(self.store)
        if restored is None:
            entries = load_quarantine(self.store)
            if entries:
                details["quarantine_discarded"] = {
                    "count": len(entries), "rules": [quarantine_summary(e) for e in entries]}
            self.store.delete_kv(QUARANTINE_KEY)
            _UNSAVED_QUARANTINE.pop(self.store, None)
        if unreadable and (restored is None or unreadable["state"] == restored):
            details["unreadable_discarded"] = _unreadable_summary(unreadable)
            self.store.delete_kv(UNREADABLE_STATE_KEY)
            _UNSAVED_UNREADABLE.pop(self.store, None)
        self._last_recovery_error = None
        return details

    def persist_desired_state(self, *, replace_unapplied: bool = False) -> bool:
        """Export the committed live state and save it to the store.

        Returns False if the store is now stale, as it is while it holds a state which
        was not applied, unless ``replace_unapplied``.

        Never raises and never changes the mutation's outcome: the change IS
        live, so a 2xx stays a 2xx and a client retry would only duplicate it.
        On failure the exported state is kept in memory with a dirty flag; the
        save is retried before the next mutation and every automation cycle,
        and recover_backend() prefers the in-memory state over the store's
        older copy.
        """
        try:
            state = export_desired_state(self.backend, self.store)
            if self._unapplied_state is not None:
                self.compare_ipsets()
        except Exception as exc:
            _LOG.error("Desired-state export failed (%s); store copy is stale", type(exc).__name__)
            self._desired_state_dirty = True
            return False
        self._pending_desired_state = state
        if self._unapplied_state is not None and not replace_unapplied:
            self._note_open_choice()
            return False
        try:
            # The stored state may still hold rules the stored quarantine does not.
            flush_quarantine(self.store)
            flush_unreadable(self.store)
            with self.store.transaction():
                self.store.save_kv("desired_state", state)
                self.store.delete_kv(OPEN_CHOICE_KEY)
        except Exception as exc:
            _LOG.error("Desired-state save failed (%s); retrying before the next mutation", type(exc).__name__)
            self._desired_state_dirty = True
        else:
            self._desired_state_dirty = False
            self._pending_desired_state = self._unapplied_state = None
        return not self._desired_state_dirty

    def _note_open_choice(self) -> None:
        """Note for later starts that an operator has to choose. If that fails, the next change tries again first."""
        try:
            if not self.store.load_kv(OPEN_CHOICE_KEY):
                self.store.save_kv(OPEN_CHOICE_KEY, True)
            self._desired_state_dirty = False  # nothing else to retry
        except Exception as exc:
            _LOG.error("Could not note that the saved state is not applied (%s)", type(exc).__name__)
            self._desired_state_dirty = True

    def persist_changed_rules(
        self, remapped: dict[int, int], before: dict[int, RuleRecord], after: dict[int, RuleRecord]
    ) -> None:
        """Save rules an operator changed. The saved state names the incidents' policers, so those first."""
        try:
            remap_incident_policers(self.store, remapped, before, after)
        finally:
            self.persist_desired_state()

    def desired_state(self) -> dict[str, Any] | None:
        """The newest committed desired state: the in-memory export while the store lags."""
        if self._pending_desired_state is not None and (
            self._desired_state_dirty or self._unapplied_state is not None
        ):
            return self._pending_desired_state
        return self.store.load_kv("desired_state")

    def _flush_desired_state(self) -> None:
        """Retry pending quarantine / desired-state / node-state saves.

        Runs before every mutation and at the start of every automation cycle.
        The retry is a full export + save, so a store that recovered converges
        to the live state even if an earlier export failed.
        """
        try:
            flush_quarantine(self.store)
        except Exception as exc:
            _LOG.error("Quarantine save failed (%s); retrying before the next mutation", type(exc).__name__)
        try:
            flush_unreadable(self.store)
        except Exception as exc:
            _LOG.error("Unreadable state save failed (%s); retrying before the next mutation", type(exc).__name__)
        if self.backend.rules_readded:
            try:
                relink_rules(self.backend, self.store)
                self._desired_state_dirty = True  # it names the incidents' policers
            except RecoveryRequiredError:
                pass  # recovery relinks them
        if self._desired_state_dirty:
            self.persist_desired_state()
        if self._node_state_dirty:
            self._save_node_state()

    def _node_state(self) -> dict[str, Any]:
        """In-memory copy of the node-local toggles (lazy-loaded from the store)."""
        if self._node_state_cache is None:
            state = self.store.load_kv(NODE_STATE_KEY)
            self._node_state_cache = dict(state) if isinstance(state, dict) else {}
        return self._node_state_cache

    def _save_node_state(self) -> None:
        """Persist the node-local toggles; a failure is retried like the desired state."""
        try:
            self.store.save_kv(NODE_STATE_KEY, self._node_state_cache)
        except Exception as exc:
            _LOG.error("node_state save failed (%s); retrying before the next mutation", type(exc).__name__)
            self._node_state_dirty = True
        else:
            self._node_state_dirty = False

    def _record_interface_toggle(self, sw_if_index: int, enable: bool) -> None:
        """Remember an interface toggle by NAME; indices change across restarts."""
        name = next(
            (i["name"] for i in self.backend.list_interfaces() if i["sw_if_index"] == sw_if_index), None
        )
        if name is None:
            _LOG.warning("Interface #%s has no name; its toggle is not restorable", sw_if_index)
            return
        state = self._node_state()
        state["interfaces"] = {**interface_toggles(state), name: bool(enable)}
        self._interface_toggles = {**self._interface_toggles, name: bool(enable)}
        self._interfaces_pending = {n: why for n, why in self._interfaces_pending.items() if n != name}
        self._interfaces_unapplied = {n: why for n, why in self._interfaces_unapplied.items() if n != name}
        self._save_node_state()

    def forget_interface(self, name: str) -> None:
        """Drop the saved toggle of an interface which is not coming back."""
        if name not in self._interfaces_pending and name not in self._interfaces_unapplied:
            raise NotFoundError(f"Interface {name!r} has no pending toggle")
        state = self._node_state()
        state["interfaces"] = {n: on for n, on in interface_toggles(state).items() if n != name}
        self._interface_toggles = {n: on for n, on in self._interface_toggles.items() if n != name}
        self._interfaces_pending = {n: why for n, why in self._interfaces_pending.items() if n != name}
        self._interfaces_unapplied = {n: why for n, why in self._interfaces_unapplied.items() if n != name}
        self._save_node_state()

    def keep_node_state(self, pending: dict[str, dict[str, str | None]]) -> None:
        """Keep the saved toggles applied from now on; those in ``pending`` are not yet."""
        self._interface_toggles = interface_toggles(self._node_state())
        self._interfaces_pending = pending["interfaces"]
        self._engine_pending = pending["engine"]
        self._interfaces_unapplied, self._engine_unapplied = {}, {}

    def keep_live_toggles(self, *, report: bool = True) -> None:
        """Keep the saved interface toggles VPP already has, for a start which restores nothing.

        The other toggles and engine switches are reported with ``report``, until an operator chooses.
        """
        state = self._node_state()
        # Reported like this if VPP cannot be asked.
        self._interfaces_unapplied = dict.fromkeys(interface_toggles(state), NOT_RESTORED)
        self._engine_unapplied = {
            key: NOT_RESTORED for key in _NODE_ENGINE_SETTERS if state.get(key) is not None}
        self._keep_toggles_now_live(self.backend.interface_filters())
        if not report:
            self._interfaces_unapplied, self._engine_unapplied = {}, {}
        if self._engine_unapplied:
            live = self._live_engine_switches()
            self._engine_unapplied = {
                key: why for key, why in self._engine_unapplied.items() if live[key] != bool(state[key])}

    def _live_engine_switches(self) -> dict[str, bool]:
        status = self.backend.get_engine_status()
        return {key: bool(status[f"{key}_enabled"]) for key in _NODE_ENGINE_SETTERS}

    def _still_unapplied(self, live: dict[str, tuple[int, bool]]) -> dict[str, str]:
        """The toggles not applied at start which VPP still does not have."""
        toggles = interface_toggles(self._node_state())
        return {name: NOT_RESTORED if name in live else INTERFACE_MISSING for name in self._interfaces_unapplied
                if name in toggles and (name not in live or live[name][1] != toggles[name])}

    def _keep_toggles_now_live(self, live: dict[str, tuple[int, bool]]) -> None:
        left, toggles = self._still_unapplied(live), interface_toggles(self._node_state())
        now_live = {name: toggles[name] for name in self._interfaces_unapplied if name in toggles and name not in left}
        self._interface_toggles = {**self._interface_toggles, **now_live}
        self._interfaces_unapplied = left

    def wanted_toggles(self) -> dict[str, bool]:
        """The saved toggles: those kept applied and those an operator still has to decide on."""
        saved = interface_toggles(self._node_state())
        return {**self._interface_toggles, **{n: saved[n] for n in self._interfaces_unapplied if n in saved}}

    def pending_node_state(self) -> dict[str, list[dict[str, Any]]]:
        """The saved toggles VPP does not have yet, and why."""
        toggles, state = self.wanted_toggles(), self._node_state()
        interfaces = {**self._interfaces_pending, **self._interfaces_unapplied}
        engine = {**self._engine_pending, **self._engine_unapplied}
        return {
            "interfaces": [{"name": name, "enable": toggles[name], "error": why or "not checked yet"}
                           for name, why in interfaces.items() if name in toggles],
            "engine_switches": [{"name": key, "enable": bool(state.get(key)), "error": why or "not checked yet"}
                                for key, why in engine.items()],
        }

    def unapplied(self) -> dict[str, Any] | None:
        """What of the saved state waits for an operator to apply it or to keep what VPP has."""
        if self._unapplied_state is None and not self._interfaces_unapplied and not self._engine_unapplied:
            return None
        state = self._unapplied_state or {"rules": 0, "ipsets": 0, "scrub": 0, "error": None}
        return {**state, "interfaces": len(self._interfaces_unapplied), "engine_switches": len(self._engine_unapplied),
                "unsaved_changes": self._unapplied_state is not None and self._pending_desired_state is not None,
                **({"replaced_ipsets": self._replaced_ipsets} if self._replaced_ipsets else {})}

    def compare_ipsets(self) -> None:
        """Note the live IP sets whose entries applying the saved state would replace by another number."""
        sizes = self._saved_set_sizes
        if sizes is None or self._unapplied_state is None:
            try:
                sizes = ipset_sizes(self.store.load_kv("desired_state") or {})
            except Exception:
                sizes = {}  # reported as a state which cannot be compared
            self._saved_set_sizes = sizes
        self._replaced_ipsets = [
            {"name": s["name"], "live_entries": s["n_entries"], "saved_entries": sizes[s["name"]]}
            for s in self.backend.list_ipsets()
            if s["n_entries"] and sizes.get(s["name"], s["n_entries"]) != s["n_entries"]]

    def apply_saved_toggles(self) -> None:
        """Apply the saved toggles and engine switches a start left alone."""
        if self._interfaces_unapplied or self._engine_unapplied:
            self.keep_node_state(apply_node_state(self.backend, self.store, state=self._node_state()))

    def keep_what_vpp_has(self) -> list[dict[str, Any]] | None:
        """Save the live state, also over a saved one that was not applied. None if that failed.

        Returns the IP sets whose live entries the web UI does not know, so that it saved its own.
        """
        sets = self.backend.list_ipsets()
        with self.store.transaction():
            live = {s["name"]: bool(s["is_ip6"]) for s in sets if s["n_entries"]}
            for name in self.store.list_ipset_entry_sets():
                if live.get(name) is not (":" in self.store.list_ipset_entries(name)[0]):
                    self.store.clear_ipset_entries(name)  # or they return once the set has entries again
        unknown = []
        for s in sets:
            if self.backend._ipset_entries(s) is None:
                known = ipset_sizes({"ipsets": [{**s, "entries": self.store.list_ipset_entries(s["name"])}]})[s["name"]]
                if known != s["n_entries"]:
                    unknown.append({"name": s["name"], "live_entries": s["n_entries"], "saved_entries": known})
        toggles: dict[str, bool] = {}
        if self._interfaces_unapplied:
            live = self.backend.interface_filters()
            toggles = {name: live[name][1] for name in self._interfaces_unapplied if name in live}
        switches = self._live_engine_switches() if self._engine_unapplied else {}
        if not self.persist_desired_state(replace_unapplied=True):
            return None
        if self._interfaces_unapplied or self._engine_unapplied:
            state = self._node_state()
            state["interfaces"] = {n: on for n, on in interface_toggles(state).items()
                                   if n not in self._interfaces_unapplied} | toggles
            state.update({key: switches[key] for key in self._engine_unapplied})
            self._interface_toggles = {**self._interface_toggles, **toggles}
            self._interfaces_unapplied, self._engine_unapplied = {}, {}
            self._save_node_state()
        return unknown

    def check_node_state(self) -> None:
        """Apply saved toggles VPP lacks, e.g. of an interface created since the last check."""
        live = self.backend.interface_filters()  # also notices that VPP is gone
        if self._interfaces_unapplied and self._interfaces_unapplied != self._still_unapplied(live):
            with self._mutation_guard(scheduled=True) as active:
                if active:
                    self._keep_toggles_now_live(self.backend.interface_filters())
        # Looked at before taking the lock, which a long import can hold.
        if not self._engine_pending and not any(
            _toggle_due(live, self._interfaces_pending, name, enable)
            for name, enable in self._interface_toggles.items()
        ):
            return
        with self._mutation_guard(scheduled=True) as active:
            if active:
                self._interfaces_pending = apply_interface_toggles(
                    self.backend, self._interface_toggles, self._interfaces_pending)
                self._engine_pending = apply_engine_switches(
                    self.backend, self._node_state(), self._engine_pending)
                self.announce_saved_prefixes()

    def _node_state_loop(self, interval: float) -> None:
        failed = False
        while not self._automation_stop.wait(interval):
            try:
                self.check_node_state()
                if self.unapplied() is not None:
                    self.compare_ipsets()
                failed = False
            except RecoveryRequiredError:
                self.start_recovery()
            except Exception as exc:
                if not failed:
                    _LOG.error("Interface check failed (%s)", type(exc).__name__)
                failed = True

    def _record_engine_toggle(self, key: str, enable: bool) -> None:
        state = self._node_state()
        state[key] = bool(enable)
        self._engine_pending = {k: why for k, why in self._engine_pending.items() if k != key}
        self._engine_unapplied = {k: why for k, why in self._engine_unapplied.items() if k != key}
        self._save_node_state()

    def recover_backend(self) -> None:
        """Reconnect the backend and re-push the committed desired state.

        Runs under the mutation lock so no other compound update can interleave
        with the reconcile. A connect or transport failure leaves the backend
        fenced (recovery required): later requests answer 503 and re-trigger
        recovery. Anything VPP will not take is set aside instead (see
        QUARANTINE_KEY) and retried by later recoveries. When the desired state
        is dirty, the in-memory export (newer than anything the store managed to
        save) is the state to re-push. Node-local toggles are re-applied
        afterwards so recovered rules sit on enabled interfaces. A saved state
        which was not applied at start is applied now, unless something was changed
        since: then it stays, and VPP gets back what it had.
        """
        with self.mutation_lock:
            desired = self.desired_state()
            from_store = desired is not self._pending_desired_state
            try:
                applied = without_closed_incidents(desired, self.store) if isinstance(desired, dict) else desired
                result = self.backend.reconnect_and_reconcile(applied) or {}
                record_kept_live(self.store, result)
                error = result.get("error")
                self._last_recovery_error = error
                if error:
                    _LOG.warning("Recovery could not apply the desired state: %s", error)
                    keep_unreadable(self.store, desired, error)
                else:
                    policers = applied.get(INCIDENT_POLICERS) if applied else None
                    rejected = list(result.get("rejected", []))
                    drop_refused_policers(rejected, policers or [])
                    # Saved before anything persists the live state without these rules.
                    quarantine_rules(self.store, rejected)
                    relink_rules(self.backend, self.store, policers)
                # Before the entries: if the store refuses those, the interfaces are filtered already.
                self.keep_node_state(apply_node_state(self.backend, self.store, state=self._node_state()))
                if self._node_state_dirty:
                    self._save_node_state()
                if from_store:
                    if desired and not error:
                        # VPP has these entries now. The store can have others, of changes that were not saved.
                        keep_ipset_entries(desired, self.store)
                    self._unapplied_state = None  # applied, or kept as unreadable
                if not error:
                    retry_quarantine(self.backend, self.store, self.persist_desired_state)
                    self.persist_desired_state()
                    self.announce_saved_prefixes()
            except Exception as exc:
                self._last_recovery_error = f"{type(exc).__name__}: {exc}"
                raise

    def backend_healthy(self) -> bool:
        # Coalesce public probes so parallel requests cannot flood the VPP API.
        with self._health_lock:
            if self._recovering:
                return False
            if time.monotonic() >= self._health_until:
                try:
                    self.backend.get_counters()
                except RecoveryRequiredError:
                    self._health_ok = False
                    self.start_recovery()
                except BackendError:
                    self._health_ok = False
                else:
                    self._health_ok = True
                self._health_until = time.monotonic() + 1
            return self._health_ok

    def start_recovery(self) -> None:
        """Trigger one out-of-band recovery; concurrent triggers coalesce into it.

        After a failure, triggers are ignored for a delay which doubles up to
        RECOVERY_BACKOFF_MAX.
        """
        with self._recovery_lock:
            if self._recovering or time.monotonic() < self._recovery_not_before:
                return
            self._recovering = True

        def _run() -> None:
            failed = True
            try:
                self.recover_backend()
                failed = False
            except Exception as exc:
                _LOG.error("Backend recovery failed (%s)", type(exc).__name__)
            finally:
                with self._recovery_lock:
                    self._recovery_delay = (
                        min(max(self._recovery_delay * 2, 1.0), RECOVERY_BACKOFF_MAX) if failed else 0.0
                    )
                    self._recovery_not_before = time.monotonic() + self._recovery_delay
                    self._recovering = False

        threading.Thread(target=_run, name="fastacl-webui-recovery", daemon=True).start()

    def evaluate_anomalies(
        self, principal: AuthPrincipal, simulated_telemetry: dict[str, dict[str, float]] | None = None
    ) -> dict[str, Any]:
        if incident_prefixes(self.store) & set(self.store.list_announcements()):
            self.announce_saved_prefixes()  # the evaluation leaves those to their manual announcement
        res = evaluate_vip_anomalies(
            self.backend, self.store, gobgp=self.gobgp, simulated_telemetry=simulated_telemetry,
            divert=not self.interfaces_held,
        )
        # Persist not only new incidents: rearm after TTL expiry, ownership
        # transfers and scrub-mode changes mutate live state without opening a
        # new incident, and recovery would silently undo them.
        if res.pop("changed_live_state") or res["new_incidents"]:
            self.persist_desired_state()
        if res["new_incidents"]:
            self.store.record_audit(
                principal.username, principal.role, "anomaly.triggered", f"{len(res['new_incidents'])} incident(s)"
            )
        return res

    @contextmanager
    def _mutation_guard(self, *, scheduled: bool) -> Iterator[bool]:
        if not scheduled:
            with self.mutation_lock:
                yield True
            return

        # A request holding the lock must not prevent an idle worker from stopping.
        while not self._automation_stop.is_set():
            if self.mutation_lock.acquire(timeout=0.1):
                try:
                    yield not self._automation_stop.is_set()
                finally:
                    self.mutation_lock.release()
                return
        yield False

    def sync_feed(
        self, feed: dict[str, Any], principal: AuthPrincipal, *, scheduled: bool = False
    ) -> dict[str, Any] | None:
        fid = feed["id"]
        if scheduled and not feed["enabled"]:
            return None
        fetch_error = None
        try:
            prefixes = fetch_threat_feed(feed)
        except BackendError as exc:
            prefixes = []
            fetch_error = exc

        with self._mutation_guard(scheduled=scheduled) as active:
            if not active:
                return None
            self._flush_desired_state()
            current = self.store.get_feed(fid)
            if current is None:
                raise NotFoundError(f"Feed #{fid} not found")
            # Sync Now can refresh a feed with scheduling off, but a mid-fetch disable cancels it.
            if not current["enabled"] and (scheduled or feed["enabled"]):
                raise ValidationError(f"Feed #{fid} is disabled")
            source_keys = ("url", "inline_cidrs", "ipset_name", "is_ip6")
            if any(current[key] != feed[key] for key in source_keys):
                raise ValidationError(f"Feed #{fid} changed during sync; retry with the current configuration")
            if scheduled and current["last_sync_at"] != feed["last_sync_at"]:
                return None
            if fetch_error is not None:
                # Other reasons can name internal hosts and ports, so only the log has them.
                rejected = str(fetch_error) if isinstance(fetch_error, FeedRejectedError) else None
                self.store.update_feed_sync(fid, f"error: {rejected or 'fetch failed'}", 0)
                self.store.record_audit(principal.username, principal.role, "feed.sync_failed", current["name"])
                raise _FeedFetchFailed(
                    f"Failed to fetch feed {current['name']!r}" + (f": {rejected}; its IP set is unchanged" if rejected else "")
                ) from fetch_error
            res = apply_threat_feed(current, prefixes, self.backend, self.store)
            self.persist_desired_state()
            self.store.record_audit(principal.username, principal.role, "feed.sync", current["name"], res)
            return res

    def _automation_cycle(self) -> None:
        with self._mutation_guard(scheduled=True) as active:
            if not active:
                return
            # Retry a pending desired-state save even when no request arrives.
            self._flush_desired_state()
            try:
                self.evaluate_anomalies(_AUTOMATION_PRINCIPAL)
            except RecoveryRequiredError as exc:
                _LOG.warning("Anomaly evaluation gated on backend recovery (%s)", exc)
                self.start_recovery()
            except Exception as exc:
                _LOG.error("Scheduled anomaly evaluation failed (%s)", type(exc).__name__)

        for feed in self.store.list_feeds():
            if self._automation_stop.is_set():
                return
            try:
                last_sync = feed["last_sync_at"]
                if not feed["enabled"]:
                    continue
                if last_sync is None or time.time() - last_sync >= feed["interval_sec"]:
                    self.sync_feed(feed, _AUTOMATION_PRINCIPAL, scheduled=True)
            except RecoveryRequiredError as exc:
                _LOG.warning("Scheduled sync of feed #%s gated on backend recovery (%s)", feed["id"], exc)
                self.start_recovery()
            except Exception as exc:
                _LOG.error("Scheduled sync of feed #%s failed (%s)", feed["id"], type(exc).__name__)

    def _automation_loop(self, interval: float) -> None:
        while not self._automation_stop.wait(interval):
            try:
                self._automation_cycle()
            except Exception as exc:
                _LOG.error("Automation cycle failed (%s)", type(exc).__name__)

    def _join_automation(self) -> None:
        for thread in (self._automation_thread, self._node_state_thread):
            if thread is not None:
                thread.join()

    def shutdown(self) -> None:
        self._automation_stop.set()
        super().shutdown()
        self._join_automation()

    def server_close(self) -> None:
        self._automation_stop.set()
        self._join_automation()
        super().server_close()

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="fastacl-webui-http", daemon=True)
        t.start()
        return t


class _HeaderReader:
    """rfile stand-in for the request line and headers: stops reading once they exceed
    their budget or their deadline.

    The socket timeout only bounds each receive, so a client sending a byte every few
    seconds would hold its connection slot indefinitely; the deadline bounds the whole.
    """

    def __init__(self, rfile: Any, connection: socket.socket, deadline: float, budget: int) -> None:
        self.raw = rfile
        self._connection = connection
        self._deadline = deadline
        self.budget = budget

    def readline(self, limit: int) -> bytes:
        limit = min(limit, self.budget + 1)
        line = bytearray()
        while len(line) < limit and not line.endswith(b"\n"):
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request headers")  # handle_one_request closes the connection
            self._connection.settimeout(remaining)
            buffered = self.raw.peek(1)  # at most one receive, bounded by the deadline
            if not buffered:
                break
            end = buffered.find(b"\n", 0, limit - len(line))
            line += self.raw.read(end + 1 if end >= 0 else min(len(buffered), limit - len(line)))
        self.budget -= len(line)
        if self.budget < 0:
            # parse_request answers 431 and closes the connection.
            raise http.client.LineTooLong("request headers")
        return bytes(line)


class FastACLRequestHandler(BaseHTTPRequestHandler):
    """HTTP request router for static SPA assets, Prometheus /metrics, and authenticated REST API."""

    protocol_version = "HTTP/1.1"
    timeout = REQUEST_TIMEOUT
    server: FastACLWebServer

    def handle_one_request(self) -> None:
        # The wait for a request, its line and its headers share one deadline; the
        # request line keeps the base class's own length limit (414).
        rfile = self.rfile
        self.rfile = _HeaderReader(rfile, self.connection, time.monotonic() + self.timeout, 65537)
        try:
            super().handle_one_request()
        finally:
            self.rfile = rfile
            self.connection.settimeout(self.timeout)

    def parse_request(self) -> bool:
        self._body_length = 0
        self._body = b""
        reader = self.rfile
        reader.budget = MAX_HEADER_BYTES - len(self.raw_requestline)
        try:
            if not super().parse_request():
                return False
        finally:
            # Handling, including a body read and a login wait, has its own limits.
            self.rfile = reader.raw
            self.connection.settimeout(self.timeout)
        lengths = self.headers.get_all("Content-Length", [])
        try:
            if self.headers.get_all("Transfer-Encoding") or len(lengths) > 1:
                raise ValueError
            if lengths:
                length = lengths[0].strip()
                if not re.fullmatch(r"[0-9]+", length):
                    raise ValueError
                self._body_length = int(length)
        except ValueError:
            self.close_connection = True
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid request body framing")
            return False
        if self._body_length > MAX_BODY_BYTES:
            self.close_connection = True
            self._send_error_json(HTTPStatus.BAD_REQUEST, f"Request body too large (max {MAX_BODY_BYTES} bytes)")
            return False
        return True

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # Base handler errors (e.g. invalid request line, unsupported verb) use the
        # same security headers as application errors and don't echo the request.
        self.close_connection = True
        self._send_error_json(code, HTTPStatus(code).phrase)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if getattr(self.server, "access_log", False):
            super().log_message(format, *args)

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP_HEADER)

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
        cache: str = "no-store",
    ) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        if self.close_connection or self._body_length:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers=extra_headers)

    def _send_error_json(self, status: int, message: str, *, details: Any = None) -> None:
        body: dict[str, Any] = {"error": message}
        if details is not None:
            body["details"] = details
        self._send_json(status, body)

    def _read_request_body(self) -> None:
        # Do not hold the mutation lock while waiting for a client to upload.
        raw = bytearray()
        deadline = time.monotonic() + self.timeout
        try:
            while self._body_length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.connection.settimeout(remaining)
                chunk = self.rfile.read1(min(self._body_length, 65536))
                if not chunk:
                    raise ValidationError("Incomplete request body")
                self._body_length -= len(chunk)
                raw.extend(chunk)
        finally:
            self.connection.settimeout(self.timeout)
        self._body = raw

    def _read_json_body(self) -> Any:
        if not self._body:
            return {}
        try:
            return json.loads(self._body.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValidationError("Invalid JSON payload") from exc

    def _record_login_failure(self, method: str) -> None:
        self.server.record_login_failure(self.client_address[0], method)

    def _login(self, username: str, password: str, *, basic: bool = False) -> AuthPrincipal | None:
        # A recently verified credential skips the KDF, the failure budget and the
        # per-TTL login.basic audit entry. Session logins still honour a spent budget, or
        # the cache would tell a guesser the right password; Basic stays cache-first so a
        # shared proxy's failures cannot lock out cached API clients.
        if not basic:
            self.server.check_login_budget(self.client_address[0], username)
        principal = self.server.auth.verify_basic(username, password)
        if principal is not None:
            return principal
        principal = self.server.verify_login(self.client_address[0], username, password)
        if principal is None:
            self._record_login_failure("basic" if basic else "session")
        elif basic:
            self._audit(principal, "login.basic", principal.username)
        return principal

    def _authenticate(self) -> AuthPrincipal | None:
        return self.server.auth.authenticate_principal(
            self.headers, basic_verifier=lambda user, password: self._login(user, password, basic=True),
        )

    def _require_auth(self) -> AuthPrincipal | None:
        principal = self._authenticate()
        if principal is None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
            return None
        return principal

    def _check_origin(self, *, required: bool) -> bool:
        origins = self.headers.get_all("Origin", [])
        referers = [] if origins else self.headers.get_all("Referer", [])
        supplied = origins or referers
        if not supplied and not required:
            return True
        hosts = self.headers.get_all("Host", [])
        if len(hosts) == len(supplied) == 1:
            scheme = "https" if self.server.secure_cookies else "http"
            expected = _origin(f"{scheme}://{hosts[0]}")
            if expected is not None and _origin(supplied[0], referer=bool(referers)) == expected:
                return True
        self._send_error_json(HTTPStatus.FORBIDDEN, "Same-origin request required")
        return False

    def _require_role(self, principal: AuthPrincipal, required: str) -> bool:
        if not principal.has_role(required):
            self._send_error_json(
                HTTPStatus.FORBIDDEN,
                f"Role '{required}' required (current role: '{principal.role}')",
            )
            return False
        return True

    def _audit(self, principal: AuthPrincipal, action: str, target: str = "", details: Any = None) -> None:
        self.server.store.record_audit(principal.username, principal.role, action, target, details)

    # ------------------------------------------------------------------
    # Static file serving
    # ------------------------------------------------------------------

    def _serve_static(self, rel_path: str) -> None:
        try:
            clean = unquote(rel_path, errors="strict") or "index.html"
            if clean.startswith("/") or "\\" in clean or "\x00" in clean or ".." in clean.split("/"):
                raise ValueError
            target = (self.server.static_dir / clean).resolve()
            target.relative_to(self.server.static_dir)
        except (ValueError, RuntimeError, OSError):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Forbidden")
            return
        if not target.is_file():
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return

        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif target.suffix == ".html":
            ctype = "text/html; charset=utf-8"
        elif target.suffix == ".svg":
            ctype = "image/svg+xml"
        elif target.suffix == ".woff2":
            ctype = "font/woff2"
        elif ctype is None:
            ctype = "application/octet-stream"

        cache = "public, max-age=31536000, immutable" if target.suffix == ".woff2" else "no-cache"
        self._send_bytes(HTTPStatus.OK, target.read_bytes(), ctype, cache=cache)

    # ------------------------------------------------------------------
    # HTTP verbs dispatch
    # ------------------------------------------------------------------

    def do_HEAD(self) -> None:
        self._dispatch("GET")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        try:
            try:
                parsed = urlsplit(self.path)
            except ValueError as exc:
                raise ValidationError("Invalid request target") from exc
            path = parsed.path
            query = parse_qs(parsed.query)
            # Prometheus /metrics endpoint (requires Cookie, Basic, or Bearer auth)
            if method == "GET" and path in ("/metrics", "/api/metrics"):
                principal = self._require_auth()
                if principal is None:
                    return
                text = render_prometheus_metrics(
                    self.server.backend, self.server.store, self.server.wanted_toggles(),
                    saved_state_unapplied=self.server.unapplied() is not None)
                self._send_bytes(
                    HTTPStatus.OK,
                    text.encode("utf-8"),
                    "text/plain; version=0.0.4; charset=utf-8",
                )
                return

            # Static assets & SPA entry
            if method == "GET" and not path.startswith("/api/"):
                if path == "/" or path == "/index.html":
                    self._serve_static("index.html")
                elif path.startswith("/static/"):
                    self._serve_static(path[len("/static/") :])
                else:
                    if "." not in Path(path).name:
                        self._serve_static("index.html")
                    else:
                        self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
                return

            # Public API endpoints
            if method == "GET" and path == "/api/health":
                if not self.server.backend_healthy():
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False})
                    return
                # Still 200: a restart of the container would not bring the interface back,
                # nor apply the saved state. Without a login only the number is told, not the names.
                unfiltered = sum(i["enable"] for i in self.server.pending_node_state()["interfaces"])
                self._send_json(HTTPStatus.OK, {
                    "ok": True, **({"unfiltered_interfaces": unfiltered} if unfiltered else {}),
                    **({"saved_state_unapplied": True} if self.server.unapplied() else {})})
                return

            if method == "GET" and path == "/api/auth/me":
                principal = self._authenticate()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "authenticated": principal is not None,
                        "username": principal.username if principal else None,
                        "role": principal.role if principal else None,
                        "auth_type": principal.auth_type if principal else None,
                    },
                )
                return

            if method == "POST" and path == "/api/auth/login":
                session = self.server.auth.authenticate_session(self.headers)
                if not self._check_origin(required=session is not None):
                    return
                if self._body_length > LOGIN_MAX_BODY_BYTES:
                    self._record_login_failure("session")
                    self.close_connection = True
                    self._send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                                          f"Request body too large (max {LOGIN_MAX_BODY_BYTES} bytes)")
                    return
                self._read_request_body()
                try:
                    body = self._read_json_body()
                    if not isinstance(body, dict) or not all(isinstance(body.get(key), str) for key in ("username", "password")):
                        raise ValidationError("Expected JSON object with username and password")
                except ValidationError:
                    self._record_login_failure("session")
                    raise
                principal = self._login(body["username"], body["password"])
                if principal is None:
                    self._send_error_json(HTTPStatus.UNAUTHORIZED, "Invalid username or password")
                    return
                self.server.auth.revoke_session(self.headers)
                token = self.server.auth.create_session_token(principal.username, principal.role, credential=principal.credential)
                cookie = self.server.auth.build_session_cookie(
                    token, secure=self.server.secure_cookies
                )
                self._audit(principal, "login", principal.username)
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": True, "username": principal.username, "role": principal.role},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if method == "POST" and path == "/api/auth/logout":
                session = self.server.auth.authenticate_session(self.headers)
                if session is not None:
                    if not self._check_origin(required=True):
                        return
                    self.server.auth.revoke_session(self.headers)
                    self._audit(session, "logout", session.username)
                cookie = self.server.auth.build_logout_cookie(secure=self.server.secure_cookies)
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": False},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            principal = self._require_auth()
            if principal is None:
                return

            if method != "GET":
                if principal.auth_type == "session" and not self._check_origin(required=True):
                    return
                self._read_request_body()

            if method == "POST" and (feed_sync := re.fullmatch(r"/api/feeds/(\d+)/sync", path)):
                self._sync_feed(int(feed_sync.group(1)), principal)
            elif method == "POST" and path == "/api/cluster/sync":
                self._sync_cluster(principal)
            elif method == "GET" or (method == "POST" and path in (
                "/api/bgp/divert", "/api/bgp/flowspec/announce", "/api/bgp/flowspec/withdraw",
            )):
                # These BGP mutations lock locally and read the response RIB afterward.
                self._dispatch_authed_api(method, path, query, principal)
            else:
                with self.server.mutation_lock:
                    # Retry a pending desired-state save before the next mutation.
                    self.server._flush_desired_state()
                    self._dispatch_authed_api(method, path, query, principal)

        except _LoginLimited as exc:
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many authentication attempts"},
                            extra_headers={"Retry-After": str(exc.args[0])})
        except _LoginBusy as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Authentication is busy"},
                            extra_headers={"Retry-After": str(exc.args[0])})
        except TimeoutError:
            self.close_connection = True
            self._send_error_json(HTTPStatus.REQUEST_TIMEOUT, "Request timed out")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except ValidationError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except DuplicateRuleError as exc:
            self._send_error_json(HTTPStatus.CONFLICT, str(exc))
        except NotFoundError as exc:
            self._send_error_json(HTTPStatus.NOT_FOUND, str(exc))
        except (_FeedFetchFailed, IncompleteBatchError) as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, str(exc))
        except RecoveryRequiredError as exc:
            _LOG.warning("VPP unavailable; recovery required (%s)", exc)
            message = "VPP unavailable; recovering"
            if isinstance(exc, _FilterStaysOn):
                message += (". The filter is still on or will be switched on again: "
                            "switch it off again when VPP answers")
            self._send_error_json(HTTPStatus.SERVICE_UNAVAILABLE, message)
            # Recovery runs out-of-band so the client is not blocked on the reconnect.
            self.server.start_recovery()
        except (BackendError, GoBGPError) as exc:
            _LOG.warning("HTTP upstream operation failed (%s: %s)", type(exc).__name__, exc)
            self._send_error_json(HTTPStatus.BAD_GATEWAY, "Upstream operation failed")
        except Exception as exc:
            _LOG.error("Unexpected HTTP handler failure (%s)", type(exc).__name__)
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, "Internal server error")

    def _sync_feed(self, fid: int, principal: AuthPrincipal) -> None:
        if not self._require_role(principal, "operator"):
            return
        feed = self.server.store.get_feed(fid)
        if feed is None:
            raise NotFoundError(f"Feed #{fid} not found")
        res = self.server.sync_feed(feed, principal)
        self._send_json(HTTPStatus.OK, res)

    def _sync_cluster(self, principal: AuthPrincipal) -> None:
        if not self._require_role(principal, "admin"):
            return
        store = self.server.store
        # Serialize fleet syncs so an older snapshot can't overtake a newer one.
        with self.server.cluster_sync_lock:
            with self.server.mutation_lock:
                self.server._flush_desired_state()
                nodes = store.list_cluster_nodes_with_secrets()
                # The payload lacks quarantined rules, and peers would delete theirs; after
                # a state that could not be applied, it may lack every rule.
                quarantined = len(load_quarantine(store))
                unreadable = load_unreadable(store) is not None
                if quarantined or unreadable:
                    details = {"quarantined": quarantined, **({"unreadable": True} if unreadable else {})}
                    self._audit(principal, "cluster.sync.refused", f"{len(nodes)} node(s)", details)
                    error = (f"{quarantined} rules are quarantined on this node; retry or discard them first"
                             if quarantined else
                             "The saved state could not be applied on this node; restore or discard it first")
                    self._send_json(HTTPStatus.CONFLICT, {"error": error, **details})
                    return
                if self.server._unapplied_state is not None:
                    self._audit(principal, "cluster.sync.refused", f"{len(nodes)} node(s)", {"unapplied": True})
                    self._send_json(HTTPStatus.CONFLICT, {
                        "error": "The saved state was not applied on this node; apply it or keep what VPP has first",
                        "unapplied": True})
                    return
                payload = build_cluster_payload(self.server.backend, store)
            results = [push_cluster_state(node, payload) for node in nodes]
            for result in results:
                if not result["ok"]:
                    result["status"] = "error: sync failed"
            res = {"pushed_nodes": len(results), "results": results}
            with self.server.mutation_lock:
                current = {node["id"]: node for node in store.list_cluster_nodes_with_secrets()}
                for node, result in zip(nodes, results):
                    peer = current.get(node["id"])
                    if peer and all(peer[key] == node[key] for key in ("url", "api_token")):
                        store.update_cluster_node_status(node["id"], result["status"])
                self._audit(principal, "cluster.sync", f"{res['pushed_nodes']} node(s)", res)
        self._send_json(HTTPStatus.OK, res)

    def _ipset_maps(self) -> tuple[dict[int, str], dict[str, int], dict[int, list[str]]]:
        sets = self.server.backend.list_ipsets()
        id_to_name = {s["set_id"]: s["name"] for s in sets}
        name_to_id = {s["name"]: s["set_id"] for s in sets}
        entries_by_id: dict[int, list[str]] = {}
        for s in sets:
            entries = s.get("entries")
            if entries is None:
                entries = self.server.store.list_ipset_entries(s["name"])
            entries_by_id[s["set_id"]] = list(entries)
        return id_to_name, name_to_id, entries_by_id

    def _flowspec_links(self, rules: list[Any], set_names: dict[int, str]) -> dict[int, dict[str, Any]]:
        """The FlowSpec links whose rule is live, by rule index."""
        store = self.server.store
        linked = linked_rules(store, "flowspec_rule_links", rules, set_names)
        return {index: link for index, link in store.list_flowspec_links().items() if index in linked}

    def _foreign_records(self, indices: list[int]) -> tuple[set[int], set[int]]:
        """The indices whose FlowSpec link, and whose offload request, is not for the rule now there."""
        store = self.server.store
        saved = [(t, {row["rule_index"] for row in store.list_linked_rules(t)} & set(indices))
                 for t in ("flowspec_rule_links", "hw_offload_rules")]
        rules: list[Any] = []
        set_names: dict[int, str] = {}
        if any(found for _, found in saved):
            try:
                set_names = {s["set_id"]: s["name"] for s in self.server.backend.list_ipsets()}
                rules = self.server.backend.list_rules()
            except BackendError as exc:
                _LOG.warning("Cannot check which rules are linked (%s); leaving links alone", type(exc).__name__)
        links, offloads = (found - linked_rules(store, t, rules, set_names).keys() for t, found in saved)
        return links, offloads

    def _dispatch_authed_api(
        self, method: str, path: str, query: dict[str, list[str]], principal: AuthPrincipal
    ) -> None:
        backend = self.server.backend
        store = self.server.store

        # Overview
        if method == "GET" and path == "/api/overview":
            counters = backend.get_counters()
            engine = backend.get_engine_status()
            rules = backend.list_rules()
            ifaces = backend.list_interfaces()
            scrub = backend.get_scrub_config()
            ipsets = backend.list_ipsets()
            incidents = store.list_incidents(limit=50)
            self._send_json(
                HTTPStatus.OK,
                {
                    "counters": counters,
                    "engine": engine,
                    "scrub": scrub,
                    "rules_count": len(rules),
                    "drop_rules_count": sum(1 for r in rules if r.action.type == "drop"),
                    "police_rules_count": sum(1 for r in rules if r.action.type == "police"),
                    "redirect_rules_count": sum(1 for r in rules if r.action.type == "redirect"),
                    "permit_rules_count": sum(1 for r in rules if r.action.type == "permit"),
                    "shadow_rules_count": sum(1 for r in rules if r.action.shadow),
                    "ipsets_count": len(ipsets),
                    "active_incidents_count": sum(1 for i in incidents if i["status"] == "active"),
                    "interfaces_total": len(ifaces),
                    "interfaces_enabled": sum(1 for i in ifaces if i["fastacl_enabled"]),
                    "dirty_interfaces": [i["name"] for i in ifaces if i.get("role") == "dirty"],
                    "clean_interfaces": [i["name"] for i in ifaces if i.get("role") == "clean"],
                },
            )
            return

        if method == "GET" and path == "/api/datapath":
            self._send_json(HTTPStatus.OK, backend.get_datapath())
            return

        if method == "GET" and path == "/api/templates":
            self._send_json(HTTPStatus.OK, {"templates": RULE_TEMPLATES})
            return

        # Rules collection
        if method == "GET" and path == "/api/rules":
            rules = backend.list_rules()
            id_to_name, _, _ = self._ipset_maps()
            fs_links = self._flowspec_links(rules, id_to_name)
            peer_names = {p["id"]: p["name"] for p in store.list_bgp_peers()}
            self._send_json(
                HTTPStatus.OK,
                {
                    "rules": _decorate_rules(
                        rules,
                        ipset_names=id_to_name,
                        flowspec_links=fs_links,
                        peer_names_by_id=peer_names,
                    ),
                    "count": len(rules),
                },
            )
            return

        if method == "POST" and path == "/api/rules":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            spec = RuleSpec.from_dict(body)
            rec = backend.add_rule(spec)
            self.server.persist_desired_state()
            self._audit(principal, "rule.add", f"rule#{rec.rule_index}", {"order": rec.order, "action": rec.action.type})
            self._send_json(HTTPStatus.CREATED, {"rule": rec.to_dict()})
            return

        if method == "DELETE" and path == "/api/rules":
            if not self._require_role(principal, "admin"):
                return
            backend.delete_all_rules()
            # Persist before the store bookkeeping.
            self.server.persist_desired_state()
            discarded = self.server.clear_recovery_leftovers()
            links = store.clear_flowspec_links()
            withdrawn_fs = 0
            for lk in links:
                try:
                    self.server.gobgp.withdraw_flowspec(lk["spec"])
                    withdrawn_fs += 1
                except Exception:
                    pass
            self._audit(principal, "rule.delete_all", "*", {"flowspec_withdrawn": withdrawn_fs, **discarded})
            self._send_json(HTTPStatus.OK, {"deleted_all": True, "flowspec_withdrawn": withdrawn_fs})
            return

        # Batch add
        if method == "POST" and path == "/api/rules/batch":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            raw_rules = body.get("rules") if isinstance(body, dict) else body
            if not isinstance(raw_rules, list):
                raise ValidationError("Expected a list of rules under 'rules'")
            specs: list[RuleSpec] = []
            errors: list[dict[str, Any]] = []
            for idx, item in enumerate(raw_rules):
                try:
                    specs.append(RuleSpec.from_dict(item))
                except ValidationError as exc:
                    errors.append({"index": idx, "error": str(exc)})
            if errors:
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST, f"{len(errors)} rule(s) failed validation", details=errors
                )
                return
            result = backend.add_rules_batch(specs)
            self.server.persist_desired_state()
            self._audit(principal, "rule.batch_add", f"{result['added']} rules", result)
            self._send_json(HTTPStatus.CREATED, result)
            return

        # CLI parse preview / import
        if method == "POST" and path == "/api/rules/parse-cli":
            body = self._read_json_body()
            script = _body_text(body, "script")
            _, name_to_id, _ = self._ipset_maps()
            specs, errors = parse_cli_script(script, ipset_by_name=name_to_id)
            self._send_json(
                HTTPStatus.OK,
                {
                    "rules": [s.to_dict() for s in specs],
                    "errors": errors,
                    "valid_count": len(specs),
                    "error_count": len(errors),
                },
            )
            return

        if method == "POST" and path == "/api/rules/import-cli":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            script = _body_text(body, "script")
            _, name_to_id, _ = self._ipset_maps()
            specs, errors = parse_cli_script(script, ipset_by_name=name_to_id)
            if errors:
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST, f"{len(errors)} CLI line(s) failed validation", details=errors
                )
                return
            if not specs:
                raise ValidationError("No rules found in CLI input")
            result = backend.add_rules_batch(specs)
            self.server.persist_desired_state()
            self._audit(principal, "rule.import_cli", f"{result['added']} rules")
            self._send_json(HTTPStatus.CREATED, result)
            return

        # CIDR bulk preview / import
        if method == "POST" and path in ("/api/rules/preview-cidrs", "/api/rules/import-cidrs"):
            if path.endswith("import-cidrs") and not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected JSON object")
            specs, errors = expand_cidr_list(
                _body_text(body, "cidrs"),
                direction=str(body.get("direction", "src")),
                order_start=body.get("order_start", 100),
                order_step=body.get("order_step", 0),
                action=body.get("action", {"type": "drop"}),
                extra_match=body.get("match"),
            )
            if path.endswith("preview-cidrs"):
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "rules": [s.to_dict() for s in specs],
                        "errors": errors,
                        "valid_count": len(specs),
                        "error_count": len(errors),
                    },
                )
                return
            if errors:
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST, f"{len(errors)} CIDR entry(ies) failed validation", details=errors
                )
                return
            if not specs:
                raise ValidationError("No valid IP/CIDR entries provided")
            result = backend.add_rules_batch(specs)
            self.server.persist_desired_state()
            self._audit(principal, "rule.import_cidrs", f"{result['added']} rules")
            self._send_json(HTTPStatus.CREATED, result)
            return

        # Bulk delete
        if method == "POST" and path == "/api/rules/bulk-delete":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            raw_ids = body.get("rule_indices") if isinstance(body, dict) else None
            if not isinstance(raw_ids, list):
                raise ValidationError("rule_indices must be a list of integers")
            indices: list[int] = []
            for v in raw_ids:
                if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                    raise ValidationError(f"Invalid rule_index: {v!r}")
                indices.append(v)
            foreign_links, foreign_offloads = self._foreign_records(indices)
            res = backend.delete_rules_bulk(indices)
            # Persist before the store bookkeeping: a bookkeeping failure must
            # not leave the deleted rules in desired_state, or recovery would
            # silently re-install them.
            self.server.persist_desired_state()
            withdrawn_fs = 0
            for ri in res["deleted"]:
                if ri not in foreign_offloads:
                    store.remove_hw_offload(ri)
                lk = store.unlink_flowspec_rule(ri) if ri not in foreign_links else None
                if lk is not None:
                    try:
                        self.server.gobgp.withdraw_flowspec(lk["spec"])
                        withdrawn_fs += 1
                    except Exception:
                        pass
            res["flowspec_withdrawn"] = withdrawn_fs
            self._audit(principal, "rule.bulk_delete", f"{len(res['deleted'])} rules", res)
            self._send_json(HTTPStatus.OK, res)
            return

        # Reorder rules
        if method == "POST" and path == "/api/rules/reorder":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected JSON object")
            before = {r.rule_index: r for r in backend.list_rules()}
            if "ordered_indices" in body:
                raw_seq = body["ordered_indices"]
                if not isinstance(raw_seq, list) or not all(
                    isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in raw_seq
                ):
                    raise ValidationError("ordered_indices must be a list of non-negative integers")
                start = _parse_int(body.get("start", 10), "start", 0, U32_MAX)
                step = _parse_int(body.get("step", 10), "step", 1, U32_MAX)
                res = backend.reorder_rules(ordered_indices=raw_seq, start=start, step=step)
            elif "assignments" in body:
                raw_assign = body["assignments"]
                if not isinstance(raw_assign, list):
                    raise ValidationError("assignments must be a list of {rule_index, order}")
                pairs: list[tuple[int, int]] = []
                for item in raw_assign:
                    if not isinstance(item, dict):
                        raise ValidationError("Each assignment must be {rule_index, order}")
                    ri = item.get("rule_index")
                    order = item.get("order")
                    if (
                        isinstance(ri, bool)
                        or not isinstance(ri, int)
                        or ri < 0
                        or isinstance(order, bool)
                        or not isinstance(order, int)
                        or order < 0
                    ):
                        raise ValidationError("rule_index and order must be non-negative integers")
                    pairs.append((ri, order))
                res = backend.reorder_rules(assignments=pairs)
            else:
                raise ValidationError("Provide 'ordered_indices' or 'assignments'")

            # Persist before the link remapping: a store failure in the
            # remap must not keep the old order in desired_state.
            after = {r.rule_index: r for r in res["rules"]}
            self.server.persist_changed_rules(res.get("remapped") or {}, before, after)
            store.remap_flowspec_rules(res.get("remapped") or {}, before=before, after=after)
            self._audit(principal, "rule.reorder", f"moved {res['moved']}")
            id_to_name, _, _ = self._ipset_maps()
            fs_links = self._flowspec_links(res["rules"], id_to_name)
            peer_names = {p["id"]: p["name"] for p in store.list_bgp_peers()}
            self._send_json(
                HTTPStatus.OK,
                {
                    "moved": res["moved"],
                    "rules": _decorate_rules(
                        res["rules"],
                        ipset_names=id_to_name,
                        flowspec_links=fs_links,
                        peer_names_by_id=peer_names,
                    ),
                },
            )
            return

        # Export rules
        if method == "GET" and path == "/api/rules/export":
            fmt = (query.get("format", ["json"])[0] or "json").lower()
            with self.server.mutation_lock:
                self.server._flush_desired_state()
                rules = operator_rules(backend, store)
            id_to_name, _, _ = self._ipset_maps()
            if fmt == "cli":
                lines = [
                    "# Spillway ruleset export",
                    *[format_cli_rule(r.to_spec(), ipset_names=id_to_name) for r in rules],
                    "",
                ]
                self._send_bytes(
                    HTTPStatus.OK,
                    "\n".join(lines).encode("utf-8"),
                    "text/plain; charset=utf-8",
                    extra_headers={"Content-Disposition": 'attachment; filename="spillway-rules.cli"'},
                )
                return
            payload = {
                "format": "spillway-ruleset",
                "version": 2,
                "rules": [
                    {"order": r.order, "match": r.match.to_dict(), "action": r.action.to_dict()}
                    for r in rules
                ],
            }
            self._send_bytes(
                HTTPStatus.OK,
                (json.dumps(payload, indent=2) + "\n").encode("utf-8"),
                "application/json; charset=utf-8",
                extra_headers={"Content-Disposition": 'attachment; filename="spillway-rules.json"'},
            )
            return

        # 1-click Shadow -> Enforce
        m_enf = re.fullmatch(r"/api/rules/(\d+)/enforce", path)
        if m_enf and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            rule_index = int(m_enf.group(1))
            rules = {r.rule_index: r for r in backend.list_rules()}
            cur = rules.get(rule_index)
            if cur is None:
                raise NotFoundError(f"Rule #{rule_index} not found")
            act_dict = cur.action.to_dict()
            act_dict["shadow"] = False
            new_spec = RuleSpec(order=cur.order, match=cur.match, action=ActionSpec.from_dict(act_dict))
            rec = backend.update_rule(rule_index, new_spec)
            # Persist before the link remapping.
            self.server.persist_changed_rules({rule_index: rec.rule_index}, rules, {rec.rule_index: rec})
            store.remap_flowspec_rules(
                {rule_index: rec.rule_index}, before=rules, after={rec.rule_index: rec}, updated_spec=new_spec,
            )
            self._audit(principal, "rule.enforce", f"rule#{rec.rule_index}")
            self._send_json(HTTPStatus.OK, {"rule": rec.to_dict()})
            return

        # Single rule by index
        m_rule = re.fullmatch(r"/api/rules/(\d+)", path)
        if m_rule:
            rule_index = int(m_rule.group(1))
            if method == "PUT":
                if not self._require_role(principal, "operator"):
                    return
                body = self._read_json_body()
                spec = RuleSpec.from_dict(body)
                before = {r.rule_index: r for r in backend.list_rules()}
                set_names = {s["set_id"]: s["name"] for s in backend.list_ipsets()}
                rec = backend.update_rule(rule_index, spec)
                # Persist before the link remapping: a store failure in
                # the remap must not keep the old rule in desired_state.
                self.server.persist_changed_rules({rule_index: rec.rule_index}, before, {rec.rule_index: rec})
                store.remap_flowspec_rules(
                    {rule_index: rec.rule_index}, before=before, after={rec.rule_index: rec}, updated_spec=spec,
                    ipsets=ipset_names(rec.match, set_names),
                )
                self._audit(principal, "rule.update", f"rule#{rule_index} -> rule#{rec.rule_index}")
                self._send_json(HTTPStatus.OK, {"rule": rec.to_dict()})
                return
            if method == "DELETE":
                if not self._require_role(principal, "operator"):
                    return
                foreign_links, foreign_offloads = self._foreign_records([rule_index])
                backend.delete_rule(rule_index)
                # Persist before the store bookkeeping: a bookkeeping
                # failure must not keep the deleted rule in desired_state.
                self.server.persist_desired_state()
                if rule_index not in foreign_offloads:
                    store.remove_hw_offload(rule_index)
                fs_withdrawn = False
                fs_link = store.unlink_flowspec_rule(rule_index) if rule_index not in foreign_links else None
                if fs_link is not None:
                    try:
                        self.server.gobgp.withdraw_flowspec(fs_link["spec"])
                        fs_withdrawn = True
                    except Exception:
                        pass
                self._audit(principal, "rule.delete", f"rule#{rule_index}", {"flowspec_withdrawn": fs_withdrawn})
                self._send_json(HTTPStatus.OK, {"deleted": rule_index, "flowspec_withdrawn": fs_withdrawn})
                return

        # Counters
        if method == "GET" and path == "/api/counters":
            self._send_json(HTTPStatus.OK, backend.get_counters())
            return

        if method == "POST" and path == "/api/counters/clear":
            if not self._require_role(principal, "operator"):
                return
            backend.clear_counters()
            self._audit(principal, "counters.clear", "*")
            self._send_json(HTTPStatus.OK, {"cleared": True})
            return

        # Interfaces
        if method == "GET" and path == "/api/interfaces":
            self._send_json(HTTPStatus.OK, {"interfaces": backend.list_interfaces()})
            return

        m_iface = re.fullmatch(r"/api/interfaces/(\d+)", path)
        if m_iface and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            sw_if_index = int(m_iface.group(1))
            body = self._read_json_body()
            if not isinstance(body, dict) or "enable" not in body:
                raise ValidationError("Expected JSON object with boolean 'enable'")
            enable = _parse_bool(body["enable"], "enable")
            try:
                backend.set_interface(sw_if_index, enable)
                # The toggle lives only in VPP; remember it by interface name so
                # recovery and startup can re-apply it.
                self.server._record_interface_toggle(sw_if_index, enable)
            except RecoveryRequiredError as exc:
                if enable:
                    raise
                raise _FilterStaysOn(str(exc)) from exc
            self._audit(principal, "interface.toggle", f"sw_if#{sw_if_index}", {"enable": enable})
            if enable:
                self.server.announce_saved_prefixes()
            self._send_json(
                HTTPStatus.OK,
                {"sw_if_index": sw_if_index, "fastacl_enabled": enable},
            )
            return

        # Engine status & toggles
        if method == "GET" and path == "/api/engine":
            status = backend.get_engine_status()
            # Additive: true while the store's desired_state lags behind
            # live state and a retry is pending.
            status["desired_state_dirty"] = self.server._desired_state_dirty or (
                (self.server.unapplied() or {}).get("unsaved_changes", False))
            status["recovery_quarantine"] = [quarantine_view(e) for e in load_quarantine(store)]
            unreadable = load_unreadable(store)
            status["recovery_unreadable"] = (
                {"error": unreadable["error"], "at": unreadable["at"]} if unreadable else None
            )
            status["last_recovery_error"] = self.server._last_recovery_error or (
                unreadable["error"] if unreadable else None
            )
            self._send_json(HTTPStatus.OK, status)
            return

        if method == "POST" and path == "/api/engine/rule-stats":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or "enable" not in body:
                raise ValidationError("Expected JSON object with boolean 'enable'")
            enable = _parse_bool(body["enable"], "enable")
            backend.set_rule_stats(enable)
            # VPP-only switch: remember it so recovery re-applies it.
            self.server._record_engine_toggle("rule_stats", enable)
            self._audit(principal, "engine.rule_stats", str(enable))
            self._send_json(HTTPStatus.OK, {"rule_stats_enabled": enable})
            return

        if method == "POST" and path == "/api/engine/psample":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or "enable" not in body:
                raise ValidationError("Expected JSON object with boolean 'enable'")
            enable = _parse_bool(body["enable"], "enable")
            backend.set_psample(enable)
            # VPP-only switch: remember it so recovery re-applies it.
            self.server._record_engine_toggle("psample", enable)
            self._audit(principal, "engine.psample", str(enable))
            self._send_json(HTTPStatus.OK, {"psample_enabled": enable})
            return

        if method == "GET" and path == "/api/tuples":
            self._send_json(HTTPStatus.OK, backend.get_tuples())
            return

        # Active Scrubbing Config (SYN Cookie, DNS TC, UDP Knock, Tunnel Decap)
        if method == "GET" and path == "/api/scrub":
            self._send_json(HTTPStatus.OK, {"scrub": backend.get_scrub_config(), "counters": backend.get_counters()})
            return

        if method in ("PUT", "POST") and path == "/api/scrub":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected JSON object")
            updated = backend.set_scrub_config(body)
            self.server.persist_desired_state()
            self._audit(principal, "scrub.update", "active-scrub", updated)
            self._send_json(HTTPStatus.OK, {"scrub": updated})
            return

        # Named IP Sets
        if method == "GET" and path == "/api/ipsets":
            sets = backend.list_ipsets()
            for s in sets:
                if "entries" not in s:
                    s["entries"] = store.list_ipset_entries(s["name"])
            self._send_json(HTTPStatus.OK, {"ipsets": sets})
            return

        if method == "POST" and path == "/api/ipsets":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("name"):
                raise ValidationError("name is required")
            raw_entries = body.get("entries", []) or []
            if not isinstance(raw_entries, list):
                raise ValidationError("entries must be a list of CIDR prefixes")
            # Backend and store commit together or not at all: a failure
            # mid-loop must not leave a created or partially-filled set behind.
            entries_map = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
            with backend.configuration_transaction(ipset_entries_map=entries_map), store.transaction():
                created = backend.create_ipset(str(body["name"]), is_ip6=_parse_bool(body.get("is_ip6", False), "is_ip6"))
                store.clear_ipset_entries(created["name"])  # of a set VPP lost
                for pfx in raw_entries:
                    backend.ipset_entry_add_del(created["set_id"], str(pfx), is_add=True)
                    store.add_ipset_entry(created["name"], str(pfx).strip())
            created["entries"] = store.list_ipset_entries(created["name"])
            created["n_entries"] = len(created["entries"])
            self.server.persist_desired_state()
            self._audit(principal, "ipset.create", created["name"])
            self._send_json(HTTPStatus.CREATED, {"ipset": created})
            return

        m_ipset = re.fullmatch(r"/api/ipsets/(\d+)", path)
        if m_ipset and method == "DELETE":
            if not self._require_role(principal, "operator"):
                return
            sid = int(m_ipset.group(1))
            id_to_name, _, _ = self._ipset_maps()
            sname = id_to_name.get(sid, f"set#{sid}")
            # Deleting the live set and clearing its store rows commit
            # together: a store failure is compensated by restoring the set,
            # or stale rows would resurrect on a later re-create.
            entries_map = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
            with backend.configuration_transaction(ipset_entries_map=entries_map), store.transaction():
                backend.delete_ipset(sid)
                store.clear_ipset_entries(sname)
            self.server.persist_desired_state()
            self._audit(principal, "ipset.delete", sname)
            self._send_json(HTTPStatus.OK, {"deleted": sid})
            return

        m_ipset_clear = re.fullmatch(r"/api/ipsets/(\d+)/clear", path)
        if m_ipset_clear and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            sid = int(m_ipset_clear.group(1))
            id_to_name, _, _ = self._ipset_maps()
            sname = id_to_name.get(sid, f"set#{sid}")
            # Backend clear and store clear commit together: a store
            # failure is compensated, or the next recovery would re-add the
            # entries the operator just cleared.
            entries_map = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
            with backend.configuration_transaction(ipset_entries_map=entries_map), store.transaction():
                backend.clear_ipset(sid)
                store.clear_ipset_entries(sname)
            self.server.persist_desired_state()
            self._audit(principal, "ipset.clear", sname)
            self._send_json(HTTPStatus.OK, {"cleared": sid})
            return

        m_ipset_ent = re.fullmatch(r"/api/ipsets/(\d+)/entries", path)
        if m_ipset_ent and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            sid = int(m_ipset_ent.group(1))
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected JSON object")
            is_add = _parse_bool(body.get("is_add", True), "is_add")
            prefixes: list[str] = []
            if "prefixes" in body and isinstance(body["prefixes"], list):
                prefixes = [str(p).strip() for p in body["prefixes"] if str(p).strip()]
            elif body.get("prefix"):
                prefixes = [p.strip() for p in re.split(r"[\s,;]+", str(body["prefix"])) if p.strip()]
            if not prefixes:
                raise ValidationError("Provide 'prefix' or 'prefixes'")
            id_to_name, _, _ = self._ipset_maps()
            if sid not in id_to_name:
                raise NotFoundError(f"IP set #{sid} not found")
            sname = id_to_name[sid]
            # Backend and store commit together or not at all: a store failure
            # mid-loop must not leave a live entry the store never recorded
            # (recovery would silently remove it).
            live_sets = backend.list_ipsets()
            entries_map = {s["name"]: store.list_ipset_entries(s["name"]) for s in live_sets}
            with backend.configuration_transaction(ipset_entries_map=entries_map), store.transaction():
                if not next(s["n_entries"] for s in live_sets if s["set_id"] == sid):
                    store.clear_ipset_entries(sname)  # VPP has none of them
                for pfx in prefixes:
                    backend.ipset_entry_add_del(sid, pfx, is_add=is_add)
                    if is_add:
                        store.add_ipset_entry(sname, pfx)
                    else:
                        store.del_ipset_entry(sname, pfx)
            self.server.persist_desired_state()
            self._audit(principal, "ipset.entries", sname, {"is_add": is_add, "count": len(prefixes)})
            self._send_json(HTTPStatus.OK, {"set_id": sid, "updated": len(prefixes)})
            return

        # Threat Feeds
        if method == "GET" and path == "/api/feeds":
            self._send_json(HTTPStatus.OK, {"feeds": store.list_feeds()})
            return

        if method == "POST" and path == "/api/feeds":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("name") or not body.get("ipset_name"):
                raise ValidationError("name and ipset_name are required")
            validate_outbound_url(body.get("url", ""), field="url", allow_empty=True)
            _parse_int(body.get("interval_sec", 3600), "interval_sec", 1, 2**31 - 1)
            feed = store.upsert_feed(body)
            self._audit(principal, "feed.upsert", feed["name"])
            self._send_json(HTTPStatus.CREATED, {"feed": feed})
            return

        m_feed = re.fullmatch(r"/api/feeds/(\d+)", path)
        if m_feed and method == "DELETE":
            if not self._require_role(principal, "operator"):
                return
            fid = int(m_feed.group(1))
            if not store.delete_feed(fid):
                raise NotFoundError(f"Feed #{fid} not found")
            self._audit(principal, "feed.delete", f"feed#{fid}")
            self._send_json(HTTPStatus.OK, {"deleted": fid})
            return

        # Packet Playground & Auto-Signature Finder
        if method == "POST" and path == "/api/playground/test":
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected JSON packet specification")
            rules = backend.list_rules()
            _, _, entries_by_id = self._ipset_maps()
            scrub = backend.get_scrub_config()
            result = evaluate_packet(
                body,
                rules,
                entries_by_id,
                tunnel_decap=body.get("tunnel_decap", scrub.get("tunnel_decap_enabled", False)),
            )
            self._send_json(HTTPStatus.OK, result)
            return

        if method == "POST" and path == "/api/signatures/analyze":
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected JSON object")
            attacks = body.get("attack_samples")
            if isinstance(attacks, str):
                attacks = [ln.strip() for ln in attacks.splitlines() if ln.strip()]
            cleans = body.get("clean_samples")
            if isinstance(cleans, str):
                cleans = [ln.strip() for ln in cleans.splitlines() if ln.strip()]
            if not isinstance(attacks, list):
                raise ValidationError("attack_samples must be a list of hex strings (or newline-separated string)")
            res = analyze_signature_diff(
                attacks,
                cleans if isinstance(cleans, list) else [],
                base=str(body.get("base", "payload")),
                dst_prefix=body.get("dst") or None,
                proto=body.get("proto") if body.get("proto") not in (None, "") else None,
                dst_port=body.get("dst_port") if body.get("dst_port") not in (None, "") else None,
                order=body.get("order", 95),
            )
            self._send_json(HTTPStatus.OK, res)
            return

        # Snapshots & Rollback + Desired State Persistence
        if method == "GET" and path == "/api/snapshots":
            self._send_json(HTTPStatus.OK, {"snapshots": store.list_snapshots()})
            return

        if method == "POST" and path == "/api/snapshots":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            name = str(body.get("name") or f"snapshot-{int(len(store.list_snapshots()) + 1)}").strip()
            note = str(body.get("note") or "").strip()
            state = export_operator_state(backend, store)
            snap = store.create_snapshot(name, principal.username, state, note=note)
            quarantined = len(load_quarantine(store))
            excluded = {"quarantine_excluded": quarantined} if quarantined else {}
            self._audit(principal, "snapshot.create", name, {"rules_count": snap["rules_count"], **excluded})
            self._send_json(HTTPStatus.CREATED, {"snapshot": snap, **excluded})
            return

        m_snap_res = re.fullmatch(r"/api/snapshots/(\d+)/restore", path)
        if m_snap_res and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            sid = int(m_snap_res.group(1))
            snap = store.get_snapshot(sid)
            if snap is None:
                raise NotFoundError(f"Snapshot #{sid} not found")
            # As at startup: rules current validation or VPP refuses are quarantined, not fatal.
            rejected: list[dict[str, Any]] = []
            entries = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
            with backend.configuration_transaction(ipset_entries_map=entries), store.transaction():
                res = apply_desired_state(snap["state"], backend, store, rejected=rejected, operator_state=True)
                if rejected and not res["restored_rules"] and not res.get("kept_live"):
                    # Unlike a restart, the previous rules are still live: keep them.
                    raise BackendError(f"No rule of snapshot #{sid} could be installed: {rejected[0]['error']}")
            record_kept_live(store, res)
            discarded = self.server.clear_recovery_leftovers()
            # Before the save below, which writes the live state without them.
            quarantine_rules(store, rejected)
            self.server.persist_desired_state()
            res["quarantined"] = len(rejected)
            self._audit(principal, "snapshot.restore", snap["name"], {**res, **discarded})
            self._send_json(HTTPStatus.OK, {"snapshot": snap["name"], **res})
            return

        m_snap_del = re.fullmatch(r"/api/snapshots/(\d+)", path)
        if m_snap_del and method == "DELETE":
            if not self._require_role(principal, "operator"):
                return
            sid = int(m_snap_del.group(1))
            if not store.delete_snapshot(sid):
                raise NotFoundError(f"Snapshot #{sid} not found")
            self._audit(principal, "snapshot.delete", f"snapshot#{sid}")
            self._send_json(HTTPStatus.OK, {"deleted": sid})
            return

        if method == "POST" and path == "/api/persistence/save":
            if not self._require_role(principal, "operator"):
                return
            unapplied = self.server.unapplied()
            not_saved = self.server.keep_what_vpp_has()
            if not_saved is None:
                self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, "Desired state could not be saved")
                return
            self._audit(principal, "persistence.save", store.db_path, {"discarded": unapplied} if unapplied else None)
            self.server.announce_saved_prefixes()
            self._send_json(HTTPStatus.OK, {"saved": True, "db_path": store.db_path,
                                            **({"ipsets_not_saved": not_saved} if not_saved else {})})
            return

        if method == "POST" and path == "/api/persistence/restore":
            if not self._require_role(principal, "operator"):
                return
            unapplied = self.server._unapplied_state is not None
            saved = store.load_kv("desired_state") if unapplied else self.server.desired_state()
            if not saved:
                if self.server.unapplied() is None:
                    raise NotFoundError("No saved desired state in database")
                self.server.apply_saved_toggles()
                self._audit(principal, "persistence.restore", store.db_path)
                self._send_json(HTTPStatus.OK, {"restored_rules": 0, "restored_ipsets": 0, "quarantined": 0})
                return
            rejected = []
            res = apply_desired_state(saved, backend, store, rejected=rejected)
            record_kept_live(store, res)
            quarantine_rules(store, rejected)
            # Applied now, so the live state can be saved over it.
            self.server._unapplied_state = None
            self.server.persist_desired_state()
            self.server.apply_saved_toggles()
            res["quarantined"] = len(rejected)
            discarded = self.server.clear_recovery_leftovers(restored=saved)
            self._audit(principal, "persistence.restore", store.db_path, {**res, **discarded})
            # The saved state was written without the quarantined rules, so they are kept and retried.
            retry_quarantine(backend, store, self.server.persist_desired_state, principal)
            self.server.announce_saved_prefixes()
            self._send_json(HTTPStatus.OK, res)
            return

        m_quarantine = re.fullmatch(r"/api/recovery/quarantine/([A-Za-z0-9_.-]+)", path)
        if m_quarantine and method == "DELETE":
            if not self._require_role(principal, "admin"):
                return
            entry_id = m_quarantine.group(1)
            entries = load_quarantine(store)
            entry = next((e for e in entries if e["id"] == entry_id), None)
            if entry is None:
                raise NotFoundError(f"Quarantine entry {entry_id} not found")
            _save_quarantine(store, [e for e in entries if e is not entry])
            # A state saved before the quarantine still lists the rule; recovery would install it.
            self.server.persist_desired_state()
            self._audit(principal, "recovery.quarantine.discard", f"quarantine#{entry_id}", quarantine_summary(entry))
            self._send_json(HTTPStatus.OK, {"discarded": entry_id})
            return

        if method == "POST" and path == "/api/recovery/quarantine/retry":
            if not self._require_role(principal, "operator"):
                return
            counts = retry_quarantine(backend, store, self.server.persist_desired_state, principal)
            self._audit(principal, "recovery.quarantine.retry", "quarantine", counts)
            self._send_json(HTTPStatus.OK, counts)
            return

        if method == "GET" and path == "/api/recovery":
            # No backend call: this must answer while VPP is down. The UI polls it, so
            # the unreadable state is summarised; GET /api/recovery/unreadable has it all.
            unreadable = load_unreadable(store)
            unapplied = self.server.unapplied()
            self._send_json(HTTPStatus.OK, {
                "quarantine": [quarantine_view(e) for e in load_quarantine(store)],
                "unreadable": _unreadable_summary(unreadable) if unreadable else None,
                **self.server.pending_node_state(),
                **({"unapplied": unapplied} if unapplied else {}),
                "last_recovery_error": self.server._last_recovery_error or (
                    unreadable["error"] if unreadable else None
                ),
            })
            return

        # Interface names contain slashes.
        m_iface_forget = re.fullmatch(r"/api/recovery/interfaces/(.+)", path)
        if m_iface_forget and method == "DELETE":
            if not self._require_role(principal, "operator"):
                return
            name = unquote(m_iface_forget.group(1))
            self.server.forget_interface(name)
            self._audit(principal, "recovery.interface.discard", name)
            self._send_json(HTTPStatus.OK, {"discarded": name})
            return

        if method == "GET" and path == "/api/recovery/unreadable":
            unreadable = load_unreadable(store)
            if not unreadable:
                raise NotFoundError("No unreadable state is kept")
            self._send_json(HTTPStatus.OK, unreadable)
            return

        if method == "DELETE" and path == "/api/recovery/unreadable":
            if not self._require_role(principal, "admin"):
                return
            unreadable = load_unreadable(store)
            if not unreadable:
                raise NotFoundError("No unreadable state is kept")
            store.delete_kv(UNREADABLE_STATE_KEY)
            _UNSAVED_UNREADABLE.pop(store, None)
            if self.server._last_recovery_error == unreadable["error"]:
                self.server._last_recovery_error = None
            self._audit(principal, "recovery.unreadable.discard", "unreadable state", _unreadable_summary(unreadable))
            self.server.announce_saved_prefixes()
            self._send_json(HTTPStatus.OK, {"discarded": True})
            return

        # Audit Log
        if method == "GET" and path == "/api/audit":
            try:
                limit = int(query.get("limit", ["100"])[0])
            except ValueError:
                raise ValidationError("limit must be an integer") from None
            self._send_json(HTTPStatus.OK, {"audit": store.list_audit(limit=limit)})
            return

        # Protected VIPs & Autonomous Anomaly Detection / Incidents
        if method == "GET" and path == "/api/vips":
            self._send_json(HTTPStatus.OK, {"vips": store.list_vips()})
            return

        if method == "POST" and path == "/api/vips":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("name") or not body.get("cidr"):
                raise ValidationError("name and cidr are required")
            vip = store.upsert_vip(body)
            self._audit(principal, "vip.upsert", vip["name"], {"cidr": vip["cidr"]})
            self._send_json(HTTPStatus.CREATED, {"vip": vip})
            return

        m_vip = re.fullmatch(r"/api/vips/(\d+)", path)
        if m_vip and method == "DELETE":
            if not self._require_role(principal, "operator"):
                return
            vid = int(m_vip.group(1))
            if store.get_vip(vid) is None:
                raise NotFoundError(f"VIP #{vid} not found")
            # An active incident must not outlive its VIP: the automation
            # would keep re-announcing its diversion forever with no owner
            # left to withdraw it, and its scrub modes would never revert.
            # Resolve them first; a resolve failure surfaces as an error
            # so the diversion is never silently leaked.
            resolved = []
            for inc in store.list_active_incidents():
                if inc["vip_id"] == vid:
                    resolve_incident_and_withdraw(int(inc["id"]), backend, store, gobgp=self.server.gobgp)
                    self.server.persist_desired_state()
                    resolved.append(int(inc["id"]))
            if not store.delete_vip(vid):
                raise NotFoundError(f"VIP #{vid} not found")
            self._audit(principal, "vip.delete", f"vip#{vid}", {"resolved_incidents": resolved})
            self._send_json(HTTPStatus.OK, {"deleted": vid, "resolved_incidents": resolved})
            return

        if method == "POST" and path == "/api/anomaly/evaluate":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            sim = body.get("simulated_telemetry") if isinstance(body, dict) else None
            res = self.server.evaluate_anomalies(principal, simulated_telemetry=sim)
            self._audit(principal, "anomaly.evaluate")
            self._send_json(HTTPStatus.OK, res)
            return

        if method == "GET" and path == "/api/incidents":
            self._send_json(HTTPStatus.OK, {"incidents": store.list_incidents(limit=100)})
            return

        m_inc_res = re.fullmatch(r"/api/incidents/(\d+)/resolve", path)
        if m_inc_res and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            iid = int(m_inc_res.group(1))
            res = resolve_incident_and_withdraw(iid, backend, store, gobgp=self.server.gobgp)
            self.server.persist_desired_state()
            self._audit(principal, "incident.resolve", f"incident#{iid}", res)
            self._send_json(HTTPStatus.OK, res)
            return

        # GoBGP Live Daemon, Neighbors, Unicast Diversion & FlowSpec (RFC 8955/8956)
        gobgp = self.server.gobgp

        if method == "GET" and path == "/api/bgp/status":
            status = gobgp.get_status()
            live_by_ip = {n["neighbor_address"]: n for n in status.get("neighbors", [])}
            all_peers = store.list_bgp_peers()
            peer_names_by_id = {p["id"]: p["name"] for p in all_peers}
            peers = []
            for p in all_peers:
                live = live_by_ip.get(p["neighbor_address"])
                merged = dict(p)
                merged["session_state"] = live["session_state"] if live else ("OFFLINE" if not status["connected"] else "NOT_SYNCED")
                merged["live"] = live is not None
                if live and live.get("families"):
                    merged["families"] = live["families"]
                peers.append(merged)
            for rib_list in (status.get("unicast_rib") or [], status.get("flowspec_rib") or []):
                for entry in rib_list:
                    tids = entry.get("target_peer_ids") or []
                    entry["target_peer_names"] = [peer_names_by_id.get(i, f"peer#{i}") for i in tids]
            status["peers"] = peers
            status["not_announced"] = self.server.not_announced(status.get("unicast_rib") or [])
            self._send_json(HTTPStatus.OK, status)
            return

        if method == "GET" and path == "/api/bgp/peers":
            live_by_ip: dict[str, dict[str, Any]] = {}
            try:
                live_by_ip = {n["neighbor_address"]: n for n in gobgp.list_neighbors()}
            except GoBGPError:
                pass
            peers = []
            for p in store.list_bgp_peers():
                live = live_by_ip.get(p["neighbor_address"])
                merged = dict(p)
                merged["session_state"] = live["session_state"] if live else "OFFLINE"
                merged["live"] = live is not None
                peers.append(merged)
            self._send_json(HTTPStatus.OK, {"peers": peers})
            return

        if method == "POST" and path == "/api/bgp/peers":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("name"):
                raise ValidationError("name is required")
            raw_addr = str(body.get("neighbor_address") or body.get("endpoint") or "").strip()
            if raw_addr.count(":") == 1 and "." in raw_addr:
                raw_addr = raw_addr.split(":", 1)[0].strip()
            if not raw_addr:
                raise ValidationError("neighbor_address is required (IPv4 or IPv6 address)")
            try:
                addr = str(ipaddress.ip_address(raw_addr))
            except ValueError as exc:
                raise ValidationError(f"Invalid neighbor_address: {raw_addr!r}") from exc
            body = dict(body)
            body["neighbor_address"] = addr

            with store.transaction():
                peers = store.list_bgp_peers()
                peer = store.upsert_bgp_peer(body)
                previous = next((p for p in peers if p["id"] == peer["id"]), None)
                if peer["enabled"] and any(
                    p["enabled"] and p["id"] != peer["id"] and p["neighbor_address"] == addr for p in peers
                ):
                    raise ValidationError("Another enabled peer already uses this neighbor address")
                retiring = previous and previous["enabled"] and (
                    not peer["enabled"] or previous["neighbor_address"] != addr
                )
                if retiring:
                    # Keep the old address for a retry if the daemon cannot confirm removal.
                    old = previous["neighbor_address"]
                    if any(n["neighbor_address"] == old for n in gobgp.list_neighbors()):
                        gobgp.delete_neighbor(old)
            live_synced = False
            live_error: str | None = None
            if retiring and not peer["enabled"]:
                try:
                    gobgp.sync_peer_export_policy(store.list_bgp_peers())
                except GoBGPError:
                    live_error = "GoBGP export policy sync failed"
            if peer["enabled"]:
                try:
                    # Replace existing neighbor in gobgpd if updating
                    try:
                        gobgp.delete_neighbor(addr)
                    except GoBGPError:
                        pass
                    gobgp.sync_peer_export_policy(store.list_bgp_peers())
                    gobgp.add_neighbor(
                        addr,
                        peer["peer_asn"],
                        local_asn=peer["local_asn"],
                        families=peer["families"],
                        ebgp_multihop_ttl=peer["ebgp_multihop_ttl"],
                    )
                    live_synced = True
                    self.server.announce_saved_prefixes(peer_id=peer["id"])
                except GoBGPError:
                    live_error = "GoBGP peer sync failed"
            self._audit(principal, "bgp.peer_upsert", peer["name"], {"neighbor": addr, "live_synced": live_synced})
            self._send_json(
                HTTPStatus.CREATED,
                {"peer": peer, "live_synced": live_synced, "live_error": live_error},
            )
            return

        m_bgp = re.fullmatch(r"/api/bgp/peers/(\d+)", path)
        if m_bgp and method == "DELETE":
            if not self._require_role(principal, "operator"):
                return
            pid = int(m_bgp.group(1))
            existing = store.get_bgp_peer(pid)
            if existing is None:
                raise NotFoundError(f"GoBGP peer #{pid} not found")
            # The peer row is the only ledger of prefixes this node announced
            # toward it: withdraw them before the ledger goes away, or the
            # routes outlive every handle that could remove them. A
            # withdraw failure aborts the delete so the ledger is kept for a
            # retry.
            # withdraw_prefix is global, so keep what another peer still records.
            shared = {p for other in store.list_bgp_peers() if other["id"] != pid for p in other["announced_prefixes"]}
            for prefix in existing.get("announced_prefixes") or []:
                if prefix not in shared:
                    gobgp.withdraw_prefix(prefix)
                    store.forget_announcement(prefix)
            live_errors = []
            if existing["enabled"] and existing.get("neighbor_address"):
                try:
                    gobgp.delete_neighbor(existing["neighbor_address"])
                except GoBGPError:
                    live_errors.append("GoBGP neighbor removal failed")
            store.delete_bgp_peer(pid)
            try:
                gobgp.sync_peer_export_policy(store.list_bgp_peers())
            except GoBGPError:
                live_errors.append("GoBGP export policy sync failed")
            result = {"deleted": pid}
            if live_errors:
                _LOG.warning("Peer #%d deleted locally: %s", pid, ", ".join(live_errors))
                result["live_error"] = ", ".join(live_errors)
            self._audit(principal, "bgp.peer_delete", existing["name"], result)
            self._send_json(HTTPStatus.OK, result)
            return

        if method == "POST" and path == "/api/bgp/divert":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("prefix"):
                raise ValidationError("prefix is required")
            try:
                net = ipaddress.ip_network(str(body["prefix"]).strip(), strict=False)
            except ValueError as exc:
                raise ValidationError(f"Invalid prefix: {body['prefix']!r}") from exc
            cidr = f"{net.network_address}/{net.prefixlen}"
            action = str(body.get("action", "announce")).lower()
            if action not in ("announce", "withdraw"):
                raise ValidationError("action must be 'announce' or 'withdraw'")

            with self.server.mutation_lock:
                self.server._flush_desired_state()
                peer_id = _parse_int(body.get("peer_id", 0) or 0, "peer_id", 0, 65535)
                peers_by_id = {p["id"]: p for p in store.list_bgp_peers()}
                peer = peers_by_id.get(peer_id) or (next(iter(peers_by_id.values())) if peers_by_id else None)

                nh = str(body.get("next_hop") or (peer["next_hop"] if peer else "192.0.2.1")).strip()
                comm = str(body.get("community") if body.get("community") is not None else (peer["community"] if peer else "65001:666")).strip()
                raw_targets = body.get("target_peer_ids")
                target_peer_ids: list[int] | None = (
                    normalize_peer_ids(raw_targets) if raw_targets is not None else None
                )

                if action == "announce":
                    res = gobgp.announce_prefix(cidr, nexthop=nh, community=comm, target_peer_ids=target_peer_ids)
                else:
                    res = gobgp.withdraw_prefix(cidr)

                with store.transaction():
                    if action == "withdraw":
                        store.forget_announcement(cidr)
                    else:
                        store.save_announcement(cidr, res["nexthop"], res["community"], res["target_peer_ids"])
                        if peer is not None:
                            cur = peer["announced_prefixes"]
                            store.update_bgp_announced(peer["id"], cur if cidr in cur else cur + [cidr])

                self._audit(principal, f"bgp.{action}", cidr, res)
            self._send_json(
                HTTPStatus.OK,
                {
                    "action": action,
                    "prefix": cidr,
                    "result": res,
                    "unicast_rib": gobgp.list_unicast_rib(),
                },
            )
            return

        if method == "POST" and path == "/api/bgp/flowspec/announce":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected FlowSpec JSON object")
            raw_targets = body.get("target_peer_ids")
            target_peer_ids: list[int] | None = (
                normalize_peer_ids(raw_targets) if raw_targets is not None else None
            )
            with self.server.mutation_lock:
                self.server._flush_desired_state()
                res = gobgp.announce_flowspec(body, target_peer_ids=target_peer_ids)
                local_res = None
                if body.get("install_local"):
                    local_res = ingest_bgp_flowspec_json(
                        body, backend, store=store, target_peer_ids=target_peer_ids
                    )
                    self.server.persist_desired_state()
                self._audit(principal, "bgp.flowspec_announce", res["afi"], res)
            self._send_json(
                HTTPStatus.CREATED,
                {
                    "result": res,
                    "local_ingest": local_res,
                    "flowspec_rib": gobgp.list_flowspec_rib(),
                },
            )
            return

        if method == "POST" and path == "/api/bgp/flowspec/withdraw":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected FlowSpec JSON object")
            with self.server.mutation_lock:
                self.server._flush_desired_state()
                res = gobgp.withdraw_flowspec(body)
                removed_local: list[int] = []
                skipped_local: list[str] = []
                try:
                    target_key = build_gobgp_flowspec_args(body)
                    for ri, lk in list(store.list_flowspec_links().items()):
                        try:
                            if build_gobgp_flowspec_args(lk["spec"]) == target_key:
                                store.unlink_flowspec_rule(ri)
                                try:
                                    if backend.delete_rule_if_matches(ri, RuleSpec.from_dict(lk["local_spec"])):
                                        removed_local.append(ri)
                                    else:
                                        name = f"FlowSpec rule #{ri}" if ri >= 0 else "FlowSpec rule"
                                        skipped_local.append(f"{name} already expired or replaced; not deleted")
                                except Exception:
                                    skipped_local.append(f"FlowSpec rule #{ri} could not be checked or deleted")
                        except Exception:
                            pass
                except Exception:
                    pass
                if removed_local:
                    self.server.persist_desired_state()
                self._audit(principal, "bgp.flowspec_withdraw", res["afi"], {
                    "removed_local": removed_local, "skipped_local": skipped_local, **res,
                })
            self._send_json(
                HTTPStatus.OK,
                {
                    "result": res,
                    "removed_local_rules": removed_local,
                    "skipped_local_rules": skipped_local,
                    "flowspec_rib": gobgp.list_flowspec_rib(),
                },
            )
            return

        if method == "POST" and path == "/api/bgp/flowspec/sync":
            if not self._require_role(principal, "operator"):
                return
            res = sync_flowspec_from_gobgp(backend, gobgp, store=store)
            self.server.persist_desired_state()
            self._audit(principal, "bgp.flowspec_sync", f"{res['synced']} rules", res)
            self._send_json(HTTPStatus.OK, res)
            return

        if method == "POST" and path == "/api/bgp/flowspec/ingest":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValidationError("Expected RFC 8955 FlowSpec JSON object")
            res = ingest_bgp_flowspec_json(body, backend, store=store)
            # Persist before announcing: a GoBGP failure must not lose the live rules.
            self.server.persist_desired_state()
            gobgp_announced = 0
            if body.get("announce_gobgp"):
                raw_items = body.get("rules") if isinstance(body.get("rules"), list) else [body]
                for item in raw_items:
                    gobgp.announce_flowspec(item)
                    gobgp_announced += 1
            res["gobgp_announced"] = gobgp_announced
            self._audit(principal, "bgp.flowspec_ingest", f"{res['ingested']} rules")
            self._send_json(HTTPStatus.CREATED, res)
            return

        # Multi-Node Cluster Sync
        if method == "GET" and path == "/api/cluster/nodes":
            self._send_json(HTTPStatus.OK, {"nodes": store.list_cluster_nodes()})
            return

        if method == "POST" and path == "/api/cluster/nodes":
            if not self._require_role(principal, "admin"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("name") or not body.get("url"):
                raise ValidationError("name and url are required")
            validate_outbound_url(body.get("url"), field="url", allow_empty=True)
            url = str(body.get("url", ""))
            if "?" in url or "#" in url:
                # push_cluster_state appends a path to this URL; a query or
                # fragment would corrupt the resulting request target.
                raise ValidationError("url must not contain a query string or fragment")
            node = store.upsert_cluster_node(body)
            self._audit(principal, "cluster.node_upsert", node["name"])
            self._send_json(HTTPStatus.CREATED, {"node": node})
            return

        m_cn = re.fullmatch(r"/api/cluster/nodes/(\d+)", path)
        if m_cn and method == "DELETE":
            if not self._require_role(principal, "admin"):
                return
            nid = int(m_cn.group(1))
            if not store.delete_cluster_node(nid):
                raise NotFoundError(f"Cluster node #{nid} not found")
            self._audit(principal, "cluster.node_delete", f"node#{nid}")
            self._send_json(HTTPStatus.OK, {"deleted": nid})
            return

        if method == "POST" and path == "/api/cluster/receive":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            state = body.get("state") if isinstance(body, dict) else None
            if not isinstance(state, dict):
                raise ValidationError("Expected {state: ...}")
            res = apply_desired_state(state, backend, store, operator_state=True)
            self.server.persist_desired_state()
            discarded = self.server.clear_recovery_leftovers()
            skipped = {k: v for k, v in res.items() if k == "skipped_policers"}
            self._audit(principal, "cluster.receive", f"{res['restored_rules']} rules", {**discarded, **skipped})
            self._send_json(HTTPStatus.OK, res)
            return

        offload_reason = "Request recorded. Software filtering remains active pending hardware verification."
        if method == "GET" and path == "/api/offload":
            rules = backend.list_rules()
            linked = linked_rules(store, "hw_offload_rules", rules, {})
            requests = {o["rule_index"]: o for o in store.list_hw_offloads() if o["rule_index"] in linked}
            items = []
            receipt = _x710_receipt() if len(rules) == 1 else None
            for r in rules:
                elig, reason, cli = check_hw_offload_eligibility(r)
                info = requests.get(r.rule_index)
                active = bool(info and receipt and receipt == {
                    "rule_index": r.rule_index, "generation": r.stats.generation,
                    "sw_if_index": info["sw_if_index"], "updated_at": info["updated_at"],
                })
                if active:
                    info = dict(info, status="offloaded", nic_driver="i40e", mode="flow_director")
                items.append(
                    {
                        "rule_index": r.rule_index,
                        "order": r.order,
                        "action": r.action.type,
                        "eligible": elig,
                        "reason": "X710 Flow Director drop verified" if active else offload_reason if info else reason,
                        "cli_cmd": cli,
                        "offloaded": active,
                        "status": info["status"] if info else "software",
                        "offload_info": info,
                    }
                )
            self._send_json(HTTPStatus.OK, {"rules": items})
            return

        m_off_p = re.fullmatch(r"/api/offload/(\d+)/(promote|demote)", path)
        if m_off_p and method == "POST":
            if not self._require_role(principal, "admin"):
                return
            ri = int(m_off_p.group(1))
            verb = m_off_p.group(2)
            if verb == "demote":
                if ri not in self._foreign_records([ri])[1]:
                    store.remove_hw_offload(ri)
                self._audit(principal, "offload.demote", f"rule#{ri}")
                self._send_json(HTTPStatus.OK, {"rule_index": ri, "offloaded": False})
                return
            rules_by_id = {r.rule_index: r for r in backend.list_rules()}
            rule = rules_by_id.get(ri)
            if rule is None:
                raise NotFoundError(f"Rule #{ri} not found")
            elig, reason, cli = check_hw_offload_eligibility(rule)
            if not elig:
                raise ValidationError(reason)
            body = self._read_json_body()
            sw_if = _parse_int(body.get("sw_if_index", 1), "sw_if_index", 0, U32_MAX) if isinstance(body, dict) else 1
            info = store.set_hw_offload(ri, sw_if, cli, rule.to_spec())
            self._audit(principal, "offload.promote", f"rule#{ri}", info)
            self._send_json(
                HTTPStatus.OK,
                {
                    "rule_index": ri,
                    "offloaded": False,
                    "status": info["status"],
                    "reason": offload_reason,
                    "nic_driver": info["nic_driver"],
                    "offload_info": info,
                },
            )
            return

        # RBAC Users & API Tokens (admin only)
        if method == "GET" and path == "/api/users":
            if not self._require_role(principal, "admin"):
                return
            self._send_json(HTTPStatus.OK, {"users": store.list_users()})
            return

        if method == "POST" and path == "/api/users":
            if not self._require_role(principal, "admin"):
                return
            body = self._read_json_body()
            if (not isinstance(body, dict) or not str(body.get("username") or "").strip()
                    or not body.get("password")):
                raise ValidationError("username and password are required")
            role = str(body["role"]).strip().lower() if "role" in body else None
            if role is not None and role not in VALID_ROLES:
                raise ValidationError(f"role must be one of {VALID_ROLES}")
            u = store.upsert_user(
                str(body["username"]).strip(),
                hash_password(str(body["password"])),
                role=role,
            )
            self._audit(principal, "user.upsert", u["username"], {"role": u["role"]})
            self._send_json(HTTPStatus.CREATED, {"user": u})
            return

        m_usr = re.fullmatch(r"/api/users/([A-Za-z0-9_.-]+)", path)
        if m_usr and method == "DELETE":
            if not self._require_role(principal, "admin"):
                return
            uname = m_usr.group(1)
            if uname == principal.username:
                raise ValidationError("Cannot delete the currently logged-in user")
            if not store.delete_user(uname):
                raise NotFoundError(f"User {uname!r} not found")
            self._audit(principal, "user.delete", uname)
            self._send_json(HTTPStatus.OK, {"deleted": uname})
            return

        if method == "GET" and path == "/api/tokens":
            if not self._require_role(principal, "admin"):
                return
            self._send_json(HTTPStatus.OK, {"tokens": store.list_api_tokens()})
            return

        if method == "POST" and path == "/api/tokens":
            if not self._require_role(principal, "admin"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not body.get("name"):
                raise ValidationError("name is required")
            role = str(body.get("role", "operator")).strip().lower()
            if role not in VALID_ROLES:
                raise ValidationError(f"role must be one of {VALID_ROLES}")
            tok = store.create_api_token(str(body["name"]).strip(), role, principal.username)
            self._audit(principal, "token.create", tok["name"], {"role": role})
            self._send_json(HTTPStatus.CREATED, {"token": tok})
            return

        m_tok = re.fullmatch(r"/api/tokens/(\d+)", path)
        if m_tok and method == "DELETE":
            if not self._require_role(principal, "admin"):
                return
            tid = int(m_tok.group(1))
            if not store.delete_api_token(tid):
                raise NotFoundError(f"API token #{tid} not found")
            self._audit(principal, "token.delete", f"token#{tid}")
            self._send_json(HTTPStatus.OK, {"deleted": tid})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown API endpoint: {method} {path}")
