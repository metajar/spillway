# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for the Spillway Web UI (`python3 -m webui`)."""

from __future__ import annotations

import argparse
import os
import secrets
import signal
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from .auth import AuthManager, hash_password, verify_password
from .backend import BackendError, FastACLBackend, MockBackend, RecoveryRequiredError, VPPBackend
from .gobgp import GoBGPClient, GoBGPError, MockGoBGPClient
from .intelligence import apply_desired_state, export_desired_state
from .server import (
    NODE_STATE_INTERVAL,
    OPEN_CHOICE_KEY,
    FastACLWebServer,
    apply_node_state,
    find_unapplied,
    flush_quarantine,
    flush_unreadable,
    keep_unreadable,
    load_unreadable,
    quarantine_rules,
    record_kept_live,
    retry_quarantine,
)
from .storage import ControlPlaneStore

VPP_CONNECT_ATTEMPTS = 30
VPP_CONNECT_RETRY_DELAY = 1.0


def _detect_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return None


def _parse_automation_interval(value: str) -> float:
    interval = float(value)
    if not 0 <= interval <= threading.TIMEOUT_MAX:
        raise argparse.ArgumentTypeError("automation interval must be a non-negative number of seconds")
    return interval


def _connect_vpp_backend(api_socket: str, api_json: str | None) -> VPPBackend:
    """Connect to the VPP API socket, retrying briefly while VPP is still starting.

    VPP and the Web UI are often started together; the API socket only appears
    once the daemon is ready. Permanent errors (missing vpp_papi) raise at once.
    """
    for attempt in range(1, VPP_CONNECT_ATTEMPTS + 1):
        try:
            return VPPBackend(api_socket=api_socket, api_json=api_json)
        except RecoveryRequiredError:
            if attempt >= VPP_CONNECT_ATTEMPTS:
                raise
            print(
                f"VPP API socket {api_socket!r} not ready "
                f"(attempt {attempt}/{VPP_CONNECT_ATTEMPTS}); retrying...",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(VPP_CONNECT_RETRY_DELAY)
    raise AssertionError("unreachable")


def _restore_saved_state(backend: FastACLBackend, store: ControlPlaneStore) -> dict[str, Any] | None:
    """Reconcile the persisted desired state into the backend at startup.

    Runs whenever saved state exists, not only when VPP is empty: reconcile
    removes drift and orphan rules while leaving matching rules (counters and
    indices included) untouched, and mirrors the snapshot's IP set entries
    into the store. As in recovery, rules that cannot be installed are
    quarantined, and a state that cannot be applied at all is kept aside.
    Never raises: a failure is reported on stderr, so the server still comes up
    and stays fixable; a transport failure leaves the backend fenced.
    """
    saved = store.load_kv("desired_state")
    result = None
    rejected: list[dict[str, Any]] = []
    if saved:
        try:
            result = apply_desired_state(saved, backend, store, rejected=rejected)
            record_kept_live(store, result)
        except Exception as exc:
            print(
                f"WARNING: startup reconcile of saved desired state failed "
                f"({type(exc).__name__}: {exc}); saved state is not applied",
                file=sys.stderr,
                flush=True,
            )
            if not isinstance(exc, RecoveryRequiredError):
                # Kept before a mutation can persist the live state over it.
                keep_unreadable(store, saved, f"{type(exc).__name__}: {exc}")
            return None

    def persist() -> bool:
        flush_quarantine(store)  # the saved state may be the only copy of a rejected rule
        flush_unreadable(store)
        store.save_kv("desired_state", export_desired_state(backend, store))
        return True

    try:
        quarantine_rules(store, rejected)
        retry_quarantine(backend, store, persist)
        if rejected:
            persist()  # a saved state still listing them would bring back a discarded rule
        if saved:
            store.delete_kv(OPEN_CHOICE_KEY)
    except Exception as exc:
        print(f"WARNING: quarantine of rejected rules failed ({type(exc).__name__}: {exc})",
              file=sys.stderr, flush=True)
    return result


def preload_saved_state(backend: FastACLBackend, db_path: str) -> bool:
    """Put the saved state into VPP before the container creates the interfaces. Raises if that fails.

    Returns whether there was one.

    Works on a copy of the database: the web UI applies the state again right after, and only
    then is a refused rule quarantined. One that redirects to an interface is refused here,
    because its interface does not exist yet.
    """
    if not Path(db_path).is_file():
        return False
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "state.db"
        with closing(sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(copy)) as target:
                source.backup(target)
        with closing(ControlPlaneStore(copy)) as store:
            unreadable = load_unreadable(store)
            if unreadable:
                # The state saved since then may lack the rules of this one.
                raise BackendError(f"an earlier saved state could not be applied ({unreadable['error']})")
            saved = store.load_kv("desired_state")
            if saved:
                apply_desired_state(saved, backend, store, rejected=[])
            return bool(saved)


def _describe_unapplied(unapplied: dict[str, Any]) -> str:
    if unapplied["error"]:
        what = f"could not be compared with VPP ({unapplied['error']})"
    else:
        parts = {"rules": "rules", "ipsets": "IP sets", "scrub": "scrub settings",
                 "interfaces": "interface toggles", "engine_switches": "engine switches"}
        what = "is not in VPP (" + ", ".join(f"{label}: {unapplied[k]}" for k, label in parts.items() if unapplied[k]) + ")"
    held = (" Until then, rule, IP set and scrub changes are not saved."
            if unapplied["error"] or any(unapplied[k] for k in ("rules", "ipsets", "scrub")) else "")
    return (f"the saved state {what}, and --auto-restore is off. Apply it (POST /api/persistence/restore) or keep "
            f"what VPP has (POST /api/persistence/save); the panel in the web UI offers both.{held}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m webui",
        description="Spillway Web UI — browser-based management console for VPP FastACL",
    )
    p.add_argument(
        "--host",
        default=os.environ.get("FASTACL_UI_HOST", "0.0.0.0"),
        help="Bind address (default: 0.0.0.0 or $FASTACL_UI_HOST; use :: for IPv6 dual-stack)",
    )
    p.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("FASTACL_UI_PORT", "8080")),
        help="Listen port (default: 8080 or $FASTACL_UI_PORT)",
    )
    p.add_argument(
        "--backend",
        choices=["vpp", "mock"],
        default=os.environ.get("FASTACL_UI_BACKEND", "vpp"),
        help="Backend mode: 'vpp' (live VPP via vpp_papi) or 'mock' (in-memory simulator)",
    )
    p.add_argument(
        "--api-socket",
        default=os.environ.get("FASTACL_VPP_API_SOCKET", "/run/vpp/api.sock"),
        help="VPP binary API socket path (default: /run/vpp/api.sock)",
    )
    p.add_argument(
        "--api-json",
        default=os.environ.get("FASTACL_API_JSON"),
        help="Path to fastacl.api.json (auto-discovered if omitted)",
    )
    p.add_argument(
        "--demo",
        action="store_true",
        help="When using --backend mock, seed realistic DDoS rules and simulate live traffic counters",
    )
    p.add_argument(
        "--user",
        default=os.environ.get("FASTACL_UI_USER", "admin"),
        help="Login username (default: admin or $FASTACL_UI_USER)",
    )
    p.add_argument(
        "--password",
        default=os.environ.get("FASTACL_UI_PASS"),
        help="Login password (or set $FASTACL_UI_PASS / $FASTACL_UI_PASS_HASH)",
    )
    p.add_argument(
        "--password-hash",
        default=os.environ.get("FASTACL_UI_PASS_HASH"),
        help="Pre-hashed password (generated via --hash-password)",
    )
    p.add_argument(
        "--secret",
        default=os.environ.get("FASTACL_UI_SECRET"),
        help="Session signing secret (random per startup if omitted; sessions expire on restart)",
    )
    p.add_argument(
        "--secure-cookies",
        action="store_true",
        default=os.environ.get("FASTACL_UI_SECURE_COOKIES", "").lower() in ("1", "true", "yes"),
        help="Set the Secure attribute on session cookies (enable behind HTTPS)",
    )
    p.add_argument(
        "--access-log",
        action="store_true",
        help="Print HTTP access log lines to stderr",
    )
    p.add_argument(
        "--db-path",
        default=os.environ.get("FASTACL_UI_DB", ""),
        help="SQLite database path for persistence, snapshots, audit log & RBAC (in-memory if omitted)",
    )
    p.add_argument(
        "--automation-interval",
        type=_parse_automation_interval,
        default=os.environ.get("FASTACL_UI_AUTOMATION_INTERVAL", "10"),
        help="Seconds between automation cycles (default: 10 or $FASTACL_UI_AUTOMATION_INTERVAL; 0 disables)",
    )
    p.add_argument(
        "--auto-restore",
        action="store_true",
        default=os.environ.get("FASTACL_UI_AUTO_RESTORE", "").lower() in ("1", "true", "yes"),
        help="On startup, reconcile saved rules/ipsets/scrub config from --db-path into VPP whenever saved state exists",
    )
    p.add_argument(
        "--gobgp-mode",
        choices=["auto", "managed", "live", "mock"],
        default=os.environ.get("FASTACL_GOBGP_MODE", "auto"),
        help="GoBGP integration mode: 'managed' (spawn gobgpd), 'live' (connect to gobgpd), 'mock', or 'auto'",
    )
    p.add_argument(
        "--gobgp-managed",
        action="store_true",
        default=os.environ.get("FASTACL_GOBGP_MANAGED", "").lower() in ("1", "true", "yes"),
        help="Shortcut for --gobgp-mode managed (spawn and supervise a local gobgpd daemon)",
    )
    p.add_argument(
        "--gobgp-host",
        default=os.environ.get("FASTACL_GOBGP_HOST", "127.0.0.1"),
        help="GoBGP gRPC API host (default: 127.0.0.1 or $FASTACL_GOBGP_HOST)",
    )
    p.add_argument(
        "--gobgp-port",
        type=int,
        default=int(os.environ.get("FASTACL_GOBGP_PORT", "50051")),
        help="GoBGP gRPC API port (default: 50051 or $FASTACL_GOBGP_PORT)",
    )
    p.add_argument(
        "--gobgp-asn",
        type=int,
        default=int(os.environ.get("FASTACL_GOBGP_ASN", "65001")),
        help="Local BGP ASN for managed gobgpd (default: 65001 or $FASTACL_GOBGP_ASN)",
    )
    p.add_argument(
        "--gobgp-router-id",
        default=os.environ.get("FASTACL_GOBGP_ROUTER_ID", "192.0.2.1"),
        help="BGP Router ID for managed gobgpd (default: 192.0.2.1 or $FASTACL_GOBGP_ROUTER_ID)",
    )
    p.add_argument(
        "--gobgp-listen-port",
        type=int,
        default=int(os.environ["FASTACL_GOBGP_LISTEN_PORT"]) if "FASTACL_GOBGP_LISTEN_PORT" in os.environ else None,
        help="TCP BGP listen port for managed gobgpd (default: 179 if root, else -1)",
    )
    p.add_argument(
        "--hash-password",
        metavar="PLAINTEXT",
        help="Print a scrypt password hash suitable for FASTACL_UI_PASS_HASH and exit",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.hash_password is not None:
        print(hash_password(args.hash_password))
        return 0

    password = args.password
    password_hash = args.password_hash
    store = ControlPlaneStore(args.db_path or ":memory:")
    existing = store.get_user(args.user)
    legacy_default = not args.demo and existing is not None and verify_password("fastacl", existing["password_hash"])
    generated_password = False
    used_demo_password = False
    if password is None and password_hash is None:
        if existing is not None and not legacy_default:
            password_hash = existing["password_hash"]
        elif args.demo:
            password = "fastacl"
            used_demo_password = True
        else:
            password = secrets.token_urlsafe(24)
            generated_password = True
    if legacy_default:
        # Migrate installs which persisted the old default without changing their role.
        if password_hash is None and password:
            password_hash = hash_password(password)
        if password_hash is not None and not verify_password("fastacl", password_hash):
            store.upsert_user(args.user, password_hash, role=existing["role"])
    if args.demo:
        # Seed realistic VIP, BGP peer, and threat feed in demo mode
        store.upsert_vip(
            {
                "name": "edge-https-vip",
                "cidr": "198.51.100.10/32",
                "description": "Primary HTTPS ingress VIP",
                "auto_mitigate": True,
                "pps_threshold": 250000,
                "bps_threshold": 2_000_000_000,
                "drop_ratio_threshold": 0.30,
                "syn_cookie_on_attack": True,
                "bgp_divert_enabled": True,
            }
        )
        store.upsert_bgp_peer(
            {
                "name": "gobgp-core-01",
                "neighbor_address": "192.0.2.254",
                "local_asn": args.gobgp_asn,
                "peer_asn": 65000,
                "next_hop": "192.0.2.1",
                "community": "65001:666",
                "ebgp_multihop_ttl": 2,
            }
        )
        store.upsert_bgp_peer(
            {
                "name": "gobgp-transit-02",
                "neighbor_address": "192.0.2.253",
                "local_asn": args.gobgp_asn,
                "peer_asn": 64512,
                "next_hop": "192.0.2.1",
                "community": "64512:666",
                "ebgp_multihop_ttl": 2,
            }
        )
        store.upsert_feed(
            {
                "name": "demo-botnet-feed",
                "url": "",
                "ipset_name": "botnet-blocklist",
                "is_ip6": False,
                "inline_cidrs": "203.0.113.40/32\n198.18.0.0/16\n192.0.2.0/24\n",
            }
        )

    auth = AuthManager(
        username=args.user,
        password=password,
        password_hash=password_hash,
        secret_key=args.secret,
        store=store,
    )

    if generated_password:
        print(f"WARNING: Generated admin password: {password}", file=sys.stderr, flush=True)
    if used_demo_password:
        print("WARNING: Demo login password is 'fastacl'. Do not expose demo mode to a network.",
              file=sys.stderr, flush=True)

    started_at = time.time()
    backend: FastACLBackend
    pending: dict[str, dict[str, str | None]] | None = None
    unapplied_state: dict[str, Any] | None = None
    if args.backend == "mock":
        backend = MockBackend(demo=args.demo, simulate_traffic=args.demo)
    else:
        backend = _connect_vpp_backend(args.api_socket, args.api_json)
        if args.auto_restore:
            _restore_saved_state(backend, store)
            # Interface and engine toggles are node-local, so not part of
            # desired_state; without them restored rules sit on no interface.
            pending = apply_node_state(backend, store)
        else:
            unapplied_state = find_unapplied(backend, store)

    gobgp_mode = "managed" if args.gobgp_managed else args.gobgp_mode
    if gobgp_mode == "auto":
        gobgp_mode = "mock" if args.backend == "mock" else "live"

    gobgp: GoBGPClient
    if gobgp_mode == "mock":
        gobgp = MockGoBGPClient(local_asn=args.gobgp_asn, router_id=args.gobgp_router_id)
    elif gobgp_mode == "managed":
        listen_port = args.gobgp_listen_port
        if listen_port is None:
            listen_port = 179 if (hasattr(os, "geteuid") and os.geteuid() == 0) else -1
        gobgp = GoBGPClient(
            host=args.gobgp_host,
            port=args.gobgp_port,
            managed=True,
            local_asn=args.gobgp_asn,
            router_id=args.gobgp_router_id,
            listen_port=listen_port,
        )
    else:
        gobgp = GoBGPClient(
            host=args.gobgp_host,
            port=args.gobgp_port,
            managed=False,
            local_asn=args.gobgp_asn,
            router_id=args.gobgp_router_id,
        )

    # Do not start new sessions before their export restrictions are in place.
    saved_peers = store.list_bgp_peers()
    if saved_peers:
        try:
            gobgp.sync_peer_export_policy(saved_peers)
        except GoBGPError:
            print("WARNING: GoBGP export policy sync failed. Skipping saved peers.", file=sys.stderr)
            saved_peers = []
    for peer in saved_peers:
        if peer.get("enabled") and peer.get("neighbor_address"):
            try:
                gobgp.add_neighbor(
                    peer["neighbor_address"],
                    peer["peer_asn"],
                    local_asn=peer["local_asn"],
                    families=peer["families"],
                    ebgp_multihop_ttl=peer["ebgp_multihop_ttl"],
                )
            except GoBGPError:
                print(f"WARNING: GoBGP could not add saved peer #{peer['id']}", file=sys.stderr)

    server = FastACLWebServer(
        (args.host, args.port),
        backend=backend,
        auth=auth,
        store=store,
        gobgp=gobgp,
        secure_cookies=args.secure_cookies,
        automation_interval=args.automation_interval,
        node_state_interval=NODE_STATE_INTERVAL,
        unapplied_state=unapplied_state,
    )
    if pending is not None:
        server.keep_node_state(pending)
    else:
        try:
            # The mock starts empty every time and has no traffic to filter: nothing to report.
            server.keep_live_toggles(report=args.backend != "mock")
            if server.unapplied():
                server.compare_ipsets()
        except BackendError as exc:
            print(f"Saved interface toggles are not kept applied: {exc}", file=sys.stderr, flush=True)
        unapplied = server.unapplied()
        if unapplied:
            print(f"WARNING: {_describe_unapplied(unapplied)}", file=sys.stderr, flush=True)
    server.access_log = args.access_log  # type: ignore[attr-defined]
    unreadable = load_unreadable(store)
    if unreadable and unreadable["at"] >= started_at:
        server.startup_restore_failed(unreadable["error"])
    if os.environ.get("SPILLWAY_INTERFACES_HELD"):  # set by docker/launch.py
        server.interfaces_held = True
        if not unreadable:
            server.startup_restore_failed("the saved state was not in VPP in time, so the interfaces are held down")
    server.announce_saved_prefixes()

    def _handle_sig(_signum: int, _frame: object) -> None:
        print("\nShutting down Spillway Web UI...", file=sys.stderr)
        # BaseServer.shutdown() must run outside the serve_forever() thread.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    bound_host = f"[{args.host}]" if ":" in args.host else args.host
    url = f"http://{bound_host}:{args.port}"
    print(
        f"Spillway Web UI listening on {url} (backend={args.backend}, gobgp={gobgp_mode}, user={args.user})",
        flush=True,
    )
    if args.host in ("0.0.0.0", "::", ""):
        lan_ip = _detect_lan_ip()
        if lan_ip:
            print(f"  Network URL: http://{lan_ip}:{args.port}", flush=True)
        print(f"  Local URL:   http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        gobgp.close()
        backend.close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
