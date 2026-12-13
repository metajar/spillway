# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for the Spillway Web UI (`python3 -m webui`)."""

from __future__ import annotations

import argparse
import os
import signal
import socket
import sys

from .auth import AuthManager, hash_password
from .backend import FastACLBackend, MockBackend, VPPBackend
from .gobgp import GoBGPClient, GoBGPError, MockGoBGPClient
from .server import FastACLWebServer
from .storage import ControlPlaneStore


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
        help="Session signing secret (random per startup if omitted)",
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
        "--auto-restore",
        action="store_true",
        default=os.environ.get("FASTACL_UI_AUTO_RESTORE", "").lower() in ("1", "true", "yes"),
        help="On startup, restore saved rules/ipsets/scrub config from --db-path into VPP if empty",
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
    used_default_password = False
    if password is None and password_hash is None:
        password = "fastacl"
        used_default_password = True

    store = ControlPlaneStore(args.db_path or ":memory:")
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

    backend: FastACLBackend
    if args.backend == "mock":
        backend = MockBackend(demo=args.demo, simulate_traffic=args.demo)
    else:
        backend = VPPBackend(api_socket=args.api_socket, api_json=args.api_json)
        if args.auto_restore and len(backend.list_rules()) == 0:
            saved = store.load_kv("desired_state")
            if saved:
                backend.restore_state(saved)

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

    # Best-effort sync of saved BGP neighbors & per-peer export policy into GoBGP on startup
    saved_peers = store.list_bgp_peers()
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
                pass
    if saved_peers:
        try:
            gobgp.sync_peer_export_policy(saved_peers)
        except GoBGPError:
            pass

    server = FastACLWebServer(
        (args.host, args.port),
        backend=backend,
        auth=auth,
        store=store,
        gobgp=gobgp,
        secure_cookies=args.secure_cookies,
    )
    server.access_log = args.access_log  # type: ignore[attr-defined]

    def _handle_sig(_signum: int, _frame: object) -> None:
        print("\nShutting down Spillway Web UI...", file=sys.stderr)
        server.shutdown()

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
    if used_default_password:
        print(
            "WARNING: Using default password 'fastacl'. Set FASTACL_UI_PASS or "
            "FASTACL_UI_PASS_HASH (or pass --password) before exposing on a network.",
            file=sys.stderr,
            flush=True,
        )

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
