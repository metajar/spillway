# SPDX-License-Identifier: Apache-2.0
"""SQLite control-plane persistence: config store, snapshots/rollback, audit log, RBAC, feeds, VIPs, BGP & cluster."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

VALID_ROLES = ("admin", "operator", "viewer")
ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


class ControlPlaneStore:
    """Thread-safe SQLite store for all Spillway control-plane state."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'operator',
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL DEFAULT 'operator',
                    created_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    last_used_at REAL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    actor TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    rules_count INTEGER NOT NULL DEFAULT 0,
                    state_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kv_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ipset_entries (
                    set_name TEXT NOT NULL,
                    prefix TEXT NOT NULL,
                    added_at REAL NOT NULL,
                    PRIMARY KEY (set_name, prefix)
                );
                CREATE TABLE IF NOT EXISTS threat_feeds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    url TEXT NOT NULL DEFAULT '',
                    ipset_name TEXT NOT NULL,
                    is_ip6 INTEGER NOT NULL DEFAULT 0,
                    interval_sec INTEGER NOT NULL DEFAULT 3600,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    inline_cidrs TEXT NOT NULL DEFAULT '',
                    last_sync_at REAL,
                    last_status TEXT NOT NULL DEFAULT 'never',
                    last_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS vips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    cidr TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    auto_mitigate INTEGER NOT NULL DEFAULT 0,
                    pps_threshold REAL NOT NULL DEFAULT 50000,
                    bps_threshold REAL NOT NULL DEFAULT 100000000,
                    drop_ratio_threshold REAL NOT NULL DEFAULT 0.25,
                    syn_cookie_on_attack INTEGER NOT NULL DEFAULT 1,
                    dns_tc_on_attack INTEGER NOT NULL DEFAULT 0,
                    udp_knock_on_attack INTEGER NOT NULL DEFAULT 0,
                    bgp_divert_enabled INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'normal',
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vip_id INTEGER,
                    vip_name TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'high',
                    status TEXT NOT NULL DEFAULT 'active',
                    trigger_metric TEXT NOT NULL,
                    peak_pps REAL NOT NULL DEFAULT 0,
                    peak_bps REAL NOT NULL DEFAULT 0,
                    mitigation_summary TEXT NOT NULL DEFAULT '',
                    auto_rule_indices_json TEXT NOT NULL DEFAULT '[]',
                    started_at REAL NOT NULL,
                    resolved_at REAL
                );
                CREATE TABLE IF NOT EXISTS bgp_peers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    neighbor_address TEXT NOT NULL DEFAULT '',
                    local_asn INTEGER NOT NULL DEFAULT 65001,
                    peer_asn INTEGER NOT NULL DEFAULT 65000,
                    next_hop TEXT NOT NULL DEFAULT '192.0.2.1',
                    community TEXT NOT NULL DEFAULT '65001:666',
                    ebgp_multihop_ttl INTEGER NOT NULL DEFAULT 0,
                    families_json TEXT NOT NULL DEFAULT '["ipv4-unicast","ipv6-unicast","ipv4-flowspec","ipv6-flowspec"]',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_announced_at REAL,
                    announced_prefixes_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE IF NOT EXISTS cluster_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    url TEXT NOT NULL,
                    api_token TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'edge',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_sync_at REAL,
                    last_status TEXT NOT NULL DEFAULT 'never'
                );
                CREATE TABLE IF NOT EXISTS hw_offload_rules (
                    rule_index INTEGER PRIMARY KEY,
                    sw_if_index INTEGER NOT NULL DEFAULT 0,
                    nic_driver TEXT NOT NULL DEFAULT 'mlx5_core',
                    mode TEXT NOT NULL DEFAULT 'rte_flow',
                    status TEXT NOT NULL DEFAULT 'offloaded',
                    cli_cmd TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS flowspec_rule_links (
                    rule_index INTEGER PRIMARY KEY,
                    afi TEXT NOT NULL DEFAULT 'ipv4-flowspec',
                    nlri TEXT NOT NULL DEFAULT '',
                    spec_json TEXT NOT NULL,
                    target_peer_ids_json TEXT NOT NULL DEFAULT '[]',
                    created_at REAL NOT NULL
                );
                """
            )
            # Lightweight migration for pre-GoBGP-only SQLite databases
            bgp_cols = {r["name"] for r in cur.execute("PRAGMA table_info(bgp_peers)").fetchall()}
            if "neighbor_address" not in bgp_cols:
                cur.execute("ALTER TABLE bgp_peers ADD COLUMN neighbor_address TEXT NOT NULL DEFAULT ''")
                if "endpoint" in bgp_cols:
                    cur.execute("UPDATE bgp_peers SET neighbor_address = endpoint WHERE neighbor_address = ''")
            if "ebgp_multihop_ttl" not in bgp_cols:
                cur.execute("ALTER TABLE bgp_peers ADD COLUMN ebgp_multihop_ttl INTEGER NOT NULL DEFAULT 0")
            if "families_json" not in bgp_cols:
                cur.execute(
                    "ALTER TABLE bgp_peers ADD COLUMN families_json TEXT NOT NULL "
                    "DEFAULT '[\"ipv4-unicast\",\"ipv6-unicast\",\"ipv4-flowspec\",\"ipv6-flowspec\"]'"
                )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Users & API tokens (RBAC)
    # ------------------------------------------------------------------

    def upsert_user(self, username: str, password_hash: str, role: str = "operator") -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, role=excluded.role
                """,
                (username, password_hash, role, now),
            )
            self._conn.commit()
        return {"username": username, "role": role, "created_at": now}

    def get_user(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT username, password_hash, role, created_at FROM users WHERE username=?",
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, role, created_at FROM users ORDER BY username"
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_user(self, username: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM users WHERE username=?", (username,))
            self._conn.commit()
            return cur.rowcount > 0

    def create_api_token(self, name: str, role: str, created_by: str) -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"role must be one of {VALID_ROLES}")
        plaintext = f"facl_{secrets.token_urlsafe(24)}"
        prefix = plaintext[:12]
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO api_tokens (name, token_prefix, token_hash, role, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (name, prefix, _sha256(plaintext), role, created_by, now),
            )
            self._conn.commit()
            tid = int(cur.lastrowid or 0)
        return {
            "id": tid,
            "name": name,
            "token_prefix": prefix,
            "token": plaintext,
            "role": role,
            "created_by": created_by,
            "created_at": now,
        }

    def verify_api_token(self, plaintext: str) -> dict[str, Any] | None:
        if not plaintext:
            return None
        th = _sha256(plaintext)
        with self._lock:
            row = self._conn.execute(
                "SELECT id, name, role, created_by FROM api_tokens WHERE token_hash=?",
                (th,),
            ).fetchone()
            if not row:
                return None
            self._conn.execute(
                "UPDATE api_tokens SET last_used_at=? WHERE id=?",
                (time.time(), row["id"]),
            )
            self._conn.commit()
            return dict(row)

    def list_api_tokens(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, token_prefix, role, created_by, created_at, last_used_at "
                "FROM api_tokens ORDER BY id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_api_token(self, token_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM api_tokens WHERE id=?", (token_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Audit Log
    # ------------------------------------------------------------------

    def record_audit(
        self, actor: str, role: str, action: str, target: str = "", details: Any = None
    ) -> dict[str, Any]:
        ts = time.time()
        djson = json.dumps(details if details is not None else {}, separators=(",", ":"))
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO audit_log (ts, actor, role, action, target, details_json) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, actor, role, action, target, djson),
            )
            self._conn.commit()
            aid = int(cur.lastrowid or 0)
        return {
            "id": aid,
            "ts": ts,
            "actor": actor,
            "role": role,
            "action": action,
            "target": target,
            "details": details if details is not None else {},
        }

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, actor, role, action, target, details_json "
                "FROM audit_log ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            out = []
            for r in rows:
                out.append(
                    {
                        "id": r["id"],
                        "ts": r["ts"],
                        "actor": r["actor"],
                        "role": r["role"],
                        "action": r["action"],
                        "target": r["target"],
                        "details": json.loads(r["details_json"]),
                    }
                )
            return out

    # ------------------------------------------------------------------
    # Snapshots & Rollback + Desired State Persistence
    # ------------------------------------------------------------------

    def save_kv(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO kv_state (key, value_json, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (key, json.dumps(value, separators=(",", ":")), time.time()),
            )
            self._conn.commit()

    def load_kv(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM kv_state WHERE key=?", (key,)).fetchone()
            if not row:
                return default
            return json.loads(row["value_json"])

    def create_snapshot(
        self, name: str, actor: str, state: dict[str, Any], note: str = ""
    ) -> dict[str, Any]:
        ts = time.time()
        rules_count = len(state.get("rules", []))
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO snapshots (name, note, actor, created_at, rules_count, state_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (name, note, actor, ts, rules_count, json.dumps(state, separators=(",", ":"))),
            )
            self._conn.commit()
            sid = int(cur.lastrowid or 0)
        return {
            "id": sid,
            "name": name,
            "note": note,
            "actor": actor,
            "created_at": ts,
            "rules_count": rules_count,
        }

    def list_snapshots(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, note, actor, created_at, rules_count FROM snapshots ORDER BY id DESC LIMIT 100"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_snapshot(self, snap_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, name, note, actor, created_at, rules_count, state_json FROM snapshots WHERE id=?",
                (snap_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["state"] = json.loads(d.pop("state_json"))
            return d

    def delete_snapshot(self, snap_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM snapshots WHERE id=?", (snap_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # IP Set prefix tracking
    # ------------------------------------------------------------------

    def add_ipset_entry(self, set_name: str, prefix: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO ipset_entries (set_name, prefix, added_at) VALUES (?, ?, ?)",
                (set_name, prefix, time.time()),
            )
            self._conn.commit()

    def del_ipset_entry(self, set_name: str, prefix: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM ipset_entries WHERE set_name=? AND prefix=?",
                (set_name, prefix),
            )
            self._conn.commit()

    def clear_ipset_entries(self, set_name: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM ipset_entries WHERE set_name=?", (set_name,))
            self._conn.commit()

    def list_ipset_entries(self, set_name: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT prefix FROM ipset_entries WHERE set_name=? ORDER BY prefix",
                (set_name,),
            ).fetchall()
            return [str(r["prefix"]) for r in rows]

    # ------------------------------------------------------------------
    # Threat Feeds
    # ------------------------------------------------------------------

    def list_feeds(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM threat_feeds ORDER BY id DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["is_ip6"] = bool(d["is_ip6"])
                d["enabled"] = bool(d["enabled"])
                out.append(d)
            return out

    def get_feed(self, feed_id: int) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM threat_feeds WHERE id=?", (feed_id,)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["is_ip6"] = bool(d["is_ip6"])
            d["enabled"] = bool(d["enabled"])
            return d

    def upsert_feed(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO threat_feeds (name, url, ipset_name, is_ip6, interval_sec, enabled, inline_cidrs)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    url=excluded.url,
                    ipset_name=excluded.ipset_name,
                    is_ip6=excluded.is_ip6,
                    interval_sec=excluded.interval_sec,
                    enabled=excluded.enabled,
                    inline_cidrs=excluded.inline_cidrs
                """,
                (
                    str(data["name"]).strip(),
                    str(data.get("url", "")).strip(),
                    str(data["ipset_name"]).strip(),
                    1 if data.get("is_ip6") else 0,
                    int(data.get("interval_sec", 3600)),
                    1 if data.get("enabled", True) else 0,
                    str(data.get("inline_cidrs", "")),
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM threat_feeds WHERE name=?", (str(data["name"]).strip(),)
            ).fetchone()
            assert row is not None
            d = dict(row)
            d["is_ip6"] = bool(d["is_ip6"])
            d["enabled"] = bool(d["enabled"])
            return d

    def update_feed_sync(self, feed_id: int, status: str, count: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE threat_feeds SET last_sync_at=?, last_status=?, last_count=? WHERE id=?",
                (time.time(), status, count, feed_id),
            )
            self._conn.commit()

    def delete_feed(self, feed_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM threat_feeds WHERE id=?", (feed_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Protected VIPs & Incidents
    # ------------------------------------------------------------------

    def list_vips(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM vips ORDER BY id ASC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                for b in ("auto_mitigate", "syn_cookie_on_attack", "dns_tc_on_attack", "udp_knock_on_attack", "bgp_divert_enabled"):
                    d[b] = bool(d[b])
                out.append(d)
            return out

    def get_vip(self, vip_id: int) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM vips WHERE id=?", (vip_id,)).fetchone()
            if not r:
                return None
            d = dict(r)
            for b in ("auto_mitigate", "syn_cookie_on_attack", "dns_tc_on_attack", "udp_knock_on_attack", "bgp_divert_enabled"):
                d[b] = bool(d[b])
            return d

    def upsert_vip(self, data: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vips (
                    name, cidr, description, auto_mitigate, pps_threshold, bps_threshold,
                    drop_ratio_threshold, syn_cookie_on_attack, dns_tc_on_attack,
                    udp_knock_on_attack, bgp_divert_enabled, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    cidr=excluded.cidr,
                    description=excluded.description,
                    auto_mitigate=excluded.auto_mitigate,
                    pps_threshold=excluded.pps_threshold,
                    bps_threshold=excluded.bps_threshold,
                    drop_ratio_threshold=excluded.drop_ratio_threshold,
                    syn_cookie_on_attack=excluded.syn_cookie_on_attack,
                    dns_tc_on_attack=excluded.dns_tc_on_attack,
                    udp_knock_on_attack=excluded.udp_knock_on_attack,
                    bgp_divert_enabled=excluded.bgp_divert_enabled
                """,
                (
                    str(data["name"]).strip(),
                    str(data["cidr"]).strip(),
                    str(data.get("description", "")).strip(),
                    1 if data.get("auto_mitigate") else 0,
                    float(data.get("pps_threshold", 50000)),
                    float(data.get("bps_threshold", 100000000)),
                    float(data.get("drop_ratio_threshold", 0.25)),
                    1 if data.get("syn_cookie_on_attack", True) else 0,
                    1 if data.get("dns_tc_on_attack", False) else 0,
                    1 if data.get("udp_knock_on_attack", False) else 0,
                    1 if data.get("bgp_divert_enabled", False) else 0,
                    str(data.get("status", "normal")),
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM vips WHERE name=?", (str(data["name"]).strip(),)
            ).fetchone()
            assert row is not None
            return self.get_vip(int(row["id"]))  # type: ignore[return-value]

    def set_vip_status(self, vip_id: int, status: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE vips SET status=? WHERE id=?", (status, vip_id))
            self._conn.commit()

    def delete_vip(self, vip_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM vips WHERE id=?", (vip_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def create_incident(
        self,
        vip_id: int | None,
        vip_name: str,
        severity: str,
        trigger_metric: str,
        peak_pps: float,
        peak_bps: float,
        mitigation_summary: str,
        auto_rule_indices: list[int] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO incidents (
                    vip_id, vip_name, severity, status, trigger_metric, peak_pps, peak_bps,
                    mitigation_summary, auto_rule_indices_json, started_at
                )
                VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)
                """,
                (
                    vip_id,
                    vip_name,
                    severity,
                    trigger_metric,
                    peak_pps,
                    peak_bps,
                    mitigation_summary,
                    json.dumps(auto_rule_indices or []),
                    now,
                ),
            )
            self._conn.commit()
            iid = int(cur.lastrowid or 0)
            return self.get_incident(iid)  # type: ignore[return-value]

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["auto_rule_indices"] = json.loads(d.pop("auto_rule_indices_json"))
            return d

    def list_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (max(1, min(limit, 200)),)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["auto_rule_indices"] = json.loads(d.pop("auto_rule_indices_json"))
                out.append(d)
            return out

    def resolve_incident(self, incident_id: int) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute(
                "UPDATE incidents SET status='resolved', resolved_at=? WHERE id=?",
                (time.time(), incident_id),
            )
            self._conn.commit()
            return self.get_incident(incident_id)

    # ------------------------------------------------------------------
    # GoBGP Neighbors (Unicast Diversion & RFC 8955/8956 FlowSpec)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_bgp_peer(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        d["announced_prefixes"] = json.loads(d.pop("announced_prefixes_json"))
        d["families"] = json.loads(d.pop("families_json"))
        d.pop("daemon_type", None)
        d.pop("endpoint", None)
        return d

    def list_bgp_peers(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM bgp_peers ORDER BY id ASC").fetchall()
            return [self._row_to_bgp_peer(r) for r in rows]

    def get_bgp_peer(self, peer_id: int) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM bgp_peers WHERE id=?", (peer_id,)).fetchone()
            return self._row_to_bgp_peer(r) if r else None

    def upsert_bgp_peer(self, data: dict[str, Any]) -> dict[str, Any]:
        raw_addr = str(data.get("neighbor_address") or data.get("endpoint") or "").strip()
        if raw_addr.count(":") == 1 and "." in raw_addr:
            # Strip legacy host:port format for IPv4
            raw_addr = raw_addr.split(":", 1)[0].strip()
        families = data.get("families")
        if not isinstance(families, list) or not families:
            families = ["ipv4-unicast", "ipv6-unicast", "ipv4-flowspec", "ipv6-flowspec"]
        families = [str(f).strip() for f in families if str(f).strip()]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO bgp_peers (
                    name, neighbor_address, local_asn, peer_asn, next_hop,
                    community, ebgp_multihop_ttl, families_json, enabled
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    neighbor_address=excluded.neighbor_address,
                    local_asn=excluded.local_asn,
                    peer_asn=excluded.peer_asn,
                    next_hop=excluded.next_hop,
                    community=excluded.community,
                    ebgp_multihop_ttl=excluded.ebgp_multihop_ttl,
                    families_json=excluded.families_json,
                    enabled=excluded.enabled
                """,
                (
                    str(data["name"]).strip(),
                    raw_addr,
                    int(data.get("local_asn", 65001)),
                    int(data.get("peer_asn", 65000)),
                    str(data.get("next_hop", "192.0.2.1")).strip(),
                    str(data.get("community", "65001:666")).strip(),
                    max(0, int(data.get("ebgp_multihop_ttl", 0))),
                    json.dumps(families),
                    1 if data.get("enabled", True) else 0,
                ),
            )
            self._conn.commit()
            r = self._conn.execute("SELECT * FROM bgp_peers WHERE name=?", (str(data["name"]).strip(),)).fetchone()
            assert r is not None
            return self._row_to_bgp_peer(r)

    def update_bgp_announced(self, peer_id: int, prefixes: list[str]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE bgp_peers SET announced_prefixes_json=?, last_announced_at=? WHERE id=?",
                (json.dumps(prefixes), time.time(), peer_id),
            )
            self._conn.commit()

    def delete_bgp_peer(self, peer_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM bgp_peers WHERE id=?", (peer_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # GoBGP FlowSpec <-> VPP Rule Link Tracking
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_flowspec_link(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "rule_index": int(r["rule_index"]),
            "afi": str(r["afi"]),
            "nlri": str(r["nlri"]),
            "spec": json.loads(r["spec_json"]),
            "target_peer_ids": json.loads(r["target_peer_ids_json"]),
            "created_at": float(r["created_at"]),
        }

    def link_flowspec_rule(
        self,
        rule_index: int,
        spec: dict[str, Any],
        *,
        afi: str = "ipv4-flowspec",
        nlri: str = "",
        target_peer_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        t_ids = sorted({int(i) for i in (target_peer_ids or []) if int(i) > 0})
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO flowspec_rule_links (rule_index, afi, nlri, spec_json, target_peer_ids_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_index) DO UPDATE SET
                    afi=excluded.afi,
                    nlri=excluded.nlri,
                    spec_json=excluded.spec_json,
                    target_peer_ids_json=excluded.target_peer_ids_json,
                    created_at=excluded.created_at
                """,
                (
                    int(rule_index),
                    afi,
                    nlri,
                    json.dumps(spec, separators=(",", ":")),
                    json.dumps(t_ids),
                    now,
                ),
            )
            self._conn.commit()
        return {
            "rule_index": int(rule_index),
            "afi": afi,
            "nlri": nlri,
            "spec": spec,
            "target_peer_ids": t_ids,
            "created_at": now,
        }

    def get_flowspec_link(self, rule_index: int) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM flowspec_rule_links WHERE rule_index=?", (int(rule_index),)
            ).fetchone()
            return self._row_to_flowspec_link(r) if r else None

    def list_flowspec_links(self) -> dict[int, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM flowspec_rule_links").fetchall()
            return {int(r["rule_index"]): self._row_to_flowspec_link(r) for r in rows}

    def unlink_flowspec_rule(self, rule_index: int) -> dict[str, Any] | None:
        with self._lock:
            existing = self.get_flowspec_link(rule_index)
            if existing is not None:
                self._conn.execute("DELETE FROM flowspec_rule_links WHERE rule_index=?", (int(rule_index),))
                self._conn.commit()
            return existing

    def clear_flowspec_links(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM flowspec_rule_links").fetchall()
            links = [self._row_to_flowspec_link(r) for r in rows]
            if links:
                self._conn.execute("DELETE FROM flowspec_rule_links")
                self._conn.commit()
            return links

    def remap_flowspec_rules(self, remapped: dict[int, int]) -> None:
        """Update stored rule_index keys when VPP hitlessly re-indexes moved/edited rules."""
        if not remapped:
            return
        with self._lock:
            to_reinsert: list[tuple[int, dict[str, Any]]] = []
            for old_idx, new_idx in remapped.items():
                if old_idx == new_idx:
                    continue
                existing = self.get_flowspec_link(old_idx)
                if existing is not None:
                    self._conn.execute("DELETE FROM flowspec_rule_links WHERE rule_index=?", (int(old_idx),))
                    to_reinsert.append((int(new_idx), existing))
            for new_idx, link in to_reinsert:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO flowspec_rule_links
                        (rule_index, afi, nlri, spec_json, target_peer_ids_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_idx,
                        link["afi"],
                        link["nlri"],
                        json.dumps(link["spec"], separators=(",", ":")),
                        json.dumps(link["target_peer_ids"]),
                        link["created_at"],
                    ),
                )
            if to_reinsert:
                self._conn.commit()

    # ------------------------------------------------------------------
    # Multi-Node Cluster Registry
    # ------------------------------------------------------------------

    def list_cluster_nodes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM cluster_nodes ORDER BY id ASC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["enabled"] = bool(d["enabled"])
                d["has_token"] = bool(d["api_token"])
                d["api_token"] = ""  # never leak secret token in list
                out.append(d)
            return out

    def list_cluster_nodes_with_secrets(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM cluster_nodes WHERE enabled=1 ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def upsert_cluster_node(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cluster_nodes (name, url, api_token, role, enabled)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    url=excluded.url,
                    api_token=CASE WHEN excluded.api_token != '' THEN excluded.api_token ELSE cluster_nodes.api_token END,
                    role=excluded.role,
                    enabled=excluded.enabled
                """,
                (
                    str(data["name"]).strip(),
                    str(data["url"]).strip().rstrip("/"),
                    str(data.get("api_token", "")).strip(),
                    str(data.get("role", "edge")).strip(),
                    1 if data.get("enabled", True) else 0,
                ),
            )
            self._conn.commit()
            r = self._conn.execute("SELECT * FROM cluster_nodes WHERE name=?", (str(data["name"]).strip(),)).fetchone()
            assert r is not None
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            d["has_token"] = bool(d["api_token"])
            d["api_token"] = ""
            return d

    def update_cluster_node_status(self, node_id: int, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE cluster_nodes SET last_sync_at=?, last_status=? WHERE id=?",
                (time.time(), status, node_id),
            )
            self._conn.commit()

    def delete_cluster_node(self, node_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM cluster_nodes WHERE id=?", (node_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # NIC Hardware Offload (rte_flow / vnet_flow)
    # ------------------------------------------------------------------

    def list_hw_offloads(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM hw_offload_rules ORDER BY rule_index ASC").fetchall()
            return [dict(r) for r in rows]

    def set_hw_offload(
        self, rule_index: int, sw_if_index: int, nic_driver: str, mode: str, status: str, cli_cmd: str
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO hw_offload_rules (rule_index, sw_if_index, nic_driver, mode, status, cli_cmd, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_index) DO UPDATE SET
                    sw_if_index=excluded.sw_if_index,
                    nic_driver=excluded.nic_driver,
                    mode=excluded.mode,
                    status=excluded.status,
                    cli_cmd=excluded.cli_cmd,
                    updated_at=excluded.updated_at
                """,
                (rule_index, sw_if_index, nic_driver, mode, status, cli_cmd, now),
            )
            self._conn.commit()
            return {
                "rule_index": rule_index,
                "sw_if_index": sw_if_index,
                "nic_driver": nic_driver,
                "mode": mode,
                "status": status,
                "cli_cmd": cli_cmd,
                "updated_at": now,
            }

    def remove_hw_offload(self, rule_index: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM hw_offload_rules WHERE rule_index=?", (rule_index,))
            self._conn.commit()
            return cur.rowcount > 0
