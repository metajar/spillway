# SPDX-License-Identifier: Apache-2.0
"""Threaded HTTP server & JSON REST API for the Spillway Web UI (v2.0.0)."""

from __future__ import annotations

import ipaddress
import json
import mimetypes
import re
import socket
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .auth import AuthManager, AuthPrincipal, hash_password
from .backend import BackendError, DuplicateRuleError, FastACLBackend, NotFoundError
from .gobgp import GoBGPClient, GoBGPError, MockGoBGPClient, build_gobgp_flowspec_args
from .intelligence import (
    check_hw_offload_eligibility,
    evaluate_vip_anomalies,
    ingest_bgp_flowspec_json,
    render_prometheus_metrics,
    resolve_incident_and_withdraw,
    sync_cluster_fleet,
    sync_flowspec_from_gobgp,
    sync_threat_feed,
)
from .models import (
    RULE_TEMPLATES,
    ActionSpec,
    RuleSpec,
    ValidationError,
    expand_cidr_list,
    format_cli_rule,
    parse_cli_script,
)
from .playground import analyze_signature_diff, evaluate_packet
from .storage import VALID_ROLES, ControlPlaneStore

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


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
    ) -> None:
        self.backend = backend
        self.store = store if store is not None else ControlPlaneStore(":memory:")
        self.gobgp: GoBGPClient = gobgp if gobgp is not None else MockGoBGPClient()
        self.auth = auth
        self.auth.attach_store(self.store)
        self.secure_cookies = secure_cookies
        self.static_dir = static_dir.resolve()
        host = server_address[0]
        if ":" in host:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, FastACLRequestHandler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

    def persist_desired_state(self) -> None:
        try:
            ipsets = self.backend.list_ipsets()
            entries_map = {s["name"]: self.store.list_ipset_entries(s["name"]) for s in ipsets}
            state = self.backend.export_state(ipset_entries_map=entries_map)
            self.store.save_kv("desired_state", state)
        except Exception:
            pass

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="fastacl-webui-http", daemon=True)
        t.start()
        return t


class FastACLRequestHandler(BaseHTTPRequestHandler):
    """HTTP request router for static SPA assets, Prometheus /metrics, and authenticated REST API."""

    protocol_version = "HTTP/1.1"
    server: FastACLWebServer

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
    ) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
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

    def _read_json_body(self) -> Any:
        length_str = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(length_str)
        except ValueError as exc:
            raise ValidationError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValidationError(f"Request body too large (max {MAX_BODY_BYTES} bytes)")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValidationError(f"Invalid JSON payload: {exc}") from exc

    def _require_auth(self) -> AuthPrincipal | None:
        principal = self.server.auth.authenticate_principal(self.headers)
        if principal is None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
            return None
        return principal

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
        clean = rel_path.lstrip("/")
        if not clean:
            clean = "index.html"
        target = (self.server.static_dir / clean).resolve()
        try:
            target.relative_to(self.server.static_dir)
        except ValueError:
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

        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        cache = "public, max-age=31536000, immutable" if target.suffix == ".woff2" else "no-cache"
        self.send_header("Cache-Control", cache)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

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
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        try:
            # Prometheus /metrics endpoint (requires Cookie, Basic, or Bearer auth)
            if method == "GET" and path in ("/metrics", "/api/metrics"):
                principal = self._require_auth()
                if principal is None:
                    return
                text = render_prometheus_metrics(self.server.backend, self.server.store)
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
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if method == "GET" and path == "/api/auth/me":
                principal = self.server.auth.authenticate_principal(self.headers)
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
                body = self._read_json_body()
                if not isinstance(body, dict):
                    raise ValidationError("Expected JSON object with username and password")
                username = str(body.get("username", ""))
                password = str(body.get("password", ""))
                principal = self.server.auth.verify_user(username, password)
                if principal is None:
                    self._send_error_json(HTTPStatus.UNAUTHORIZED, "Invalid username or password")
                    return
                token = self.server.auth.create_session_token(principal.username, principal.role)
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

            self._dispatch_authed_api(method, path, query, principal)

        except ValidationError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except DuplicateRuleError as exc:
            self._send_error_json(HTTPStatus.CONFLICT, str(exc))
        except NotFoundError as exc:
            self._send_error_json(HTTPStatus.NOT_FOUND, str(exc))
        except (BackendError, GoBGPError) as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, str(exc))
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"Internal server error: {exc}")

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
            fs_links = store.list_flowspec_links()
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
            links = store.clear_flowspec_links()
            withdrawn_fs = 0
            for lk in links:
                try:
                    self.server.gobgp.withdraw_flowspec(lk["spec"])
                    withdrawn_fs += 1
                except Exception:
                    pass
            self.server.persist_desired_state()
            self._audit(principal, "rule.delete_all", "*", {"flowspec_withdrawn": withdrawn_fs})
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
            script = str(body.get("script", "")) if isinstance(body, dict) else ""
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
            script = str(body.get("script", "")) if isinstance(body, dict) else ""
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
                str(body.get("cidrs", "")),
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
            res = backend.delete_rules_bulk(indices)
            withdrawn_fs = 0
            for ri in res["deleted"]:
                store.remove_hw_offload(ri)
                lk = store.unlink_flowspec_rule(ri)
                if lk is not None:
                    try:
                        self.server.gobgp.withdraw_flowspec(lk["spec"])
                        withdrawn_fs += 1
                    except Exception:
                        pass
            res["flowspec_withdrawn"] = withdrawn_fs
            self.server.persist_desired_state()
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
            if "ordered_indices" in body:
                raw_seq = body["ordered_indices"]
                if not isinstance(raw_seq, list) or not all(
                    isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in raw_seq
                ):
                    raise ValidationError("ordered_indices must be a list of non-negative integers")
                start = int(body.get("start", 10))
                step = int(body.get("step", 10))
                if start < 0 or step < 1:
                    raise ValidationError("start must be >= 0 and step must be >= 1")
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

            store.remap_flowspec_rules(res.get("remapped") or {})
            self.server.persist_desired_state()
            self._audit(principal, "rule.reorder", f"moved {res['moved']}")
            id_to_name, _, _ = self._ipset_maps()
            fs_links = store.list_flowspec_links()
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
            rules = backend.list_rules()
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
            store.remap_flowspec_rules({rule_index: rec.rule_index})
            self.server.persist_desired_state()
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
                rec = backend.update_rule(rule_index, spec)
                store.remap_flowspec_rules({rule_index: rec.rule_index})
                self.server.persist_desired_state()
                self._audit(principal, "rule.update", f"rule#{rule_index} -> rule#{rec.rule_index}")
                self._send_json(HTTPStatus.OK, {"rule": rec.to_dict()})
                return
            if method == "DELETE":
                if not self._require_role(principal, "operator"):
                    return
                backend.delete_rule(rule_index)
                store.remove_hw_offload(rule_index)
                fs_withdrawn = False
                fs_link = store.unlink_flowspec_rule(rule_index)
                if fs_link is not None:
                    try:
                        self.server.gobgp.withdraw_flowspec(fs_link["spec"])
                        fs_withdrawn = True
                    except Exception:
                        pass
                self.server.persist_desired_state()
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
            backend.set_interface(sw_if_index, bool(body["enable"]))
            self._audit(principal, "interface.toggle", f"sw_if#{sw_if_index}", {"enable": bool(body["enable"])})
            self._send_json(
                HTTPStatus.OK,
                {"sw_if_index": sw_if_index, "fastacl_enabled": bool(body["enable"])},
            )
            return

        # Engine status & toggles
        if method == "GET" and path == "/api/engine":
            self._send_json(HTTPStatus.OK, backend.get_engine_status())
            return

        if method == "POST" and path == "/api/engine/rule-stats":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or "enable" not in body:
                raise ValidationError("Expected JSON object with boolean 'enable'")
            backend.set_rule_stats(bool(body["enable"]))
            self._audit(principal, "engine.rule_stats", str(bool(body["enable"])))
            self._send_json(HTTPStatus.OK, {"rule_stats_enabled": bool(body["enable"])})
            return

        if method == "POST" and path == "/api/engine/psample":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or "enable" not in body:
                raise ValidationError("Expected JSON object with boolean 'enable'")
            backend.set_psample(bool(body["enable"]))
            self._audit(principal, "engine.psample", str(bool(body["enable"])))
            self._send_json(HTTPStatus.OK, {"psample_enabled": bool(body["enable"])})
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
            created = backend.create_ipset(str(body["name"]), is_ip6=bool(body.get("is_ip6", False)))
            for pfx in body.get("entries", []) or []:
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
            is_add = bool(body.get("is_add", True))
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

        m_feed_sync = re.fullmatch(r"/api/feeds/(\d+)/sync", path)
        if m_feed_sync and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            fid = int(m_feed_sync.group(1))
            feed = store.get_feed(fid)
            if feed is None:
                raise NotFoundError(f"Feed #{fid} not found")
            res = sync_threat_feed(feed, backend, store)
            self.server.persist_desired_state()
            self._audit(principal, "feed.sync", feed["name"], res)
            self._send_json(HTTPStatus.OK, res)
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
                tunnel_decap=bool(body.get("tunnel_decap", scrub.get("tunnel_decap_enabled", False))),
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
                proto=int(body["proto"]) if body.get("proto") not in (None, "") else None,
                dst_port=int(body["dst_port"]) if body.get("dst_port") not in (None, "") else None,
                order=int(body.get("order", 95)),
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
            entries_map = {s["name"]: store.list_ipset_entries(s["name"]) for s in backend.list_ipsets()}
            state = backend.export_state(ipset_entries_map=entries_map)
            snap = store.create_snapshot(name, principal.username, state, note=note)
            self._audit(principal, "snapshot.create", name, {"rules_count": snap["rules_count"]})
            self._send_json(HTTPStatus.CREATED, {"snapshot": snap})
            return

        m_snap_res = re.fullmatch(r"/api/snapshots/(\d+)/restore", path)
        if m_snap_res and method == "POST":
            if not self._require_role(principal, "operator"):
                return
            sid = int(m_snap_res.group(1))
            snap = store.get_snapshot(sid)
            if snap is None:
                raise NotFoundError(f"Snapshot #{sid} not found")
            res = backend.restore_state(snap["state"])
            for sdef in snap["state"].get("ipsets", []):
                store.clear_ipset_entries(sdef["name"])
                for pfx in sdef.get("entries", []):
                    store.add_ipset_entry(sdef["name"], pfx)
            self.server.persist_desired_state()
            self._audit(principal, "snapshot.restore", snap["name"], res)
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
            self.server.persist_desired_state()
            self._audit(principal, "persistence.save", store.db_path)
            self._send_json(HTTPStatus.OK, {"saved": True, "db_path": store.db_path})
            return

        if method == "POST" and path == "/api/persistence/restore":
            if not self._require_role(principal, "operator"):
                return
            saved = store.load_kv("desired_state")
            if not saved:
                raise NotFoundError("No saved desired state in database")
            res = backend.restore_state(saved)
            self._audit(principal, "persistence.restore", store.db_path, res)
            self._send_json(HTTPStatus.OK, res)
            return

        # Audit Log
        if method == "GET" and path == "/api/audit":
            limit = int(query.get("limit", ["100"])[0])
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
            if not store.delete_vip(vid):
                raise NotFoundError(f"VIP #{vid} not found")
            self._audit(principal, "vip.delete", f"vip#{vid}")
            self._send_json(HTTPStatus.OK, {"deleted": vid})
            return

        if method == "POST" and path == "/api/anomaly/evaluate":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            sim = body.get("simulated_telemetry") if isinstance(body, dict) else None
            res = evaluate_vip_anomalies(backend, store, gobgp=self.server.gobgp, simulated_telemetry=sim)
            if res["new_incidents"]:
                self.server.persist_desired_state()
                self._audit(principal, "anomaly.triggered", f"{len(res['new_incidents'])} incident(s)")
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

            peer = store.upsert_bgp_peer(body)
            live_synced = False
            live_error: str | None = None
            if peer["enabled"]:
                try:
                    # Replace existing neighbor in gobgpd if updating
                    try:
                        gobgp.delete_neighbor(addr)
                    except GoBGPError:
                        pass
                    gobgp.add_neighbor(
                        addr,
                        peer["peer_asn"],
                        local_asn=peer["local_asn"],
                        families=peer["families"],
                        ebgp_multihop_ttl=peer["ebgp_multihop_ttl"],
                    )
                    gobgp.sync_peer_export_policy(store.list_bgp_peers())
                    live_synced = True
                except GoBGPError as exc:
                    live_error = str(exc)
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
            if existing.get("neighbor_address"):
                try:
                    gobgp.delete_neighbor(existing["neighbor_address"])
                except GoBGPError:
                    pass
            store.delete_bgp_peer(pid)
            try:
                gobgp.sync_peer_export_policy(store.list_bgp_peers())
            except GoBGPError:
                pass
            self._audit(principal, "bgp.peer_delete", existing["name"])
            self._send_json(HTTPStatus.OK, {"deleted": pid})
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

            peer_id = int(body.get("peer_id", 0) or 0)
            peers_by_id = {p["id"]: p for p in store.list_bgp_peers()}
            peer = peers_by_id.get(peer_id) or (next(iter(peers_by_id.values())) if peers_by_id else None)

            nh = str(body.get("next_hop") or (peer["next_hop"] if peer else "192.0.2.1")).strip()
            comm = str(body.get("community") if body.get("community") is not None else (peer["community"] if peer else "65001:666")).strip()
            raw_targets = body.get("target_peer_ids")
            target_peer_ids: list[int] | None = (
                [int(x) for x in raw_targets if int(x) > 0] if isinstance(raw_targets, list) else None
            )

            if action == "announce":
                res = gobgp.announce_prefix(cidr, nexthop=nh, community=comm, target_peer_ids=target_peer_ids)
            else:
                res = gobgp.withdraw_prefix(cidr)

            if peer is not None:
                cur = list(peer.get("announced_prefixes", []))
                if action == "announce" and cidr not in cur:
                    cur.append(cidr)
                elif action == "withdraw":
                    cur = [p for p in cur if p != cidr]
                store.update_bgp_announced(peer["id"], cur)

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
                [int(x) for x in raw_targets if int(x) > 0] if isinstance(raw_targets, list) else None
            )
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
            res = gobgp.withdraw_flowspec(body)
            removed_local: list[int] = []
            try:
                target_key = build_gobgp_flowspec_args(body)
                for ri, lk in list(store.list_flowspec_links().items()):
                    try:
                        if build_gobgp_flowspec_args(lk["spec"]) == target_key:
                            store.unlink_flowspec_rule(ri)
                            try:
                                backend.delete_rule(ri)
                                removed_local.append(ri)
                            except NotFoundError:
                                pass
                    except Exception:
                        pass
            except Exception:
                pass
            if removed_local:
                self.server.persist_desired_state()
            self._audit(principal, "bgp.flowspec_withdraw", res["afi"], {"removed_local": removed_local, **res})
            self._send_json(
                HTTPStatus.OK,
                {
                    "result": res,
                    "removed_local_rules": removed_local,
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
            gobgp_announced = 0
            if body.get("announce_gobgp"):
                raw_items = body.get("rules") if isinstance(body.get("rules"), list) else [body]
                for item in raw_items:
                    gobgp.announce_flowspec(item)
                    gobgp_announced += 1
            res["gobgp_announced"] = gobgp_announced
            self.server.persist_desired_state()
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

        if method == "POST" and path == "/api/cluster/sync":
            if not self._require_role(principal, "admin"):
                return
            res = sync_cluster_fleet(backend, store)
            self._audit(principal, "cluster.sync", f"{res['pushed_nodes']} node(s)", res)
            self._send_json(HTTPStatus.OK, res)
            return

        if method == "POST" and path == "/api/cluster/receive":
            if not self._require_role(principal, "operator"):
                return
            body = self._read_json_body()
            state = body.get("state") if isinstance(body, dict) else None
            if not isinstance(state, dict):
                raise ValidationError("Expected {state: ...}")
            res = backend.restore_state(state)
            self.server.persist_desired_state()
            self._audit(principal, "cluster.receive", f"{res['restored_rules']} rules")
            self._send_json(HTTPStatus.OK, res)
            return

        # NIC Hardware Offload (rte_flow / vnet_flow)
        if method == "GET" and path == "/api/offload":
            rules = backend.list_rules()
            offloaded = {o["rule_index"]: o for o in store.list_hw_offloads()}
            items = []
            for r in rules:
                elig, reason, cli = check_hw_offload_eligibility(r)
                st = offloaded.get(r.rule_index)
                items.append(
                    {
                        "rule_index": r.rule_index,
                        "order": r.order,
                        "action": r.action.type,
                        "eligible": elig,
                        "reason": reason,
                        "cli_cmd": cli,
                        "offloaded": st is not None,
                        "offload_info": st,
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
            sw_if = int(body.get("sw_if_index", 1)) if isinstance(body, dict) else 1
            driver = str(body.get("nic_driver", "mlx5_core")) if isinstance(body, dict) else "mlx5_core"
            info = store.set_hw_offload(ri, sw_if, driver, "rte_flow", "offloaded", cli)
            self._audit(principal, "offload.promote", f"rule#{ri}", info)
            self._send_json(HTTPStatus.OK, {"rule_index": ri, "offloaded": True, "offload_info": info})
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
            if not isinstance(body, dict) or not body.get("username") or not body.get("password"):
                raise ValidationError("username and password are required")
            role = str(body.get("role", "operator")).strip().lower()
            if role not in VALID_ROLES:
                raise ValidationError(f"role must be one of {VALID_ROLES}")
            u = store.upsert_user(
                str(body["username"]).strip(),
                hash_password(str(body["password"])),
                role=role,
            )
            self._audit(principal, "user.upsert", u["username"], {"role": role})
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
