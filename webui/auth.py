# SPDX-License-Identifier: Apache-2.0
"""Authentication & RBAC helpers (Basic Auth, signed HttpOnly session cookies, and Bearer API tokens)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .storage import ControlPlaneStore

SESSION_COOKIE_NAME = "spillway_session"
DEFAULT_SESSION_TTL = 12 * 3600  # 12 hours
ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}


@dataclass(frozen=True)
class AuthPrincipal:
    username: str
    role: str = "admin"
    auth_type: str = "session"  # "session" | "basic" | "token"

    def has_role(self, required: str) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK.get(required, 99)


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    """Hash a password with scrypt into a self-contained string: scrypt$<salt_hex>$<dk_hex>."""
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Verify a plaintext password against a scrypt$ or pbkdf2_sha256$ hash, or constant-time plain."""
    if stored.startswith("scrypt$"):
        parts = stored.split("$")
        if len(parts) != 3:
            return False
        _, salt_hex, dk_hex = parts
        try:
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(dk_hex)
        except ValueError:
            return False
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)

    if stored.startswith("pbkdf2_sha256$"):
        parts = stored.split("$")
        if len(parts) != 4:
            return False
        _, iter_s, salt_hex, dk_hex = parts
        try:
            iterations = int(iter_s)
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(dk_hex)
        except ValueError:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=len(expected))
        return hmac.compare_digest(actual, expected)

    return hmac.compare_digest(password.encode("utf-8"), stored.encode("utf-8"))


class AuthManager:
    """Username/password + RBAC verifier supporting signed cookies, HTTP Basic, and Bearer API tokens."""

    def __init__(
        self,
        username: str,
        password: str | None = None,
        *,
        password_hash: str | None = None,
        secret_key: str | None = None,
        session_ttl: int = DEFAULT_SESSION_TTL,
        store: ControlPlaneStore | None = None,
    ) -> None:
        if not username:
            raise ValueError("username must not be empty")
        if password_hash is not None:
            self._password_hash = password_hash
        elif password is not None:
            self._password_hash = hash_password(password)
        else:
            raise ValueError("either password or password_hash must be provided")

        self.username = username
        self.session_ttl = session_ttl
        self.store = store
        self._secret = (
            secret_key.encode("utf-8") if secret_key else secrets.token_bytes(32)
        )
        if self.store is not None and self.store.get_user(self.username) is None:
            self.store.upsert_user(self.username, self._password_hash, role="admin")

    def attach_store(self, store: ControlPlaneStore) -> None:
        self.store = store
        if store.get_user(self.username) is None:
            store.upsert_user(self.username, self._password_hash, role="admin")

    def verify_user(self, username: str, password: str) -> AuthPrincipal | None:
        if self.store is not None:
            u = self.store.get_user(username)
            if u is not None and verify_password(password, u["password_hash"]):
                return AuthPrincipal(username=u["username"], role=u["role"], auth_type="basic")
        user_ok = hmac.compare_digest(username.encode("utf-8"), self.username.encode("utf-8"))
        pass_ok = verify_password(password, self._password_hash)
        if user_ok and pass_ok:
            return AuthPrincipal(username=self.username, role="admin", auth_type="basic")
        return None

    def verify_credentials(self, username: str, password: str) -> bool:
        return self.verify_user(username, password) is not None

    def _sign(self, payload_b64: str) -> str:
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")

    def create_session_token(self, username: str, role: str = "admin") -> str:
        now = int(time.time())
        payload = {
            "u": username,
            "r": role,
            "iat": now,
            "exp": now + self.session_ttl,
            "nonce": secrets.token_hex(8),
        }
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        payload_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = self._sign(payload_b64)
        return f"{payload_b64}.{sig}"

    def verify_session_token(self, token: str) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        parts = token.split(".", 1)
        if len(parts) != 2:
            return None
        payload_b64, sig = parts
        expected_sig = self._sign(payload_b64)
        if not hmac.compare_digest(sig, expected_sig):
            return None
        try:
            pad = "=" * (-len(payload_b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        u = data.get("u")
        if u != self.username:
            if self.store is None or self.store.get_user(str(u)) is None:
                return None
        exp = data.get("exp", 0)
        if not isinstance(exp, (int, float)) or time.time() > exp:
            return None
        return data

    def authenticate_principal(self, headers: Any) -> AuthPrincipal | None:
        """Check Cookie session, Bearer API token, then HTTP Basic Auth."""
        cookie_hdr = headers.get("Cookie")
        if cookie_hdr:
            cookie: SimpleCookie = SimpleCookie()
            try:
                cookie.load(cookie_hdr)
            except Exception:
                pass
            morsel = cookie.get(SESSION_COOKIE_NAME)
            if morsel is not None:
                session = self.verify_session_token(morsel.value)
                if session is not None:
                    u = str(session["u"])
                    role = str(session.get("r", "admin"))
                    if self.store is not None:
                        rec = self.store.get_user(u)
                        if rec is not None:
                            role = rec["role"]
                    return AuthPrincipal(username=u, role=role, auth_type="session")

        auth_hdr = headers.get("Authorization")
        if auth_hdr and auth_hdr.startswith("Bearer "):
            tok = auth_hdr[7:].strip()
            if self.store is not None:
                info = self.store.verify_api_token(tok)
                if info is not None:
                    return AuthPrincipal(
                        username=f"token:{info['name']}",
                        role=str(info["role"]),
                        auth_type="token",
                    )

        if auth_hdr and auth_hdr.startswith("Basic "):
            b64_part = auth_hdr[6:].strip()
            try:
                decoded = base64.b64decode(b64_part).decode("utf-8")
            except Exception:
                return None
            if ":" not in decoded:
                return None
            user, pwd = decoded.split(":", 1)
            return self.verify_user(user, pwd)

        return None

    def authenticate_headers(self, headers: Any) -> str | None:
        """Backwards-compatible helper returning username or None."""
        p = self.authenticate_principal(headers)
        return p.username if p is not None else None

    def build_session_cookie(self, token: str, *, secure: bool = False) -> str:
        parts = [
            f"{SESSION_COOKIE_NAME}={token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            f"Max-Age={self.session_ttl}",
        ]
        if secure:
            parts.append("Secure")
        return "; ".join(parts)

    def build_logout_cookie(self, *, secure: bool = False) -> str:
        parts = [
            f"{SESSION_COOKIE_NAME}=",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0",
        ]
        if secure:
            parts.append("Secure")
        return "; ".join(parts)
