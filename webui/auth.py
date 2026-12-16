# SPDX-License-Identifier: Apache-2.0
"""Authentication & RBAC helpers (Basic Auth, signed HttpOnly session cookies, and Bearer API tokens)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .storage import ControlPlaneStore

SESSION_COOKIE_NAME = "spillway_session"
DEFAULT_SESSION_TTL = 12 * 3600  # 12 hours
ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}
_MAX_SESSIONS = 4096
_BASIC_CACHE_TTL = 60.0  # seconds a successful Basic verification is remembered
_BASIC_CACHE_MAX = 1024
PASSWORD_WORKERS = 4
_PASSWORD_WORKERS = threading.BoundedSemaphore(PASSWORD_WORKERS)


@dataclass(frozen=True)
class AuthPrincipal:
    username: str
    role: str = "admin"
    auth_type: str = "session"  # "session" | "basic" | "token"
    credential: str | None = field(default=None, repr=False, compare=False)

    def has_role(self, required: str) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK.get(required, 99)


def _scrypt(password: bytes, salt: bytes, *, legacy: bool = False) -> bytes:
    with _PASSWORD_WORKERS:
        return hashlib.scrypt(
            password, salt=salt, n=16384 if legacy else 32768, r=8,
            p=1 if legacy else 3, dklen=32, maxmem=64 * 1024 * 1024,
        )


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    """Hash a password with versioned scrypt parameters."""
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = _scrypt(password.encode("utf-8"), salt)
    return f"scrypt$v2${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Verify a versioned or legacy hash, or a legacy plaintext value."""
    if not password or not stored:
        return False
    try:
        encoded = password.encode("utf-8")
        if stored.startswith("scrypt$"):
            parts = stored.split("$")
            legacy = len(parts) == 3
            if not legacy and (len(parts) != 4 or parts[1] != "v2"):
                return False
            salt, expected = map(bytes.fromhex, parts[-2:])
            if len(expected) != 32:
                return False
            actual = _scrypt(encoded, salt, legacy=legacy)
        elif stored.startswith("pbkdf2_sha256$"):
            _, iter_s, salt_hex, dk_hex = stored.split("$")
            iterations = int(iter_s)
            salt, expected = map(bytes.fromhex, (salt_hex, dk_hex))
            if not 1 <= iterations <= 10_000_000 or not 1 <= len(expected) <= 64:
                return False
            with _PASSWORD_WORKERS:
                actual = hashlib.pbkdf2_hmac("sha256", encoded, salt, iterations, dklen=len(expected))
        else:
            actual, expected = encoded, stored.encode("utf-8")
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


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
            if not password_hash:
                raise ValueError("password_hash must not be empty")
            self._password_hash = (
                password_hash if password_hash.startswith(("scrypt$", "pbkdf2_sha256$"))
                else hash_password(password_hash)
            )
        elif password:
            self._password_hash = hash_password(password)
        else:
            raise ValueError("a non-empty password or password_hash is required")

        self.username = username
        self.session_ttl = session_ttl
        self.store = None
        self._secret = secret_key.encode("utf-8") if secret_key else secrets.token_bytes(32)
        self._sessions: dict[str, str] = {}
        self._session_lock = threading.Lock()
        self._basic_cache: dict[bytes, float] = {}
        self._basic_cache_lock = threading.Lock()
        if store is not None:
            self.attach_store(store)

    def attach_store(self, store: ControlPlaneStore) -> None:
        self.store = store
        user = store.get_user(self.username)
        if user is None:
            store.upsert_user(self.username, self._password_hash, role="admin")
        elif user["password_hash"] and not user["password_hash"].startswith(("scrypt$", "pbkdf2_sha256$")):
            # Older builds accepted literal values via --password-hash and stored them verbatim.
            store.upsert_user(self.username, hash_password(user["password_hash"]), role=user["role"])

    def verify_user(self, username: str, password: str) -> AuthPrincipal | None:
        return self._verify_credential(username, password, verify_hash=True)

    def verify_basic(self, username: str, password: str) -> AuthPrincipal | None:
        """Answer a Basic credential verified recently, without running the password KDF again."""
        return self._verify_credential(username, password, verify_hash=False)

    def _verify_credential(self, username: str, password: str, *, verify_hash: bool) -> AuthPrincipal | None:
        try:
            encoded = username.encode("utf-8")
        except UnicodeError:
            return None
        if self.store is not None:
            user = self.store.get_user(username)
        elif hmac.compare_digest(encoded, self.username.encode("utf-8")):
            user = {"username": self.username, "role": "admin", "password_hash": self._password_hash}
        else:
            user = None
        # Do password work for unknown accounts as well, but never accept the bootstrap
        # password for a missing or changed account once a store is attached.
        credential = user["password_hash"] if user is not None else self._password_hash
        try:
            # Keyed on the stored hash: a password change invalidates the entry, and the
            # role is re-read from the store on every call, so only the KDF cost is cached.
            key = self._basic_cache_key(username, password, credential) if user is not None else None
        except UnicodeError:
            key = None
        valid = key is not None and self._basic_cache_hit(key)
        if not valid and verify_hash:
            valid = verify_password(password, credential)
            if valid and key is not None:
                self._basic_cache_add(key)
        if user is not None and valid:
            return AuthPrincipal(user["username"], user["role"], "basic", credential)
        return None

    def _basic_cache_key(self, username: str, password: str, stored_hash: str) -> bytes:
        msg = username.encode("utf-8") + b"\0" + password.encode("utf-8") + b"\0" + stored_hash.encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).digest()

    def _basic_cache_hit(self, key: bytes) -> bool:
        with self._basic_cache_lock:
            expiry = self._basic_cache.get(key)
            if expiry is None:
                return False
            if time.monotonic() >= expiry:
                del self._basic_cache[key]
                return False
            return True

    def _basic_cache_add(self, key: bytes) -> None:
        with self._basic_cache_lock:
            if len(self._basic_cache) >= _BASIC_CACHE_MAX and key not in self._basic_cache:
                del self._basic_cache[next(iter(self._basic_cache))]
            self._basic_cache[key] = time.monotonic() + _BASIC_CACHE_TTL

    def verify_credentials(self, username: str, password: str) -> bool:
        return self.verify_user(username, password) is not None

    def _sign(self, payload_b64: str) -> str:
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")

    def create_session_token(self, username: str, role: str = "admin", *, credential: str | None = None) -> str:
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
        token = f"{payload_b64}.{self._sign(payload_b64)}"
        if credential is None:
            user = self.store.get_user(username) if self.store is not None else None
            credential = user["password_hash"] if user is not None else self._password_hash
        # Bounded, process-local session registry: cookie deletion alone cannot revoke
        # a copied cookie. A process restart intentionally invalidates all sessions.
        with self._session_lock:
            if len(self._sessions) >= _MAX_SESSIONS:
                del self._sessions[next(iter(self._sessions))]
            self._sessions[token] = credential
        return token

    def session_cookie_token(self, headers: Any) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(headers.get("Cookie", ""))
        except CookieError:
            return ""
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else ""

    def revoke_session(self, headers: Any) -> None:
        with self._session_lock:
            self._sessions.pop(self.session_cookie_token(headers), None)

    def verify_session_token(self, token: str) -> dict[str, Any] | None:
        with self._session_lock:
            credential = self._sessions.get(token)
        if credential is None:
            return None
        payload_b64, sig = token.split(".", 1)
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
        exp = data.get("exp", 0)
        if not isinstance(exp, (int, float)) or time.time() >= exp:
            with self._session_lock:
                self._sessions.pop(token, None)
            return None
        u = data.get("u")
        if self.store is not None:
            user = self.store.get_user(u)
            if user is None or not hmac.compare_digest(user["password_hash"].encode(), credential.encode()):
                return None
            data["r"] = user["role"]
        elif u != self.username:
            return None
        return data

    def authenticate_session(self, headers: Any) -> AuthPrincipal | None:
        session = self.verify_session_token(self.session_cookie_token(headers))
        if session is not None:
            return AuthPrincipal(session["u"], session["r"], "session")
        return None

    def authenticate_principal(
        self, headers: Any, *, basic_verifier: Callable[[str, str], AuthPrincipal | None] | None = None,
    ) -> AuthPrincipal | None:
        """Check Cookie session, Bearer API token, then HTTP Basic Auth."""
        principal = self.authenticate_session(headers)
        if principal is not None:
            return principal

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
                decoded = base64.b64decode(b64_part, validate=True).decode("utf-8")
            except Exception:
                return None
            if ":" not in decoded:
                return None
            user, pwd = decoded.split(":", 1)
            return (basic_verifier or self.verify_user)(user, pwd)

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
