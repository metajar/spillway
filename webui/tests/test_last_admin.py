# SPDX-License-Identifier: Apache-2.0
"""The store never ends up without an admin; a password change keeps the user's role."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from test_coverage_routes import Client
from webui.auth import AuthManager
from webui.backend import MockBackend
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore


@pytest.fixture()
def env():
    store = ControlPlaneStore(":memory:")
    server = FastACLWebServer(
        ("127.0.0.1", 0),
        backend=MockBackend(demo=False, simulate_traffic=False),
        auth=AuthManager("admin", "routes-pass", secret_key="last-admin"),
        store=store,
    )
    token = store.create_api_token("t", "admin", "admin")["token"]
    server.start_background()
    try:
        yield Client(server, token), store
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def _roles(store):
    return {u["username"]: u["role"] for u in store.list_users()}


def test_password_change_without_role_keeps_role(env):
    client, store = env
    status, body = client.request("POST", "/api/users", {"username": "admin", "password": "new-pass-1"})
    assert status == 201 and body["user"]["role"] == "admin"
    assert _roles(store)["admin"] == "admin"
    # A new user without a role still defaults to operator.
    status, body = client.request("POST", "/api/users", {"username": "bob", "password": "pw-123456"})
    assert status == 201 and body["user"]["role"] == "operator"


def test_demote_or_delete_last_admin_refused(env):
    client, store = env
    status, body = client.request("POST", "/api/users", {"username": "admin", "password": "x-pass-1", "role": "viewer"})
    assert status == 400 and "last admin" in body["error"]
    status, body = client.request("DELETE", "/api/users/admin", None)  # by API token, not self
    assert status == 400 and "last admin" in body["error"]
    assert _roles(store) == {"admin": "admin"}


def test_allowed_when_another_admin_exists(env):
    client, store = env
    assert client.request("POST", "/api/users", {"username": "a2", "password": "pw-123456", "role": "admin"})[0] == 201
    assert client.request("POST", "/api/users", {"username": "admin", "password": "x-pass-1", "role": "viewer"})[0] == 201
    assert client.request("DELETE", "/api/users/a2", None)[0] == 400  # a2 is now the last admin
    assert client.request("POST", "/api/users", {"username": "a3", "password": "pw-123456", "role": "admin"})[0] == 201
    assert client.request("DELETE", "/api/users/a2", None)[0] == 200
    assert sorted(_roles(store).values()) == ["admin", "viewer"]


def test_concurrent_demotion_of_two_admins_leaves_one(env):
    _, store = env
    store.upsert_user("a2", "h", role="admin")
    for _ in range(20):
        store.upsert_user("admin", "h", role="admin")
        store.upsert_user("a2", "h", role="admin")
        barrier = threading.Barrier(2)

        def demote(name):
            barrier.wait()
            try:
                store.upsert_user(name, "h", role="viewer")
            except ValueError:
                pass

        threads = [threading.Thread(target=demote, args=(n,)) for n in ("admin", "a2")]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert list(_roles(store).values()).count("admin") == 1


def test_blank_username_refused(env):
    client, store = env
    assert client.request("POST", "/api/users", {"username": "  ", "password": "pw-123456", "role": "admin"})[0] == 400
    assert _roles(store) == {"admin": "admin"}


def test_user_form_keeps_role_by_default():
    root = Path(__file__).resolve().parents[1] / "static"
    html = (root / "index.html").read_text()
    assert '<select id="u-role"><option value="">Keep current role' in html
    assert 'document.getElementById("u-role").value ? { role:' in (root / "js/scrubber_views.js").read_text()
