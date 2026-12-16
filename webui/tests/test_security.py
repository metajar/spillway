# SPDX-License-Identifier: Apache-2.0
"""Security regressions and route/RBAC contract tests for the HTTP server."""

from __future__ import annotations

import ast
import base64
import http.client
import json
import re
import socket
import threading
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from test_webui import webui_server  # noqa: F401
from webui import __main__ as cli
from webui import auth as auth_module
from webui import server as server_module
from webui.auth import AuthManager, hash_password, verify_password
from webui.backend import BackendError
from webui.gobgp import GoBGPError
from webui.storage import ControlPlaneStore


class HttpClient:
    """Send exactly the headers supplied by the security test (no implicit Origin or cookie)."""

    def __init__(self, url):
        self.base_url = url

    def request(self, method, path, body=None, *, headers=None):
        with closing(http.client.HTTPConnection(urlsplit(self.base_url).netloc, timeout=30)) as conn:
            conn.request(method, path, json.dumps(body) if body is not None else None, headers or {})
            response = conn.getresponse()
            raw = response.read().decode()
            if "application/json" in response.getheader("Content-Type", ""):
                raw = json.loads(raw)
            return response.status, raw, dict(response.getheaders())


def basic(username, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}


def login(client, cookie=None):
    status, _, headers = client.request(
        "POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"},
        headers={"Cookie": cookie, "Origin": client.base_url} if cookie else None,
    )
    assert status == 200
    return headers["Set-Cookie"].split(";", 1)[0]


def test_store_password_and_role_are_authoritative(webui_server):
    url, _, server = webui_server
    client = HttpClient(url)
    cookie = login(client)
    server.store.upsert_user("other-admin", hash_password("x"), role="admin")  # the last admin cannot be demoted
    server.store.upsert_user("admin", hash_password("new-password"), role="viewer")
    assert HttpClient(url).request("GET", "/api/users", headers=basic("admin", "s3cret-pass"))[0] == 401
    assert HttpClient(url).request("GET", "/api/users", headers=basic("admin", "new-password"))[0] == 403
    assert HttpClient(url).request("GET", "/api/rules", headers={"Cookie": cookie})[0] == 401
    server.store.delete_user("admin")
    assert HttpClient(url).request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 401


def test_session_rotation_logout_and_restart(webui_server):
    url, _, _ = webui_server
    first = login(HttpClient(url))
    second = login(HttpClient(url), first)
    assert first != second
    client = HttpClient(url)
    assert client.request("GET", "/api/rules", headers={"Cookie": first})[0] == 401
    assert client.request("GET", "/api/rules", headers={"Cookie": second})[0] == 200
    assert client.request("POST", "/api/auth/logout", headers={"Cookie": second, "Origin": url})[0] == 200
    assert client.request("GET", "/api/rules", headers={"Cookie": second})[0] == 401
    first_manager = AuthManager("admin", password_hash="unused", secret_key="explicit")
    fresh_manager = AuthManager("admin", password_hash="unused", secret_key="explicit")
    assert fresh_manager.verify_session_token(first_manager.create_session_token("admin")) is None


def test_session_tampering_expiry_and_non_ascii_cookie(webui_server, monkeypatch):
    url, _, server = webui_server
    clock = 1000
    monkeypatch.setattr(auth_module.time, "time", lambda: clock)
    cookie = login(HttpClient(url))
    client = HttpClient(url)
    assert client.request("GET", "/api/rules", headers={"Cookie": cookie + "x"})[0] == 401
    assert client.request("GET", "/api/rules", headers={"Cookie": 'spillway_session="é.x"'})[0] == 401
    clock += server.auth.session_ttl
    assert client.request("GET", "/api/rules", headers={"Cookie": cookie})[0] == 401
    assert "Secure" in server.auth.build_session_cookie("test", secure=True)
    assert "Secure" in server.auth.build_logout_cookie(secure=True)


def test_new_scrypt_parameters_and_legacy_hashes():
    assert hash_password("test-password").startswith("scrypt$v2$")
    # Legacy format is still accepted.
    import hashlib
    salt = b"test-salt"
    old = hashlib.scrypt(b"test-password", salt=salt, n=16384, r=8, p=1, dklen=32)
    assert verify_password("test-password", f"scrypt${salt.hex()}${old.hex()}")
    assert not verify_password("test-password", "scrypt$001122$")
    assert not verify_password("test-password", "pbkdf2_sha256$0$001122$1122")


def test_empty_prehashed_password_rejected():
    with pytest.raises(ValueError):
        AuthManager("admin", password_hash="")


def test_literal_bootstrap_hash_values_are_not_stored_in_plaintext():
    with closing(ControlPlaneStore(":memory:")) as store:
        auth = AuthManager("first", password_hash="first-password", store=store)
        assert auth.verify_credentials("first", "first-password")
        assert store.get_user("first")["password_hash"].startswith("scrypt$v2$")
        store.upsert_user("legacy", "legacy-password", role="viewer")
        auth = AuthManager("legacy", password_hash="ignored", store=store)
        assert auth.verify_user("legacy", "legacy-password").role == "viewer"
        assert store.get_user("legacy")["password_hash"].startswith("scrypt$v2$")


def test_login_and_basic_share_a_source_limit(webui_server, monkeypatch):
    url, _, _ = webui_server
    clock = 100.0
    monkeypatch.setattr(server_module.time, "monotonic", lambda: clock)
    monkeypatch.setattr(server_module, "LOGIN_ATTEMPTS", 2, raising=False)
    client = HttpClient(url)
    assert client.request("POST", "/api/auth/login", {"username": "admin", "password": "bad"})[0] == 401
    assert client.request("GET", "/api/rules", headers=basic("admin", "bad"))[0] == 401
    status, _, headers = client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))
    assert status == 429 and int(headers["Retry-After"]) > 0
    clock += 61
    assert client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200


def test_basic_auth_successes_are_cached_and_invalidate_on_change(webui_server, monkeypatch):
    url, _, server = webui_server
    client = HttpClient(url)
    calls = []
    real_verify = auth_module.verify_password

    def counting(password, stored):
        calls.append(password)
        return real_verify(password, stored)

    monkeypatch.setattr(auth_module, "verify_password", counting)
    for _ in range(2):
        assert client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200
    assert calls == ["s3cret-pass"]
    assert sum(1 for row in server.store.list_audit() if row["action"] == "login.basic") == 1
    server.store.upsert_user("admin", hash_password("rotated-pass"), role="admin")
    assert client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 401
    assert client.request("GET", "/api/rules", headers=basic("admin", "rotated-pass"))[0] == 200
    assert calls == ["s3cret-pass", "s3cret-pass", "rotated-pass"]


def test_cached_basic_auth_skips_the_login_rate_limit(webui_server, monkeypatch):
    url, _, _ = webui_server
    client = HttpClient(url)
    monkeypatch.setattr(server_module, "LOGIN_ATTEMPTS", 2, raising=False)
    assert client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200
    assert client.request("GET", "/api/rules", headers=basic("admin", "bad"))[0] == 401
    assert client.request("GET", "/api/rules", headers=basic("admin", "bad"))[0] == 401
    # The source's failure budget is exhausted, but a recently verified credential still works.
    assert client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200


def test_login_failures_for_one_username_do_not_lock_out_another(webui_server):
    url, _, server = webui_server
    client = HttpClient(url)

    def attempt(username, password):
        return client.request("POST", "/api/auth/login", {"username": username, "password": password})[0]

    assert [attempt("nobody", "bad") for _ in range(server_module.LOGIN_ATTEMPTS + 1)][-1] == 429
    assert attempt("admin", "s3cret-pass") == 200
    assert [attempt("admin", "bad") for _ in range(server_module.LOGIN_ATTEMPTS)][-1] == 401
    # A recently verified password is answered from the cache, so forget it first.
    server.auth._basic_cache.clear()
    assert attempt("admin", "s3cret-pass") == 429


def test_spent_budget_refuses_session_logins_even_with_a_cached_password(webui_server, monkeypatch):
    url, _, _ = webui_server
    monkeypatch.setattr(server_module, "LOGIN_ATTEMPTS", 2)
    client = HttpClient(url)

    def attempt(password):
        return client.request("POST", "/api/auth/login", {"username": "admin", "password": password})[0]

    assert attempt("s3cret-pass") == 200  # now cached
    assert [attempt("bad") for _ in range(server_module.LOGIN_ATTEMPTS)] == [401, 401]
    assert attempt("s3cret-pass") == 429
    assert attempt("bad") == 429
    # Basic stays cache-first: a shared proxy's failures must not lock out cached API clients.
    assert client.request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200


def test_full_login_table_does_not_lock_out_new_sources(webui_server, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server_module, "MAX_LOGIN_SOURCES", 3)
    for number in range(3):
        assert server.verify_login(f"192.0.2.{number}", "admin", "bad") is None
    for number in range(server_module.LOGIN_ATTEMPTS):
        assert server.verify_login(f"198.51.100.{number}", "admin", "bad") is None
    assert server.verify_login("203.0.113.1", "admin", "s3cret-pass") is not None
    assert len(server._login_attempts) <= 3


def test_full_login_table_keeps_limited_entries(webui_server, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server_module, "MAX_LOGIN_SOURCES", 3)
    monkeypatch.setattr(server_module, "LOGIN_ATTEMPTS", 2)
    for _ in range(2):
        assert server.verify_login("192.0.2.1", "admin", "bad") is None
    for number in range(4):
        assert server.verify_login("192.0.2.1", f"nobody{number}", "bad") is None
    with pytest.raises(server_module._LoginLimited):
        server.verify_login("192.0.2.1", "admin", "s3cret-pass")


def hold_password_checks(monkeypatch):
    """Make password checks block; returns (release, started), one `started` permit per check."""
    release, started = threading.Event(), threading.Semaphore(0)

    def blocked(password, stored):
        started.release()
        release.wait(10)
        return password == "s3cret-pass"

    monkeypatch.setattr(auth_module, "verify_password", blocked)
    return release, started


def start_logins(server, attempts, started):
    threads = [threading.Thread(target=server.verify_login, args=attempt, daemon=True) for attempt in attempts]
    for thread in threads:
        thread.start()
        assert started.acquire(timeout=5)
    return threads


def test_one_source_holds_few_password_checks(webui_server, monkeypatch):
    url, _, server = webui_server
    monkeypatch.setattr(server_module, "LOGIN_IN_FLIGHT", 2)  # the queue below is built for two slots
    release, started = hold_password_checks(monkeypatch)
    held = start_logins(server, [("127.0.0.1", f"nobody{n}", "bad") for n in range(2)], started)
    charged = dict(server._login_attempts)
    statuses = []
    third = threading.Thread(target=lambda: statuses.append(HttpClient(url).request(
        "POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})[0]), daemon=True)
    third.start()
    assert not started.acquire(timeout=0.5) and not statuses
    assert server._login_attempts == charged
    held += start_logins(server, [("192.0.2.1", "admin", "bad")], started)
    release.set()
    for thread in [*held, third]:
        thread.join(5)
    assert statuses == [200]
    assert not server._login_in_flight and not server._login_waiting


def test_login_wait_is_bounded(webui_server, monkeypatch):
    url, _, server = webui_server
    monkeypatch.setattr(server_module, "LOGIN_IN_FLIGHT", 2)  # the queue below is built for two slots
    monkeypatch.setattr(server_module, "LOGIN_WAIT", 0.2, raising=False)
    release, started = hold_password_checks(monkeypatch)
    held = start_logins(server, [("127.0.0.1", f"nobody{n}", "bad") for n in range(2)], started)
    charged = dict(server._login_attempts)
    timer = threading.Timer(2, release.set)
    timer.start()
    for _ in range(3):
        began = time.monotonic()
        status, _, headers = HttpClient(url).request(
            "POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})
        assert status == 429 and headers["Retry-After"] == "1"
        assert time.monotonic() - began >= 0.2
    assert server._login_attempts == charged
    release.set()
    timer.cancel()
    for thread in held:
        thread.join(5)
    assert not server._login_in_flight and not server._login_waiting
    assert server.verify_login("127.0.0.1", "admin", "s3cret-pass") is not None


def test_cached_session_login_needs_no_password_slot(webui_server, monkeypatch):
    url, _, server = webui_server
    monkeypatch.setattr(server_module, "LOGIN_WAIT", 0.2, raising=False)
    client = HttpClient(url)
    login(client)
    release, started = hold_password_checks(monkeypatch)
    held = start_logins(server, [("127.0.0.1", f"nobody{n}", "bad") for n in range(2)], started)
    timer = threading.Timer(2, release.set)
    timer.start()
    login(client)
    assert not started.acquire(blocking=False) and not release.is_set()
    assert [row["action"] for row in server.store.list_audit()].count("login") == 2
    release.set()
    timer.cancel()
    for thread in held:
        thread.join(5)


def test_queued_logins_run_in_order_and_recheck_the_budget(webui_server, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server_module, "LOGIN_IN_FLIGHT", 2)  # the queue below is built for two slots
    monkeypatch.setattr(server_module, "LOGIN_ATTEMPTS", 2)
    gate, checked = threading.Semaphore(0), []

    def blocked(password, stored):
        checked.append(password)
        gate.acquire(timeout=10)
        return False

    monkeypatch.setattr(auth_module, "verify_password", blocked)
    refused = []

    def attempt(username, password):
        try:
            server.verify_login("127.0.0.1", username, password)
        except server_module._LoginLimited as exc:
            refused.append((password, exc.args[0]))

    def wait_until(condition):
        deadline = time.monotonic() + 5
        while not condition():
            assert time.monotonic() < deadline
            time.sleep(0.01)

    threads = []

    def start(username, password, condition):
        threads.append(threading.Thread(target=attempt, args=(username, password), daemon=True))
        threads[-1].start()
        wait_until(condition)

    for number in range(2):
        start(f"nobody{number}", "held", lambda: len(checked) == number + 1)
    for number in range(3):
        start("admin", f"guess{number}", lambda: len(server._login_waiting.get("127.0.0.1", ())) == number + 1)
    # One at a time, so that the order in which the turns are taken is fixed.
    for count in (3, 4):
        gate.release()
        wait_until(lambda: len(checked) == count)
    gate.release(4)
    for thread in threads:
        thread.join(5)
    # The third queued guess finds the budget spent by the two ahead of it.
    assert checked[2:] == ["guess0", "guess1"]
    assert [password for password, _ in refused] == ["guess2"] and refused[0][1] > 1


@pytest.mark.parametrize("flooders", [2, 4, 16, 40])  # 40: more than half the connection cap
def test_login_flood_does_not_lock_out_its_own_source(webui_server, monkeypatch, flooders):
    # Behind a reverse proxy the flood and the administrator share one address.
    url, _, server = webui_server

    def fixed_cost(password, stored):
        # A sleep in place of the KDF, so that a busy host does not stretch the queue.
        time.sleep(0.25)
        return password == "s3cret-pass"

    monkeypatch.setattr(auth_module, "verify_password", fixed_cost)
    stop = threading.Event()

    def flood(worker):
        number = 0
        while not stop.is_set():
            number += 1
            HttpClient(url).request(
                "POST", "/api/auth/login", {"username": f"nobody{worker}-{number}", "password": "bad"})

    threads = [threading.Thread(target=flood, args=(worker,), daemon=True) for worker in range(flooders)]
    for thread in threads:
        thread.start()
    try:
        time.sleep(1)
        for attempt in range(6):
            if attempt % 2 == 0:
                server.auth._basic_cache.clear()  # the next two: uncached, then cached
            assert HttpClient(url).request(
                "POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"})[0] == 200
        for _ in range(3):
            server.auth._basic_cache.clear()
            for _ in range(2):
                assert HttpClient(url).request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200
    finally:
        stop.set()
        for thread in threads:
            thread.join(10)


def test_queued_logins_leave_connections_for_cached_credentials(webui_server, monkeypatch):
    url, _, server = webui_server
    cached = basic("admin", "s3cret-pass")
    assert HttpClient(url).request("GET", "/api/rules", headers=cached)[0] == 200
    release, _ = hold_password_checks(monkeypatch)
    statuses = []

    def guess(number):
        statuses.append(HttpClient(url).request(
            "POST", "/api/auth/login", {"username": f"nobody{number}", "password": "bad"})[0])

    # More attempts than one source has connections.
    threads = [threading.Thread(target=guess, args=(number,), daemon=True)
               for number in range(server_module.MAX_CONNECTIONS_PER_SOURCE + 6)]
    for thread in threads:
        thread.start()
        time.sleep(0.01)
    try:
        assert HttpClient(url).request("GET", "/api/rules", headers=cached)[0] == 200
        assert statuses and set(statuses) == {429}
    finally:
        release.set()
        for thread in threads:
            thread.join(10)


def test_parallel_uncached_basic_requests_all_succeed(webui_server):
    url, _, _ = webui_server
    statuses = []
    threads = [threading.Thread(target=lambda: statuses.append(HttpClient(url).request(
        "GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0]), daemon=True) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert statuses == [200] * 8


def test_full_password_queue_answers_503(webui_server, monkeypatch):
    url, _, server = webui_server
    monkeypatch.setattr(server_module, "LOGIN_QUEUE", 1, raising=False)
    release, started = threading.Event(), threading.Semaphore(0)
    real_verify_user = server.auth.verify_user

    def blocked(username, password):
        # Stands in for both running and queued checks: the real gate runs only 4 at once.
        started.release()
        release.wait(10)
        return real_verify_user(username, password)

    monkeypatch.setattr(server.auth, "verify_user", blocked)
    held = start_logins(server, [(f"192.0.2.{n}", "admin", "bad") for n in range(5)], started)
    timer = threading.Timer(2, release.set)
    timer.start()
    status, body, headers = HttpClient(url).request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))
    assert status == 503 and headers["Retry-After"] == "1"
    assert body == {"error": "Authentication is busy"}
    release.set()
    timer.cancel()
    for thread in held:
        thread.join(5)
    assert HttpClient(url).request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200


def test_login_flood_from_one_source_does_not_delay_another(webui_server, monkeypatch):
    _, _, server = webui_server
    check_time = 0.25

    def timed_check(password, stored):
        # A fixed cost in place of the KDF, still limited to the real number of workers.
        with auth_module._PASSWORD_WORKERS:
            time.sleep(check_time)
        return password == "s3cret-pass"

    monkeypatch.setattr(auth_module, "verify_password", timed_check)
    stop = threading.Event()
    refused = []

    def flood(worker):
        number = 0
        while not stop.is_set():
            number += 1
            try:
                server.verify_login("192.0.2.1", f"nobody{worker}-{number}", "bad")
            except server_module._LoginLimited as exc:
                refused.append(exc.args[0])
                time.sleep(0.01)

    threads = [threading.Thread(target=flood, args=(worker,), daemon=True) for worker in range(64)]
    for thread in threads:
        thread.start()
    try:
        time.sleep(0.5)  # let the flood take every password worker it can
        began = time.monotonic()
        assert server.verify_login("203.0.113.1", "admin", "s3cret-pass") is not None
        elapsed = time.monotonic() - began
    finally:
        stop.set()
        for thread in threads:
            thread.join(30)
    # The flood holds at most LOGIN_IN_FLIGHT of the 4 workers, so the other source waits for
    # a free one and runs: about 0.25 s. Queued behind the flood's 64 checks, 4 at a time, it
    # would take 64 * 0.25 / 4 = 4 s.
    assert elapsed < 1.5
    assert refused and set(refused) == {1}


def test_login_failure_audit_rows_are_capped_per_source(webui_server, monkeypatch):
    url, _, server = webui_server
    clock = 100.0
    monkeypatch.setattr(server_module.time, "monotonic", lambda: clock)
    client = HttpClient(url)

    def rows(action):
        return [row["details"] for row in server.store.list_audit(500) if row["action"] == action]

    for number in range(15):
        assert client.request("POST", "/api/auth/login", {"username": f"nobody{number}", "password": "bad"})[0] == 401
        assert client.request("POST", "/api/auth/login", {})[0] == 400
    assert len(rows("login.failed")) == 10
    assert not rows("login.failed.suppressed")
    clock += 61
    assert client.request("GET", "/api/rules", headers=basic("admin", "bad"))[0] == 401
    assert rows("login.failed.suppressed") == [{"source": "127.0.0.1", "count": 20, "window": 60}]
    assert len(rows("login.failed")) == 11


def test_cookie_mutations_require_same_origin(webui_server):
    url, _, server = webui_server
    cookie = login(HttpClient(url))
    client = HttpClient(url)
    for headers in ({}, {"Origin": "null"}, {"Origin": "https://elsewhere.invalid"},
                    {"Origin": "https://elsewhere.invalid", "Referer": url + "/"}):
        assert client.request("POST", "/api/counters/clear", headers={"Cookie": cookie, **headers})[0] == 403
    for headers in ({"Origin": url}, {"Referer": url + "/dashboard"}):
        assert client.request("POST", "/api/counters/clear", headers={"Cookie": cookie, **headers})[0] == 200
    token = server.store.create_api_token("writer", "operator", "test")["token"]
    assert client.request("POST", "/api/counters/clear", headers={"Authorization": f"Bearer {token}"})[0] == 200
    assert client.request("POST", "/api/counters/clear", headers=basic("admin", "s3cret-pass"))[0] == 200
    assert client.request("POST", "/api/auth/logout", headers={"Cookie": cookie})[0] == 403
    assert client.request("POST", "/api/auth/login", {"username": "admin", "password": "s3cret-pass"},
                          headers={"Origin": "https://elsewhere.invalid"})[0] == 403


def test_body_framing_on_every_route(webui_server):
    _, _, server = webui_server
    conn = http.client.HTTPConnection(*server.server_address, timeout=2)
    try:
        conn.request("GET", "/api/health", headers={"Content-Length": str(4 * 1024 * 1024 + 1)})
        reply = conn.getresponse()
        assert reply.status == 400 and reply.getheader("Connection") == "close"
        reply.read()
        for headers in (("Transfer-Encoding: chunked",), ("Content-Length: 0", "Content-Length: 1")):
            conn.putrequest("GET", "/api/health")
            for header in headers:
                conn.putheader(*header.split(": ", 1))
            conn.endheaders()
            reply = conn.getresponse()
            assert reply.status == 400 and reply.getheader("Connection") == "close"
            reply.read()
    finally:
        conn.close()


def test_incomplete_request_body_does_not_mutate(webui_server):
    url, _, server = webui_server
    cookie = login(HttpClient(url))
    with socket.create_connection(server.server_address, timeout=2) as sock:
        sock.sendall((f"POST /api/snapshots HTTP/1.1\r\nHost: {url[7:]}\r\nOrigin: {url}\r\n"
                      f"Cookie: {cookie}\r\nContent-Length: 10\r\n\r\n{{}}").encode())
        sock.shutdown(socket.SHUT_WR)
        response = http.client.HTTPResponse(sock)
        response.begin()
        assert response.status == 400
    assert server.store.list_snapshots() == []


def test_stalled_body_times_out_without_holding_mutation_lock(webui_server, monkeypatch):
    url, _, server = webui_server
    monkeypatch.setattr(server_module.FastACLRequestHandler, "timeout", 0.2, raising=False)
    with socket.create_connection(server.server_address, timeout=1) as sock:
        user_auth = basic("admin", "s3cret-pass")["Authorization"]
        sock.sendall((f"POST /api/snapshots HTTP/1.1\r\nHost: {url[7:]}\r\n"
                      f"Authorization: {user_auth}\r\nContent-Length: 2\r\n\r\n").encode())
        assert HttpClient(url).request("POST", "/api/counters/clear", headers=basic("admin", "s3cret-pass"))[0] == 200
        response = http.client.HTTPResponse(sock)
        response.begin()
        assert response.status == 408
    assert server.store.list_snapshots() == []


def test_static_path_resolution(webui_server, tmp_path):
    url, _, server = webui_server
    assets = tmp_path / "static"
    assets.mkdir()
    (assets / "index.html").write_text("test document")
    (assets / "loop").symlink_to("loop")
    (assets / "outside.html").symlink_to(tmp_path / "outside.html")
    (tmp_path / "outside.html").write_text("private file")
    server.static_dir = assets
    client = HttpClient(url)
    for path in ("/static/../outside.html", "/static/%2e%2e/outside.html", "/static/..%5coutside.html",
                 "/static//index.html", "/static/outside.html", "/static/loop"):
        assert client.request("GET", path)[0] in (403, 404)
    assert client.request("GET", "/")[1] == "test document"


def test_protocol_error_security_headers(webui_server):
    url, _, _ = webui_server
    status, _, headers = HttpClient(url).request("PATCH", "/api/health")
    assert status == 501
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "style-src 'self' 'unsafe-inline'" in headers["Content-Security-Policy"]
    assert "object-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Referrer-Policy"] == "same-origin"


def test_unexpected_errors_do_not_expose_exception_text(webui_server, monkeypatch):
    url, backend, _ = webui_server

    def broken():
        raise RuntimeError("private value in exception")

    monkeypatch.setattr(backend, "list_rules", broken)
    assert HttpClient(url).request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[:2] == (
        500, {"error": "Internal server error"},
    )


@pytest.mark.parametrize("source", ["vpp", "gobgp", "peer_upsert", "feed", "cluster"])
def test_upstream_diagnostics_do_not_leak(webui_server, monkeypatch, source):
    url, backend, server = webui_server
    client = HttpClient(url)
    headers = {"Cookie": login(client), "Origin": url}
    detail = "private upstream diagnostic"

    def fail(error):
        def broken(*args, **kwargs):
            raise error(detail)
        return broken

    if source == "vpp":
        monkeypatch.setattr(backend, "list_rules", fail(BackendError))
        status, payload, _ = client.request("GET", "/api/rules", headers=headers)
        assert status == 502
    elif source == "gobgp":
        monkeypatch.setattr(server.gobgp, "get_status", fail(GoBGPError))
        status, payload, _ = client.request("GET", "/api/bgp/status", headers=headers)
        assert status == 502
    elif source == "peer_upsert":
        monkeypatch.setattr(server.gobgp, "add_neighbor", fail(GoBGPError))
        status, payload, _ = client.request("POST", "/api/bgp/peers", {
            "name": "peer", "neighbor_address": "192.0.2.1", "peer_asn": 65000,
        }, headers=headers)
        assert status == 201 and payload["live_synced"] is False
    elif source == "feed":
        feed = server.store.upsert_feed({"name": "feed", "ipset_name": "feed", "url": "https://feed.invalid"})
        monkeypatch.setattr(server_module, "fetch_threat_feed", fail(BackendError))
        status, payload, _ = client.request("POST", f"/api/feeds/{feed['id']}/sync", headers=headers)
        assert status == 502
        assert server.store.get_feed(feed["id"])["last_status"] == "error: fetch failed"
        assert any(row["action"] == "feed.sync_failed" for row in server.store.list_audit())
    else:
        server.store.upsert_cluster_node({"name": "peer", "url": "https://peer.invalid"})
        monkeypatch.setattr(server_module, "push_cluster_state", lambda *_: {"ok": False, "status": detail})
        status, payload, _ = client.request("POST", "/api/cluster/sync", headers=headers)
        assert status == 200 and payload["results"][0]["ok"] is False
        assert detail not in json.dumps(server.store.list_cluster_nodes())
    assert detail not in json.dumps(payload)
    assert detail not in json.dumps(server.store.list_audit())


def test_auth_and_manual_evaluation_are_audited(webui_server):
    url, _, server = webui_server
    client = HttpClient(url)
    assert client.request("POST", "/api/auth/login", {"username": "admin", "password": "not-in-audit"})[0] == 401
    assert HttpClient(url).request("GET", "/api/rules", headers=basic("admin", "s3cret-pass"))[0] == 200
    cookie = login(client)
    assert client.request("POST", "/api/anomaly/evaluate", {}, headers={"Cookie": cookie, "Origin": url})[0] == 200
    assert client.request("POST", "/api/auth/logout", headers={"Cookie": cookie, "Origin": url})[0] == 200
    rows = server.store.list_audit()
    assert {r["action"] for r in rows} == {"login.failed", "login.basic", "login", "anomaly.evaluate", "logout"}
    assert "not-in-audit" not in json.dumps(rows)


@pytest.mark.parametrize("legacy", [False, True])
def test_non_demo_bootstrap_without_default_password(tmp_path, monkeypatch, capsys, legacy):
    for key in ("FASTACL_UI_PASS", "FASTACL_UI_PASS_HASH", "FASTACL_UI_USER"):
        monkeypatch.delenv(key, raising=False)
    db = tmp_path / "ui.sqlite"
    if legacy:
        store = ControlPlaneStore(str(db))
        AuthManager("admin", "fastacl", store=store)
        store.close()
    monkeypatch.setattr(cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(server_module.FastACLWebServer, "serve_forever", lambda _: None)
    args = ["--host", "127.0.0.1", "--port", "0", "--backend", "mock", "--db-path", str(db),
            "--automation-interval", "0"]
    assert cli.main(args) == 0
    stderr = capsys.readouterr().err
    matches = re.findall(r"Generated admin password: (\S+)", stderr)
    assert len(matches) == 1 and len(matches[0]) >= 20
    with closing(ControlPlaneStore(str(db))) as store:
        stored = store.get_user("admin")["password_hash"]
        assert not verify_password("fastacl", stored)
        assert verify_password(matches[0], stored)
    assert cli.main(args) == 0
    assert "Generated admin password" not in capsys.readouterr().err


def test_local_bearer_tokens_are_hashed_and_revocable(webui_server):
    url, _, server = webui_server
    token = server.store.create_api_token("reader", "viewer", "test")
    assert token["token"] not in json.dumps(server.store.list_api_tokens())
    row = server.store._conn.execute("SELECT token_hash FROM api_tokens WHERE id=?", (token["id"],)).fetchone()
    assert row["token_hash"] != token["token"]
    headers = {"Authorization": f"Bearer {token['token']}"}
    assert HttpClient(url).request("GET", "/api/rules", headers=headers)[0] == 200
    server.store.delete_api_token(token["id"])
    assert HttpClient(url).request("GET", "/api/rules", headers=headers)[0] == 401


# Every row names the router literal (or regex) and its minimum privilege.
ROUTES = {
    ("GET", "public"): (
        "/", "/index.html", "/static/", "/api/health", "/api/auth/me",
    ),
    ("POST", "public"): ("/api/auth/login", "/api/auth/logout"),
    ("GET", "viewer"): (
        "/metrics", "/api/metrics", "/api/overview", "/api/datapath", "/api/templates", "/api/rules",
        "/api/rules/export", "/api/counters", "/api/interfaces", "/api/engine", "/api/tuples", "/api/scrub",
        "/api/ipsets", "/api/feeds", "/api/snapshots", "/api/audit", "/api/vips", "/api/incidents",
        "/api/bgp/status", "/api/bgp/peers", "/api/cluster/nodes", "/api/offload", "/api/recovery",
        "/api/recovery/unreadable",
    ),
    ("POST", "viewer"): (
        "/api/rules/parse-cli", "/api/rules/preview-cidrs", "/api/playground/test", "/api/signatures/analyze",
    ),
    ("POST", "operator"): (
        "/api/rules", "/api/rules/batch", "/api/rules/import-cli", "/api/rules/import-cidrs",
        "/api/rules/bulk-delete", "/api/rules/reorder", r"/api/rules/(\d+)/enforce", "/api/counters/clear",
        r"/api/interfaces/(\d+)", "/api/engine/rule-stats", "/api/engine/psample", "/api/scrub", "/api/ipsets",
        r"/api/ipsets/(\d+)/clear", r"/api/ipsets/(\d+)/entries", "/api/feeds", r"/api/feeds/(\d+)/sync",
        "/api/snapshots", r"/api/snapshots/(\d+)/restore", "/api/persistence/save", "/api/persistence/restore",
        "/api/vips", "/api/anomaly/evaluate", r"/api/incidents/(\d+)/resolve", "/api/bgp/peers",
        "/api/bgp/divert", "/api/bgp/flowspec/announce", "/api/bgp/flowspec/withdraw", "/api/bgp/flowspec/sync",
        "/api/bgp/flowspec/ingest", "/api/cluster/receive", "/api/recovery/quarantine/retry",
    ),
    ("PUT", "operator"): (r"/api/rules/(\d+)", "/api/scrub"),
    ("DELETE", "operator"): (
        r"/api/rules/(\d+)", r"/api/ipsets/(\d+)", r"/api/feeds/(\d+)",
        r"/api/snapshots/(\d+)", r"/api/vips/(\d+)", r"/api/bgp/peers/(\d+)",
        "/api/recovery/interfaces/(.+)",
    ),
    ("GET", "admin"): ("/api/users", "/api/tokens"),
    ("POST", "admin"): (
        "/api/cluster/nodes", "/api/cluster/sync", r"/api/offload/(\d+)/(promote|demote)", "/api/users", "/api/tokens",
    ),
    ("DELETE", "admin"): ("/api/rules", r"/api/cluster/nodes/(\d+)", r"/api/users/([A-Za-z0-9_.-]+)", r"/api/tokens/(\d+)",
                        r"/api/recovery/quarantine/([A-Za-z0-9_.-]+)", "/api/recovery/unreadable"),
}


def test_all_route_literals_are_in_matrix():
    def names(node):
        return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}

    def literals(node, predicate):
        return {n.value for n in ast.walk(node) if isinstance(n, ast.Constant)
                and isinstance(n.value, str) and predicate(n.value)}

    def methods(test):
        return literals(test, lambda x: x in {"GET", "POST", "PUT", "DELETE"}) if "method" in names(test) else set()

    def paths(node):
        return literals(node, lambda x: x.startswith("/") and x != "/api/")

    tree = ast.parse(Path(server_module.__file__).read_text())
    actual = set()
    discovered = set()
    for dispatcher in ast.walk(tree):
        if not isinstance(dispatcher, ast.FunctionDef) or dispatcher.name not in {"_dispatch", "_dispatch_authed_api"}:
            continue
        branches = [n for n in ast.walk(dispatcher) if isinstance(n, ast.If)]
        patterns = {n.targets[0].id: paths(n.value) for n in ast.walk(dispatcher)
                    if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                    and isinstance(n.value, ast.Call) and paths(n.value)}
        for branch in branches:
            matched = paths(branch.test)
            for name in names(branch.test) & patterns.keys():
                matched |= patterns[name]
            if not matched:
                continue
            verbs = methods(branch.test)
            if not verbs:  # Static subroutes inherit GET; nested rule branches supply their verbs.
                verbs = {"GET"} if matched <= {"/", "/index.html", "/static/"} else set().union(
                    *(methods(node.test) for node in branch.body if isinstance(node, ast.If))
                )
            if isinstance(branch.test, ast.BoolOp) and isinstance(branch.test.op, ast.Or) and "/api/bgp/divert" in matched:
                # This branch only chooses a locking strategy, not a route.
                continue
            actual.update((verb, path) for verb in verbs for path in matched)
        discovered.update(set().union(*(paths(n.test) for n in branches), *patterns.values()))
    assert discovered == {path for _, path in actual}
    assert actual == {(method, path) for (method, _), paths_ in ROUTES.items() for path in paths_}
    assert {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name.startswith("do_")} == {
        "do_GET", "do_HEAD", "do_POST", "do_PUT", "do_DELETE",
    }


def _examples(pattern):
    if pattern == "/static/":
        return ["/static/", "/static/css/app.css"]
    path = pattern.replace(r"(\d+)", "999").replace("([A-Za-z0-9_.-]+)", "missing")
    if "(promote|demote)" in path:
        return [path.replace("(promote|demote)", verb) for verb in ("promote", "demote")]
    return [path]


def test_route_role_matrix(webui_server):
    url, _, server = webui_server
    rank = {"public": 0, "viewer": 1, "operator": 2, "admin": 3}
    credentials = {"public": {}}
    for role in ("viewer", "operator", "admin"):
        token = server.store.create_api_token(role, role, "test")["token"]
        credentials[role] = {"Authorization": f"Bearer {token}"}

    for (verb, required), patterns in ROUTES.items():
        for pattern in patterns:
            for path in _examples(pattern):
                for method in ("GET", "HEAD") if verb == "GET" else (verb,):
                    for role, headers in credentials.items():
                        # Fresh cookie jar: the login endpoint is public but checks credentials in its body.
                        body = {"username": "admin", "password": "s3cret-pass"} if path == "/api/auth/login" else None
                        expected = (401,) if role == "public" and required != "public" else (
                            (403,) if rank[role] < rank[required] else None
                        )
                        if method == "HEAD":
                            with closing(http.client.HTTPConnection(*server.server_address)) as conn:
                                conn.request(method, path, headers=headers)
                                response = conn.getresponse()
                                status = response.status
                                assert not response.read()
                        else:
                            status = HttpClient(url).request(method, path, body, headers=headers)[0]
                        assert (status in expected if expected else status not in (401, 403, 500)), (
                            method, path, role, required, status,
                        )
    # Public SPA fallback is not a discrete path literal.
    assert HttpClient(url).request("GET", "/client-side-page")[0] == 200
