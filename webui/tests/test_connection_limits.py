# SPDX-License-Identifier: Apache-2.0
"""Bounds on what an unauthenticated client can hold: open connections and login bodies."""

from __future__ import annotations

import http.client
import socket
import threading
import time
from contextlib import closing, suppress

import pytest

from test_webui import webui_server  # noqa: F401
from webui import server as server_module


@pytest.fixture()
def small_caps(monkeypatch):
    monkeypatch.setattr(server_module, "MAX_CONNECTIONS_PER_SOURCE", 4, raising=False)
    monkeypatch.setattr(server_module, "MAX_CONNECTIONS", 8, raising=False)


@pytest.fixture()
def sockets():
    opened = []
    yield opened
    for sock in opened:
        sock.close()


def connect(server, sockets, source="127.0.0.1"):
    sock = socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5,
                                    source_address=(source, 0))
    sockets.append(sock)
    return sock


def refused(sock):
    sock.settimeout(0.3)
    try:
        return sock.recv(1) == b""
    except TimeoutError:
        return False
    except ConnectionResetError:
        return True


def health(server, source="127.0.0.1"):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5,
                                      source_address=(source, 0))
    with closing(conn):
        try:
            conn.request("GET", "/api/health", headers={"Connection": "close"})
            return conn.getresponse().status
        except (ConnectionError, http.client.RemoteDisconnected):
            return None


def wait_until(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


def test_one_source_cannot_exceed_its_connection_cap(webui_server, small_caps, sockets):
    _, _, server = webui_server
    before = threading.active_count()
    flood = [connect(server, sockets) for _ in range(14)]
    assert [refused(sock) for sock in flood] == [False] * 4 + [True] * 10
    assert threading.active_count() - before <= 4
    assert health(server) is None
    assert health(server, "127.0.0.2") == 200

    for sock in flood:
        sock.close()
    wait_until(lambda: health(server) == 200)
    wait_until(lambda: not server._connections)
    again = [connect(server, sockets) for _ in range(5)]
    wait_until(lambda: refused(again[4]))
    assert not any(refused(sock) for sock in again[:4])


def test_total_connection_cap_applies_across_sources(webui_server, small_caps, sockets):
    _, _, server = webui_server
    held = [connect(server, sockets, source) for source in ("127.0.0.1", "127.0.0.2") for _ in range(4)]
    assert not any(refused(sock) for sock in held)
    extra = connect(server, sockets, "127.0.0.3")
    wait_until(lambda: refused(extra))
    assert health(server, "127.0.0.3") is None

    for sock in held:
        sock.close()
    wait_until(lambda: health(server, "127.0.0.3") == 200)


def test_timed_out_connections_free_their_slots(webui_server, small_caps, sockets, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server_module.FastACLRequestHandler, "timeout", 1)
    held = [connect(server, sockets) for _ in range(4)]
    assert health(server) is None
    # The sockets stay open on the client side: only the server's timeout releases them.
    wait_until(lambda: health(server) == 200)
    assert all(refused(sock) for sock in held)
    wait_until(lambda: not server._connections and server._connection_count == 0)


def test_handler_failures_free_their_slots(webui_server, small_caps, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server, "handle_error", lambda request, client_address: None)

    def fail(self):
        raise RuntimeError("handler failed")

    with monkeypatch.context() as patch:
        patch.setattr(server_module.FastACLRequestHandler, "handle", fail)
        for _ in range(10):
            assert health(server) is None
    wait_until(lambda: health(server) == 200)
    wait_until(lambda: not server._connections and server._connection_count == 0)


def test_thread_start_failure_frees_the_slot(webui_server, small_caps, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server, "handle_error", lambda request, client_address: None)

    def fail(self, request, client_address):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patch:
        patch.setattr(server_module.ThreadingHTTPServer, "process_request", fail)
        for _ in range(10):
            assert health(server) is None
    assert health(server) == 200
    wait_until(lambda: not server._connections and server._connection_count == 0)


def test_oversized_login_body_is_refused_unread(webui_server, sockets):
    _, _, server = webui_server
    sock = connect(server, sockets)
    sock.sendall(b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                 b"Content-Length: 65537\r\n\r\n")
    response = b""
    while chunk := sock.recv(4096):
        response += chunk
    assert response.startswith(b"HTTP/1.1 413 ")
    assert b"Connection: close" in response
    assert [row["action"] for row in server.store.list_audit(10)] == ["login.failed"]


def test_login_body_at_the_cap_is_read(webui_server):
    _, _, server = webui_server
    body = b'{"username": "admin", "password": "s3cret-pass"}'.ljust(65536)
    with closing(http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)) as conn:
        conn.request("POST", "/api/auth/login", body)
        assert conn.getresponse().status == 200


def header_block(kib):
    """`kib` KiB of 2 KiB header lines, few enough to stay under the stdlib's 100-line limit."""
    return b"".join(b"X-Pad-%03d: %s\r\n" % (number, b"a" * 2035) for number in range(kib // 2))


def read_response(sock):
    response = http.client.HTTPResponse(sock)
    response.begin()
    response.read()
    return response


def send_health(sock, headers):
    # The server may close before it has taken everything.
    with suppress(ConnectionError):
        sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n" + headers + b"\r\n")


def test_oversized_headers_are_refused(webui_server, sockets):
    _, _, server = webui_server
    sock = connect(server, sockets)
    send_health(sock, header_block(100))
    response = read_response(sock)
    assert response.status == 431
    assert response.getheader("Connection") == "close"


def test_headers_are_refused_before_the_client_finishes_them(webui_server, sockets):
    _, _, server = webui_server
    sock = connect(server, sockets)
    # No blank line: only the size of what has arrived can end this request.
    sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n" + header_block(64))
    assert read_response(sock).status == 431


def test_browser_sized_cookie_is_accepted(webui_server, sockets):
    _, _, server = webui_server
    sock = connect(server, sockets)
    send_health(sock, b"Cookie: " + b"; ".join(b"c%d=%s" % (n, b"v" * 4000) for n in range(4)) + b"\r\n")
    assert read_response(sock).status == 200


def test_each_request_on_a_connection_gets_its_own_header_budget(webui_server, sockets):
    _, _, server = webui_server
    sock = connect(server, sockets)
    for _ in range(3):
        send_health(sock, header_block(40))
        assert read_response(sock).status == 200
    send_health(sock, header_block(100))
    assert read_response(sock).status == 431


def drip(sock, data, interval, stop):
    """Send `data` a byte at a time until the server closes the connection or `stop` is set."""
    for byte in data:
        if stop.is_set():
            return
        try:
            sock.sendall(bytes([byte]))
        except OSError:
            return
        time.sleep(interval)


@pytest.mark.parametrize("prefix, dripped", [
    (b"", b"GET /api/health HTTP/1.1"),  # the request line, never finished
    (b"GET /api/health HTTP/1.1\r\n", b"X-Slow: " + b"a" * 200),  # a header line
    (b"GET /api/health HTTP/1.1\r\n", b"X-Slow: a\r\n" * 40),  # many short header lines
], ids=["request-line", "header-line", "header-lines"])
def test_dripped_request_headers_free_their_slot(webui_server, small_caps, sockets, monkeypatch, prefix, dripped):
    """Inactivity alone never fires while bytes keep coming; the headers have a total deadline."""
    _, _, server = webui_server
    monkeypatch.setattr(server_module.FastACLRequestHandler, "timeout", 1)
    held = [connect(server, sockets) for _ in range(4)]
    stop = threading.Event()
    drippers = []
    for sock in held:
        sock.sendall(prefix)
        drippers.append(threading.Thread(target=drip, args=(sock, dripped, 0.1, stop), daemon=True))
        drippers[-1].start()
    try:
        assert health(server) is None
        started = time.monotonic()
        wait_until(lambda: not server._connections and server._connection_count == 0)
        assert time.monotonic() - started < 3
        assert health(server) == 200
    finally:
        stop.set()
        for thread in drippers:
            thread.join(5)


def test_slow_request_within_the_deadline_is_answered(webui_server, sockets, monkeypatch):
    _, _, server = webui_server
    monkeypatch.setattr(server_module.FastACLRequestHandler, "timeout", 2)
    sock = connect(server, sockets)
    request = b"GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n"
    for start in range(0, len(request), 8):
        sock.sendall(request[start:start + 8])
        time.sleep(0.1)
    assert read_response(sock).status == 200


def test_the_header_deadline_does_not_limit_handling(webui_server, sockets, monkeypatch):
    """The deadline ends with the headers: a body read gets its own, and a slow handler is not cut off."""
    _, _, server = webui_server
    monkeypatch.setattr(server_module.FastACLRequestHandler, "timeout", 1)
    original = server_module.FastACLRequestHandler._dispatch

    def slow(self, *args, **kwargs):
        time.sleep(1.5)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(server_module.FastACLRequestHandler, "_dispatch", slow)
    sock = connect(server, sockets)
    sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n")
    assert read_response(sock).status == 200
