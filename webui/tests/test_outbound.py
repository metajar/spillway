# SPDX-License-Identifier: Apache-2.0
"""Outbound SSRF hardening (feed fetch, cluster push) and leftover input validation."""

import contextlib
import gzip
import http.client
import http.server
import json
import threading
import time

import pytest

from webui import intelligence
from webui.auth import AuthManager
from webui.backend import BackendError, MockBackend, VPPBackend
from webui.intelligence import FeedRejectedError, fetch_threat_feed, ingest_bgp_flowspec_json, push_cluster_state
from webui.models import RuleSpec, ValidationError
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore


# ---------------------------------------------------------------------------
# Local HTTP test servers (always bound to port 0)
# ---------------------------------------------------------------------------

class _SilentHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass


@contextlib.contextmanager
def _serve(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    # Truncation tests start a server per byte. Avoid half a second per shutdown.
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _respond(handler, body: bytes, status: int = 200) -> None:
    # Drain the request body: closing with unread input makes the kernel send RST,
    # which can reach the client before it has read the response under load.
    handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
    handler.send_response(status)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _redirect(handler, location: str, status: int = 302) -> None:
    handler.send_response(status)
    handler.send_header("Location", location)
    handler.end_headers()


# ---------------------------------------------------------------------------
# Threat feed fetching: redirects, caps, timeouts, URL validation
# ---------------------------------------------------------------------------

def test_fetch_feed_rejects_cross_host_redirect():
    sink_hits = []

    class Redirector(_SilentHandler):
        def do_GET(self):
            _redirect(self, self.target)

    class Sink(_SilentHandler):
        def do_GET(self):
            sink_hits.append(self.path)
            _respond(self, b"198.51.100.0/24\n")

    with _serve(Sink) as sink, _serve(Redirector) as src:
        Redirector.target = f"http://127.0.0.1:{sink.server_address[1]}/feed"
        with pytest.raises(BackendError, match="redirect"):
            # "localhost" and "127.0.0.1" are different hosts for the policy.
            fetch_threat_feed({"name": "f", "url": f"http://localhost:{src.server_address[1]}/feed"})
    assert sink_hits == []


def test_fetch_feed_rejects_non_http_redirect_scheme():
    class Redirector(_SilentHandler):
        def do_GET(self):
            # urllib's stock handler would follow ftp: redirects; nothing listens on port 9.
            _redirect(self, "ftp://127.0.0.1:9/feed")

    with _serve(Redirector) as src:
        with pytest.raises(BackendError, match="redirect"):
            fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{src.server_address[1]}/feed"})


def test_fetch_feed_allows_same_host_redirect():
    class SameHost(_SilentHandler):
        def do_GET(self):
            if self.path == "/start":
                _redirect(self, f"http://localhost:{self.server.server_address[1]}/data")
            else:
                _respond(self, b"203.0.113.5/32\n")

    with _serve(SameHost) as srv:
        prefixes = fetch_threat_feed({"name": "f", "url": f"http://localhost:{srv.server_address[1]}/start"})
    assert prefixes == ["203.0.113.5/32"]


@pytest.mark.parametrize("url", [
    "https://user:pw@127.0.0.1:1/feed",
    "http://127.0.0.1:99999/feed",
    "http://127.0.0.1:1/a b",
    "ftp://127.0.0.1/feed",
    "file:///tmp/x",
    "https://example.invalid/" + "x" * 2048,
], ids=["userinfo", "bad-port", "space", "ftp", "file", "too-long"])
def test_fetch_feed_validates_url_before_fetch(url):
    with pytest.raises(ValidationError):
        fetch_threat_feed({"name": "f", "url": url})


def _send_feed(handler, body: bytes, framing: str, sent: int | None = None) -> None:
    """Send a feed, or only its first ``sent`` bytes before the connection ends."""
    part = body[:sent]
    handler.protocol_version = "HTTP/1.0" if framing == "close" else "HTTP/1.1"
    handler.close_connection = True
    handler.send_response(200)
    if framing == "length":
        handler.send_header("Content-Length", str(len(body)))
    elif framing == "chunked":
        handler.send_header("Transfer-Encoding", "chunked")
        part = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
        part = part[:None if sent is None else part.index(b"\n") + 1 + sent]
    handler.end_headers()
    with contextlib.suppress(OSError):
        handler.wfile.write(part)


def _fetch(body: bytes, framing: str, sent: int | None = None) -> list[str]:
    class Feed(_SilentHandler):
        def do_GET(self):
            _send_feed(self, body, framing, sent)

    with _serve(Feed) as srv:
        return fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/feed"})


FRAMINGS = ["length", "chunked", "close"]


@pytest.mark.parametrize("framing", FRAMINGS)
def test_fetch_feed_caps_response_at_8mib(framing):
    limit = 8 * 1024 * 1024
    feed = b"203.0.113.0/24\n".ljust(limit, b"#")[:-1] + b"\n"
    assert _fetch(feed, framing) == ["203.0.113.0/24"]
    with pytest.raises(FeedRejectedError, match="feed is larger than 8 MiB"):
        _fetch(b"#" + feed, framing)


@pytest.mark.parametrize("framing", FRAMINGS)
def test_fetch_feed_refuses_a_feed_cut_within_a_line(framing):
    feed = b"203.0.113.0/24\n198.51.100.7/32\n"
    with pytest.raises(FeedRejectedError, match="feed is incomplete"):
        _fetch(feed, framing, sent=len(feed) - 2)  # ends in 198.51.100.7/3


@pytest.mark.parametrize("framing", ["length", "chunked"])
@pytest.mark.parametrize("sent", [0, 15])
def test_fetch_feed_refuses_a_feed_cut_between_lines(framing, sent):
    with pytest.raises(FeedRejectedError, match="feed is incomplete"):
        _fetch(b"203.0.113.0/24\n198.51.100.7/32\n", framing, sent=sent)


@pytest.mark.parametrize("framing", ["length", "chunked"])
def test_fetch_feed_accepts_a_last_line_without_a_newline(framing):
    assert _fetch(b"203.0.113.0/24\n198.51.100.7/32", framing) == ["203.0.113.0/24", "198.51.100.7/32"]


def test_fetch_feed_refuses_a_partial_content_answer():
    class Partial(_SilentHandler):
        def do_GET(self):
            _respond(self, b"203.0.113.0/24\n", status=206)

    with _serve(Partial) as srv:
        with pytest.raises(FeedRejectedError, match="feed is incomplete"):
            fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/feed"})


def _fetch_raw(answer: bytes) -> list[str]:
    """Fetch a feed from a server that sends ``answer`` and then ends the connection."""
    class Raw(_SilentHandler):
        def do_GET(self):
            self.close_connection = True
            self.wfile.write(answer)

    with _serve(Raw) as srv:
        return fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/feed"})


FEED = b"203.0.113.0/24\n198.51.100.7/32\n"


@pytest.mark.parametrize("framing", [b"Content-Length: %d\r\n\r\n" % len(FEED) + FEED,
                                     b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(FEED), FEED)],
                         ids=["length", "chunked"])
def test_fetch_feed_refuses_an_answer_that_ends_in_its_headers(framing):
    answer = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n" + framing
    assert _fetch_raw(answer) == ["203.0.113.0/24", "198.51.100.7/32"]
    for sent in range(answer.index(b"\r\n\r\n") + 4):
        with pytest.raises(BackendError):
            _fetch_raw(answer[:sent])


@pytest.mark.parametrize("end", [b"0000\r\n\r\n", b"0\r\nX-Checksum: 1\r\n\r\n", b"0;last\n\n"],
                         ids=["zeros", "trailer", "bare-lf"])
def test_fetch_feed_refuses_a_chunked_answer_without_its_end(end):
    """http.client takes the cut size line "000" of a chunk for the last chunk, and an end is optional to it."""
    first, rest = FEED[:15], FEED[15:]
    answer = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
              b"%08x\r\n%s\r\n%08x\r\n%s\r\n%s" % (len(first), first, len(rest), rest, end))
    assert _fetch_raw(answer) == ["203.0.113.0/24", "198.51.100.7/32"]
    for sent in range(answer.index(first), len(answer)):
        with pytest.raises(FeedRejectedError, match="feed is incomplete"):
            _fetch_raw(answer[:sent])


UNCLEAR_LENGTH = "server sent contradictory or unreadable lengths"


@pytest.mark.parametrize("headers, reason", [
    (b"Content-Length: 15\r\nContent-Length: 31\r\n", UNCLEAR_LENGTH),
    (b"Content-Length: 15, 31\r\n", UNCLEAR_LENGTH),
    (b"Content-Length: abc\r\n", UNCLEAR_LENGTH),
    (b"Content-Length: -1\r\n", UNCLEAR_LENGTH),
    (b"Server nginx\r\nContent-Length: 31\r\n", "server sent an unreadable header"),
    (b"Content-Length: 15\r\nServer nginx\r\nContent-Length: 31\r\n", "server sent an unreadable header"),
], ids=["two-lengths", "list", "word", "negative", "line-without-colon", "length-behind-it"])
def test_fetch_feed_refuses_an_answer_of_unclear_length(headers, reason):
    with pytest.raises(FeedRejectedError, match=reason):
        _fetch_raw(b"HTTP/1.1 200 OK\r\n%s\r\n%s" % (headers, FEED[:15]))


def test_fetch_feed_refuses_a_chunked_answer_with_a_length():
    with pytest.raises(FeedRejectedError, match=UNCLEAR_LENGTH):
        _fetch_raw(b"HTTP/1.1 200 OK\r\nContent-Length: 31\r\nTransfer-Encoding: chunked\r\n\r\n"
                   b"%x\r\n%s\r\n0\r\n\r\n" % (len(FEED), FEED))


@pytest.mark.parametrize("length", [b"31\r\nContent-Length: 31", b"31, 31"], ids=["headers", "list"])
def test_fetch_feed_takes_the_same_length_twice_as_one(length):
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: %s\r\n\r\n%s" % (length, FEED)
    assert _fetch_raw(answer) == ["203.0.113.0/24", "198.51.100.7/32"]
    with pytest.raises(FeedRejectedError, match="feed is incomplete"):
        _fetch_raw(answer[:-16])  # ends after the first line


@pytest.mark.parametrize("header, body, reason", [
    (b"Content-Encoding: gzip\r\n", gzip.compress(FEED), "compressed answer not supported"),
    # The label decides, not whether the body looks like a feed.
    (b"Content-Encoding: br\r\n", FEED, "compressed answer not supported"),
    (b"", gzip.compress(FEED), "compressed answer not supported"),
    (b"", b"", "empty answer"),
    (b"", b"<html>\n\n# login\n</html>\n", "no valid entry among 2 lines"),
    (b"", b"2001:db8::/32\n", "no valid entry among 1 line"),
], ids=["gzip", "br-label", "gz-file", "empty", "html", "other-family"])
def test_fetch_feed_says_why_an_answer_has_no_entries(header, body, reason):
    with pytest.raises(FeedRejectedError, match=f"^{reason}$"):
        _fetch_raw(b"HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s" % (header, len(body), body))


@pytest.mark.parametrize("encoding, reason", [
    (b"gzip, chunked", "compressed answer not supported"),
    (b"chunked\r\nTransfer-Encoding: gzip", "compressed answer not supported"),
    (b"deflate", "compressed answer not supported"),
    # http.client does not decode these, and the chunk sizes would stand among the entries.
    (b"identity, chunked", "transfer encoding not supported"),
    (b"identity\r\nTransfer-Encoding: chunked", "transfer encoding not supported"),
])
def test_fetch_feed_refuses_a_transfer_encoding_it_cannot_decode(encoding, reason):
    with pytest.raises(FeedRejectedError, match=reason):
        _fetch_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: %s\r\n\r\n%x\r\n%s\r\n0\r\n\r\n"
                   % (encoding, len(FEED), FEED))


@pytest.mark.parametrize("status", [201, 203, 204])
def test_fetch_feed_refuses_another_status_than_200(status):
    with pytest.raises(FeedRejectedError, match=f"server answered with status {status}"):
        _fetch_raw(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(FEED), FEED))


@pytest.mark.parametrize("body", [b"# nothing listed\n\n; today\n// end", b"\n"])
def test_fetch_feed_accepts_a_feed_of_only_comments_and_blank_lines(body):
    assert _fetch(body, "length") == _fetch(body, "chunked") == []
    # Entries may have followed in an answer that does not say where it ends.
    with pytest.raises(FeedRejectedError):
        _fetch(body, "close")


def test_fetch_feed_skips_junk_among_entries():
    assert _fetch(b"junk\n203.0.113.0/24\n2001:db8::/32\n300.1.1.1\n", "length") == ["203.0.113.0/24"]


@pytest.mark.parametrize("header", [b"Content-Encoding: Identity", b"Content-Encoding: utf-8", b"Content-Encoding: none",
                                    b"Content-Encoding:", b"Transfer-Encoding: identity"])
def test_fetch_feed_accepts_the_label_of_a_plain_body(header):
    assert _fetch_raw(b"HTTP/1.1 200 OK\r\n%s\r\nContent-Length: %d\r\n\r\n%s"
                      % (header, len(FEED), FEED)) == ["203.0.113.0/24", "198.51.100.7/32"]


BOM = b"\xef\xbb\xbf"


def test_a_byte_order_mark_does_not_cost_the_first_entry():
    assert _fetch(BOM + FEED, "length") == ["203.0.113.0/24", "198.51.100.7/32"]
    inline = {"name": "f", "inline_cidrs": "\ufeff203.0.113.0/24\n198.51.100.7/32"}
    assert fetch_threat_feed(inline) == ["203.0.113.0/24", "198.51.100.7/32"]


def test_a_byte_order_mark_is_neither_an_entry_nor_a_comment():
    assert _fetch(BOM + b"# nothing listed\n", "length") == []
    with pytest.raises(FeedRejectedError, match="empty answer"):
        _fetch(BOM, "length")


def test_inline_feed_without_a_valid_entry_is_empty():
    assert fetch_threat_feed({"name": "f", "inline_cidrs": "junk"}) == []


def test_fetch_feed_times_out_on_slow_response():
    class Slow(_SilentHandler):
        def do_GET(self):
            time.sleep(30)
            _respond(self, b"203.0.113.0/24\n")

    with _serve(Slow) as srv:
        started = time.monotonic()
        with pytest.raises(BackendError, match="Failed to fetch feed"):
            fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/feed"})
        elapsed = time.monotonic() - started
    # The 15 s timeout must fire, not the 30 s sleep.
    assert 5 < elapsed < 30


def test_fetch_feed_total_deadline_stops_a_dripping_server(monkeypatch):
    class Drip(_SilentHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
            # Each byte arrives well inside the per-operation timeout.
            with contextlib.suppress(OSError):
                for _ in range(20):
                    self.wfile.write(b"#")
                    time.sleep(0.1)

    monkeypatch.setattr(intelligence, "FEED_FETCH_DEADLINE", 0.5, raising=False)
    with _serve(Drip) as srv:
        started = time.monotonic()
        with pytest.raises(BackendError, match="Failed to fetch feed"):
            fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/feed"})
        elapsed = time.monotonic() - started
    assert elapsed < 1.5


@pytest.mark.parametrize("redirected", [False, True], ids=["direct", "after-redirect"])
def test_fetch_feed_total_deadline_covers_dripped_headers(monkeypatch, redirected):
    class Drip(_SilentHandler):
        def do_GET(self):
            if redirected and self.path == "/start":
                _redirect(self, "/feed")
                return
            with contextlib.suppress(OSError):
                self.wfile.write(b"HTTP/1.0 200 OK\r\nX-Drip: ")
                for _ in range(20):
                    self.wfile.write(b"a")
                    time.sleep(0.1)
                self.wfile.write(b"\r\n\r\n203.0.113.0/24\n")

    monkeypatch.setattr(intelligence, "FEED_FETCH_DEADLINE", 0.5, raising=False)
    with _serve(Drip) as srv:
        started = time.monotonic()
        with pytest.raises(BackendError, match="Failed to fetch feed"):
            fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/start"})
        elapsed = time.monotonic() - started
    assert elapsed < 1.5


def test_fetch_feed_does_not_read_a_redirect_body(monkeypatch):
    # urllib drains a 3xx body with an unbounded read() before following it.
    class Redirector(_SilentHandler):
        def do_GET(self):
            if self.path == "/feed":
                _respond(self, b"203.0.113.0/24\n")
                return
            self.send_response(302)
            self.send_header("Location", "/feed")
            self.send_header("Content-Length", str(64 * 1024 * 1024))
            self.end_headers()
            with contextlib.suppress(OSError):
                for _ in range(40):
                    self.wfile.write(b"#" * 1024)
                    time.sleep(0.05)

    monkeypatch.setattr(intelligence, "FEED_FETCH_DEADLINE", 1.5, raising=False)
    with _serve(Redirector) as srv:
        started = time.monotonic()
        prefixes = fetch_threat_feed({"name": "f", "url": f"http://127.0.0.1:{srv.server_address[1]}/start"})
        elapsed = time.monotonic() - started
    assert prefixes == ["203.0.113.0/24"]
    assert elapsed < 1.0


# ---------------------------------------------------------------------------
# Cluster state push: scheme validation, redirect refusal, read cap
# ---------------------------------------------------------------------------

def test_push_never_forwards_authorization_across_redirect():
    sink_hits = []

    class Redirector(_SilentHandler):
        def do_POST(self):
            _redirect(self, self.target)

    class Sink(_SilentHandler):
        def do_GET(self):
            sink_hits.append((self.command, self.headers.get("Authorization")))
            _respond(self, json.dumps({"restored_rules": 0}).encode())
        do_POST = do_GET

    with _serve(Sink) as sink, _serve(Redirector) as src:
        Redirector.target = f"http://127.0.0.1:{sink.server_address[1]}/sink"
        node = {"name": "edge", "url": f"http://localhost:{src.server_address[1]}",
                "api_token": "cluster-secret"}
        result = push_cluster_state(node, b'{"state": {}}')
    assert result["ok"] is False
    # On the unfixed base urllib follows the 302 (as GET) and the sink sees the Bearer token.
    assert sink_hits == []


def test_push_rejects_non_http_node_url(tmp_path):
    # A readable file at <url>/api/cluster/receive: the base reads it as the response.
    receive = tmp_path / "api" / "cluster" / "receive"
    receive.parent.mkdir(parents=True)
    receive.write_text('{"restored_rules": 3}')
    for url in (f"file://{tmp_path}", "gopher://127.0.0.1:1", "http://user:pw@127.0.0.1:1",
                "ftp://127.0.0.1:1", ""):
        result = push_cluster_state({"name": "n", "url": url, "api_token": ""}, b"{}")
        assert result["ok"] is False, url
        assert result["status"].startswith("error"), url


def test_push_caps_cluster_response_at_1mib():
    big = b'{"restored_rules": 0, "pad": "' + b"x" * (2 * 1024 * 1024) + b'"}'

    class Big(_SilentHandler):
        def do_POST(self):
            _respond(self, big)

    with _serve(Big) as srv:
        result = push_cluster_state({"name": "n", "url": f"http://127.0.0.1:{srv.server_address[1]}"},
                                    b"{}")
    assert result["ok"] is False and "1 MiB" in result["status"]


@pytest.mark.parametrize("body", [b"[1, 2]", b"not json"], ids=["json-list", "garbage"])
def test_push_reports_bad_cluster_response(body):
    class Resp(_SilentHandler):
        def do_POST(self):
            _respond(self, body)

    with _serve(Resp) as srv:
        result = push_cluster_state({"name": "n", "url": f"http://127.0.0.1:{srv.server_address[1]}"},
                                    b"{}")
    assert result["ok"] is False
    if body == b"[1, 2]":
        assert result["status"] == "error: unexpected cluster response"


def test_push_roundtrip_ok():
    class Resp(_SilentHandler):
        def do_POST(self):
            _respond(self, json.dumps({"restored_rules": 12}).encode())

    with _serve(Resp) as srv:
        result = push_cluster_state({"name": "n", "url": f"http://127.0.0.1:{srv.server_address[1]}",
                                     "api_token": "t"}, b"{}")
    assert result == {"node": "n", "ok": True, "status": "ok (12 rules)"}


# ---------------------------------------------------------------------------
# FlowSpec JSON ingest: strict validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("overrides", [
    {"ttl_sec": "x"}, {"ttl_sec": 1.5}, {"ttl_sec": True},
    {"order": "x"}, {"order": None}, {"order": 1.5},
    {"action": {"rate-limit": "x"}}, {"action": {"rate-limit": [1]}},
    {"match": "not-a-dict"}, {"match": None},
], ids=["ttl-str", "ttl-float", "ttl-bool", "order-str", "order-none", "order-float",
        "rate-str", "rate-list", "match-str", "match-none"])
def test_flowspec_ingest_rejects_bad_values(overrides):
    backend = MockBackend(demo=False, simulate_traffic=False)
    store = ControlPlaneStore(":memory:")
    payload = {"match": {"destination": "10.0.0.0/8"}, "action": {"type": "drop"}, **overrides}
    with pytest.raises(ValidationError):
        ingest_bgp_flowspec_json(payload, backend, store=store)


def test_flowspec_ingest_validates_target_peer_ids():
    backend = MockBackend(demo=False, simulate_traffic=False)
    store = ControlPlaneStore(":memory:")
    with pytest.raises(ValidationError):
        ingest_bgp_flowspec_json(
            {"match": {"destination": "10.0.0.0/8"}, "action": "drop", "target_peer_ids": ["x"]},
            backend, store=store,
        )
    assert store.list_flowspec_links() == {}
    assert backend.list_rules() == []


def test_flowspec_ingest_valid_payload_installs_rules():
    backend = MockBackend(demo=False, simulate_traffic=False)
    store = ControlPlaneStore(":memory:")
    res = ingest_bgp_flowspec_json(
        {"match": {"destination": "10.0.0.0/8", "protocol": 17}, "action": {"rate-limit": 64},
         "target_peer_ids": [2, 1]},
        backend, store=store,
    )
    assert res["ingested"] == 1
    rules = backend.list_rules()
    assert len(rules) == 1 and rules[0].action.type == "police" and rules[0].action.rate_bps == 512
    (link,) = store.list_flowspec_links().values()
    assert link["target_peer_ids"] == [1, 2]


# ---------------------------------------------------------------------------
# BGP peer persistence: validate before the INSERT
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("overrides", [
    {"peer_asn": "abc"}, {"peer_asn": 0}, {"peer_asn": 4294967296}, {"peer_asn": 1.5},
    {"local_asn": "abc"}, {"local_asn": 0}, {"local_asn": 4294967296},
    {"ebgp_multihop_ttl": "x"}, {"ebgp_multihop_ttl": 1.5}, {"ebgp_multihop_ttl": -1},
    {"ebgp_multihop_ttl": 256},
    {"families": ["bogus"]}, {"families": [42]}, {"families": "ipv4-unicast"},
    {"families": ["ipv4-unicast", "ipv4-unicast"]},
], ids=["peer-asn-str", "peer-asn-zero", "peer-asn-hi", "peer-asn-float", "local-asn-str",
        "local-asn-zero", "local-asn-hi", "ttl-str", "ttl-float", "ttl-neg", "ttl-hi",
        "family-bogus", "family-int", "family-string", "family-duplicate"])
def test_upsert_bgp_peer_validates_fields(overrides):
    store = ControlPlaneStore(":memory:")
    with pytest.raises(ValidationError):
        store.upsert_bgp_peer({"name": "bad", "neighbor_address": "192.0.2.1", **overrides})
    assert [p for p in store.list_bgp_peers() if p["name"] == "bad"] == []


def test_upsert_bgp_peer_defaults_stay_valid():
    store = ControlPlaneStore(":memory:")
    peer = store.upsert_bgp_peer({"name": "defaults"})
    assert (peer["peer_asn"], peer["local_asn"], peer["ebgp_multihop_ttl"]) == (65000, 65001, 0)
    assert peer["families"] == ["ipv4-unicast", "ipv6-unicast", "ipv4-flowspec", "ipv6-flowspec"]
    peer = store.upsert_bgp_peer({"name": "explicit", "peer_asn": 65000, "local_asn": 65001,
                                  "ebgp_multihop_ttl": 2, "families": ["ipv4-flowspec"]})
    assert (peer["peer_asn"], peer["local_asn"], peer["ebgp_multihop_ttl"]) == (65000, 65001, 2)
    assert peer["families"] == ["ipv4-flowspec"]


# ---------------------------------------------------------------------------
# IP set names: restricted charset on CREATE only
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "bad name", "semi;colon", "quote'name", 'double"quote', "tab\tname", "naïve", "sla/sh",
    "x" * 64, "",
], ids=["space", "semicolon", "single-quote", "double-quote", "tab", "unicode", "slash",
        "too-long", "empty"])
def test_create_ipset_rejects_unsafe_names(name):
    backend = MockBackend(demo=False, simulate_traffic=False)
    with pytest.raises(ValidationError):
        backend.create_ipset(name)
    assert backend.list_ipsets() == []


def test_create_ipset_accepts_safe_names():
    backend = MockBackend(demo=False, simulate_traffic=False)
    assert backend.create_ipset("Good-Name_.v4")["name"] == "Good-Name_.v4"
    assert backend.create_ipset("  padded  ")["name"] == "padded"


def test_vpp_create_ipset_rejects_unsafe_names(monkeypatch):
    backend = VPPBackend(vpp_client=object())  # injected client: no VPP connection attempted
    monkeypatch.setattr(
        backend, "_api_call",
        lambda method, **kw: pytest.fail(f"invalid name dispatched to VPP: {kw.get('name')!r}"),
    )
    with pytest.raises(ValidationError):
        backend.create_ipset("bad name")
    with pytest.raises(ValidationError):
        backend.create_ipset("semi;colon")


def test_reconcile_keeps_existing_set_with_nonstandard_name():
    # A set created before the charset rule must keep reconciling (never re-created).
    backend = MockBackend(demo=False, simulate_traffic=False)
    legacy = backend._next_ipset_id
    backend._ipsets[legacy] = {"name": "legacy set!", "is_ip6": False, "entries": set()}
    backend._next_ipset_id += 1
    state = {"ipsets": [{"name": "legacy set!", "entries": ["203.0.113.0/24"]}], "rules": []}
    backend.reconcile(state)
    info = next(s for s in backend.list_ipsets() if s["name"] == "legacy set!")
    assert info["entries"] == ["203.0.113.0/24"]
    assert info["set_id"] == legacy


# ---------------------------------------------------------------------------
# HTTP-level behaviour (clean 4xx instead of 500)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def post():
    store = ControlPlaneStore(":memory:")
    server = FastACLWebServer(
        ("127.0.0.1", 0),
        backend=MockBackend(demo=False, simulate_traffic=False),
        auth=AuthManager("admin", "outbound-password", secret_key="outbound-tests"),
        store=store,
    )
    token = store.create_api_token("outbound", "admin", "admin")["token"]
    server.start_background()

    def request(path, value):
        conn = http.client.HTTPConnection(*server.server_address, timeout=10)
        try:
            conn.request("POST", path, json.dumps(value),
                         {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
            response = conn.getresponse()
            body = response.read()
            assert response.getheader("Content-Type").startswith("application/json")
            return response.status, json.loads(body)
        finally:
            conn.close()

    try:
        yield request, server
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_bgp_peer_upsert_bad_input_is_400(post):
    request, _ = post
    status, body = request("/api/bgp/peers", {"name": "p", "neighbor_address": "192.0.2.1",
                                              "peer_asn": "abc"})
    assert status == 400 and isinstance(body.get("error"), str)
    status, body = request("/api/bgp/peers", {"name": "p", "neighbor_address": "192.0.2.1",
                                              "families": ["bogus"]})
    assert status == 400 and isinstance(body.get("error"), str)


def test_flowspec_ingest_bad_ttl_is_400(post):
    request, _ = post
    status, body = request("/api/bgp/flowspec/ingest",
                           {"match": {"destination": "10.0.0.0/8"}, "ttl_sec": "x"})
    assert status == 400 and isinstance(body.get("error"), str)


def test_feed_sync_bad_stored_url_is_400(post):
    request, server = post
    # Stored directly (bypassing POST /api/feeds) to exercise the push-time guard.
    feed = server.store.upsert_feed({"name": "bad-url-feed", "ipset_name": "badset",
                                     "url": "https://user:pw@127.0.0.1:1/feed", "enabled": False})
    status, body = request(f"/api/feeds/{feed['id']}/sync", {})
    assert status == 400 and isinstance(body.get("error"), str)


def test_ipset_create_bad_name_is_400(post):
    request, _ = post
    status, body = request("/api/ipsets", {"name": "bad name", "is_ip6": False})
    assert status == 400 and isinstance(body.get("error"), str)


@pytest.mark.parametrize("vip", [
    {"cidr": "not-a-prefix"},
    {"cidr": "198.51.100.0/24", "pps_threshold": "abc"},
    {"cidr": "198.51.100.0/24", "bps_threshold": [1]},
    {"cidr": "198.51.100.0/24", "drop_ratio_threshold": 1.5},
    {"cidr": "198.51.100.0/24", "pps_threshold": True},
])
def test_vip_upsert_bad_input_is_400(post, vip):
    request, server = post
    status, body = request("/api/vips", {"name": "vip", **vip})
    assert status == 400 and isinstance(body.get("error"), str)
    assert server.store.list_vips() == []


def test_invalid_stored_vip_does_not_stop_anomaly_evaluation(post):
    request, server = post
    good = server.store.upsert_vip({"name": "good", "cidr": "198.51.100.0/24", "auto_mitigate": True})
    # Simulate a row stored by an older release that did not validate cidr.
    with server.store.transaction():
        server.store._conn.execute(
            "INSERT INTO vips (name, cidr, created_at) VALUES ('legacy', 'not-a-prefix', 0)"
        )
    status, body = request("/api/anomaly/evaluate", {
        "simulated_telemetry": {"good": {"pps": 9999999, "bps": 99999999999, "drop_ratio": 0.85}},
    })
    assert status == 200
    assert [i["vip_id"] for i in body["new_incidents"]] == [good["id"]]


@pytest.mark.parametrize("path,body", [
    ("/api/interfaces/1", {"enable": "false"}),
    ("/api/engine/rule-stats", {"enable": "false"}),
    ("/api/engine/psample", {"enable": 0}),
    ("/api/ipsets", {"name": "fam", "is_ip6": "false"}),
])
def test_boolean_fields_are_not_coerced(post, path, body):
    request, server = post
    before = (server.backend.list_interfaces(), server.backend.get_engine_status(), server.backend.list_ipsets())
    status, resp = request(path, body)
    assert status == 400 and isinstance(resp.get("error"), str)
    after = (server.backend.list_interfaces(), server.backend.get_engine_status(), server.backend.list_ipsets())
    assert after == before



@pytest.mark.parametrize("n,body", [(1, {"start": "abc"}), (2, {"step": None}), (3, {"step": 0})])
def test_reorder_bad_start_or_step_is_400(post, n, body):
    request, server = post
    rule = server.backend.add_rule(RuleSpec.from_dict({"order": 100 + n, "match": {"dst": f"198.18.{n}.0/24"},
                                                        "action": {"type": "drop"}}))
    status, resp = request("/api/rules/reorder", {"ordered_indices": [rule.rule_index], **body})
    assert status == 400 and isinstance(resp.get("error"), str)
    assert {r.rule_index: r.order for r in server.backend.list_rules()}[rule.rule_index] == 100 + n


def test_offload_promote_bad_sw_if_index_is_400(post):
    request, server = post
    rule = server.backend.add_rule(RuleSpec.from_dict({"order": 110, "match": {"dst": "198.18.9.0/24"},
                                                        "action": {"type": "drop"}}))
    before = server.store.list_hw_offloads()
    status, resp = request(f"/api/offload/{rule.rule_index}/promote", {"sw_if_index": "abc"})
    assert status == 400 and isinstance(resp.get("error"), str)
    assert server.store.list_hw_offloads() == before


def test_ipset_entry_is_add_is_not_coerced(post):
    request, server = post
    status, created = request("/api/ipsets", {"name": "isadd", "is_ip6": False})
    assert status == 201, created
    sid = created["ipset"]["set_id"]
    status, resp = request(f"/api/ipsets/{sid}/entries", {"prefix": "192.0.2.0/24", "is_add": "false"})
    assert status == 400 and isinstance(resp.get("error"), str)
    assert server.store.list_ipset_entries("isadd") == []
    assert next(s for s in server.backend.list_ipsets() if s["name"] == "isadd")["n_entries"] == 0


@pytest.mark.parametrize("path,body,listing", [
    ("/api/feeds", {"name": "flag-f1", "url": "http://198.51.100.1/x", "ipset_name": "flagf1", "enabled": "false"},
     "list_feeds"),
    ("/api/feeds", {"name": "flag-f2", "url": "http://198.51.100.1/x", "ipset_name": "flagf2", "is_ip6": "false"},
     "list_feeds"),
    ("/api/vips", {"name": "flag-v1", "cidr": "192.0.2.0/24", "auto_mitigate": "false"}, "list_vips"),
    ("/api/vips", {"name": "flag-v2", "cidr": "192.0.2.0/24", "bgp_divert_enabled": "false"}, "list_vips"),
    ("/api/vips", {"name": "flag-v3", "cidr": "192.0.2.0/24", "syn_cookie_on_attack": 0}, "list_vips"),
    ("/api/bgp/peers", {"name": "flag-p1", "neighbor_address": "192.0.2.5", "peer_asn": 65002, "enabled": "false"},
     "list_bgp_peers"),
    ("/api/cluster/nodes", {"name": "flag-n1", "url": "http://198.51.100.2:8080", "enabled": "false"},
     "list_cluster_nodes"),
])
def test_stored_boolean_flags_are_not_coerced(post, path, body, listing):
    request, server = post
    status, resp = request(path, body)
    assert status == 400 and isinstance(resp.get("error"), str)
    assert body["name"] not in [row["name"] for row in getattr(server.store, listing)()]


def test_audit_limit_must_be_an_integer(post):
    _request, server = post
    token = server.store.create_api_token("audit-limit", "admin", "admin")["token"]
    conn = http.client.HTTPConnection(*server.server_address, timeout=10)
    try:
        conn.request("GET", "/api/audit?limit=abc", headers={"Authorization": f"Bearer {token}"})
        response = conn.getresponse()
        assert response.status == 400 and isinstance(json.loads(response.read()).get("error"), str)
    finally:
        conn.close()
