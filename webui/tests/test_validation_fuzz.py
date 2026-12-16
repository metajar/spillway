# SPDX-License-Identifier: Apache-2.0
"""Validation regressions and reproducible, bounded parser fuzz cases."""

import http.client
import ipaddress
import json
import random

import pytest

from webui.auth import AuthManager
from webui.backend import MockBackend
from webui.gobgp import GoBGPClient, build_gobgp_flowspec_args, gobgp_flowspec_entry_to_rule
from webui.intelligence import parse_feed_prefixes
from webui.models import ActionSpec, MatchSpec, RuleRecord, RuleSpec, ValidationError, expand_cidr_list, format_cli_rule, parse_cli_rule, parse_cli_script
from webui.playground import analyze_signature_diff, evaluate_packet
from webui.server import FastACLWebServer
from webui.storage import ControlPlaneStore

CASES = 5_000


@pytest.mark.parametrize("changes", [
    {"matc": {}}, {"match": {"destination_port": 443}},
    {"match": {"dst_port": {"min": 53, "mx": 80}}},
    {"match": {"tcp_flags": {"val": 2}}},
    {"match": {"fragment": {"flags": 2, "msk": 2}}},
    {"match": {"offsets": [{"byte_ofset": 3}]}},
    {"action": {"type": "drop", "shadwo": True}},
], ids=["rule-key", "match-key", "range-key", "flags-key", "fragment-key", "offset-key", "action-key"])
def test_unknown_rule_fields(changes):
    with pytest.raises(ValidationError):
        RuleSpec.from_dict({"action": "drop", **changes})


@pytest.mark.parametrize("changes", [
    {"action": {"type": False}}, {"action": {"type": "drop", "shadow": "false"}},
    {"match": {"is_ip6": "false"}}, {"match": {"ip_version": 4, "is_ip6": True}},
    {"match": {"offsets": [{"base": False}]}},
    {"match": {"dst": "fe80::1%eth0"}}, {"match": {"substr": 12}},
    {"match": {"substr": "\ud800"}}, {"match": {"negate": {}}},
    {"match": {"negate": ["dst"] * 500}}, {"match": {"negate_flags": 1 << 31}},
    {"match": {"offsets": [{"bit_len": 1, "value": 4}]}},
    {"match": {"proto": 17, "negate": ["proto", "dst"]}},
], ids=["action-code", "shadow", "is-ip6", "family-conflict", "base", "scoped-prefix", "substr-type",
        "substr-unicode", "negate-type", "negate-length", "negate-bits", "offset-width", "negate-absent-field"])
def test_invalid_rule_values(changes):
    with pytest.raises(ValidationError):
        RuleSpec.from_dict({"action": "drop", **changes})


def test_rule_roundtrip_and_host_bit_normalization():
    rule = RuleSpec.from_dict({"match": {"dst": "192.0.2.55/24", "offsets": [{"value": "0x02"}]},
                               "action": {"type": "permit", "shadow": False}})
    assert rule.match.dst == "192.0.2.0/24"
    assert RuleSpec.from_dict(rule.to_dict()) == rule


@pytest.mark.parametrize("substr", ["GET /evil?x=1", "it's \"quoted\"", "a-b.c_d", "x"],
                         ids=["spaced", "quotes", "plain", "short"])
def test_substr_cli_roundtrip_is_quoted(substr):
    rule = RuleSpec.from_dict({"match": {"substr": substr, "substr_max_depth": 256}, "action": "drop"})
    assert "substr " in format_cli_rule(rule)
    assert parse_cli_rule(format_cli_rule(rule)) == rule


def test_ipset_name_cli_roundtrip_is_quoted():
    rule = RuleSpec.from_dict({"match": {"dst_ipset_id": 7}, "action": "drop"})
    line = format_cli_rule(rule, ipset_names={7: "bot net 7"})
    assert parse_cli_rule(line, ipset_by_name={"bot net 7": 7}) == rule


@pytest.mark.parametrize("substr", ["a\norder 5 action permit", "line\rbreak", "nul\x00byte", "tab\there"],
                         ids=["command-injection", "cr", "nul", "tab"])
def test_substr_control_characters_rejected(substr):
    with pytest.raises(ValidationError):
        RuleSpec.from_dict({"match": {"substr": substr}, "action": "drop"})


@pytest.mark.parametrize("value", ["²", "9" * 5000], ids=["unicode-digit", "oversized-int"])
def test_cli_bad_ipset_is_line_error(value):
    rules, errors = parse_cli_script(f"order 100 dst-set {value} action drop")
    assert not rules and errors[0]["line"] == 1


def test_cli_work_limit_and_quoted_comment():
    with pytest.raises(ValidationError):
        parse_cli_script("#" * (1024 * 1024 + 1))
    rules, errors = parse_cli_script("order 100 substr 'a#b' action drop # trailing comment")
    assert not errors and rules[0].match.substr == "a#b"


def test_cidr_extra_match_requires_an_object():
    with pytest.raises(ValidationError):
        expand_cidr_list("192.0.2.1", extra_match=[("proto", 17)])


@pytest.mark.parametrize("match", [
    {"dst_port": []}, {"dst_port": "not-a-port"}, {"dst_port": [0, 65536]},
    {"protocol": True}, {"dscp": 64}, {"tcp-flags": "not a flag"},
    {"dst": "192.0.2.1", "src": "2001:db8::1"},
])
def test_invalid_flowspec_match_is_validation_error(match):
    with pytest.raises(ValidationError):
        build_gobgp_flowspec_args({"match": {"dst": "192.0.2.1", **match}})


def test_flowspec_canonical_port_range():
    afi, tokens = build_gobgp_flowspec_args({"match": {"destination-port": {"min": 53, "max": 55}},
                                            "action": {"rate-limit": 128}})
    assert afi == "ipv4-flowspec"
    assert tokens == ["match", "destination-port", ">=53&<=55", "then", "rate-limit", "128"]


def test_flowspec_announce_ttl_sec_is_clean_4xx(post):
    # ttl_sec="x" used to escape as a 500 from ingest_bgp_flowspec_json's int().
    status, body = post("/api/bgp/flowspec/announce", {"match": {"destination": "10.0.0.0/8"},
                                                       "install_local": True, "ttl_sec": "x"})
    assert (status, body["error"]) == (400, "ttl_sec must be an integer ('x')")


@pytest.mark.parametrize("field,value", [("nexthop", "not an IP"), ("community", "ab cd"),
                                         ("target_peer_ids", [True])])
def test_invalid_unicast_metadata_not_dispatched(monkeypatch, field, value):
    client = GoBGPClient()
    monkeypatch.setattr(client, "_run", lambda *args, **kwargs: pytest.fail("invalid arguments dispatched"))
    with pytest.raises(ValidationError):
        client.announce_prefix("192.0.2.1", **{field: value})


def test_invalid_neighbor_family_not_dispatched(monkeypatch):
    client = GoBGPClient()
    monkeypatch.setattr(client, "_run", lambda *args, **kwargs: pytest.fail("invalid arguments dispatched"))
    with pytest.raises(ValidationError):
        client.add_neighbor("192.0.2.1", 65000, families=["invalid family"])


def test_unrepresentable_received_flowspec_not_imported():
    entry = {"nlri": {"value": [{"type": 1, "value": {"prefix": "192.0.2.1/32"}},
                               {"type": 99, "value": []}]}}
    assert gobgp_flowspec_entry_to_rule(entry) is None
    entry["nlri"]["value"].pop()
    entry["attrs"] = [{"type": 16, "value": [{"type": 128, "subtype": 6, "rate": float("inf")}]}]
    assert gobgp_flowspec_entry_to_rule(entry) is None


@pytest.mark.parametrize("packet", [
    {"pkt_len": 65536}, {"dst_port": -1}, {"proto": True}, {"ttl": float("inf")},
    {"payload_text": "x" * 65536}, {"payload_hex": "az"}, {"payload_hex": "a"},
    {"payload_text": "\ud800"}, {"raw_hex": []}, {"oops": 1}, {"tunnel_decap": "false"},
])
def test_invalid_playground_packet(packet):
    with pytest.raises(ValidationError):
        evaluate_packet(packet, [], {})


@pytest.mark.parametrize("samples", [["ab"] * 257, ["ab" * 65536, "ab" * 65536], [12, "ab"]])
def test_signature_work_limits(samples):
    with pytest.raises(ValidationError):
        analyze_signature_diff(samples)


def test_signature_validates_filters_without_a_candidate():
    with pytest.raises(ValidationError):
        analyze_signature_diff(["00", "ff"], proto=True)


def test_packet_trace_work_limits():
    # Rules never match (proto 255 vs the default synthetic proto 17) so the whole ruleset is traced.
    never = MatchSpec(proto=255)
    many = [RuleRecord(rule_index=i, order=100, match=never, action=ActionSpec()) for i in range(4097)]
    with pytest.raises(ValidationError):
        evaluate_packet({}, many, {})
    heavy = RuleRecord(rule_index=0, order=100, match=MatchSpec(dst_ipset_id=1), action=ActionSpec())
    with pytest.raises(ValidationError):
        evaluate_packet({}, [heavy] * 3, {1: ["10.0.0.0/8"] * 50_001})


def test_outbound_url_validation():
    from webui.models import validate_outbound_url

    for url in ("ftp://example.test", "https://user@example.test", "http://", "http://host:70000",
                "https://exam\nple.test", "https://example.test/" + "x" * 2048, []):
        with pytest.raises(ValidationError):
            validate_outbound_url(url)
    assert validate_outbound_url("http://10.0.0.1:8080/feed") == "http://10.0.0.1:8080/feed"
    assert validate_outbound_url("https://[fd00::1]") == "https://[fd00::1]"


@pytest.fixture(scope="module")
def post():
    store = ControlPlaneStore(":memory:")
    server = FastACLWebServer(("127.0.0.1", 0), backend=MockBackend(demo=False, simulate_traffic=False),
                             auth=AuthManager("admin", "fuzz-password", secret_key="validation-fuzz"), store=store)
    token = store.create_api_token("fuzz", "admin", "admin")["token"]
    server.start_background()

    def request(path, value):
        # A fresh connection per request: with keep-alive the server's separate header and
        # body writes hit Nagle + delayed ACK (~40 ms each), and "Connection: close" makes
        # the server drop the socket after every response.
        conn = http.client.HTTPConnection(*server.server_address, timeout=5)
        try:
            conn.request("POST", path, json.dumps(value), {"Content-Type": "application/json",
                                                            "Authorization": f"Bearer {token}"})
            response = conn.getresponse()
            body = response.read()
            assert response.getheader("Content-Type").startswith("application/json")
            return response.status, json.loads(body)
        finally:
            conn.close()

    try:
        yield request
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def _json_values(rng):
    deep = 0
    for _ in range(250):
        deep = [deep]
    garbage = [None, [], {}, True, False, 1.25, float("nan"), float("inf"), -float("inf"),
               10**300, -(10**300), "x" * 16_384, "\ud800", "é😊", deep]
    fields = ["dst", "src", "ip_version", "is_ip6", "proto", "dst_port", "src_port", "either_port",
              "icmp_type", "icmp_code", "tcp_flags", "pkt_len", "dscp", "fragment", "offsets",
              "dst_ipset_id", "src_ipset_id", "ttl", "ip_id", "vlan", "substr", "substr_max_depth",
              "negate", "negate_flags"]
    for n in range(CASES):
        # Reuse orders so persistence does not grow the active ruleset on every valid case.
        rule = {"order": n % 8, "match": {"dst": "192.0.2.1", "proto": 17}, "action": {"type": "drop"}}
        value = rng.choice(garbage + [rng.randrange(-10, 65545), "192.0.2.1", "2001:db8::1"])
        mode = rng.randrange(16)
        if mode == 0:
            yield value
            continue
        if mode <= 2:
            rule[rng.choice(["order", "match", "action"])] = value
        elif mode <= 12:
            rule["match"][rng.choice(fields)] = value
        elif mode <= 14:
            rule["action"][rng.choice(["shadow", "type", "rate_bps", "ttl_sec", "set_dscp"])] = value
        yield rule


def _assert_http_outcome(status, body):
    assert isinstance(body, dict)
    assert 200 <= status < 300 or (400 <= status < 500 and isinstance(body.get("error"), str)), (status, body)


def test_rule_json_seeded_fuzz(post):
    accepted = rejected = direct_accepted = 0
    for value in _json_values(random.Random(0xC017)):
        try:
            rule = RuleSpec.from_dict(value)
        except ValidationError:
            rule = None
        status, body = post("/api/rules", value)
        _assert_http_outcome(status, body)
        direct_accepted += rule is not None
        if 200 <= status < 300:
            accepted += 1
            assert rule is not None and RuleSpec.from_dict(body["rule"]) == rule
        else:
            # The backend can disallow otherwise well-formed rules, e.g. missing IP sets.
            rejected += 1
    assert accepted + rejected == CASES and accepted and rejected and 0 < direct_accepted < CASES


def _text_values(rng, seeds):
    fragments = ["\ud800", "²", "😊", "\x00", "'", '"', "\\", "#", ";", "//", "\n", "\r\n", " ",
                 "9" * 5000, "x" * 16_384, "-1", "0x100", "192.0.2.55/24", "2001:db8::1"]
    for _ in range(CASES):
        text = rng.choice(seeds)
        fragment = rng.choice(fragments)
        i = rng.randrange(len(text) + 1)
        yield rng.choice([text, fragment, text[:i] + fragment + text[i:], text[:i], text + "\n" + fragment])


def test_cli_seeded_fuzz(post):
    seeds = ["order 14 dst 192.0.2.55/24 action drop", "order 100 dst-set 1 action permit",
             "order 90 substr 'ab' action drop", "order 12 src6 2001:db8::/64 action drop"]
    for script in _text_values(random.Random(0xC11), seeds):
        status, body = post("/api/rules/parse-cli", {"script": script})
        _assert_http_outcome(status, body)
        try:
            rules, errors = parse_cli_script(script)
        except ValidationError:
            assert 400 <= status < 500
            continue
        assert status == 200 and body["error_count"] == len(errors) and body["valid_count"] == len(rules)
        assert all(isinstance(error["error"], str) for error in errors)
        for rule in rules:
            assert RuleSpec.from_dict(rule.to_dict()) == rule
    # Preview preserves per-line errors in a 200 response; import rejects the same bad line.
    for path in ("parse-cli", "import-cli"):
        status, body = post(f"/api/rules/{path}", {"script": "order 100 dst-set ² action drop"})
        _assert_http_outcome(status, body)
        assert status == (200 if path == "parse-cli" else 400)


def test_feed_seeded_fuzz():
    rng = random.Random(0xFEED)
    seeds = ["192.0.2.55/24; sample\n198.51.100.1", "2001:db8::1/64 # sample", "198.51.100.1, 192.0.2.55/24"]
    for text in _text_values(rng, seeds):
        is_ip6 = rng.choice([True, False])
        prefixes = parse_feed_prefixes(text, is_ip6=is_ip6)
        assert len(prefixes) == len(set(prefixes))
        assert all(ipaddress.ip_network(p).version == (6 if is_ip6 else 4) for p in prefixes)
