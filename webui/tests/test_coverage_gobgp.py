# SPDX-License-Identifier: Apache-2.0
"""Coverage sweep (unit K): exercise the live GoBGPClient command paths and the
managed-gobgpd lifecycle against a scripted `gobgp` CLI double, without a real daemon.

Each test asserts real behaviour: the exact CLI command line dispatched, the
parsed JSON results, and error handling on CLI failure.
"""

from __future__ import annotations

import json
import stat
import time
from types import SimpleNamespace

import pytest

from webui.gobgp import GoBGPClient, GoBGPError, MockGoBGPClient

# ---------------------------------------------------------------------------
# A scripted `gobgp` CLI double: records every invocation and answers queries.
# ---------------------------------------------------------------------------

NEIGHBORS_JSON = [
    {
        "conf": {"neighbor_address": "192.0.2.9", "peer_asn": 65002, "local_asn": 65001,
                 "description": "upstream"},
        "state": {"session_state": 6},
        "afi_safis": [
            {"config": {"family": {"afi": 1, "safi": 1}}},
            {"config": {"family": {"afi": 1, "safi": 133}}},
        ],
    },
    {
        "conf": {"neighbor_address": "2001:db8::2", "peer_asn": 65003, "local_asn": 65001,
                 "description": ""},
        "state": {"session_state": 3},
        "afi_safis": [{"config": {"family": {"afi": 2, "safi": 133}}}],
    },
    {
        "conf": {"neighbor_address": "198.51.100.7", "peer_asn": 65004, "local_asn": 65001},
        "state": {"session_state": 99},
        "afi_safis": [],
    },
]

UNICAST_V4_JSON = {
    "203.0.113.0/24": [{
        "best": True,
        "attrs": [
            {"type": 3, "nexthop": "192.0.2.1"},
            {"type": 8, "communities": [(65001 << 16) | 666, (64999 << 16) | 3]},
        ],
    }],
    "198.51.100.0/24": [],  # no paths -> skipped
}

UNICAST_V6_JSON = {
    "2001:db8::/32": [{
        "best": False,
        "attrs": [{"type": 14, "nexthop": "2001:db8::1"}],
    }],
}

FLOWSPEC_V4_JSON = {
    "match destination-port >=53&<=55 then rate-limit 128": [{
        "nlri": {"value": [
            {"type": 1, "value": {"prefix": "192.0.2.0/24"}},
            {"type": 5, "value": [{"op": 3, "value": 53}, {"op": 5, "value": 55}]},
        ]},
        "attrs": [{"type": 16, "value": [{"type": 128, "subtype": 6, "rate": 128}]}],
    }],
    "unrepresentable": [{
        "nlri": {"value": [{"type": 99, "value": []}]},
        "attrs": [],
    }],
}

FAKE_GOBGP = r'''#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
if args[:1] == ["-u"]:
    args = args[4:]
if args[:1] == ["-j"]:
    args = args[1:]

log = os.environ.get("FAKE_GOBGP_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps(args) + "\n")

fail_sub = os.environ.get("FAKE_GOBGP_FAIL_SUBSTR", "")
fail_exact = os.environ.get("FAKE_GOBGP_FAIL_EXACT", "")
joined = " ".join(args)
if (fail_sub and fail_sub in joined) or (fail_exact and fail_exact == joined):
    print(f"fake gobgp: injected failure for {joined!r}", file=sys.stderr)
    sys.exit(1)

NEIGHBORS = json.loads(os.environ["FAKE_GOBGP_NEIGHBORS"])
UNICAST_V4 = json.loads(os.environ["FAKE_GOBGP_UNICAST_V4"])
UNICAST_V6 = json.loads(os.environ["FAKE_GOBGP_UNICAST_V6"])
FLOWSPEC_V4 = json.loads(os.environ["FAKE_GOBGP_FLOWSPEC_V4"])

if args == ["global"]:
    print(json.dumps({"asn": 65001, "router_id": "192.0.2.1", "listen_port": -1}))
elif args == ["global", "policy", "export"]:
    print(json.dumps({"policies": [{"name": "fastacl_peer_export_next", "statements": [
        {"name": "fastacl_allow_1_next"}, {"name": "fastacl_allow_3_next"},
        {"name": "fastacl_block_scoped_next", "actions": {"route_action": 2}},
    ]}]}))
elif args == ["neighbor"]:
    print(json.dumps(NEIGHBORS))
elif args == ["global", "rib", "-a", "ipv4"]:
    print(json.dumps(UNICAST_V4))
elif args == ["global", "rib", "-a", "ipv6"]:
    print(json.dumps(UNICAST_V6))
elif args == ["global", "rib", "-a", "ipv4-flowspec"]:
    print(json.dumps(FLOWSPEC_V4))
elif args == ["global", "rib", "-a", "ipv6-flowspec"]:
    print("{}")
sys.exit(0)
'''

FAKE_GOBGPD_SLEEP = r'''#!/usr/bin/env python3
import sys, time
print("fake gobgpd starting", file=sys.stderr)
sys.stderr.flush()
time.sleep(60)
'''

FAKE_GOBGPD_EXIT = r'''#!/usr/bin/env python3
import sys
print("fake gobgpd: config invalid", file=sys.stderr)
sys.exit(3)
'''


@pytest.fixture()
def fake_gobgp(tmp_path, monkeypatch):
    """Install the CLI double and return (client factory, calls list)."""
    binpath = tmp_path / "gobgp"
    binpath.write_text(FAKE_GOBGP)
    binpath.chmod(binpath.stat().st_mode | stat.S_IEXEC)
    log = tmp_path / "calls.log"
    monkeypatch.setenv("FAKE_GOBGP_LOG", str(log))
    monkeypatch.setenv("FAKE_GOBGP_NEIGHBORS", json.dumps(NEIGHBORS_JSON))
    monkeypatch.setenv("FAKE_GOBGP_UNICAST_V4", json.dumps(UNICAST_V4_JSON))
    monkeypatch.setenv("FAKE_GOBGP_UNICAST_V6", json.dumps(UNICAST_V6_JSON))
    monkeypatch.setenv("FAKE_GOBGP_FLOWSPEC_V4", json.dumps(FLOWSPEC_V4_JSON))

    def make_client(**kwargs) -> GoBGPClient:
        return GoBGPClient(gobgp_bin=str(binpath), **kwargs)

    def read_calls() -> list[list[str]]:
        if log.exists():
            return [json.loads(line) for line in log.read_text().splitlines() if line]
        return []

    return SimpleNamespace(make_client=make_client, calls=read_calls, bin=binpath)


def test_get_status_parses_global_neighbors_and_ribs(fake_gobgp):
    client = fake_gobgp.make_client()
    status = client.get_status()

    assert status["connected"] is True
    assert status["mode"] == "external"
    assert status["endpoint"] == "127.0.0.1:50051"
    assert status["global"] == {"asn": 65001, "router_id": "192.0.2.1", "listen_port": -1}
    assert [n["neighbor_address"] for n in status["neighbors"]] == [
        "192.0.2.9", "2001:db8::2", "198.51.100.7",
    ]
    assert status["neighbors"][0]["session_state"] == "ESTABLISHED"
    assert status["neighbors"][0]["families"] == ["ipv4-unicast", "ipv4-flowspec"]
    assert status["neighbors"][1]["session_state"] == "ACTIVE"
    assert status["neighbors"][1]["families"] == ["ipv6-flowspec"]
    assert status["neighbors"][2]["session_state"] == "99"  # unknown code falls back to str
    rib = {r["prefix"]: r for r in status["unicast_rib"]}
    assert rib["203.0.113.0/24"] == {
        "afi": "ipv4", "prefix": "203.0.113.0/24", "nexthop": "192.0.2.1",
        "communities": ["65001:666"], "target_peer_ids": [3], "best": True, "local": True,
    }
    assert rib["2001:db8::/32"]["nexthop"] == "2001:db8::1"
    assert status["flowspec_rib"][0]["afi"] == "ipv4-flowspec"
    assert status["flowspec_rib"][0]["rule"]["action"]["type"] == "police"
    assert status["flowspec_rib"][0]["rule"]["action"]["rate_bps"] == 1024


def test_get_status_disconnected_reports_error_and_defaults(fake_gobgp, monkeypatch):
    monkeypatch.setenv("FAKE_GOBGP_FAIL_EXACT", "global")
    client = fake_gobgp.make_client()
    client.managed = True  # status reports the intended supervision mode
    status = client.get_status()

    assert status["connected"] is False
    assert status["mode"] == "managed"
    assert "injected failure" in status["error"]
    assert status["global"] == {"asn": 65001, "router_id": "192.0.2.1", "listen_port": -1}
    assert status["neighbors"] == [] and status["unicast_rib"] == [] and status["flowspec_rib"] == []


def test_neighbor_add_and_delete_command_lines(fake_gobgp):
    client = fake_gobgp.make_client()
    client.add_neighbor("192.0.2.9", 65002, local_asn=65001,
                        families=["ipv4-unicast", "ipv6-flowspec"], ebgp_multihop_ttl=2)
    client.delete_neighbor("2001:db8::2")

    calls = fake_gobgp.calls()
    assert calls[-2] == ["neighbor", "add", "192.0.2.9", "as", "65002", "family",
                         "ipv4-unicast,ipv6-flowspec", "local-as", "65001",
                         "ebgp-multihop-ttl", "2"]
    assert calls[-1] == ["neighbor", "del", "2001:db8::2"]


def test_sync_peer_export_policy_builds_scoped_statements(fake_gobgp, monkeypatch):
    # Cleanup ("... del ...") commands fail; the client must swallow those errors.
    monkeypatch.setenv("FAKE_GOBGP_FAIL_SUBSTR", " del ")
    client = fake_gobgp.make_client()
    client.sync_peer_export_policy([
        {"id": 1, "neighbor_address": "192.0.2.9", "enabled": True},
        {"id": 2, "neighbor_address": "2001:db8::2", "enabled": False},
        {"id": 3, "neighbor_address": "198.51.100.7", "enabled": True},
    ])

    calls = fake_gobgp.calls()
    # Policy statement for the enabled peers; the disabled peer is skipped entirely.
    assert ["policy", "neighbor", "add", "fastacl_ns_1", "192.0.2.9"] in calls
    assert ["policy", "neighbor", "add", "fastacl_ns_3", "198.51.100.7"] in calls
    assert not any("fastacl_ns_2" in " ".join(c) for c in calls)
    assert ["policy", "community", "add", "fastacl_cs_1", "64999:1"] in calls
    assert ["policy", "statement", "fastacl_allow_1", "add", "action", "accept"] in calls
    # The export policy references only enabled statements plus the scoped-block statement.
    assert ["policy", "add", "fastacl_peer_export",
            "fastacl_allow_1", "fastacl_allow_3", "fastacl_block_scoped"] in calls
    assert calls[-1] == ["global", "policy", "export", "set",
                         "fastacl_peer_export", "default", "accept"]
    assert ["policy", "community", "add", "fastacl_cs_scoped", "64999:0"] in calls


def test_unicast_announce_and_withdraw_command_lines(fake_gobgp):
    client = fake_gobgp.make_client()
    res = client.announce_prefix("203.0.113.0/24", nexthop="192.0.2.1",
                                 community="65001:666", target_peer_ids=[3])
    assert res == {"action": "announce", "afi": "ipv4", "prefix": "203.0.113.0/24",
                   "nexthop": "192.0.2.1", "community": "65001:666", "target_peer_ids": [3]}
    assert fake_gobgp.calls()[-1] == ["global", "rib", "-a", "ipv4", "add", "203.0.113.0/24",
                                      "nexthop", "192.0.2.1", "community", "65001:666,64999:0,64999:3"]

    res = client.withdraw_prefix("203.0.113.0/25")
    assert res == {"action": "withdraw", "afi": "ipv4", "prefix": "203.0.113.0/25"}
    assert fake_gobgp.calls()[-1] == ["global", "rib", "-a", "ipv4", "del", "203.0.113.0/25"]


def test_list_flowspec_rib_decodes_rules_and_flags_unrepresentable(fake_gobgp):
    client = fake_gobgp.make_client()
    entries = client.list_flowspec_rib()

    assert [e["afi"] for e in entries] == ["ipv4-flowspec", "ipv4-flowspec"]
    rule = entries[0]["rule"]
    assert rule["match"]["dst"] == "192.0.2.0/24"
    assert list(rule["match"]["dst_port"]) == [53, 55]
    assert rule["action"]["type"] == "police" and rule["action"]["rate_bps"] == 1024
    assert entries[1]["rule"] is None  # unsupported FlowSpec component is skipped, not fatal


def test_flowspec_announce_and_withdraw_command_lines(fake_gobgp):
    spec = {"match": {"destination-port": {"min": 53, "max": 55}}, "action": {"rate-limit": 128}}
    client = fake_gobgp.make_client()
    res = client.announce_flowspec(spec, target_peer_ids=[1, 3])
    assert res["action"] == "announce"
    assert res["afi"] == "ipv4-flowspec"
    assert res["target_peer_ids"] == [1, 3]
    assert res["command"] == ("gobgp global rib -a ipv4-flowspec add match destination-port "
                              ">=53&<=55 then rate-limit 128 community 64999:0,64999:1,64999:3")
    assert fake_gobgp.calls()[-1] == ["global", "rib", "-a", "ipv4-flowspec", "add", "match",
                                      "destination-port", ">=53&<=55", "then", "rate-limit",
                                      "128", "community", "64999:0,64999:1,64999:3"]

    res = client.withdraw_flowspec({"match": {"destination-port": 53}, "action": "drop"})
    assert res["action"] == "withdraw"
    assert res["afi"] == "ipv4-flowspec"
    assert res["command"].startswith("gobgp global rib -a ipv4-flowspec del match ")


def test_pull_flowspec_rules_orders_and_skips_unrepresentable(fake_gobgp):
    client = fake_gobgp.make_client()
    rules = client.pull_flowspec_rules(order_start=90)
    assert len(rules) == 1
    assert rules[0].order == 90
    assert rules[0].action.type == "police"
    assert rules[0].match.dst == "192.0.2.0/24"


def test_run_reports_cli_failure_as_gobgp_error(fake_gobgp, monkeypatch):
    monkeypatch.setenv("FAKE_GOBGP_FAIL_SUBSTR", "neighbor add")
    client = fake_gobgp.make_client()
    with pytest.raises(GoBGPError, match="injected failure"):
        client.add_neighbor("192.0.2.9", 65002)


def test_run_reports_missing_binary(tmp_path):
    client = GoBGPClient(gobgp_bin=str(tmp_path / "missing-gobgp"))
    with pytest.raises(GoBGPError, match="gobgp binary not found"):
        client.list_neighbors()


def test_managed_gobgpd_lifecycle(fake_gobgp, tmp_path, monkeypatch):
    gobgpd = tmp_path / "gobgpd"
    gobgpd.write_text(FAKE_GOBGPD_SLEEP)
    gobgpd.chmod(gobgpd.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("FAKE_GOBGP_LOG", "")  # do not log managed readiness probes
    client = fake_gobgp.make_client(gobgpd_bin=str(gobgpd), managed=False)

    client.start_managed()
    proc = client._proc
    assert proc is not None and proc.poll() is None
    cfg = client._tmpdir / "gobgpd.toml"
    assert cfg.is_file() and 'router-id = "192.0.2.1"' in cfg.read_text()
    # A second start while running is a no-op (same process object).
    client.start_managed()
    assert client._proc is proc
    stderr = proc.stderr

    client.close()
    assert proc.poll() is not None  # terminated
    assert stderr.closed
    assert client._proc is None and client._tmpdir is None
    # close() with nothing to clean up must not raise.
    client.close()


def test_managed_gobgpd_early_exit_is_reported(fake_gobgp, tmp_path, monkeypatch):
    gobgpd = tmp_path / "gobgpd-exit"
    gobgpd.write_text(FAKE_GOBGPD_EXIT)
    gobgpd.chmod(gobgpd.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("FAKE_GOBGP_FAIL_EXACT", "global")  # readiness probe must fail
    client = fake_gobgp.make_client(gobgpd_bin=str(gobgpd))
    with pytest.raises(GoBGPError, match="Managed gobgpd exited early.*config invalid"):
        client.start_managed()
    client.close()


def test_managed_gobgpd_api_timeout_is_reported(fake_gobgp, tmp_path, monkeypatch):
    gobgpd = tmp_path / "gobgpd-sleep"
    gobgpd.write_text(FAKE_GOBGPD_SLEEP)
    gobgpd.chmod(gobgpd.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("FAKE_GOBGP_FAIL_EXACT", "global")  # API never becomes ready
    client = fake_gobgp.make_client(gobgpd_bin=str(gobgpd))
    started = time.monotonic()
    with pytest.raises(GoBGPError, match="Timed out waiting for managed gobgpd"):
        client.start_managed()
    assert time.monotonic() - started >= 3.0
    assert client._proc is None and client._tmpdir is None
    client.close()


def test_close_terminates_managed_gobgpd_even_if_slow(fake_gobgp, tmp_path):
    gobgpd = tmp_path / "gobgpd-slow"
    # Ignores SIGTERM: close() must fall back to kill().
    gobgpd.write_text("#!/usr/bin/env python3\nimport signal, time\n"
                      "signal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(60)\n")
    gobgpd.chmod(gobgpd.stat().st_mode | stat.S_IEXEC)
    client = fake_gobgp.make_client(gobgpd_bin=str(gobgpd), managed=False)
    client.start_managed()
    proc = client._proc
    client.close()
    deadline = time.monotonic() + 5
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert proc.poll() is not None


def test_mock_client_pull_flowspec_rules_round_trips_announcements():
    mock = MockGoBGPClient()
    assert mock.pull_flowspec_rules() == []
    mock.announce_flowspec({"match": {"destination-port": {"min": 53, "max": 55}},
                            "action": {"rate-limit": 128}}, target_peer_ids=[2])
    mock.announce_flowspec({"match": {"destination": "2001:db8::/32"}, "action": "drop"})

    rules = mock.pull_flowspec_rules(order_start=90)
    assert [r.order for r in rules] == [90, 91]
    assert list(rules[0].match.dst_port) == [53, 55] and rules[0].action.type == "police"
    assert rules[1].match.dst == "2001:db8::/32" and rules[1].action.type == "drop"
    # Withdraw removes exactly the matching entry.
    mock.withdraw_flowspec({"match": {"destination-port": {"min": 53, "max": 55}},
                            "action": {"rate-limit": 128}})
    remaining = mock.pull_flowspec_rules()
    assert len(remaining) == 1 and remaining[0].match.dst == "2001:db8::/32"
