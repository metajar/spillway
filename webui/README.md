# Spillway Web UI

A zero-dependency browser-based management console for Spillway, built on
Python 3's standard library + `vpp_papi` (VPP binary API).

## Features

- **Username & password authentication**: signed `HttpOnly` session cookies
  (`HMAC-SHA256`) for browser login, plus `Authorization: Basic` support for
  automated REST API clients. Passwords can be supplied as plaintext or pre-hashed
  with `scrypt`.
- **Four ways to add rules**:
  1. **Visual FlowSpec Builder** covering all 12 RFC 8955/8956 match types
     (IPv4/IPv6 prefixes, protocol presets, single/range ports, ICMP type/code,
     interactive 3-state TCP flags & fragmentation bitmask matrices, packet length,
     DSCP, `drop`/`permit`, and `psample` sampling) with live VPP CLI preview.
  2. **DDoS Mitigation Templates** (DNS/NTP/Memcached amplification, TCP SYN/RST
     flood, non-first IP fragment flood, ICMP echo, IPv6 UDP flood, VIP allowlist,
     psample traffic tap) — customize or install in one click.
  3. **CLI Script & JSON Batch Import** — paste or upload `.cli` (`fastacl rule add ...`)
     or `.json` rulesets with live validation preview and bulk install via
     `fastacl_rule_add_batch`.
  4. **Bulk CIDR List Builder** — paste mixed IPv4/IPv6 hosts or CIDRs and apply
     shared action, direction, protocol, and port criteria in a single batch.
- **Hitless reordering & editing**: drag-and-drop rows, move up/down, click any
  order pill to edit inline, or click **Renumber (10, 20, 30…)**. Whenever a rule's
  `(order, match)` changes, the backend adds the new rule *before* deleting the old
  one so live mitigation never drops coverage.
- **Live telemetry & inspection**: aggregate and per-rule counters/rates (PPS,
  L3/L1 bps) with live sparklines, per-interface `fastacl` enable/disable toggles,
  runtime `per-rule-stats` and `psample` controls, and TSS / TupleMerge tuple table
  inspection.

## Quick start

### Try it immediately in Simulator / Demo Mode (no VPP required)

```sh
python3 -m webui --backend mock --demo --user admin --password changeme
```

Open <http://127.0.0.1:8080> and sign in.

### Connect to a live VPP instance

Ensure `python3-vpp-api` is installed and VPP is running with `fastacl_plugin.so`
loaded:

```sh
export FASTACL_UI_USER=admin
export FASTACL_UI_PASS_HASH="$(python3 -m webui --hash-password 'strong-password')"
export FASTACL_UI_HOST=0.0.0.0
export FASTACL_UI_PORT=8080

python3 -m webui \
  --backend vpp \
  --api-socket /run/vpp/api.sock \
  --api-json /path/to/build/src/plugins/fastacl/fastacl.api.json
```

> **Production tip:** Terminate TLS in front of the Web UI (nginx, Caddy, or
> HAProxy) and pass `--secure-cookies` (or `FASTACL_UI_SECURE_COOKIES=1`).

## Configuration

| CLI Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--host` | `FASTACL_UI_HOST` | `0.0.0.0` | Bind address (use `::` for IPv6 dual-stack, `127.0.0.1` for local-only) |
| `--port` | `FASTACL_UI_PORT` | `8080` | Listen port |
| `--backend` | `FASTACL_UI_BACKEND` | `vpp` | `vpp` or `mock` |
| `--api-socket` | `FASTACL_VPP_API_SOCKET` | `/run/vpp/api.sock` | VPP binary API socket |
| `--api-json` | `FASTACL_API_JSON` | auto-discovered | Path to `fastacl.api.json` |
| `--user` | `FASTACL_UI_USER` | `admin` | Admin username |
| `--password` | `FASTACL_UI_PASS` | `fastacl` (warns) | Admin plaintext password |
| `--password-hash` | `FASTACL_UI_PASS_HASH` | — | Pre-hashed `scrypt$` password |
| `--secret` | `FASTACL_UI_SECRET` | random per start | Cookie signing secret |
| `--secure-cookies` | `FASTACL_UI_SECURE_COOKIES` | `false` | Add `Secure` cookie flag |
| `--demo` | — | `false` | Seed rules + live simulated counters (mock mode) |

## Tests

```sh
# Unit & HTTP API tests (no VPP required)
pytest -v webui/tests

# End-to-end tests against live VPP (via Docker or --native)
./tests/run.sh -- -k test_webui_vpp
```
