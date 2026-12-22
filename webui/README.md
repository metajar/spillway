# Spillway Web UI

A zero-dependency browser-based management console for Spillway, built on
Python 3's standard library + `vpp_papi` (VPP binary API).

With thousands of rules or very large feeds the Web UI and automatic mitigation get
slow. Read the [known limits of
1.0](https://spillway.henrynetworks.com/docs/reference.html#known-limits) and what you
can do about them.

## Features

- **Username & password authentication**: server-side sessions with a signed
  `HttpOnly` cookie for browser login, plus `Authorization: Bearer` API tokens and
  `Authorization: Basic` for automated REST API clients. Passwords can be supplied
  as plaintext or pre-hashed with `scrypt`.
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
python3 -m webui --backend mock --demo --host 127.0.0.1 --user admin --password changeme
```

Open <http://127.0.0.1:8080> and sign in. Without `--host 127.0.0.1` the UI is reachable
from the network over plain HTTP. To use it from elsewhere, put a
[TLS proxy](#reverse-proxy-and-limits) in front.

### Connect to a live VPP instance

Ensure `python3-vpp-api` is installed and VPP is running with `fastacl_plugin.so`
loaded. Run from the repo root so the Web UI can discover the generated API
JSON in the build tree:

```sh
export FASTACL_UI_USER=admin
export FASTACL_UI_PASS_HASH="$(python3 -m webui --hash-password 'strong-password')"
export FASTACL_UI_PORT=8080

python3 -m webui \
  --backend vpp \
  --host 127.0.0.1 \
  --api-socket /run/vpp/api.sock
```

> **Production tip:** Terminate TLS in front of the Web UI (nginx, Caddy, or
> HAProxy) and pass `--secure-cookies` (or `FASTACL_UI_SECURE_COOKIES=1`). See
> [Reverse proxy and limits](#reverse-proxy-and-limits).

## Configuration

| CLI Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--host` | `FASTACL_UI_HOST` | `0.0.0.0` | Bind address. The default is reachable from the network over plain HTTP: use `127.0.0.1` with a TLS proxy in front (`::` for IPv6 dual-stack) |
| `--port` | `FASTACL_UI_PORT` | `8080` | Listen port |
| `--backend` | `FASTACL_UI_BACKEND` | `vpp` | `vpp` or `mock` |
| `--api-socket` | `FASTACL_VPP_API_SOCKET` | `/run/vpp/api.sock` | VPP binary API socket |
| `--api-json` | `FASTACL_API_JSON` | auto-discovered | Path to `fastacl.api.json` |
| `--user` | `FASTACL_UI_USER` | `admin` | Admin username |
| `--password` | `FASTACL_UI_PASS` | random (printed at startup); `fastacl` with `--demo` | Admin plaintext password |
| `--password-hash` | `FASTACL_UI_PASS_HASH` | — | Pre-hashed admin password, see [Credentials](#credentials) |
| `--secret` | `FASTACL_UI_SECRET` | random per start | Cookie signing secret |
| `--secure-cookies` | `FASTACL_UI_SECURE_COOKIES` | `false` | Add `Secure` cookie flag and expect `https` origins; required behind a TLS proxy |
| `--db-path` | `FASTACL_UI_DB` | in-memory | SQLite file for users, rules, IP sets, snapshots and audit log |
| `--auto-restore` | `FASTACL_UI_AUTO_RESTORE` | `false` | Re-apply the saved state to VPP at startup |
| `--demo` | — | `false` | Seed rules + live simulated counters (mock mode) |
| `--automation-interval` | `FASTACL_UI_AUTOMATION_INTERVAL` | `10` | Seconds between background automation cycles; `0` disables scheduling |

Each automation cycle evaluates VIP anomalies and runs any configured
auto-mitigation. It also refreshes enabled threat feeds that have no previous
sync attempt or whose `interval_sec` has elapsed since the last attempt,
including failed fetches. The CLI flag overrides the environment variable. Manual checks
and feed sync are still available when scheduling is disabled.

A feed from a URL can have up to 8 MiB and must arrive within 30 seconds. A larger or
incomplete one fails the sync and leaves the IP set as it was; the feed's status
says why. So does a compressed answer, or one without a valid entry. Only a complete
answer with nothing but comments and blank lines empties the set.

The automatic per-source policer is placed behind every rule that restricts UDP
to the VIP, so operator rules win. A rule added behind it during an incident
takes effect for the traffic it forwards at the next evaluation. The drop ratio
measures current traffic and counts only from 500 pps that can be for the VIP.

As soon as the destination prefix of any rule overlaps the VIP's prefix, the
VIP's pps and bps are only the sum of such rules' rates. A flood that none of
them matches first, for example to another port, is missing from both and can
open an incident only through the drop ratio. A `permit` rule for the whole VIP
prefix, ordered behind all other rules, counts what no earlier rule matched, but
active scrubbing skips the traffic it matches.

**Resolve & Withdraw** undoes the scrub modes the incident turned on, unless
another active incident still needs them. Modes already enabled by the operator
are left alone. The scheduler does not resolve incidents automatically.

## Credentials

`--hash-password` prints a `scrypt$v2$<salt>$<hash>` string for
`FASTACL_UI_PASS_HASH`. Hashes in the older `scrypt$<salt>$<hash>` format and
`pbkdf2_sha256$<iterations>$<salt>$<hash>` work too.

Without a password or hash, `python3 -m webui` prints a random admin password to
stderr. The password and hash settings only create the admin user: once the
database has that user, its stored password stays in force. Change it under
**Engine & Admin** or with `POST /api/users`. Without a `role`, an existing user
keeps its role and a new user gets `operator`. Demoting or deleting the last admin
is refused with `400`. The one stored password that does not stay in force is an
admin password of `fastacl`, the default of earlier releases: it is replaced at
startup.

The Docker images do not generate a password. Outside `--demo` with the mock
backend they refuse to start unless:

- `FASTACL_UI_PASS_HASH` is a supported hash of a strong password, or
  `FASTACL_UI_PASS` has at least 12 characters;
- `FASTACL_UI_SECRET` is unset or has at least 32 characters;
- no user in an existing database still has a well-known password (`fastacl`,
  `password`, `password123`, `admin` or `changeme`). Change those passwords before
  you upgrade, or start with a new data volume.

## Sessions and API clients

- Sessions last up to 12 hours and are kept in memory. Logout revokes the session,
  and a restart ends all of them, even with a fixed `--secret`.
- A role change applies to the next request. Changing a password or deleting a
  user ends that user's sessions.
- Writes with a session cookie need an `Origin` (or `Referer`) header that matches
  the scheme and `Host` the UI is reached at; otherwise they get `403`. Scripts
  should use an API token or Basic auth, which are exempt.
- API tokens (`facl_...`) are issued and revoked by an admin, carry their own
  role, and are shown only once.

## Reverse proxy and limits

Do not expose the Web UI port directly. Run it behind a TLS reverse proxy that
limits connections and login requests per client, start it with
`--secure-cookies`, and have the proxy pass the original `Host` header. Without
either of the last two, logins and changes from the browser get `403`.

| Limit | Value | Over the limit |
| --- | --- | --- |
| Open connections | 64 per source address, 512 in total | Closed without a response |
| Request line and headers | 64 KiB, received within 10 s | `431` (`414` for the request line alone), or closed when too slow |
| Request body | 4 MiB, received within 10 s | `400`, or `408` when too slow |
| Login request body | 64 KiB | `413` |
| Failed logins | 10 per source address and username in 60 s | `429` with `Retry-After` |
| Concurrent password checks | 3 per source address; 48 more wait up to 10 s | `429` with `Retry-After` |
| Password checks overall | about 20 | `503` with `Retry-After` |
| CLI or CIDR import | 1 MiB and 4096 rules or prefixes | `400` |

The login limits cover Basic auth as well. The UI does not read forwarded-address
headers, so clients behind one proxy or NAT share the per-address limits. A login
flood from such an address can delay or refuse other password logins from it.
Signed-in sessions and API tokens keep working only while the address stays below
64 open connections; above that, their connections are closed too. Stop the flood
at the proxy.

## Errors and recovery

- `GET /api/health` probes the backend counters. It shares the result for one
  second and returns `503` if the backend cannot answer or is recovering.
  A `200` can still include `unfiltered_interfaces` or `saved_state_unapplied`.
  Alert on both. Before diverting traffic, also check the intended interfaces,
  rules and BGP sessions. An empty VPP instance can answer the probe.
- Peer changes build a replacement GoBGP export policy before switching the
  global assignment. Spillway manages that assignment. Reserve the
  `fastacl_peer_export` and `fastacl_peer_export_next` policies for its use.
  If startup cannot install the policy, the UI logs a warning and skips adding
  saved peers. Check `GET /api/bgp/peers` and reapply affected peers once
  GoBGP is available. Check `live_synced` and `live_error` on writes.
- Send `target_peer_ids` as a list. An empty list or an omitted selection
  announces to all peers. A scoped announcement requires an active export
  policy covering every selected ID. To move or disable a live peer, the
  daemon must confirm removal of the old neighbor. A failed removal leaves
  the saved address available for a retry.

- Invalid input is refused with `400`: unknown rule fields, strings in place of
  booleans, values out of range, IPv4 and IPv6 prefixes in one rule, and negation
  of a field the rule does not match on.
- Batches are all or nothing. One invalid line in a CLI, CIDR or FlowSpec import
  refuses the whole import with `400`. If VPP cannot take every rule, the answer is
  `502` and no rule is changed. Rules that already exist are skipped and counted.
- `VPP rule table is full`, for a batch or a single rule, means a limit in
  `startup.conf` was reached and no rule was changed: raise `max-rules`,
  `max-tuples`, `tuple-memory`, `main-heap-size` or the `statseg` size and restart
  VPP. `show fastacl memory` shows tuple memory and the heap budget.
- When a `502` says only `Upstream operation failed`, the reason is in the server
  log (stderr), not in the response.
- When VPP restarts, requests that need it answer `503` while the UI reconnects
  and re-applies the saved rules, IP sets, scrub settings and interface toggles.
- The filter toggle of an interface is saved by name and checked every 2 seconds,
  also with `--automation-interval 0`. An interface created after the recovery, or
  deleted and created again, passes traffic unfiltered until the next check. While it
  does not exist, the panel above every view, `GET /api/recovery`, `GET /api/health`
  (`unfiltered_interfaces`, still `200`) and the metrics
  `fastacl_interface_filter_wanted` and `fastacl_interface_filter_active` say so.
  Operators can make the UI forget an interface that will not come back.
- `set interface fastacl <interface> disable` in `vppctl` is undone by the next check
  if the interface was switched on in the UI. Switching it off in the UI while VPP does
  not answer fails with `503` and leaves the filter on: try again when VPP answers.
- Without `--auto-restore`, a start of the UI changes nothing in VPP. It keeps the
  filter only on interfaces where it is on and was switched on in the UI.
- If such a start finds saved rules, IP sets, scrub settings, toggles or engine
  switches missing in VPP, it says so in the log, the panel, `GET /api/recovery`
  (`unapplied`), `GET /api/health` (`saved_state_unapplied`, still `200`) and the
  metric `fastacl_saved_state_unapplied`. Operators apply the saved state
  (`POST /api/persistence/restore`) or keep what VPP has
  (`POST /api/persistence/save`). Until then, changes to rules, IP sets and scrub
  settings reach VPP but are not saved, and cluster sync answers `409`. An IP set
  counts as missing only if VPP does not have it or has it empty: VPP reports how many
  entries a set has, not which. `unapplied` names the sets whose entries applying would
  replace (`replaced_ipsets`), and the answer to keeping those whose entries the UI
  does not know (`ipsets_not_saved`). The choice stays open over restarts of the UI and
  of VPP, until it is made, `--auto-restore` applies the saved state, or a start finds
  the saved state in VPP, with the saved number of entries in every IP set. That start
  compares only the numbers, so in rare cases saved entries can be lost: see the
  [known limits](https://spillway.henrynetworks.com/docs/reference.html#limits-webui).
- Saved rules that validation or VPP refuses are **quarantined** instead of
  blocking the rest, unless they are still live in VPP. A panel above every view
  lists them with the error. Operators can retry them, admins can discard them.
  Rules marked permanent are not retried.
- A saved state that cannot be applied at all is kept as *unreadable* until an
  admin discards it or another state is restored. While it is kept, a start of the
  all-in-one container does not run `interfaces.vpp`, so no traffic passes, and saved
  BGP prefixes are not announced. See
  [what happens when VPP restarts](https://spillway.henrynetworks.com/docs/quickstart.html#restart-window).
- Cluster sync answers `409` and pushes nothing while this node has quarantined
  rules or an unreadable state.
- Restoring a snapshot also quarantines the rules it cannot install, and reports
  them as `quarantined`. It replaces the earlier quarantine. If none of the rules
  can be installed, for a reason other than expiry, the restore is rolled back with
  `502` and the previous rules are put back. Snapshots do not contain quarantined
  rules.

### Backup and restore

The SQLite database holds users, rules, IP sets, VIPs, snapshots and the audit log.
While the UI runs, recent changes are in a second file next to it (`-wal`), so a
plain copy of the database file misses them. Use SQLite's online backup instead. The
backup contains password hashes and cluster tokens: keep it private.

```sh
# Container
docker exec spillway python3 -c 'import sqlite3
sqlite3.connect("/var/lib/fastacl/fastacl.db").backup(sqlite3.connect("/var/lib/fastacl/backup.db"))'
docker cp spillway:/var/lib/fastacl/backup.db spillway-backup.db
docker exec spillway rm /var/lib/fastacl/backup.db
chmod 600 spillway-backup.db
```

To restore, stop the UI, replace the database, and remove the files that belong to the
old one. The next start installs the restored rules in VPP and removes others.

**If you started the stack with `docker-compose.nic.yml`, give both files in the last
command too:** `docker compose -f docker-compose.yml -f docker-compose.nic.yml up -d --force-recreate`.
Without them the container loses its network interfaces and traffic through VPP stops.
Set the same `FASTACL_*` variables as in the first start.

```sh
# Container
docker stop spillway
docker run --rm --user 0 --volumes-from spillway -v "$PWD/spillway-backup.db:/backup.db:ro" \
  --entrypoint sh "$(docker inspect -f '{{.Image}}' spillway)" -c 'cd /var/lib/fastacl &&
    rm -f fastacl.db-wal fastacl.db-shm && cp /backup.db fastacl.db && chown 10001:10001 fastacl.db'
docker compose up -d --force-recreate
```

On bare metal, run the same Python command and the same `rm` and `cp` as the user that
runs the UI, with the path from `FASTACL_UI_DB`.

### Upgrade and rollback

These steps are for an upgrade to 1.0. The Web UI does not show its version, so note the
git commit you run. Read the changes before you upgrade, and make a
[backup](#backup-and-restore) first. Upgrading stops VPP in the container, so traffic is
interrupted. It then passes unfiltered for some seconds until the rules are back, except on
interfaces that `interfaces.vpp` creates and arms: they
[wait for the rules](https://spillway.henrynetworks.com/docs/quickstart.html#restart-window).

1. Coming from a version whose `docker-compose.yml` set the default password `fastacl`,
   change that password in the UI first: the new container refuses to start while it is in
   the database. Also set `FASTACL_UI_PASS` (at least 12 characters) or
   `FASTACL_UI_PASS_HASH` **before** you run `docker compose up`, for example in a `.env` file
   next to `docker-compose.yml`. The old file supplied a default, the new one does not:
   without it the container restarts in a loop, VPP does not run and traffic stops. The
   variable does not change the password of a user that already exists. In `.env`, put the
   hash in single quotes, or Compose replaces the parts after `$` and the container
   refuses it:

   ```sh
   FASTACL_UI_PASS_HASH='scrypt$v2$...'
   ```

2. Compose now publishes port 8080 on `127.0.0.1` only. To reach the UI from elsewhere,
   prepare a [TLS proxy](#reverse-proxy-and-limits) or use an SSH tunnel.
3. Keep the old image for a rollback, then build and start the new version. If you started
   the stack with `docker-compose.nic.yml`, use
   `docker compose -f docker-compose.yml -f docker-compose.nic.yml up -d --build`,
   or the container loses its network interfaces and traffic through VPP stops:

   ```sh
   git rev-parse HEAD | tee spillway-previous-commit
   docker tag "$(docker inspect -f '{{.Image}}' spillway)" spillway-previous
   git pull
   docker compose up -d --build
   ```

4. Check that every interface you filter is still filtered, about 10 seconds after the
   start, when VPP answers.
   Versions up to commit `8b8ff19` did not save which interfaces are switched on, so
   after an upgrade from one of them **the interfaces pass traffic unfiltered**, without
   an error, unless `interfaces.vpp` or VPP's startup script enables them. List the
   interfaces, then look for `fastacl` in the features of each one:

   ```sh
   docker exec spillway vppctl show interface
   docker exec spillway vppctl show interface features GigabitEthernet0/3/0 | grep fastacl
   ```

   If it prints nothing, switch the interface on once in the **Datapath & Scrub** tab. The new
   version saves that and applies it again after each start.
5. If you start the UI without `--auto-restore`, look at the panel above the views. When
   saved rules or settings are missing in VPP, an operator must choose **Apply saved
   state** or **Keep what VPP has**. Until then, changes to rules, IP sets and scrub
   settings are not saved. See [Errors and recovery](#errors-and-recovery).
6. If the panel shows an *unreadable* state from before the upgrade, discard it or restore
   another state. Until then the all-in-one container does not run `interfaces.vpp` at its
   start, and no traffic passes. Announce manual BGP prefixes once more: earlier versions
   did not save what is needed to announce them after a restart.
7. Check the status of your threat feeds. Feeds over 8 MiB, incomplete ones and
   compressed ones are now refused, and the IP set keeps its old entries. Split a larger
   feed into several feeds with a set each.

To go back, check out the previous commit and start the image you kept. Do not rebuild:
the image of commit `8b8ff19` no longer builds. In our test an older version
could read the database of the newer one, but that is not guaranteed for every version.
If something is missing, restore the backup.

If you started the stack with `docker-compose.nic.yml`, add both `-f` options to the last
command, as in the first start. Otherwise the container loses its network interfaces and
traffic through VPP stops.

```sh
git checkout "$(cat spillway-previous-commit)"
docker tag spillway-previous "$(docker inspect -f '{{.Config.Image}}' spillway)"
docker compose up -d --no-build --force-recreate
```

### Other programs that change rules

The Web UI expects to be the only program changing fastacl rules and IP sets while
one of its requests runs. VPP does not enforce this.

- A failed add, update, reorder or batch puts the rules back as they were when the
  request started: rules another program added since then are removed, and rules it
  deleted come back. Failed IP set changes and restores do this for rules, scrubbing
  settings and the list of IP sets.
- A restore, a cluster sync received from another node, or startup with
  `--auto-restore` replaces the live rules even when it succeeds, so it removes
  rules that are not in the restored state, however old they are. Recovery after a
  lost VPP connection does the same with the saved state.
- VPP reports only how many entries an IP set has, so the Web UI does not know which
  entries another program changed. A later failed change to that set, a feed sync
  into it, a restore or a recovery can undo those changes, whenever they were made.

Change IP set entries only through the Web UI or its API. For rules, do the same, or
pause Web UI changes, including API scripts and the background scheduler, while you
use `vppctl`.

## Tests

```sh
# Unit & HTTP API tests (no VPP required)
pytest -v webui/tests

# End-to-end tests against live VPP (via Docker or --native)
./tests/run.sh -- -k test_webui_vpp
```
