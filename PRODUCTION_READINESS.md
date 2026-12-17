# Spillway production readiness

## Release decision

Proceed to an isolated site trial. Keep production diversion off until the checks below pass on the intended path. This review uses version 1.0.1 (`3e4b1a3`) plus the local changes in this checkout. It supersedes the review of the older checkout at `8b8ff19`.

### Before enabling diversion

1. **Establish independent recovery access.** Record the previous image digest, startup configuration, interface names, peer configuration and advertised prefixes. Take a consistent SQLite backup with SQLite's backup command or stop the writer before copying the database. Verify the backup opens and restores on an isolated node. Make sure the upstream operator can withdraw diversion even when the scrubber is unreachable.
2. **Check management access.** Configure a unique administrator credential and a TLS proxy with secure cookies. Verify the management port and GoBGP management API are unreachable from traffic-facing networks. Check any reused database for old users, tokens and demo state.
3. **Prove the packet path.** Base Compose supplies no traffic interfaces. Follow [the interface setup](pubhtml/docs/quickstart.html#docker-nic-offloads) before using the NIC overlay. Check AF_PACKET transmit offloads or DPDK binding, NUMA placement, RSS queues for both IP families and worker distribution. Use `show fastacl interface`, `show fastacl memory` and `show fastacl tuples`. Confirm both allowed and blocked probes at the far side of every ingress. Test IPv4, IPv6 and the actual bridge or routed topology.
4. **Check routing from the receiving routers.** Confirm the expected sessions, import and export restrictions, next hops, scoped and unscoped announcements and withdrawals. Use an isolated test prefix. Spillway manages the global GoBGP export assignment. Check for conflicting external policy writers. Reconcile manual announcements after a daemon restart.
5. **Exercise failure and recovery.** In staging, restart VPP, GoBGP and the control plane separately. Test a cold boot with a late interface, partial state and a failed policy change. Verify the upstream bypass or withdrawal, measure recovery time and confirm saved policy, interfaces and peers before readmitting traffic. Rollback can restore configuration after a failed write. It cannot guarantee uninterrupted packet enforcement across multiple writes or a lost API connection.
6. **Measure capacity.** Set site acceptance limits for clean packet loss, tail latency, packet rate and recovery time before testing. On the intended NICs, measure minimum frames and mixed packet sizes in both directions with representative rule shapes, address sets, sampling, updates and monitoring enabled. Record CPU per worker, NIC drops, clean throughput and scrubber counters. Functional tests cannot certify 100 Gbps.

### Monitoring and rollback

Alert on failed or timed-out `GET /api/health`, nonzero `unfiltered_interfaces`, true `saved_state_unapplied`, unexpected rule or interface changes, peer loss and routing discrepancies. The public probe checks backend counters with a one-second cache. It cannot prove packets reach the filter. Use independent traffic probes and authenticated `/api/recovery`, `/api/bgp/status` and `/metrics`. Test alert delivery during the trial.

Start with a limited traffic slice. On policy mismatch, loss of visibility or a breached site limit, withdraw diversion at the upstream router or use the rehearsed bypass. Verify the clean path independently. Restore the previous image and matching configuration on the isolated scrubber. Repeat the path and routing checks before reintroducing traffic.

## Verification record

The integration tests build the plugin inside Docker. The Web UI tests use the GoBGP 4.12.0 binaries from the VPP 25.10 test image. The two-receiver test runs on local loopback sessions. No production NICs, peers or customer traffic were used.

### Results for the candidate at `fa06de8`

| Check | Result |
|---|---|
| Web UI with GoBGP 4.12.0 | 1,044 passed across four groups, no skips |
| VPP 25.10 | 341 passed plus one sanitizer check |
| VPP 26.06 | 341 passed plus one sanitizer check |
| Container supervisor | Two tests passed without resource warnings |
| All-in-one and standalone images | Built successfully and passed the smoke suite |
| Isolated hard stop, VPP crash and restart | Passed |
| Base and NIC Compose files | Both validated |
| C style and Git whitespace | Passed |

The VPP suites ran during integration. The live Web UI and GoBGP subset ran again after integration, before the last change to handling deletion of a disabled peer. Both candidate images and all four Web UI groups include that change. Docker used its build cache. A clean build on independent infrastructure and physical interface tests remain unverified.

### Build and test commands

Run from the repository root with Bash. The regular suites passed 341 tests on each of VPP 25.10.0-28 and 26.06.0-37. The single sanitizer-only test skipped by each regular build passed on each instrumented build. The 33 live Web UI and GoBGP integration cases also passed separately on each version. These repeat runs are excluded from the totals.

```bash
docker run --rm -v "$PWD:/src:ro" -w /src spillway-clang-format:19 bash -c "find src \( -name '*.c' -o -name '*.h' \) -print0 | xargs -0 clang-format-19 --dry-run --Werror"
for v in 2510 2606; do
  ./tests/run.sh --vpp "$v" --rebuild-image
  ./tests/run.sh --vpp "$v" -- -k 'webui or gobgp'
  docker run --rm --network none -e FASTACL_SANITIZE=1 -v "$PWD:/src:ro" fastacl-vpp-test:$v pytest -q -o cache_dir=/tmp/pytest_cache /src/tests/test_sanitizer_smoke.py
done
```

The style check used a local image with clang-format-19. The host Web UI runs used the following setup and four groups of test files. Check each log for failures and skips.

```bash
mkdir -p /tmp/sw-check-bin
id=$(docker create fastacl-vpp-test:2510)
for f in gobgp gobgpd; do docker cp "$id:/usr/local/bin/$f" /tmp/sw-check-bin/; done
docker rm "$id"
export PATH=/tmp/sw-check-bin:$PATH
files=(webui/tests/test_*.py)
for n in 0 1 2 3; do
  group=()
  for ((i=n;i<${#files[@]};i+=4)); do group+=("${files[i]}"); done
  /usr/bin/python3 -m pytest -v -rs -o cache_dir=/tmp/sw-candidate-cache-$n "${group[@]}" >/tmp/sw-candidate-group-$n.log 2>&1 &
done
wait
tail -n 2 /tmp/sw-candidate-group-*.log
```

The image checks use temporary containers. The hard-stop test uses no host ports, interfaces or mounts. The smoke script also exercises AF_PACKET on a temporary Docker network.

```bash
python3 -Walways -m unittest docker.test_supervisor
FASTACL_GOBGP_LISTEN_PORT=1179 docker compose config --quiet
docker compose -f docker-compose.yml -f docker-compose.nic.yml config --quiet
docker build -t spillway-allinone:candidate .
docker build -t spillway-webui:candidate -f webui/Dockerfile .
bash docker/test-isolated-restart.sh spillway-allinone:candidate
bash docker/smoke-test.sh spillway-allinone:candidate spillway-webui:candidate
git diff --check
```
