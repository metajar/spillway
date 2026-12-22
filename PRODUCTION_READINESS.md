# Spillway production readiness

## Release decision

Proceed to an isolated site trial. Keep production diversion off until the checks below pass on the intended path. This review uses version 1.0.1 at `319d5b5` plus the X710 telemetry, IPv6 parser and template changes that follow it. It supersedes the review of `fa06de8`.

**The lab VM filters 1 Gb/s of mixed traffic in software without loss.** Losses start at 2 Gb/s and stayed below 0.3% up to 3 Gb/s with pinned CPUs. On a busy host the same VM did far worse. With 500 Mb/s of mixed background traffic it lost 70 of 20,000 clean routed records before the filter, and P99 latency reached 91 ms. No exported loss counter recorded it at the time. The VM still shares its host threads with other VMs. See [the lab results](hardware/README.md#quiet-host-and-pinned-cpus-2026-12-22).

### Status of the open items

| Item | Status |
|---|---|
| Automated suites | Passed in CI with the IPv6 parser and template changes |
| Routed IPv4 and IPv6 filtering on a virtual egress | Correct verdicts. No clean loss in six loaded runs on a quiet host, 70 of 20,000 lost in one earlier run on a busy host |
| Flood, malformed and spoofed traffic at low rate | Passed with an explicit policy. See [the correctness results](hardware/README.md#scrubbing-correctness-2026-12-22) |
| IPv6 extension header bypass | Fixed in this checkout and verified on the X710 link |
| Default handling of malformed transport packets | Forwarded unless rules drop them. Install the `malformed-packets` template and add a LAND rule for each protected address |
| Loss between the NIC and VPP | Counted and alerted on since the ring loss counter. Alert delivery needs a destination. The cause of the earlier loss is unproven |
| Acceptance limits for clean loss, throughput, latency and recovery | Open. The operator has not set them |
| Cold boot | Three lab reboots restored saved rules, IP sets, SYN cookies, simulated peers and a prefix, and no packet passed before the rules. See [the reboot results](hardware/README.md#reboot-with-saved-policy-2026-12-22). Real BGP sessions, power loss, large rule sets and a late NIC are untested |
| Second physical egress | Open |
| Independent withdrawal and rollback | Open |
| More than one NIC rule, NIC table exhaustion | Open. The controller supports one exact UDP rule |

### Before enabling diversion

1. **Establish independent recovery access.** Record the previous image digest, startup configuration, interface names, peer configuration and advertised prefixes. Take a consistent SQLite backup with SQLite's backup command or stop the writer before copying the database. Verify the backup opens and restores on an isolated node. Make sure the upstream operator can withdraw diversion even when the scrubber is unreachable.
2. **Check management access.** Configure a unique administrator credential and a TLS proxy with secure cookies. Verify the management port and GoBGP management API are unreachable from traffic-facing networks. Check any reused database for old users, tokens and demo state.
3. **Prove the packet path.** Base Compose supplies no traffic interfaces. Follow [the interface setup](pubhtml/docs/quickstart.html#docker-nic-offloads) before using the NIC overlay. Check AF_PACKET transmit offloads or DPDK binding, NUMA placement, RSS queues for both IP families and worker distribution. Use `show fastacl interface`, `show fastacl memory` and `show fastacl tuples`. Confirm both allowed and blocked probes at the far side of every ingress. Test IPv4, IPv6 and the actual bridge or routed topology.
4. **Check routing from the receiving routers.** Confirm the expected sessions, import and export restrictions, next hops, scoped and unscoped announcements and withdrawals. Use an isolated test prefix. Spillway manages the global GoBGP export assignment. Check for conflicting external policy writers. Reconcile manual announcements after a daemon restart.
5. **Exercise failure and recovery.** In staging, restart VPP, GoBGP and the control plane separately. Test a cold boot with a late interface, partial state and a failed policy change. Verify the upstream bypass or withdrawal, measure recovery time and confirm saved policy, interfaces and peers before readmitting traffic. Rollback can restore configuration after a failed write. It cannot guarantee uninterrupted packet enforcement across multiple writes or a lost API connection.
6. **Measure capacity.** Set site acceptance limits for clean packet loss, tail latency, packet rate and recovery time before testing. On the intended NICs, measure minimum frames and mixed packet sizes in both directions with representative rule shapes, address sets, sampling, updates and monitoring enabled. Record CPU per worker, NIC drops, clean throughput and scrubber counters. Functional tests cannot certify 100 Gbps.

### Monitoring and rollback

The optional monitoring stack alerts on packets lost before the filter once you [add a destination](monitoring/README.md#alerts). Also alert on failed or timed-out `GET /api/health`, nonzero `unfiltered_interfaces`, true `saved_state_unapplied`, unexpected rule or interface changes, peer loss and routing discrepancies. The public probe checks backend counters with a one-second cache. It cannot prove packets reach the filter. Use independent traffic probes and authenticated `/api/recovery`, `/api/bgp/status` and `/metrics`. Test alert delivery during the trial.

Start with a limited traffic slice. On policy mismatch, loss of visibility or a breached site limit, withdraw diversion at the upstream router or use the rehearsed bypass. Verify the clean path independently. Restore the previous image and matching configuration on the isolated scrubber. Repeat the path and routing checks before reintroducing traffic.

## Verification record

The integration tests build the plugin inside Docker. The Web UI tests use the GoBGP 4.12.0 binaries from the VPP 25.10 test image. The two-receiver test runs on local loopback sessions. The physical checks used the isolated X710 lab. No production NICs, peers or customer traffic were used.

### Results for `2639c53`

| Check | Result |
|---|---|
| Web UI with GoBGP 4.12.0 | 1,055 passed, no skips |
| VPP 25.10 | 351 passed, sanitizer checks passed |
| VPP 26.06 | 351 passed, sanitizer checks passed |
| Monitoring | Seven tests passed |
| Container supervisor | Two tests passed |
| All-in-one and standalone images | Built successfully and passed the smoke suite |
| Isolated hard stop, VPP crash and restart | Passed |
| Base, NIC and monitoring Compose files | Validated |
| C style and Git whitespace | Passed |

The Web UI, VPP, monitoring, supervisor, image and C style results are from the [CI run](https://github.com/metajar/spillway/actions/runs/51135354599) of `2639c53`, which includes the IPv6 parser fix and the `malformed-packets` template. The smoke suite also passed locally. The sanitizer checks ran locally on both VPP versions and include the new IPv6 packet tests. The isolated restart and Compose checks ran before the parser and template changes and were not repeated.

Docker used its build cache. A clean build on independent infrastructure remains unverified. The capacity and first correctness runs used an all-in-one image built on 2026-12-17. The lab scrubber now runs an image with the IPv6 fix. The earlier image is kept there as `spillway-allinone:before-ipv6fix`.

### Build and test commands

Run from the repository root with Bash. The regular suites passed 351 tests on each of VPP 25.10.0-28 and 26.06.0-37. The single sanitizer-only test skipped by each regular build passed on each instrumented build.

```bash
docker run --rm -v "$PWD:/src:ro" -w /src spillway-clang-format:19 bash -c "find src \( -name '*.c' -o -name '*.h' \) -print0 | xargs -0 clang-format-19 --dry-run --Werror"
for v in 2510 2606; do
  ./tests/run.sh --vpp "$v" --rebuild-image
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
python3 -m unittest discover -s monitoring
python3 -Walways -m unittest docker.test_supervisor
FASTACL_GOBGP_LISTEN_PORT=1179 docker compose config --quiet
docker compose -f docker-compose.yml -f docker-compose.nic.yml config --quiet
docker compose -f monitoring/compose.yaml config --quiet
docker compose -f docker-compose.yml -f monitoring/vpp.yaml config --quiet
docker build -t spillway-allinone:candidate .
docker build -t spillway-webui:candidate -f webui/Dockerfile .
bash docker/test-isolated-restart.sh spillway-allinone:candidate
bash docker/smoke-test.sh spillway-allinone:candidate spillway-webui:candidate
git diff --check
```
