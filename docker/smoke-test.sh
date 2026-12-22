#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
all=${1:?all-in-one image tag required}
standalone=${2:?standalone image tag required}
ids=()
work=$(mktemp -d)
network=spillway-smoke-$$
cleanup() {
  for id in "${ids[@]}"; do docker rm -fv "$id" >/dev/null; done
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "smoke test: line $LINENO: $BASH_COMMAND" >&2' ERR

start() {
  cid=$(docker run -d "$@")
  ids+=("$cid")
}

fail() {
  echo "$1" >&2
  docker logs "$cid" >&2
  exit 1
}

expect_failure() {
  local status
  status=$(timeout "${exit_timeout:-15}" docker wait "$cid") || fail 'container did not exit'
  [[ $status -ne 0 ]] || fail 'expected nonzero exit status'
  if [[ $# -gt 0 ]]; then
    [[ $(docker logs "$cid" 2>&1) == *"$1"* ]] || fail "missing expected diagnostic: $1"
  fi
}

wait_healthy() {
  for ((i = 0; i < 450; i++)); do
    case $(docker inspect -f '{{.State.Status}} {{.State.Health.Status}}' "$cid") in
      'running healthy') return ;;
      'exited '*) fail 'container exited before becoming healthy' ;;
    esac
    sleep 0.2
  done
  fail 'healthcheck did not pass'
}

# After a crash the restart policy must bring the container back by itself.
wait_restarted() {
  for ((i = 0; i < 150; i++)); do
    [[ $(docker inspect -f '{{.RestartCount}}' "$cid") == 0 ]] || { wait_healthy; return; }
    sleep 0.2
  done
  fail 'container was not restarted'
}

check_login() {
  local url
  url="http://$(docker port "$cid" "$1/tcp")"
  curl -fsS --max-time 2 "$url/api/health" >/dev/null
  curl -fsS --max-time 2 -H 'Content-Type: application/json' \
    --data "{\"username\":\"admin\",\"password\":\"$password\"}" "$url/api/auth/login" >/dev/null
  [[ $(docker logs "$cid" 2>&1) != *"$password"* ]] || fail 'password appeared in logs'
}

api() {
  local port=$1 path=$2
  shift 2
  curl -fsS --max-time 10 -u "admin:$password" -H 'Content-Type: application/json' "$@" \
    "http://$(docker port "$cid" "$port/tcp")$path"
}

kill_child() {
  docker exec "$cid" python3 -c '
import os, pathlib, signal, sys
for path in pathlib.Path("/proc").glob("[0-9]*/cmdline"):
    try:
        cmd = path.read_bytes().split(b"\0")
    except FileNotFoundError:
        continue
    if cmd[0] == sys.argv[1].encode() and (sys.argv[1] != "/usr/bin/python3" or cmd[1:3] == [b"-m", b"webui"]):
        if sys.argv[1] != "vpp":
            # Not the owner of /proc/PID: that is root for gobgpd, which has a file capability.
            assert "\nUid:\t10001\t10001\t" in path.with_name("status").read_text(), cmd[0]
        os.kill(int(path.parent.name), signal.SIGKILL)
        break
else:
    sys.exit("child process not found")
' "$1"
}

expect_child_failure() {
  kill_child "$1"
  expect_failure 'exited unexpectedly'
}

for image in "$all" "$standalone"; do
  start "$image" --backend mock --gobgp-mode mock
  expect_failure 'Set FASTACL_UI_PASS_HASH or FASTACL_UI_PASS'
  start -e FASTACL_UI_PASS=fastacl "$image" --backend mock --gobgp-mode mock
  expect_failure 'Set FASTACL_UI_PASS_HASH or FASTACL_UI_PASS'
  start -e FASTACL_UI_PASS_HASH=fastacl "$image" --backend mock --gobgp-mode mock
  expect_failure 'supported hash of a strong password'
  docker run --rm --entrypoint sh "$image" -ec 'test ! -e webui/tests && test -f webui/static/index.html
    test -s /usr/share/doc/spillway/LICENSE && test -s /usr/share/doc/spillway/NOTICE'
  # Without cached bytecode every probe compiles the web UI again.
  docker run --rm --user 10001 --entrypoint python3 "$image" -v -c 'import webui.server' 2>&1 \
    | grep 'matches .*/webui/server.py' >/dev/null || { echo "$image has no usable bytecode" >&2; exit 1; }
done

# A stop right after the start, before the launcher handles signals, must not end in SIGKILL.
for image in "$all" "$standalone"; do
  for _ in 1 2 3; do
    start --cpus 0.5 "$image" --backend mock --gobgp-mode mock --demo
    timeout 120 docker stop -t 9 "$cid" >/dev/null
    [[ $(docker wait "$cid") != 137 ]] || fail 'container ignored an early stop'
  done
done

password=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
export FASTACL_UI_PASS=$password
start -p 127.0.0.1::8080 -e FASTACL_UI_PASS "$all" --backend mock
wait_healthy
check_login 8080
timeout 120 docker stop -t 9 "$cid" >/dev/null
[[ $(docker wait "$cid") == 0 ]] || fail 'unclean docker stop'

start -p 127.0.0.1::8080 -e FASTACL_UI_PASS "$all" --backend mock
wait_healthy
expect_child_failure gobgpd

start -p 127.0.0.1::8080 -e FASTACL_UI_PASS "$all" --backend mock --gobgp-mode mock
wait_healthy
expect_child_failure /usr/bin/python3

# Use the default production backend, with a pre-hashed login and no plaintext env input.
export FASTACL_UI_PASS_HASH
FASTACL_UI_PASS_HASH=$(printf '%s' "$password" | python3 -c 'import sys; from webui.auth import hash_password; print(hash_password(sys.stdin.read()))')
start -p 127.0.0.1::8080 -e FASTACL_UI_PASS_HASH "$all"
wait_healthy
check_login 8080
[[ $(docker exec "$cid" vppctl show api trace-status) != *'RX Trace enabled'* ]] || fail 'VPP API trace is enabled'
expect_child_failure vpp

start -e FASTACL_UI_PASS -e FASTACL_GOBGP_CONF=/etc/passwd "$all" --backend mock
expect_failure 'gobgpd exited unexpectedly'
[[ $(docker logs "$cid" 2>&1) != *'Starting Spillway Web UI'* ]] || fail 'UI started without GoBGP'

# gobgpd answers RPC while it still reads this long file, and finds the error only when it applies it.
python3 - >"$work/gobgpd.toml" <<'EOF'
print('[global.config]\n  as = 65001\n  router-id = "192.0.2.1"\n  port = 1790')
print('[[defined-sets.prefix-sets]]\n  prefix-set-name = "long"')
for i in range(40000):
    print(f'  [[defined-sets.prefix-sets.prefix-list]]\n    ip-prefix = "10.{i >> 8 & 255}.{i & 255}.0/24"')
print('[global.apply-policy.config]\n  import-policy-list = ["missing"]')
EOF
chmod 644 "$work/gobgpd.toml"
start -e FASTACL_UI_PASS -v "$work/gobgpd.toml:/etc/gobgp/gobgpd.toml:ro" "$all" --backend mock
expect_failure 'gobgpd exited unexpectedly'
[[ $(docker logs "$cid" 2>&1) != *'Starting Spillway Web UI'* ]] || fail 'UI started without GoBGP'

# A VPP that is not there must still be reported, not waited for forever.
start -e FASTACL_UI_PASS -e FASTACL_VPP_API_SOCKET=/run/vpp/missing.sock "$all" --gobgp-mode mock
missing=$cid
# A socket that accepts connections but never answers is not a VPP either.
start --user 0 -v /run/vpp --entrypoint python3 "$standalone" -c '
import os, socket, time
sock = socket.socket(socket.AF_UNIX)
sock.bind("/run/vpp/api.sock")
os.chmod("/run/vpp/api.sock", 0o777)
sock.listen()
time.sleep(600)'
silent=$cid
start --volumes-from "$silent" -e FASTACL_UI_PASS -e FASTACL_API_JSON=/usr/share/vpp/api/core/vpe.api.json "$standalone" --backend vpp
unanswered=$cid
start --volumes-from "$silent" -e FASTACL_UI_PASS -e FASTACL_API_JSON=/usr/share/vpp/api/core/vpe.api.json "$standalone" --backend vpp
sleep 3
timeout 120 docker stop -t 9 "$cid" >/dev/null
[[ $(docker wait "$cid") == 0 ]] || fail 'unclean stop while waiting for VPP'

# The readiness probe takes seconds of wall time on a busy host, which the CPU limit stands in for.
start --restart on-failure --cpus 0.5 -p 127.0.0.1::8080 -e FASTACL_UI_PASS "$all"
wait_healthy
check_login 8080
kill_child vpp
wait_restarted
check_login 8080
sleep 12

# The limited container above has no interface in VPP, which its log must say.
[[ $(docker logs "$cid" 2>&1) == *'so nothing is filtered'* ]] || fail 'no warning about missing interfaces'

# An interface from interfaces.vpp filters real packets, also after VPP crashes.
docker network create "$network" >/dev/null
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$network")
address=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1])[250])' "$subnet")
cat >"$work/interfaces.vpp" <<EOF
create host-interface name eth0 hw-addr 02:fe:00:00:00:01
set interface ip address host-eth0 $address/${subnet#*/}
set interface fastacl host-eth0 enable
set interface state host-eth0 up
EOF
chmod 644 "$work/interfaces.vpp"
ping_vpp() { docker run --rm --network "$network" busybox ping -c 5 -W 1 "$address" >/dev/null; }
start --restart on-failure --cap-add NET_ADMIN --cap-add IPC_LOCK --network "$network" -e FASTACL_UI_PASS \
  -v "$work/interfaces.vpp:/etc/vpp/interfaces.vpp:ro" "$all" --gobgp-mode mock
wait_healthy
ping_vpp || fail 'VPP does not answer on its interface'
docker exec "$cid" python3 -c '
import base64, json, os, urllib.request
login = base64.b64encode(b"admin:" + os.environ["FASTACL_UI_PASS"].encode()).decode()
rule = {"order": 10, "match": {"proto": 1}, "action": {"type": "drop"}}
urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8080/api/rules", json.dumps(rule).encode(),
    {"Content-Type": "application/json", "Authorization": f"Basic {login}"}))'
! ping_vpp || fail 'a drop rule did not stop the packets'
# VPP answers as soon as its interface is up, so the saved rule must be there before that.
pinger=$(docker run -d --network "$network" --cap-add NET_ADMIN busybox sh -c \
  "arp -s $address 02:fe:00:00:00:01 && exec ping -i 0.05 $address")
ids+=("$pinger")
# The quickstart recommends to have important rules in both places.
cp "$work/interfaces.vpp" "$work/interfaces.orig"
{
  printf '%s\n' 'fastacl rule add order 10 \' '  proto 1 action drop # saved too'
  cat "$work/interfaces.orig"
  echo '# end'
} >"$work/interfaces.vpp"
kill_child vpp
wait_restarted
docker kill -s INT "$pinger" >/dev/null
timeout 10 docker wait "$pinger" >/dev/null
[[ $(docker logs "$pinger" 2>&1) == *' 0 packets received'* ]] || {
  docker logs "$pinger" 2>&1 | tail -3 >&2
  fail 'packets passed before the saved rule was back'
}
[[ $(docker exec "$cid" vppctl show fastacl interface) == *host-eth0* ]] || fail 'interface is not armed after a VPP crash'
! ping_vpp || fail 'the drop rule did not come back after a VPP crash'
[[ $(docker logs "$cid" 2>&1) != *'so nothing is filtered'* ]] || fail 'warning about missing interfaces is wrong'

# Saved rules that cannot be loaded keep the interface out of VPP, but the web UI starts.
saved_state() {
  docker exec "$cid" python3 -c '
import sqlite3, sys
with sqlite3.connect("/var/lib/fastacl/fastacl.db", timeout=10) as conn:
    conn.execute(sys.argv[1])' "$1"
}
saved_state "UPDATE kv_state SET value_json = '{\"rules\": 1}' WHERE key = 'desired_state'"
docker restart -t 9 "$cid" >/dev/null
wait_healthy
[[ $(docker exec "$cid" vppctl show interface) != *host-eth0* ]] || fail 'interface is up without the saved rules'
[[ $(docker logs "$cid" 2>&1) == *'the saved rules could not be loaded'* ]] || fail 'no warning about held interfaces'
cat "$work/interfaces.orig" >"$work/interfaces.vpp"
saved_state "DELETE FROM kv_state WHERE key IN ('desired_state', 'recovery_unreadable_state')"
docker restart -t 9 "$cid" >/dev/null
wait_healthy
ping_vpp || fail 'VPP does not answer after the saved state was corrected'

echo 'set interface state nosuch up' >"$work/broken.vpp"
start -e FASTACL_UI_PASS -v "$work/broken.vpp:/etc/vpp/interfaces.vpp:ro" "$all" --gobgp-mode mock
exit_timeout=60 expect_failure '/etc/vpp/interfaces.vpp: exec: CLI line error'

start -v /run/vpp -v /usr/share/vpp/api/plugins --entrypoint vpp "$all" -c /etc/vpp/startup.conf
vpp=$cid
for ((i = 0; i < 150; i++)); do
  docker exec "$vpp" test -S /run/vpp/api.sock && break
  sleep 0.2
done
vpp_gid=$(docker exec "$vpp" stat -c %g /run/vpp/api.sock)
start --restart on-failure --cpus 0.5 --volumes-from "$vpp" --group-add "$vpp_gid" \
  -p 127.0.0.1::8080 -e FASTACL_UI_PASS "$standalone" --backend vpp
wait_healthy
check_login 8080
api 8080 /api/rules --data '{"order": 10, "match": {"dst": "192.0.2.0/24"}, "action": {"type": "drop"}}' >/dev/null
# VPP crashes and leaves its socket behind, the UI container is restarted, VPP comes back.
docker kill "$vpp" >/dev/null
docker restart -t 9 "$cid" >/dev/null
sleep 3
[[ $(docker inspect -f '{{.State.Status}}' "$cid") == running ]] || fail 'UI container gave up while VPP was restarting'
docker start "$vpp" >/dev/null
wait_healthy
check_login 8080
[[ $(docker exec "$vpp" vppctl show fastacl rules) == *192.0.2.0/24* ]] || fail 'saved rule was not restored into VPP'

# The reason of a failed probe must reach the log, whatever the later attempts do.
start --volumes-from "$vpp" --group-add "$vpp_gid" -e FASTACL_UI_PASS -e FASTACL_API_JSON=/nonexistent.json \
  "$standalone" --backend vpp --api-json /nonexistent.json
exit_timeout=90 expect_failure 'fastacl.api.json not found at /nonexistent.json'

exit_timeout=90
for cid in "$missing" "$unanswered"; do
  expect_failure 'VPP API socket did not become ready'
  [[ $(docker logs "$cid" 2>&1) != *'Starting Spillway Web UI'* ]] || fail 'UI started without VPP'
done
unset exit_timeout

start -p 127.0.0.1::8081 -e FASTACL_UI_PASS_HASH "$standalone" --backend mock --port 8081
wait_healthy
check_login 8081
docker exec "$cid" sh -ec 'test "$(id -u)" = 10001 && test -s /var/lib/fastacl/fastacl.db'
timeout 120 docker stop -t 9 "$cid" >/dev/null
[[ $(docker wait "$cid") == 0 ]] || fail 'unclean standalone stop'

# A hash in the format earlier releases generated (scrypt N=16384, p=1, no version) still logs in.
FASTACL_UI_PASS_HASH=$(printf '%s' "$password" | python3 -c 'import hashlib, os, sys
salt = os.urandom(16)
dk = hashlib.scrypt(sys.stdin.read().encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
print(f"scrypt${salt.hex()}${dk.hex()}")')
start -p 127.0.0.1::8081 -e FASTACL_UI_PASS_HASH "$standalone" --backend mock --port 8081
wait_healthy
check_login 8081
timeout 120 docker stop -t 9 "$cid" >/dev/null

echo 'this is not a database' >"$work/fastacl.db"
start -e FASTACL_UI_PASS -v "$work/fastacl.db:/var/lib/fastacl/fastacl.db" "$standalone" --backend mock
expect_failure 'Cannot read the database /var/lib/fastacl/fastacl.db'

# An old demo DB retains the default login independently of environment credentials.
start "$standalone" --backend mock --demo
wait_healthy
legacy=$cid
timeout 120 docker stop -t 9 "$cid" >/dev/null
start --volumes-from "$legacy" -e FASTACL_UI_PASS "$standalone" --backend mock
expect_failure 'Revoke the legacy default login'

# A reused database with any weak password from WEAK_PASSWORDS is refused, not only the legacy default.
for word in password password123 admin changeme; do
  start "$standalone" --backend mock --demo
  wait_healthy
  weak=$cid
  timeout 120 docker stop -t 9 "$weak" >/dev/null
  docker run --rm --volumes-from "$weak" --entrypoint python3 "$standalone" \
    -c 'import sqlite3, sys
from webui.auth import hash_password
with sqlite3.connect("/var/lib/fastacl/fastacl.db") as conn:
    conn.execute("UPDATE users SET password_hash = ?", (hash_password(sys.argv[1]),))' "$word"
  start --volumes-from "$weak" -e FASTACL_UI_PASS "$standalone" --backend mock
  expect_failure 'Revoke the legacy default login'
done
printf 'Docker smoke checks passed\n'
