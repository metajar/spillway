#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run against a locally built production image. No host ports, devices or mounts.
set -euo pipefail
cid=$(docker run -d --network none -e FASTACL_UI_PASS="$(openssl rand -hex 24)" "${1:?pass the production image tag}")
trap 'docker rm -fv "$cid" >/dev/null' EXIT

wait_ready() {
    local deadline=$((SECONDS + 135))
    while ((SECONDS < deadline)); do
        if docker exec "$cid" spillway-entrypoint health; then
            return
        fi
        [[ $(docker inspect -f '{{.State.Running}}' "$cid") == true ]] || break
        sleep 1
    done
    docker logs "$cid"
    return 1
}

wait_ready
# A hard stop leaves the socket inode in the same writable layer.
docker kill "$cid" >/dev/null
docker start "$cid" >/dev/null
wait_ready
docker exec "$cid" python3 -c '
import os, pathlib, signal
pid, = [int(p.parent.name) for p in pathlib.Path("/proc").glob("[0-9]*/cmdline")
        if p.read_bytes().startswith(b"vpp\0")]
os.kill(pid, signal.SIGKILL)'
[[ $(timeout 15 docker wait "$cid") == 1 ]]
docker start "$cid" >/dev/null
wait_ready
docker stop -t 9 "$cid" >/dev/null
[[ $(docker wait "$cid") == 0 ]]
