#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Supervises GoBGP (gobgpd), VPP (when backend=vpp), and the Spillway Web UI.
set -euo pipefail

GOBGP_HOST="${FASTACL_GOBGP_HOST:-127.0.0.1}"
GOBGP_PORT="${FASTACL_GOBGP_PORT:-50051}"
GOBGP_ASN="${FASTACL_GOBGP_ASN:-65001}"
GOBGP_ROUTER_ID="${FASTACL_GOBGP_ROUTER_ID:-192.0.2.1}"
GOBGP_LISTEN_PORT="${FASTACL_GOBGP_LISTEN_PORT:-179}"
GOBGP_CONF="${FASTACL_GOBGP_CONF:-/etc/gobgp/gobgpd.toml}"
VPP_CONF="${FASTACL_VPP_CONF:-/etc/vpp/startup.conf}"
BACKEND="${FASTACL_UI_BACKEND:-vpp}"

PIDS=()

cleanup() {
  for pid in "${PIDS[@]}"; do
    kill "${pid}" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup SIGTERM SIGINT EXIT

# 1. Start GoBGP daemon (gobgpd)
if [ "${FASTACL_GOBGP_MODE:-live}" != "mock" ]; then
  if [ ! -f "${GOBGP_CONF}" ]; then
    mkdir -p "$(dirname "${GOBGP_CONF}")"
    cat > "${GOBGP_CONF}" <<EOF
[global.config]
  as = ${GOBGP_ASN}
  router-id = "${GOBGP_ROUTER_ID}"
  port = ${GOBGP_LISTEN_PORT}
EOF
  fi
  echo "[spillway] Starting gobgpd (AS${GOBGP_ASN}, router-id ${GOBGP_ROUTER_ID}, BGP port ${GOBGP_LISTEN_PORT}, gRPC ${GOBGP_HOST}:${GOBGP_PORT})"
  gobgpd -f "${GOBGP_CONF}" --api-hosts "${GOBGP_HOST}:${GOBGP_PORT}" &
  PIDS+=($!)

  # Wait up to 5s for GoBGP gRPC API
  for _ in $(seq 1 50); do
    if gobgp -u "${GOBGP_HOST}" -p "${GOBGP_PORT}" global >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
fi

# 2. Start VPP if running in vpp backend mode and socket does not already exist
if [ "${BACKEND}" = "vpp" ] && [ ! -S "${FASTACL_VPP_API_SOCKET:-/run/vpp/api.sock}" ]; then
  mkdir -p /run/vpp
  echo "[spillway] Starting VPP with ${VPP_CONF}"
  vpp -c "${VPP_CONF}" &
  PIDS+=($!)

  for _ in $(seq 1 100); do
    if [ -S "${FASTACL_VPP_API_SOCKET:-/run/vpp/api.sock}" ]; then
      break
    fi
    sleep 0.1
  done
fi

# 3. Launch Spillway Web UI & control plane
echo "[spillway] Starting Spillway Web UI (backend=${BACKEND}, gobgp=${FASTACL_GOBGP_MODE:-live})"
exec python3 -m webui "$@"
