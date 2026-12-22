#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Build Spillway and run the VPP integration test suite.
#
# Usage:
#   ./tests/run.sh                       # build & test in Docker against VPP 25.10
#   ./tests/run.sh --vpp 2606            # build & test in Docker against VPP 26.06
#   ./tests/run.sh --native              # build & test directly using local VPP install
#   ./tests/run.sh -- -k test_match_ipv6 # forward extra arguments to pytest

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VPP_REPO="2510"
NATIVE=0
REBUILD_IMAGE=0
PYTEST_ARGS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --vpp)
      VPP_REPO="${2:?missing VPP repo (e.g. 2510 or 2606)}"
      shift 2
      ;;
    --native)
      NATIVE=1
      shift
      ;;
    --rebuild-image)
      REBUILD_IMAGE=1
      shift
      ;;
    --)
      shift
      PYTEST_ARGS+=("$@")
      break
      ;;
    -h|--help)
      sed -n '3,12p' "$0"
      exit 0
      ;;
    *)
      PYTEST_ARGS+=("$1")
      shift
      ;;
  esac
done

if [ "$NATIVE" -eq 1 ]; then
  BUILD_DIR="${FASTACL_BUILD_DIR:-${REPO_ROOT}/build}"
  cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release
  cmake --build "${BUILD_DIR}" -j"$(nproc)"
  export FASTACL_BUILD_DIR="${BUILD_DIR}"
  export FASTACL_PLUGIN_PATH="${BUILD_DIR}/lib/vpp_plugins"
  exec pytest -v "${REPO_ROOT}/tests" "${PYTEST_ARGS[@]}"
fi

IMAGE="fastacl-vpp-test:${VPP_REPO}"
if [ "$REBUILD_IMAGE" -eq 1 ] || ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  echo "==> Building Docker image ${IMAGE} (VPP repo ${VPP_REPO})"
  docker build \
    -f "${REPO_ROOT}/tests/Dockerfile" \
    --build-arg "VPP_REPO=${VPP_REPO}" \
    -t "${IMAGE}" \
    "${REPO_ROOT}"
fi

# The capabilities let a test attach VPP to a Linux interface inside the container.
docker run --rm --cap-add NET_ADMIN --cap-add IPC_LOCK \
  -v "${REPO_ROOT}:/src:ro" \
  "${IMAGE}" \
  pytest -v -o cache_dir=/tmp/pytest_cache /src/tests "${PYTEST_ARGS[@]}"
