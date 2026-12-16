#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

SRC_DIR="${FASTACL_SRC_DIR:-/src}"
BUILD_DIR="${FASTACL_BUILD_DIR:-/tmp/fastacl-build}"

if [ ! -f "${SRC_DIR}/CMakeLists.txt" ]; then
  echo "error: ${SRC_DIR}/CMakeLists.txt not found (mount repo at /src or set FASTACL_SRC_DIR)" >&2
  exit 1
fi

echo "==> VPP version:"
dpkg-query -W -f='  vpp ${Version}\n' vpp

echo "==> Building Spillway from ${SRC_DIR} into ${BUILD_DIR}"
CMAKE_ARGS=(-G Ninja -DCMAKE_BUILD_TYPE=Release)
case "${FASTACL_SANITIZE:-0}" in
  1|true|TRUE|yes|YES|on|ON)
    CMAKE_ARGS+=(-DFASTACL_SANITIZE=ON)
    echo "==> Sanitizer build enabled (ASan+UBSan); FASTACL_SANITIZE stays exported for vpp_harness"
    ;;
esac
cmake -S "${SRC_DIR}" -B "${BUILD_DIR}" "${CMAKE_ARGS[@]}"
cmake --build "${BUILD_DIR}" -j"$(nproc)"

export FASTACL_BUILD_DIR="${BUILD_DIR}"
export FASTACL_PLUGIN_PATH="${BUILD_DIR}/lib/vpp_plugins"

if [ "$#" -eq 0 ]; then
  set -- pytest -v -o cache_dir=/tmp/pytest_cache "${SRC_DIR}/tests"
fi

echo "==> Running: $*"
exec "$@"
