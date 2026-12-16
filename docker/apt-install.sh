#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Install the given packages, with retries: Ubuntu's mirrors are not always in step. One that is
# syncing fails the update, or lacks a package that another one's index names, so a retry starts
# with the update again and can reach another mirror.
set -euo pipefail

tries=5
for ((try = 1; ; try++)); do
  # By default apt only warns about an index that it could not download.
  if apt-get update -qq -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends "$@"; then
    exit 0
  fi
  if ((try == tries)); then
    echo "apt-install: giving up after $tries tries: $*" >&2
    exit 1
  fi
  echo "apt-install: try $try of $tries failed, trying again in 15 s" >&2
  sleep 15
done
