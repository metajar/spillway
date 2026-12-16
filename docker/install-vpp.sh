#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

repo=$1
shift
case "$repo" in
  2510) version='25.10.0-28~ga7cd1df34' ;;
  2606) version='26.06.0-37~g29675f55b' ;;
  *) echo "Unsupported VPP package repository: $repo" >&2; exit 1 ;;
esac
curl -fsSL "https://packagecloud.io/install/repositories/fdio/${repo}/script.deb.sh" | bash
packages=()
for package in "$@"; do
  packages+=("${package}=${version}")
done
apt-get install -y --no-install-recommends "${packages[@]}"
