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
work=$(mktemp -d)
curl -fsSL --retry 5 --retry-all-errors -o "$work/script.deb.sh" \
  "https://packagecloud.io/install/repositories/fdio/${repo}/script.deb.sh"
# The script's own curl calls write to stdout, where a retry after partial output would mix both.
# These options retry only failures that come before any output.
printf 'retry = 5\nretry-connrefused\n' >"$work/.curlrc"
CURL_HOME=$work bash "$work/script.deb.sh"
rm -rf "$work"
packages=()
for package in "$@"; do
  packages+=("${package}=${version}")
done
bash "$(dirname "$0")/apt-install.sh" "${packages[@]}"
