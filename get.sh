#!/usr/bin/env bash
# curl -fsSL https://monikerpawo.github.io/sable/get.sh | sudo bash
set -euo pipefail

BASE="${SABLE_BASE:-https://monikerpawo.github.io/sable}"
export SABLE_TARBALL="${SABLE_TARBALL:-$BASE/sable.tgz}"
export SABLE_IMAGE="${SABLE_IMAGE:-ghcr.io/monikerpawo/sable:latest}"

BOLD=$'\033[1m'; RST=$'\033[0m'
printf '%sSable bootstrap%s  source=%s  image=%s\n' "$BOLD" "$RST" "$BASE" "$SABLE_IMAGE"

tmp="$(mktemp)"
curl -fsSL "$BASE/install.sh" -o "$tmp"
chmod +x "$tmp"
if [ -e /dev/tty ]; then bash "$tmp" < /dev/tty; else bash "$tmp"; fi
