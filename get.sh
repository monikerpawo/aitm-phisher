#!/usr/bin/env bash
# curl -fsSL https://monikerpawo.github.io/aitm-phisher/get.sh | sudo bash
set -euo pipefail

BASE="${AITM_BASE:-https://monikerpawo.github.io/aitm-phisher}"
export AITM_TARBALL="${AITM_TARBALL:-$BASE/aitm-phisher.tgz}"
export AITM_IMAGE="${AITM_IMAGE:-ghcr.io/monikerpawo/aitm-phisher:latest}"

BOLD=$'\033[1m'; RST=$'\033[0m'
printf '%sAitM Phisher bootstrap%s  source=%s  image=%s\n' "$BOLD" "$RST" "$BASE" "$AITM_IMAGE"

tmp="$(mktemp)"
curl -fsSL "$BASE/install.sh" -o "$tmp"
chmod +x "$tmp"
if [ -e /dev/tty ]; then bash "$tmp" < /dev/tty; else bash "$tmp"; fi
