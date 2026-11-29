#!/usr/bin/env bash
# AitM Phisher — one-line bootstrap (self-hosted; works with a private repo).
#
#   curl -fsSL https://monikerpawo.github.io/aitm-phisher/get.sh | sudo bash
#
# Fetches the installer + source tarball from the public Pages mirror and pulls
# the prebuilt image, so nothing on GitHub needs a token.
#
# Override anything the installer accepts, e.g.:
#   ... | sudo AITM_DOMAIN=phish.example.com AITM_CF_TOKEN=cfut_xxx bash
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
