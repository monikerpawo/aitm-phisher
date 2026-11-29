#!/usr/bin/env bash
# AitM Phisher — one-line bootstrap.
#
#   curl -fsSL https://raw.githubusercontent.com/OWNER/aitm-phisher/master/get.sh | sudo bash
#
# Fetches the installer and runs it. It clones the source and pulls the prebuilt
# image, so a fresh VPS needs nothing but Docker (installed for you).
#
# Override anything the installer accepts, e.g.:
#   ... | sudo AITM_DOMAIN=phish.example.com AITM_CF_TOKEN=cfut_xxx bash
set -euo pipefail

OWNER="${AITM_OWNER:-monikerpawo}"
REPO="${AITM_REPO:-https://github.com/${OWNER}/aitm-phisher.git}"
RAW="${AITM_RAW:-https://raw.githubusercontent.com/${OWNER}/aitm-phisher/master}"
export AITM_REPO="$REPO"
export AITM_IMAGE="${AITM_IMAGE:-ghcr.io/${OWNER}/aitm-phisher:latest}"

BOLD=$'\033[1m'; OK=$'\033[32m'; RST=$'\033[0m'
printf '%sAitM Phisher bootstrap%s  repo=%s  image=%s\n' "$BOLD" "$RST" "$REPO" "$AITM_IMAGE"

tmp="$(mktemp)"
curl -fsSL "$RAW/install.sh" -o "$tmp"
chmod +x "$tmp"
if [ -e /dev/tty ]; then
  bash "$tmp" < /dev/tty
else
  bash "$tmp"
fi
