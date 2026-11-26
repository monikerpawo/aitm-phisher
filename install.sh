#!/usr/bin/env bash
# AitM Phisher — plug-and-play installer.
#
#   curl -fsSL <url>/install.sh | bash
#   # or, from a checkout:  sudo ./install.sh
#
# Asks three things (or takes them from the environment):
#   AITM_DOMAIN    e.g. portal.boringcompany.com   (must be added in Cloudflare)
#   AITM_CF_TOKEN  Cloudflare API token (Zone.DNS:Edit + Zone.Zone:Read)
#   AITM_IP        optional; auto-detected otherwise
#   AITM_ADMIN_USER / AITM_ADMIN_PASS  optional; your dashboard login (env wins)
#
# Then: installs Docker, builds the image, reconciles DNS, issues the wildcard
# cert, starts the service, and prints how to reach the dashboard.
set -euo pipefail

BOLD=$'\033[1m'; DIM=$'\033[2m'; OK=$'\033[32m'; ERR=$'\033[31m'; RST=$'\033[0m'
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s✔%s %s\n' "$OK" "$RST" "$*"; }
die()  { printf '%s✖ %s%s\n' "$ERR" "$*" "$RST" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "run as root (sudo ./install.sh)"

here="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)"
[ -f "$here/Dockerfile" ] || die "run from the project directory (Dockerfile not found in $here)"
cd "$here"

say "${BOLD}AitM Phisher installer${RST}"

# ---- inputs ----------------------------------------------------------------
if [ -n "${AITM_DOMAIN:-}" ]; then DOMAIN="$AITM_DOMAIN"; else
  read -rp "Domain (added in Cloudflare): " DOMAIN < /dev/tty || die "no domain given"
fi
DOMAIN="$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z' | tr -d ' ')"
[ -n "$DOMAIN" ] || die "no domain given"

if [ -n "${AITM_CF_TOKEN:-}" ]; then TOKEN="$AITM_CF_TOKEN"; else
  read -rsp "Cloudflare API token: " TOKEN < /dev/tty || die "no token given"; echo
fi
[ -n "$TOKEN" ] || die "no token given"

# ---- docker ----------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  say "installing Docker…"
  curl -fsSL https://get.docker.com | sh >/dev/null
fi
docker compose version >/dev/null 2>&1 || die "docker compose plugin missing"
ok "docker ready"

# ---- config ----------------------------------------------------------------
umask 077
cat > .env <<EOF
AITM_DOMAIN=$DOMAIN
AITM_CF_TOKEN=$TOKEN
AITM_HOME=/data
EOF
# Optional: choose your own dashboard login (else random, saved in setup.json).
[ -n "${AITM_ADMIN_USER:-}" ] && echo "AITM_ADMIN_USER=$AITM_ADMIN_USER" >> .env
[ -n "${AITM_ADMIN_PASS:-}" ] && echo "AITM_ADMIN_PASS=$AITM_ADMIN_PASS" >> .env
ok "wrote .env"

# migrate data from an older systemd/native install, if present
if [ -d /root/.config/aitm-phisher ] && [ ! -f data/data/setup.json ]; then
  mkdir -p data && cp -a /root/.config/aitm-phisher/. data/ 2>/dev/null || true
  ok "migrated existing data from /root/.config/aitm-phisher"
else
  mkdir -p data
fi

# stop a pre-Docker systemd unit so 80/443 are free
if systemctl list-unit-files 2>/dev/null | grep -q '^aitm-phisher\.service'; then
  systemctl disable --now aitm-phisher 2>/dev/null || true
  ok "stopped legacy systemd unit"
fi

# ---- build -----------------------------------------------------------------
say "building image (first build takes a few minutes)…"
docker compose build
ok "image built"

# ---- onboard (DNS + cert) --------------------------------------------------
say "onboarding: DNS + Let's Encrypt…"
docker compose run --rm -e "AITM_DOMAIN=$DOMAIN" -e "AITM_CF_TOKEN=$TOKEN" aitm \
  node scripts/onboard.cjs
ok "onboarding complete"

# ---- run -------------------------------------------------------------------
docker compose up -d
ok "service started"

# ---- firewall --------------------------------------------------------------
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp  >/dev/null 2>&1 || true
  ufw allow 80/tcp  >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
  ok "firewall: 22/80/443/8443 open"
fi

# ---- verify ----------------------------------------------------------------
sleep 4
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8787/healthz" || true)"
[ "$code" = "200" ] && ok "dashboard healthy" || say "${DIM}dashboard health: $code${RST}"

ip="$(curl -s https://api.ipify.org || echo '<host>')"
say ""
say "${BOLD}${OK}LIVE${RST}  https://$DOMAIN/"
say ""
say "Dashboard (loopback only):"
say "  ssh -L 8787:127.0.0.1:8787 root@$ip"
say "  then open ${BOLD}http://localhost:8787${RST} -> New lure"
say ""
say "Logs:    docker compose logs -f"
say "Restart: docker compose restart"
say "Update:  git pull && docker compose build && docker compose up -d"
say ""
