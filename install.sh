#!/usr/bin/env bash
# AitM Phisher — plug-and-play installer.
#
#   # from a checkout:
#   sudo ./install.sh
#   # or, on a fresh VPS with no files:
#   sudo AITM_REPO=https://github.com/you/aitm-phisher.git ./install.sh
#   # or from a tarball:
#   sudo AITM_TARBALL=https://host/aitm-phisher.tgz ./install.sh
#
# Asks three things (or takes them from the environment):
#   AITM_DOMAIN    e.g. portal.boringcompany.com   (must be added in Cloudflare)
#   AITM_CF_TOKEN  Cloudflare API token (Zone.DNS:Edit + Zone.Zone:Read)
#   AITM_IP        optional; auto-detected otherwise
#   AITM_ADMIN_USER / AITM_ADMIN_PASS  optional; your dashboard login (env wins)
#   AITM_CF_PROXIED  default 1: orange-cloud the records and lock the origin to
#                    Cloudflare ranges. Set 0 for the old DNS-only behaviour.
#
# Then: installs Docker, builds the image, reconciles DNS, issues the wildcard
# cert, starts the service, locks the origin to Cloudflare, and prints how to
# reach the dashboard.
set -euo pipefail

BOLD=$'\033[1m'; DIM=$'\033[2m'; OK=$'\033[32m'; ERR=$'\033[31m'; RST=$'\033[0m'
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s✔%s %s\n' "$OK" "$RST" "$*"; }
die()  { printf '%s✖ %s%s\n' "$ERR" "$*" "$RST" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "run as root (sudo ./install.sh)"

# ---- locate / fetch the project --------------------------------------------
src="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" 2>/dev/null && pwd || pwd)"
if [ -f "$src/Dockerfile" ]; then
  here="$src"
else
  here="${AITM_DIR:-/opt/aitm-phisher}"
  if [ ! -f "$here/Dockerfile" ]; then
    if [ -n "${AITM_REPO:-}" ]; then
      command -v git >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq git; }
      say "cloning $AITM_REPO …"
      rm -rf "$here"; git clone --depth 1 "$AITM_REPO" "$here"
    elif [ -n "${AITM_TARBALL:-}" ]; then
      say "downloading $AITM_TARBALL …"
      mkdir -p "$here"; curl -fsSL "$AITM_TARBALL" | tar -xz -C "$here" --strip-components=1
    else
      die "no project files here. Run from a checkout, or set AITM_REPO=<git url> or AITM_TARBALL=<tgz url>."
    fi
  fi
fi
cd "$here"
[ -f Dockerfile ] || die "Dockerfile not found in $here"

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
[ -n "${AITM_IMAGE:-}" ] && echo "AITM_IMAGE=$AITM_IMAGE" >> .env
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
if [ -n "${AITM_IMAGE:-}" ]; then
  say "pulling image $AITM_IMAGE …"
  docker compose pull aitm && ok "image pulled"
else
  say "building image (first build takes a few minutes)…"
  docker compose build
  ok "image built"
fi

# ---- onboard (DNS + cert) --------------------------------------------------
say "onboarding: DNS + Let's Encrypt…"
docker compose run --rm -e "AITM_DOMAIN=$DOMAIN" -e "AITM_CF_TOKEN=$TOKEN" -e "AITM_CF_PROXIED=${AITM_CF_PROXIED:-1}" aitm \
  node scripts/onboard.cjs
ok "onboarding complete"

# ---- run -------------------------------------------------------------------
docker compose up -d
ok "service started"

# ---- firewall --------------------------------------------------------------
PROXIED="${AITM_CF_PROXIED:-1}"
if [ "$PROXIED" != "0" ]; then
  # Cloudflare-only origin. Reverse order of a grey install: arm the allowlist
  # only once the records are orange, otherwise the site blackholes.
  sh ./scripts/cf-firewall.sh on
  cp ./scripts/aitm-cf-firewall.service /etc/systemd/system/
  systemctl daemon-reload && systemctl enable aitm-cf-firewall.service >/dev/null 2>&1
  ok "origin locked to Cloudflare ranges (armed across reboots)"
  ( cd . && docker compose exec -T aitm node scripts/cf-proxy.cjs on ) \
    || say "${DIM}cf-proxy: add Zone Settings/SSL edit scopes to the token and re-run it${RST}"
else
  if command -v ufw >/dev/null 2>&1; then
    ufw allow 22/tcp  >/dev/null 2>&1 || true
    ufw allow 80/tcp  >/dev/null 2>&1 || true
    ufw allow 443/tcp >/dev/null 2>&1 || true
    ufw allow 8443/tcp >/dev/null 2>&1 || true
    ok "firewall: 22/80/443/8443 open (DNS-only mode)"
  fi
fi

# ---- cli -------------------------------------------------------------------
if [ -f scripts/aitm ]; then
  install -m 0755 scripts/aitm /usr/local/bin/aitm 2>/dev/null && ok "installed 'aitm' CLI (aitm doctor, aitm lure, aitm rotate …)"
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
