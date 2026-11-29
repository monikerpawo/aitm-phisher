#!/usr/bin/env bash
#
#   sudo ./install.sh
#   sudo SABLE_REPO=... ./install.sh
#   sudo SABLE_TARBALL=... ./install.sh
#
# SABLE_DOMAIN  SABLE_CF_TOKEN  [SABLE_IP]  [SABLE_ADMIN_USER SABLE_ADMIN_PASS]  [SABLE_CF_PROXIED=0]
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
  here="${SABLE_DIR:-/opt/sable}"
  if [ ! -f "$here/Dockerfile" ]; then
    if [ -n "${SABLE_REPO:-}" ]; then
      command -v git >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq git; }
      say "cloning $SABLE_REPO …"
      rm -rf "$here"; git clone --depth 1 "$SABLE_REPO" "$here"
    elif [ -n "${SABLE_TARBALL:-}" ]; then
      say "downloading $SABLE_TARBALL …"
      mkdir -p "$here"; curl -fsSL "$SABLE_TARBALL" | tar -xz -C "$here" --strip-components=1
    else
      die "no project files here. Run from a checkout, or set SABLE_REPO=<git url> or SABLE_TARBALL=<tgz url>."
    fi
  fi
fi
cd "$here"
[ -f Dockerfile ] || die "Dockerfile not found in $here"

say "${BOLD}Sable installer${RST}"

# ---- inputs ----------------------------------------------------------------
if [ -n "${SABLE_DOMAIN:-}" ]; then DOMAIN="$SABLE_DOMAIN"; else
  read -rp "Domain (added in Cloudflare): " DOMAIN < /dev/tty || die "no domain given"
fi
DOMAIN="$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z' | tr -d ' ')"
[ -n "$DOMAIN" ] || die "no domain given"

if [ -n "${SABLE_CF_TOKEN:-}" ]; then TOKEN="$SABLE_CF_TOKEN"; else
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
SABLE_DOMAIN=$DOMAIN
SABLE_CF_TOKEN=$TOKEN
SABLE_HOME=/data
EOF
# Optional: choose your own dashboard login (else random, saved in setup.json).
[ -n "${SABLE_ADMIN_USER:-}" ] && echo "SABLE_ADMIN_USER=$SABLE_ADMIN_USER" >> .env
[ -n "${SABLE_ADMIN_PASS:-}" ] && echo "SABLE_ADMIN_PASS=$SABLE_ADMIN_PASS" >> .env
[ -n "${SABLE_IMAGE:-}" ] && echo "SABLE_IMAGE=$SABLE_IMAGE" >> .env
ok "wrote .env"

# migrate data from an older systemd/native install, if present
if [ -d /root/.config/sable ] && [ ! -f data/data/setup.json ]; then
  mkdir -p data && cp -a /root/.config/sable/. data/ 2>/dev/null || true
  ok "migrated existing data from /root/.config/sable"
else
  mkdir -p data
fi

# stop a pre-Docker systemd unit so 80/443 are free
if systemctl list-unit-files 2>/dev/null | grep -q '^sable\.service'; then
  systemctl disable --now sable 2>/dev/null || true
  ok "stopped legacy systemd unit"
fi

# ---- build -----------------------------------------------------------------
if [ -n "${SABLE_IMAGE:-}" ]; then
  say "pulling image $SABLE_IMAGE …"
  docker compose pull sable && ok "image pulled"
else
  say "building image (first build takes a few minutes)…"
  docker compose build
  ok "image built"
fi

# ---- onboard (DNS + cert) --------------------------------------------------
say "onboarding: DNS + Let's Encrypt…"
docker compose run --rm -e "SABLE_DOMAIN=$DOMAIN" -e "SABLE_CF_TOKEN=$TOKEN" -e "SABLE_CF_PROXIED=${SABLE_CF_PROXIED:-1}" sable \
  node scripts/onboard.cjs
ok "onboarding complete"

# ---- run -------------------------------------------------------------------
docker compose up -d
ok "service started"

# ---- firewall --------------------------------------------------------------
PROXIED="${SABLE_CF_PROXIED:-1}"
if [ "$PROXIED" != "0" ]; then
  # Cloudflare-only origin. Reverse order of a grey install: arm the allowlist
  # only once the records are orange, otherwise the site blackholes.
  sh ./scripts/cf-firewall.sh on
  cp ./scripts/sable-cf-firewall.service /etc/systemd/system/
  systemctl daemon-reload && systemctl enable sable-cf-firewall.service >/dev/null 2>&1
  ok "origin locked to Cloudflare ranges (armed across reboots)"
  ( cd . && docker compose exec -T sable node scripts/cf-proxy.cjs on ) \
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
if [ -f scripts/sable ]; then
  install -m 0755 scripts/sable /usr/local/bin/sable 2>/dev/null && ok "installed 'sable' CLI (sable doctor, sable lure, sable rotate …)"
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
