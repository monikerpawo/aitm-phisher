#!/bin/sh
# Health watchdog: one curl + disk/cert checks, alerting on change.
#
# Run by aitm-watchdog.timer every 5 minutes. Alerts go to
# $AITM_ALERT_WEBHOOK (a Discord/Slack incoming webhook URL) from
# /etc/aitm/alert.env, which is root-only and out of the repo. State lives in
# /var/lib/aitm-watchdog so a lasting fault is reminded every 6 hours instead of
# every 5 minutes, and silence is reported once when it clears.

set -u
STATE=/var/lib/aitm-watchdog
mkdir -p "$STATE"
# A missing file here is fatal in dash, so guard the source.
if [ -r /etc/aitm/alert.env ]; then . /etc/aitm/alert.env; fi
HOOK="${AITM_ALERT_WEBHOOK:-}"

now=$(date +%s)
problems=""

if ! curl -fsS -m 8 -o /dev/null http://127.0.0.1:8787/healthz; then
  problems="$problems
- engine healthz is DOWN"
fi

use=$(df --output=pcent / | tail -1 | tr -dc '0-9')
[ "${use:-0}" -ge 85 ] && problems="$problems
- disk ${use}% used"

DOMAIN=$(python3 -c "import json;print(json.load(open('/opt/aitm-phisher/data/data/setup.json')).get('baseDomain',''))" 2>/dev/null)
cert="/etc/letsencrypt/live/${DOMAIN}/cert.pem"
if [ -r "$cert" ]; then
  end=$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2)
  [ -n "$end" ] || end=""
  if [ -n "$end" ]; then
    left=$(( ($(date -d "$end" +%s) - now) / 86400 ))
    [ "$left" -lt 15 ] && problems="$problems
- certificate expires in ${left}d"
  fi
fi

send() {
  [ -n "$HOOK" ] || { echo "$1"; return; }
  # Discord and Slack both accept a JSON body with this shape.
  esc=$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
  curl -fsS -m 10 -H 'content-type: application/json' \
    -d "{\"content\":\"${esc}\",\"text\":\"${esc}\"}" "$HOOK" >/dev/null 2>&1 || true
}

if [ -n "$problems" ]; then
  last=$(cat "$STATE/last-alert" 2>/dev/null || echo 0)
  if [ $(( now - last )) -ge 21600 ]; then
    send "Sable on $(hostname):${problems}"
    echo "$now" > "$STATE/last-alert"
    echo "$problems" > "$STATE/current"
  fi
  exit 1
fi

if [ -s "$STATE/current" ]; then
  send "Sable on $(hostname): recovered"
  rm -f "$STATE/current"
fi
exit 0
