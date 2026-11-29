#!/bin/sh
# Lock the origin down to Cloudflare's ranges, or open it again.
#
#   sh scripts/cf-firewall.sh on            # only Cloudflare may reach 80/443/8443
#   sh scripts/cf-firewall.sh off           # remove the rules
#   sh scripts/cf-firewall.sh status
#
# Run ON the VPS as root, AFTER the records are proxied (`cf-setup.cjs
# --proxied`). Order matters: if the records are still grey-clouded, locking the
# firewall to Cloudflare ranges blackholes the site.
#
# Docker publishes ports through FORWARD, so ufw's INPUT rules do not apply to
# 80/443/8443 - the rules go in DOCKER-USER, which is traversed first. SSH is on
# INPUT and is left alone (use --lock-ssh to pin it to one address).
#
# Persisted with netfilter-persistent so a reboot does not silently reopen the
# origin. IPv6 is handled too; a v6-only Cloudflare path must not bypass v4.

set -e

CHAIN=DOCKER-USER
TAG=sable-cf
PORTS=80,443,8443

log() { echo "  $*"; }
die() { echo "  ! $*" >&2; exit 1; }

v4() { iptables -w -t filter "$@"; }
# No-op (success) when ip6tables is unavailable, so the v4 path still applies.
v6() { if command -v ip6tables >/dev/null 2>&1; then ip6tables -w -t filter "$@"; fi; }

# Existing tagged rules, so on/off stay idempotent.
flush_tagged() {
  for family in v4 v6; do
    while $family -S "$CHAIN" 2>/dev/null | grep -q -- "--comment $TAG"; do
      spec=$($family -S "$CHAIN" | grep -m1 -- "--comment $TAG" | sed 's/^-A //')
      $family -D $spec || break
    done
  done
}

fetch_ranges() {
  out=$1
  tmp=$out.tmp
  : > "$tmp"
  for url in https://www.cloudflare.com/ips-v4 https://www.cloudflare.com/ips-v6; do
    if curl -fsS --max-time 15 "$url" >> "$tmp"; then :; else log "fetch failed: $url"; fi
    # ips-v4 has no trailing newline; without this the last v4 line joins the
    # first v6 line and neither family can parse it.
    printf '\n' >> "$tmp"
  done
  # Sanity: a handful of lines, all look like CIDR. A boot-time fetch failure
  # must not leave the origin open, so fall back to the last good snapshot.
  n=$(grep -c '/' "$tmp" || true)
  if [ "$n" -ge 5 ]; then
    mv "$tmp" "$out"
    log "fetched $n Cloudflare ranges"
  else
    rm -f "$tmp"
    if [ -s "$out" ]; then
      log "only $n ranges fetched; reusing snapshot ($(grep -c '/' "$out" || echo 0) entries)"
    else
      die "no ranges fetched and no snapshot to fall back on"
    fi
  fi
}

LOCKDIR=/etc/sable
RANGES=$LOCKDIR/cf-ranges.txt

case "${1:-status}" in
  on)
    [ "$(id -u)" = 0 ] || die "run as root"
    mkdir -p "$LOCKDIR"
    fetch_ranges "$RANGES"
    flush_tagged
    ensure() { $1 -S "$CHAIN" >/dev/null 2>&1 || $1 -N "$CHAIN" 2>/dev/null || true; }
    ensure v4; ensure v6
    # Inbound only. Published ports are FORWARDed, but so is every outbound
    # connection the proxy makes to the IdP - a dport-only match would drop
    # those too and the login pages would stop resolving upstream.
    IFACE=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
    [ -n "$IFACE" ] || die "cannot determine the public interface"
    IFACE6=$(ip -6 route show default 2>/dev/null | awk '{print $5; exit}')
    [ -n "$IFACE6" ] || IFACE6=$IFACE
    log "public interface: $IFACE"
    : > "$LOCKDIR/enabled"
    # Return first: established connections (including open SSH-less flows).
    v4 -C "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$TAG" -j RETURN 2>/dev/null || \
      v4 -I "$CHAIN" 1 -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$TAG" -j RETURN
    v6 -C "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$TAG" -j RETURN 2>/dev/null || \
      v6 -I "$CHAIN" 1 -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$TAG" -j RETURN
    # Then the allowlist, then the default deny for the published ports.
    while read -r cidr; do
      [ -n "$cidr" ] || continue
      case "$cidr" in *[!0-9a-fA-F:./]*) log "skip $cidr"; continue ;; esac
      case "$cidr" in *:*) v6 -A "$CHAIN" -i "$IFACE6" -s "$cidr" -p tcp -m multiport --dports "$PORTS" -m comment --comment "$TAG" -j RETURN ;;
                     *)  v4 -A "$CHAIN" -i "$IFACE" -s "$cidr" -p tcp -m multiport --dports "$PORTS" -m comment --comment "$TAG" -j RETURN ;; esac
    done < "$RANGES"
    v4 -A "$CHAIN" -i "$IFACE" -p tcp -m multiport --dports "$PORTS" -m comment --comment "$TAG" -j DROP
    v6 -A "$CHAIN" -i "$IFACE6" -p tcp -m multiport --dports "$PORTS" -m comment --comment "$TAG" -j DROP
    log "origin now reachable on $PORTS from Cloudflare only"
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >/dev/null && log "rules persisted"
    else
      command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y iptables-persistent >/dev/null 2>&1 || true
      command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null && log "rules persisted" || \
        { mkdir -p /etc/iptables; iptables-save > /etc/iptables/rules.v4; ip6tables-save > /etc/iptables/rules.v6; log "rules written to /etc/iptables (install iptables-persistent to load at boot)"; }
    fi
    log "verify from an outside host: https://<apex>/ should still answer"
    ;;
  off)
    [ "$(id -u)" = 0 ] || die "run as root"
    flush_tagged
    rm -f "$LOCKDIR/enabled"
    log "Cloudflare allowlist removed; origin accepts everyone again on $PORTS"
    command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null || true
    ;;
  status)
    echo "-- $CHAIN (ours) --"
    v4 -S "$CHAIN" 2>/dev/null | grep -- "--comment $TAG" || echo "  (none)"
    [ -f "$LOCKDIR/enabled" ] && echo "-- armed across reboots --" || echo "-- NOT armed across reboots --"
    [ -f "$RANGES" ] && echo "-- last range snapshot: $(grep -c '/' "$RANGES" || echo 0) entries --"
    ;;
  *)
    die "usage: $0 [on|off|status]"
    ;;
esac
