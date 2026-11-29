#!/bin/sh
# One-shot host hardening for a box whose IP is public-facing only via
# Cloudflare: key-only root SSH + fail2ban. Idempotent.
set -e
cd /opt/aitm-phisher || exit 1

[ -s /root/.ssh/authorized_keys ] || { echo '  ! no root authorized_keys, aborting'; exit 1; }

printf '%s\n' \
  'PermitRootLogin prohibit-password' \
  'PasswordAuthentication no' \
  'KbdInteractiveAuthentication no' \
  'PubkeyAuthentication yes' \
  'MaxAuthTries 3' \
  'LoginGraceTime 20' \
  'X11Forwarding no' \
  > /etc/ssh/sshd_config.d/99-aitm.conf
chmod 644 /etc/ssh/sshd_config.d/99-aitm.conf
sshd -t
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then systemctl restart ssh.socket; else systemctl reload ssh; fi
echo '  ssh: key-only, root key login only'

if ! command -v fail2ban-client >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get -qq update >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get -qq install -y fail2ban >/dev/null 2>&1
fi
mkdir -p /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/sshd.local <<'EOF'
[sshd]
enabled = true
backend = systemd
maxretry = 4
findtime = 10m
bantime = 1d
EOF
systemctl enable --now fail2ban >/dev/null 2>&1 || systemctl restart fail2ban
fail2ban-client status sshd 2>/dev/null | sed -n '1,12p' || true
echo '  fail2ban: sshd jail armed (4 tries / 10 min -> 1 day ban)'
