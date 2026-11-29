'use strict';

// Domain + deployment health check. Runs the checks a "did I break it / is this
// domain good" question needs: DNS delegation, edge TLS for every host we hand a
// browser, the on-disk cert's coverage + expiry, service health, capture
// readiness, and the isolated-browser deps. Each check returns an exact fix.
//
// DoH is used for DNS because UDP/53 (c-ares) is broken on some hosts.

const tls = require('tls');
const fs = require('fs');
const path = require('path');
const { readHosts } = require('./certs/phish-hosts');

// Cloudflare edge ranges (proxied records land here).
const CF_RANGES = [
  '104.16.0.0/12', '172.64.0.0/13', '162.158.0.0/15', '173.245.48.0/20',
  '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
  '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22',
  '198.41.128.0/17', '131.0.72.0/22'
];
function ipIn(ip, cidr) {
  const [net, bits] = cidr.split('/');
  const n = bits ? Number(bits) : 32;
  const toInt = (s) => s.split('.').reduce((a, o) => ((a << 8) + Number(o)) >>> 0, 0);
  const mask = n === 0 ? 0 : (0xffffffff << (32 - n)) >>> 0;
  return (toInt(ip) & mask) === (toInt(net) & mask);
}
const isCf = (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && CF_RANGES.some((c) => ipIn(ip, c));

async function doh(name, type = 'A') {
  try {
    const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`, { timeout: 8000 });
    const j = await r.json();
    return (j.Answer || []).map((a) => a.data);
  } catch (e) { return []; }
}

function tlsCheck(host, port = 443, timeout = 8000) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; try { sock.destroy(); } catch (e) {} resolve(v); } };
    const sock = tls.connect({ host, servername: host, port, timeout }, () => {
      const cert = sock.getPeerCertificate(true) || {};
      const identityErr = tls.checkServerIdentity(host, cert);
      const validTo = cert.valid_to ? Date.parse(cert.valid_to) : 0;
      const daysLeft = validTo ? Math.round((validTo - Date.now()) / 86400000) : null;
      const san = String(cert.subjectaltname || '');
      finish({
        ok: !identityErr && (daysLeft === null || daysLeft > 0),
        issuer: (cert.issuer && cert.issuer.O) || '',
        daysLeft,
        covers: san.includes(host),
        identityErr: identityErr ? identityErr.message : '',
        san
      });
    });
    sock.on('timeout', () => finish({ ok: false, error: 'timeout' }));
    sock.on('error', (e) => finish({ ok: false, error: e.message }));
  });
}

async function safeBrowsing(host) {
  try {
    const r = await fetch(`https://transparencyreport.google.com/transparencyreport/api/v3/safebrowsing/status?site=${encodeURIComponent(host)}`, { timeout: 8000 });
    const row = (JSON.parse((await r.text()).replace(/^\)\]\}'\s*/, '')) || [])[0] || [];
    const status = row[1];
    const danger = status === 2 || status === 3 || row[2] === true || row[3] === true;
    const clean = status === 1 || status === 4 || status === 5;
    return { status, danger, clean, notListed: status === 0 || status === 6 || status === undefined };
  } catch (e) { return { unknown: true }; }
}

// opts: { baseDomain, httpsPort, certDir, phishletDir, setup, adminPort, readyCount, sbEnabled }
async function domainHealth(opts = {}) {
  const base = String(opts.baseDomain || '').toLowerCase();
  const checks = [];
  const add = (id, title, ok, detail, fix, level) => checks.push({ id, title, ok: !!ok, detail: detail || '', fix: ok ? '' : (fix || ''), level: ok ? 'ok' : (level || 'fail') });

  if (!base) return { summary: { ok: 0, fail: 1, warn: 0 }, checks: [{ id: 'config', title: 'Base domain', ok: false, detail: 'setup.json has no baseDomain', fix: 'Run the installer / onboard with SABLE_DOMAIN.', level: 'fail' }] };

  // 1. service
  let svcOk = false, svcDetail = '';
  for (let i = 0; i < 4 && !svcOk; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${opts.adminPort || 8787}/healthz`, { timeout: 5000 });
      svcOk = r.ok; svcDetail = `healthz ${r.status}`;
    } catch (e) { svcDetail = e.message; await new Promise((res) => setTimeout(res, 800)); }
  }
  add('service', 'Service health', svcOk, svcDetail, 'docker compose up -d; docker compose logs -f', 'fail');

  // 2. NS delegation
  const ns = (await doh(base, 'NS')).map((s) => String(s).toLowerCase().replace(/\.$/, ''));
  const cfNs = ns.filter((n) => n.endsWith('.ns.cloudflare.com'));
  add('ns', 'Nameservers on Cloudflare', cfNs.length >= 2, ns.length ? `NS: ${ns.join(', ')}` : 'no NS answer',
    'Point the registrar nameservers at Cloudflare, wait for delegation.', ns.length && cfNs.length < 2 ? 'warn' : 'fail');

  // 3. apex proxied + TLS
  const apexIps = await doh(base, 'A');
  const apexProxied = apexIps.some(isCf);
  add('apex-dns', 'Apex resolves to Cloudflare (proxied)', apexProxied, apexIps.length ? `A: ${apexIps.join(', ')}` : 'no A answer',
    'cf-setup.cjs --proxied (orange-cloud the apex).', 'fail');
  const apexTls = await tlsCheck(base);
  add('apex-tls', 'Apex edge certificate valid', apexTls.ok, apexTls.ok ? `issuer ${apexTls.issuer}, ${apexTls.daysLeft}d left` : (apexTls.error || apexTls.identityErr),
    'Issue/renew the cert (issue-cert.cjs) and ensure Cloudflare presents it (Total TLS).', 'fail');

  // 4. dashboard host
  const admin = `admin.${base}`;
  const adminIps = await doh(admin, 'A');
  const adminTls = await tlsCheck(admin);
  add('admin', 'Dashboard host reachable over TLS', adminTls.ok && adminIps.length > 0, adminTls.ok ? `ok, ${adminTls.daysLeft}d left` : (adminTls.error || adminTls.identityErr || 'no record'),
    'cf-setup --proxied; open the dashboard via https://' + admin, 'fail');

  // 4b. reputation — Google Safe Browsing (what Chrome's "Dangerous site" wall uses)
  {
    const sb = await safeBrowsing(base);
    const danger = sb.danger;
    add('safebrowsing', 'Google Safe Browsing (Chrome reputation)', !danger,
      danger ? `FLAGGED (status ${sb.status}) — Chrome shows "Dangerous site"` : (sb.clean ? `clean (status ${sb.status})` : (sb.unknown ? 'lookup failed' : `not listed (status ${sb.status})`)),
      'Rotate to a fresh domain: buy one, point NS at Cloudflare, `sable rotate <new>`.', danger ? 'warn' : 'fail');
  }

  // 5. every DECLARED phish host + the wildcard (drift names in the cert aren't
  //    served anymore, so they'd be false alarms).
  let declared = [];
  try { declared = [...readHosts(opts.phishletDir, base)]; } catch (e) { /* */ }
  const hosts = declared.filter((h) => h !== base);
  const bad = [];
  for (const h of hosts) {
    const ips = await doh(h, 'A');
    if (!ips.length) { bad.push(`${h} (no DNS)`); continue; }
    const t = await tlsCheck(h);
    if (!t.ok) bad.push(`${h} (${(t.error || t.identityErr || 'cert').split(':').pop().trim()})`);
  }
  add('hosts', 'Every phish host has DNS + a matching edge cert', bad.length === 0,
    bad.length ? `${bad.length}/${hosts.length} bad: ${bad.slice(0, 6).join(', ')}` : `${hosts.length} hosts OK`,
    'Keep declared phish_sub single-label; re-run cf-setup.cjs --proxied after adding a host.', 'fail');

  // 6. on-disk ACME cert covers apex + wildcard + any DEEP declared hosts.
  try {
    const leafPath = path.join(opts.certDir || '', `leaf-${base}.json`);
    const leaf = JSON.parse(fs.readFileSync(leafPath, 'utf8'));
    const alt = (leaf.altNames || []).map((s) => s.toLowerCase());
    const deep = hosts.filter((h) => h.split('.').length > base.split('.').length + 1);
    const need = [base, `*.${base}`, ...deep];
    const missing = need.filter((n) => !alt.includes(n));
    const days = leaf.notAfter ? Math.round((Date.parse(leaf.notAfter) - Date.now()) / 86400000) : null;
    add('cert-disk', 'Wildcard cert covers every host', missing.length === 0 && (days === null || days > 7),
      `leaf ${base}: ${days}d left; missing ${missing.length ? missing.join(', ') : 'none'}`,
      'Re-issue via issue-cert.cjs (DNS-01) so deep hosts are included.', (days !== null && days < 30) ? 'warn' : 'fail');
  } catch (e) { add('cert-disk', 'Wildcard cert on disk', false, `no leaf-${base}.json`, 'issue-cert.cjs', 'warn'); }

  // 7. domain expiry
  if (opts.setup && opts.setup.domainExpiry) {
    const days = Math.round((Date.parse(opts.setup.domainExpiry) - Date.now()) / 86400000);
    add('expiry', 'Domain registration not expiring', days > 30, `${days} days left`, 'Renew at the registrar; enable auto-renew.', days > 30 ? 'ok' : 'warn');
  }

  // 8. capture readiness (informational)
  if (typeof opts.readyCount === 'number') {
    add('ready', 'Replayable sessions ready', opts.readyCount > 0, `${opts.readyCount} ready`, 'Send a lure; a session is READY once its jar has ESTSAUTH.', opts.readyCount > 0 ? 'ok' : 'warn');
  }

  // 9. isolated-browser deps
  if (opts.sbEnabled) {
    const have = ['chromium', 'Xvfb', 'x11vnc'].every((b) => {
      try { return require('child_process').execSync(`command -v ${b}`, { stdio: ['ignore', 'pipe', 'ignore'] }).length > 0; } catch (e) { return false; }
    });
    add('bitm', 'Isolated browser deps present', have, have ? 'chromium/xvfb/x11vnc found' : 'missing a binary', 'Use the published image (has them).', have ? 'ok' : 'warn');
  }

  const summary = checks.reduce((a, c) => { a[c.ok ? 'ok' : (c.level === 'warn' ? 'warn' : 'fail')]++; return a; }, { ok: 0, warn: 0, fail: 0 });
  return { baseDomain: base, at: Date.now(), summary, checks };
}

module.exports = { domainHealth, tlsCheck, doh, isCf, safeBrowsing };
