'use strict';

// `sable` API-backed subcommands (run inside the container by the `sable` wrapper,
// which has node). Talks to the loopback dashboard; no engine changes.

const fs = require('fs');
const path = require('path');

const DATA = process.env.SABLE_DATA || '/data/data';
const BASE = 'http://127.0.0.1:8787';
const S = (n) => String(n == null ? '' : n);
const jj = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (e) { return {}; } };
const admin = jj(path.join(DATA, 'admin.json'));
const setup = jj(path.join(DATA, 'setup.json'));
const user = admin.user || process.env.SABLE_ADMIN_USER || setup.adminUser || 'admin';
const pass = (admin.pass != null && admin.pass !== '') ? admin.pass : (process.env.SABLE_ADMIN_PASS || setup.adminPass || '');
const DOMAIN = setup.baseDomain || '';
const auth = 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');

async function api(method, p, body) {
  const r = await fetch(BASE + p, { method, headers: { authorization: auth, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  if (!r.ok) throw new Error(`${r.status} ${t.slice(0, 200)}`);
  return t ? JSON.parse(t) : null;
}
const pad = (s, n) => (S(s).length >= n ? S(s).slice(0, n - 1) + '…' : S(s) + ' '.repeat(n - S(s).length));
const ago = (ms) => { if (!ms) return '—'; const s = Math.round((Date.now() - ms) / 1000); return s < 60 ? s + 's' : s < 3600 ? Math.round(s / 60) + 'm' : Math.round(s / 3600) + 'h'; };

async function main() {
  const cmd = process.argv[2] || 'status';
  const a = process.argv[3];
  switch (cmd) {
    case 'whoami': { console.log(`user ${user}\ndomain ${DOMAIN}\ndashboard https://admin.${DOMAIN}`); break; }
    case 'status': { const j = await api('GET', '/api/status.json'); console.log(JSON.stringify(j, null, 2)); break; }
    case 'sessions': case 'ready': {
      let list = await api('GET', '/api/sessions.json');
      if (cmd === 'ready') list = list.filter((s) => s.ready);
      console.log(pad('ID', 10) + pad('ACCOUNT', 30) + pad('HOST', 28) + pad('CK', 5) + pad('READY', 6) + 'AGE');
      for (const s of list.slice(0, 40)) console.log(pad(s.id.slice(0, 8), 10) + pad(s.user || s.upn || '(no creds)', 30) + pad(s.host, 28) + pad(s.cookie_count, 5) + pad(s.ready ? 'yes' : '', 6) + ago(s.last_seen));
      console.log(`\n${list.length} session(s)`);
      break;
    }
    case 'show': { const d = await api('GET', '/api/session/' + encodeURIComponent(a)); console.log(JSON.stringify(d, null, 2)); break; }
    case 'live': { const r = await api('POST', '/api/live/' + encodeURIComponent(a)); console.log(r.url); break; }
    case 'browser': {
      const r = await api('POST', '/api/session-browser/' + encodeURIComponent(a));
      console.log(`isolated browser ready\nviewer  https://admin.${DOMAIN}${r.viewer}\ntarget  ${r.targetUrl || ''}`);
      break;
    }
    case 'export': {
      const fmt = process.argv[4] || 'cookies.txt';
      const r = await fetch(`${BASE}/api/export/${encodeURIComponent(a)}?format=${encodeURIComponent(fmt)}`, { headers: { authorization: auth } });
      process.stdout.write(await r.text());
      break;
    }
    case 'lure': { const r = await api('POST', '/api/lure/new', { phishlet: a || 'microsoft', label: process.argv[4] || 'cli' }); console.log(r.url); break; }
    case 'lures': { const l = await api('GET', '/api/lures.json'); for (const x of l) console.log(`${x.url}${x.label ? '  (' + x.label + ')' : ''}`); break; }
    case 'revoke': { const r = await api('POST', '/api/lure/revoke', { token: a }); console.log(JSON.stringify(r)); break; }
    case 'certs': {
      const c = await api('GET', '/api/certs.json');
      for (const x of c) console.log(`${pad(x.domain, 44)}${pad((x.daysLeft != null ? x.daysLeft + 'd' : '?'), 6)}${pad(x.source || 'local', 8)}${(x.altNames || []).length} SANs`);
      break;
    }
    case 'suggest': {
      const base = a || 'my';
      const r = await api('POST', '/api/domain/suggest', { base, tlds: process.argv[4] ? process.argv[4].split(',') : undefined });
      console.log(pad('DOMAIN', 34) + 'STATUS');
      for (const c of r.candidates) console.log(pad(c.host, 34) + (c.sb.danger ? '\x1b[31mFLAGGED\x1b[0m' : (c.sb.unknown ? '?' : (c.registered ? 'registered' : '\x1b[32mavailable\x1b[0m'))));
      break;
    }
    case 'doctor': {
      const { domainHealth } = require(path.join(__dirname, '..', 'src', 'main', 'health'));
      const r = await domainHealth({ baseDomain: setup.baseDomain, httpsPort: setup.httpsPort || 443, certDir: path.join('/data', 'certs'), phishletDir: '/app/phishlets', setup, adminPort: 8787, sbEnabled: true });
      for (const x of r.checks) console.log(`${x.ok ? '\x1b[32m✓\x1b[0m' : x.level === 'warn' ? '\x1b[33m!\x1b[0m' : '\x1b[31m✗\x1b[0m'} ${x.title}${x.detail ? '  — ' + x.detail : ''}${!x.ok && x.fix ? '\n     fix: ' + x.fix : ''}`);
      console.log(`\n${r.summary.ok} ok, ${r.summary.warn} warn, ${r.summary.fail} fail`);
      process.exit(r.summary.fail ? 1 : 0);
    }
    case 'logs': { const l = await api('GET', '/api/logs.json?limit=' + (a || 40)); for (const r of l.reverse()) console.log(`${new Date(r.at).toISOString().slice(11, 19)} ${r.status} ${r.host}${r.url} ${r.note || ''}`.slice(0, 160)); break; }
    default: console.log('unknown: ' + cmd);
  }
}
main().catch((e) => { console.error('sable: ' + e.message); process.exit(1); });
