'use strict';

// `sable doctor` — print a domain/deployment health checklist. Runs inside the
// container (so it has node + the app code) via the `sable` CLI.

const path = require('path');
const fs = require('fs');
const { domainHealth } = require('../src/main/health');

const DATA = process.env.SABLE_DATA || '/data/data';
const setup = (() => { try { return JSON.parse(fs.readFileSync(path.join(DATA, 'setup.json'), 'utf8')); } catch (e) { return {}; } })();

(async () => {
  const r = await domainHealth({
    baseDomain: setup.baseDomain,
    httpsPort: setup.httpsPort || 443,
    certDir: path.join('/data', 'certs'),
    phishletDir: '/app/phishlets',
    setup,
    adminPort: 8787,
    sbEnabled: true
  });
  const mark = (l) => (l === 'ok' ? '\x1b[32m✓\x1b[0m' : l === 'warn' ? '\x1b[33m!\x1b[0m' : '\x1b[31m✗\x1b[0m');
  console.log(`\nSable domain health — ${r.baseDomain || '(no domain)'}\n`);
  for (const c of r.checks) {
    console.log(`${mark(c.level)} ${c.title}${c.detail ? '  — ' + c.detail : ''}`);
    if (!c.ok && c.fix) console.log(`     fix: ${c.fix}`);
  }
  console.log(`\n${r.summary.ok} ok, ${r.summary.warn} warn, ${r.summary.fail} fail\n`);
  process.exit(r.summary.fail ? 1 : 0);
})().catch((e) => { console.error('doctor failed:', e.message); process.exit(2); });
