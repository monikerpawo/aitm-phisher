'use strict';

// Issue (or renew) a certificate for the configured apex, headlessly.
//   node scripts/issue-cert.cjs            -> staging DNS-01 wildcard
//   node scripts/issue-cert.cjs prod        -> production
//   node scripts/issue-cert.cjs prod http-01 -> HTTP-01 (apex only)
//
// Writes into the app's cert store so the running app picks it up on restart.

const fs = require('fs');
const path = require('path');
const { Engine } = require('../src/main/engine.js');
const { dataDir, certDir } = require('../src/main/paths');

const DATA = dataDir();
const setup = JSON.parse(fs.readFileSync(path.join(DATA, 'setup.json'), 'utf8'));

(async () => {
  const engine = new Engine({
    root: path.resolve(__dirname, '..'),
    dataDir: DATA,
    certDir: certDir(),
    phishletDir: path.resolve(__dirname, '..', 'phishlets'),
    baseDomain: setup.baseDomain,
    // Headless issuer: pick ports the running app is (probably) not holding.
    // dns-01 needs no listener; http-01 needs reachable :80 (use the app).
    httpsPort: 9443,
    httpPort: 9080,
    openExternal: async () => {}
  });
  engine.on('log', (e) => { if (/acme|cert|dns/i.test(e.type || '')) console.log('[log]', e.type, String(e.message || e.detail || '').slice(0, 160)); });
  await engine.start();
  const challenge = process.argv[3] || 'dns-01';
  console.log(`issuing ${challenge} for ${setup.baseDomain} (${process.argv[2] === 'prod' ? 'production' : 'staging'})`);
  const r = await engine.issueCert({ domain: setup.baseDomain, challenge, staging: process.argv[2] !== 'prod' });
  console.log('issued:', JSON.stringify(r).slice(0, 300));
  console.log('SANs:', JSON.stringify(r.altNames || r.certReport || []).slice(0, 300));
  await engine.stop();
  process.exit(0);
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
