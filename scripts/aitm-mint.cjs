'use strict';

// Mint a lure from inside the container (used by the Helm "AitM Phisher" app).
// Reads the dashboard credentials from the same precedence the server does.
//
//   docker compose exec -T aitm node scripts/aitm-mint.cjs [phishlet] [label]

const fs = require('fs');
const path = require('path');

function readJson(p) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (e) { return {}; } }

const DATA = process.env.AITM_DATA || '/data/data';
const admin = readJson(path.join(DATA, 'admin.json'));
const setup = readJson(path.join(DATA, 'setup.json'));
const user = admin.user || process.env.AITM_ADMIN_USER || setup.adminUser || 'admin';
const pass = (admin.pass != null && admin.pass !== '') ? admin.pass
  : (process.env.AITM_ADMIN_PASS || setup.adminPass || '');
const phishlet = process.argv[2] || 'microsoft';
const label = process.argv[3] || 'helm';

(async () => {
  const auth = 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');
  const r = await fetch('http://127.0.0.1:8787/api/lure/new', {
    method: 'POST',
    headers: { authorization: auth, 'content-type': 'application/json' },
    body: JSON.stringify({ phishlet, label })
  });
  const text = await r.text();
  if (!r.ok) { console.log('ERROR ' + r.status + ' ' + text.slice(0, 200)); process.exit(1); }
  console.log(text);
})().catch((e) => { console.log('ERROR ' + e.message); process.exit(1); });
