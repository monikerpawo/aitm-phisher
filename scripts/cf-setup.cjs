'use strict';

// One-shot Cloudflare setup for the AitM lab.
//
//   1. add the apex and *.apex A records -> this box's public IP (DNS-only), and
//   2. store the API token + zone in setup.json so the app can issue a DNS-01
//      wildcard later.
//
// Usage:
//   node scripts/cf-setup.cjs <api-token> [apex] [public-ip]
// or set CF_API_TOKEN (and optionally CF_ZONE / CF_IP).
//
// The token needs: Zone -> DNS -> Edit (plus Zone -> Zone -> Read to resolve the
// zone id). Create the site in Cloudflare first so NS are assigned, point the
// registrar's nameservers at those NS, then run this.

const fs = require('fs');
const https = require('https');
const path = require('path');
const { Cloudflare } = require('../src/main/certs/cloudflare');
const { dataDir } = require('../src/main/paths');

const SETUP = path.join(dataDir(), 'setup.json');

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { timeout: 15000 }, (res) => {
      const ch = []; res.on('data', (c) => ch.push(c));
      res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(ch).toString('utf8'))); } catch (e) { reject(e); } });
    }).on('error', reject);
  });
}
const httpGetText = (url) => new Promise((resolve, reject) => {
  https.get(url, { timeout: 15000 }, (res) => { const ch = []; res.on('data', (c) => ch.push(c)); res.on('end', () => resolve(Buffer.concat(ch).toString('utf8').trim())); }).on('error', reject);
});

(async () => {
  const setup = fs.existsSync(SETUP) ? JSON.parse(fs.readFileSync(SETUP, 'utf8')) : {};
  const token = process.argv[2] || process.env.CF_API_TOKEN || setup.cfToken;
  const zone = process.argv[3] || process.env.CF_ZONE || setup.cfZone || setup.baseDomain;
  if (!token) { console.error('no token: pass it as arg or set CF_API_TOKEN'); process.exit(1); }
  if (!zone) { console.error('no zone: pass apex as arg 2 or set it in setup.json baseDomain'); process.exit(1); }

  let ip = process.argv[4] || process.env.CF_IP;
  if (!ip) { try { ip = await httpGetText('https://api.ipify.org'); } catch (e) { /* try alt */ } }
  if (!ip) { try { ip = (await httpGetJson('https://api.ipify.org?format=json')).ip; } catch (e) { /* */ } }
  if (!ip) { console.error('could not detect public IP; pass it as arg 4'); process.exit(1); }
  console.log(`zone=${zone} ip=${ip}`);

  const cf = new Cloudflare({ token, zone, log: (t, d) => console.log(`[${t}] ${d.message}`) });
  let ns = [];
  try { ns = await cf.nameservers(); } catch (err) { console.error(`\n${err.message}\nAdd ${zone} as a site in Cloudflare first, then re-run.`); process.exit(2); }

  // Cloudflare's "add site" scan imports junk: several apex/www A records
  // pointing at the old registrar parking IPs, all orange-clouded. Reconcile
  // down to exactly apex + wildcard, DNS-only, on this box.
  const desired = [zone, `*.${zone}`];
  const all = await cf.listARecords();
  const kept = new Map();
  for (const rec of all) {
    if (rec.name === `www.${zone}`) { await cf.deleteRecord(rec.id); console.log(`del  A www (covered by *)`); continue; }
    if (!desired.includes(rec.name)) continue; // leave unrelated A records alone
    const good = rec.content === ip && rec.proxied === false && !kept.has(rec.name);
    if (good) { kept.set(rec.name, rec.id); continue; }
    await cf.deleteRecord(rec.id);
    console.log(`del  stale A ${rec.name} -> ${rec.content}${rec.proxied ? ' (proxied)' : ''}`);
  }

  for (const name of desired) {
    const rec = await cf.upsertA(name, ip);
    console.log(`A ${name} -> ${ip} (${rec && rec.unchanged ? 'unchanged' : 'set'}, dns-only)`);
  }

  // Persist for the app so it can issue the wildcard next.
  setup.cfToken = token; setup.cfZone = zone;
  fs.writeFileSync(SETUP, JSON.stringify(setup, null, 2));
  console.log('\nsaved cfToken/cfZone to setup.json');
  if (ns.length) console.log(`\nRegistrar nameservers for ${zone} must be:\n  ${ns.join('\n  ')}`);
  console.log('\nNext: open Setup -> certs, choose dns-01, issue the wildcard (or ask me).');
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
