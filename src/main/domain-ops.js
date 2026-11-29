'use strict';

// Domain operations (Cloudflare) shared by the CLI script and the dashboard:
// list zones, plan/apply a record removal, rotate the apex.

const fs = require('fs');
const path = require('path');
const { Cloudflare, apiRequest } = require('./certs/cloudflare');
const { readHosts } = require('./certs/phish-hosts');

function classify(name, z) {
  if (name === z) return 'apex';
  if (name === `*.${z}`) return 'wild';
  if (name.startsWith('_acme-challenge.')) return 'acme';
  if (name.endsWith(`.${z}`)) return 'hosts';
  return 'other';
}

async function listZones(token) {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const r = await apiRequest('GET', `/zones?per_page=50&page=${page}`, token);
    out.push(...(r.result || []).map((z) => ({ name: z.name, status: z.status })));
    if ((r.result || []).length < 50) break;
  }
  return out;
}

// Records this app manages under a zone (optionally filtered).
async function planRemove({ token, zone, only = [], keep = [] }) {
  const cf = new Cloudflare({ token, zone });
  const all = [...await cf.listRecords('A'), ...await cf.listRecords('TXT')];
  let ours = all.filter((r) => classify(r.name, zone) !== 'other');
  if (only.length) ours = ours.filter((r) => only.includes(classify(r.name, zone)));
  if (keep.length) { const k = new Set(keep); ours = ours.filter((r) => !k.has(r.name)); }
  return ours.map((r) => ({ id: r.id, name: r.name, type: r.type, content: r.content || '', cls: classify(r.name, zone) }));
}

async function removeRecords({ token, zone, ids, zoneDrop = false }) {
  const cf = new Cloudflare({ token, zone });
  const zid = await cf.zoneId();
  let n = 0;
  for (const id of ids || []) { await cf.deleteRecord(id); n++; }
  let dropped = false;
  if (zoneDrop) { await apiRequest('DELETE', `/zones/${zid}`, token); dropped = true; }
  return { removed: n, zoneDropped: dropped };
}

// Create the zone if missing, reconcile the A records, and issue the wildcard.
// opts: { domain, cfToken, proxied, phishletDir, dataDir }
async function rotate({ domain, cfToken, proxied = true, phishletDir, dataDir }) {
  domain = String(domain || '').trim().toLowerCase();
  const token = cfToken;
  if (!domain || !token) throw new Error('domain and Cloudflare token required');
  const cf = new Cloudflare({ token, zone: domain });

  // Zone must exist (create when the token has Account:Read + Zone:Edit).
  const zr = await apiRequest('GET', `/zones?name=${encodeURIComponent(domain)}`, token);
  if (!(zr.result || []).length) {
    const acc = await apiRequest('GET', '/accounts?per_page=1', token).catch(() => null);
    const accountId = acc && acc.result && acc.result[0] && acc.result[0].id;
    if (!accountId) throw new Error(`zone ${domain} not in Cloudflare and no account could be read`);
    await apiRequest('POST', '/zones', token, { name: domain, account: { id: accountId } });
  }

  const ip = await fetch('https://api.ipify.org').then((r) => r.text()).catch(() => '');
  const hosts = proxied ? [...readHosts(phishletDir || '', domain)] : [];
  const list = [...new Set([domain, `*.${domain}`, ...hosts])];
  for (const name of list) { try { await cf.upsertA(name, ip, proxied); } catch (e) { /* */ } }

  const setupFile = path.join(dataDir, 'setup.json');
  const setup = JSON.parse(fs.readFileSync(setupFile, 'utf8'));
  setup.baseDomain = domain; setup.cfZone = domain; setup.cfToken = token; setup.cfProxied = !!proxied;
  fs.writeFileSync(setupFile, JSON.stringify(setup, null, 2));
  return { domain, proxied, dnsRecords: list.length, note: 'restart the service to apply the new apex' };
}

module.exports = { listZones, planRemove, removeRecords, rotate, classify };
