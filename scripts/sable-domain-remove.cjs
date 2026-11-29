'use strict';

// `sable domain-remove` — pick a domain (from your Cloudflare account) and the
// records to delete, then confirm. Everything is menu-driven; flags make it
// scriptable.
//
//   sable domain-remove                       # list domains -> pick -> pick records -> confirm
//   sable domain-remove example.com           # target a domain directly
//   sable domain-remove --dry                 # preview only, no prompts to answer
//   sable domain-remove --all-zone            # after picking: delete every record
//   sable domain-remove --zone-drop           # also delete the Cloudflare zone
//   sable domains                             # just list zones
//
// Flags: --zone <n>  --only apex,wild,hosts,acme  --keep a,b  --yes
//        --zone-drop  --dry  --all-zone

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { Cloudflare, apiRequest } = require(path.join(__dirname, '..', 'src', 'main', 'certs', 'cloudflare'));

const DATA = process.env.SABLE_DATA || '/data/data';
const setup = (() => { try { return JSON.parse(fs.readFileSync(path.join(DATA, 'setup.json'), 'utf8')); } catch (e) { return {}; } })();
const TOKEN = setup.cfToken || process.env.SABLE_CF_TOKEN;

const argv = process.argv.slice(2);
const opt = (n) => { const i = argv.indexOf(`--${n}`); const eq = argv.find((a) => a.startsWith(`--${n}=`)); return eq ? eq.split('=').slice(1).join('=') : (i >= 0 ? argv[i + 1] : undefined); };
const has = (n) => argv.includes(`--${n}`);
const VALUE = new Set(['zone', 'only', 'keep']);
const positional = [];
for (let i = 0; i < argv.length; i++) { const a = argv[i]; if (a.startsWith('--')) { const n = a.slice(2).split('=')[0]; if (VALUE.has(n) && !a.includes('=')) i++; continue; } positional.push(a); }
const cmd = positional[0] === 'domains' || has('list') ? 'domains' : 'remove';
if (cmd === 'remove' && positional[0] === 'domains') positional.shift();

const dry = has('dry'), zoneDrop = has('zone-drop'), yes = has('yes'), allZone = has('all-zone');
const only = String(opt('only') || '').split(',').map((s) => s.trim()).filter(Boolean);
const keep = new Set(String(opt('keep') || '').split(',').map((s) => s.trim()).filter(Boolean));
const isTTY = !!(process.stdin.isTTY);

let rl = null;
function ask(q) {
  if (!rl) rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((res) => { let done = false; rl.question(q, (a) => { done = true; res(String(a).trim()); }); rl.once('close', () => { if (!done) res(''); }); });
}

function classify(name, z) {
  if (name === z) return 'apex';
  if (name === `*.${z}`) return 'wild';
  if (name.startsWith('_acme-challenge.')) return 'acme';
  if (name.endsWith(`.${z}`)) return 'hosts';
  return 'other';
}

async function listZones() {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const r = await apiRequest('GET', `/zones?per_page=50&page=${page}`, TOKEN);
    out.push(...(r.result || []).map((z) => ({ name: z.name, status: z.status })));
    if ((r.result || []).length < 50) break;
  }
  return out;
}

function pickFrom(list, label, defaultAll = true) {
  list.forEach((x, i) => console.log(`  ${String(i + 1).padStart(2)}. ${x}`));
  const def = defaultAll ? 'all' : '1';
  return ask(`\n${label} [${def}]: `).then((a) => {
    const s = a.toLowerCase() || def;
    if (s === 'all') return list.map((_, i) => i);
    if (s === 'none') return [];
    const idx = new Set();
    for (const part of s.split(',')) {
      const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim()); if (!m) continue;
      const f = Number(m[1]), t = m[2] ? Number(m[2]) : f;
      for (let i = f; i <= t; i++) if (list[i - 1] !== undefined) idx.add(i - 1);
    }
    return [...idx];
  });
}

(async () => {
  if (!TOKEN) { console.error('no cfToken in setup.json'); process.exit(1); }

  const zones = await listZones();
  if (!zones.length) { console.log('no domains in this Cloudflare account.'); return; }
  if (cmd === 'domains') { for (const z of zones) console.log(`${z.name}  (${z.status})`); return; }

  // ---- choose the domain -------------------------------------------------
  let zone = String(opt('zone') || positional[0] || '').trim();
  if (!zones.some((z) => z.name === zone)) {
    if (!zone) {
      if (zones.length === 1) { zone = zones[0].name; console.log(`zone: ${zone}`); }
      else {
        console.log('Domains in this Cloudflare account:');
        const names = zones.map((z) => `${z.name}  (${z.status})`);
        const picked = await pickFrom(names, 'Delete which domain?', false);
        if (!picked.length) { console.log('nothing selected.'); return; }
        zone = zones[picked[0]].name;
      }
    } else {
      console.log(`${zone} not in this account — using it anyway.`);
    }
  }

  const cf = new Cloudflare({ token: TOKEN, zone });
  const zid = await cf.zoneId();
  const all = [...await cf.listRecords('A'), ...await cf.listRecords('TXT')];
  let ours = all.filter((r) => classify(r.name, zone) !== 'other');
  if (only.length) ours = ours.filter((r) => only.includes(classify(r.name, zone)));
  if (keep.size) ours = ours.filter((r) => !keep.has(r.name));

  if (!ours.length) { console.log(`\n${zone}: nothing matching.`); return; }

  console.log(`\n${zone} — ${ours.length} record(s) this app manages:`);
  let chosen = ours;
  if (!allZone && !dry) {
    const labels = ours.map((r) => `${r.type} ${r.name}${r.type === 'A' && r.content ? ' -> ' + r.content : ''}`);
    const idx = await pickFrom(labels, 'Delete which? (numbers / all / none)', true);
    chosen = idx.map((i) => ours[i]);
  } else {
    ours.forEach((r) => console.log(`   ${r.type} ${r.name}`));
  }

  if (!chosen.length) { console.log('nothing selected.'); rl && rl.close(); return; }

  if (!dry && !yes) {
    const c = await ask(`\nDelete ${chosen.length} record(s)${zoneDrop ? ' + the whole zone' : ''} from ${zone}? [y/N]: `);
    if (!/^y/i.test(c)) { console.log('cancelled.'); rl && rl.close(); return; }
  }

  for (const r of chosen) { console.log(`  ${dry ? 'would del' : 'del'}  ${r.type} ${r.name}`); if (!dry) await cf.deleteRecord(r.id); }
  if (zoneDrop) { console.log(`${dry ? 'would delete' : 'delete'} cloudflare zone ${zone}`); if (!dry) await apiRequest('DELETE', `/zones/${zid}`, TOKEN); }
  console.log(`\n${chosen.length} record(s)${zoneDrop ? ' + zone' : ''} ${dry ? 'would be removed' : 'removed'} from ${zone}.`);
  rl && rl.close();
})().catch((e) => { console.error('domain-remove: ' + e.message); process.exit(1); });
