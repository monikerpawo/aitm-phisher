'use strict';

// `aitm domain-remove` — delete DNS this app created, with selection.
//
//   aitm domain-remove [zone] [flags]
//
// Flags:
//   --zone <name>       target this Cloudflare zone (default: setup.json baseDomain)
//   --only apex,wild,hosts,acme   restrict to these record classes
//   --keep a.example,b.example    never delete these names
//   --pick              list matching records and prompt which to delete
//   --zone-drop         also delete the whole Cloudflare zone
//   --dry               list what would be deleted, change nothing
//
// Classes: apex (the zone root), wild (*.zone), hosts (one-label/deep hosts
// under the zone), acme (_acme-challenge TXT).

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { Cloudflare, apiRequest } = require(path.join(__dirname, '..', 'src', 'main', 'certs', 'cloudflare'));

const DATA = process.env.AITM_DATA || '/data/data';
const setup = (() => { try { return JSON.parse(fs.readFileSync(path.join(DATA, 'setup.json'), 'utf8')); } catch (e) { return {}; } })();

const argv = process.argv.slice(2);
const opt = (n) => { const i = argv.indexOf(`--${n}`); const eq = argv.find((a) => a.startsWith(`--${n}=`)); return eq ? eq.split('=').slice(1).join('=') : (i >= 0 ? argv[i + 1] : undefined); };
const has = (n) => argv.includes(`--${n}`);
const VALUE_FLAGS = new Set(['zone', 'only', 'keep']);
const positional = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith('--')) { const name = a.slice(2).split('=')[0]; if (VALUE_FLAGS.has(name) && !a.includes('=')) i++; continue; }
  positional.push(a);
}

const dry = has('dry');
const dropZone = has('zone-drop');
const pick = has('pick');
const zone = (opt('zone') || positional[0] || setup.cfZone || setup.baseDomain || '').trim();
const only = String(opt('only') || '').split(',').map((s) => s.trim()).filter(Boolean);
const keep = new Set(String(opt('keep') || '').split(',').map((s) => s.trim()).filter(Boolean));

function classify(name, z) {
  if (name === z) return 'apex';
  if (name === `*.${z}`) return 'wild';
  if (name === `_acme-challenge.${z}` || name.startsWith('_acme-challenge.')) return 'acme';
  if (name.endsWith(`.${z}`)) return 'hosts';
  return 'other';
}

(async () => {
  const token = setup.cfToken || process.env.AITM_CF_TOKEN;
  if (!token || !zone) { console.error('no zone (pass one) and no cfToken in setup.json'); process.exit(1); }
  const cf = new Cloudflare({ token, zone });
  console.log(`zone ${zone}${dry ? '  (dry run)' : ''}`);

  const zid = await cf.zoneId();
  const all = [...await cf.listRecords('A'), ...await cf.listRecords('TXT')];
  let ours = all.filter((r) => classify(r.name, zone) !== 'other');
  if (only.length) ours = ours.filter((r) => only.includes(classify(r.name, zone)));
  if (keep.size) ours = ours.filter((r) => !keep.has(r.name));

  if (!ours.length) { console.log('nothing matched.'); return; }
  console.log(`${ours.length} record(s):`);
  ours.forEach((r, i) => console.log(`  ${String(i + 1).padStart(2)}. ${r.type} ${r.name}${r.content && r.type === 'A' ? ' -> ' + r.content : ''}`));

  let chosen = ours;
  if (pick) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    const ans = await new Promise((res) => rl.question('\nDelete which? (e.g. 1,3-5 / all / none): ', res));
    rl.close();
    const a = String(ans).trim().toLowerCase();
    if (a === 'none' || a === '') chosen = [];
    else if (a !== 'all') {
      chosen = [];
      for (const part of a.split(',')) {
        const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
        if (!m) continue;
        const from = Number(m[1]), to = m[2] ? Number(m[2]) : from;
        for (let i = from; i <= to; i++) if (ours[i - 1]) chosen.push(ours[i - 1]);
      }
    }
  }

  for (const r of chosen) {
    console.log(`  ${dry ? 'would del' : 'del'}  ${r.type} ${r.name}`);
    if (!dry) await cf.deleteRecord(r.id);
  }
  if (dropZone) {
    console.log(`${dry ? 'would delete' : 'delete'} cloudflare zone ${zone}`);
    if (!dry) await apiRequest('DELETE', `/zones/${zid}`, token);
  }
  console.log(`\n${chosen.length} record(s)${dropZone ? ' + zone' : ''} ${dry ? 'to remove' : 'removed'}.`);
})().catch((e) => { console.error('domain-remove: ' + e.message); process.exit(1); });
