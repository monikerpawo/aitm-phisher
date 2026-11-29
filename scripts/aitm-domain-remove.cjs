'use strict';

// `aitm domain-remove [--zone] [--dry]` — delete the DNS this app created for the
// current zone (apex, wildcard, one A per phish host) and, with --zone, the whole
// Cloudflare zone. Uses the CF token from setup.json. Removes TXT too (ACME).
//
//   --dry    list what would be deleted, change nothing
//   --zone   also delete the Cloudflare zone itself

const fs = require('fs');
const path = require('path');
const { Cloudflare, apiRequest } = require(path.join(__dirname, '..', 'src', 'main', 'certs', 'cloudflare'));

const DATA = process.env.AITM_DATA || '/data/data';
const setup = (() => { try { return JSON.parse(fs.readFileSync(path.join(DATA, 'setup.json'), 'utf8')); } catch (e) { return {}; } })();
const args = process.argv.slice(2);
const dry = args.includes('--dry');
const dropZone = args.includes('--zone');

(async () => {
  const token = setup.cfToken || process.env.AITM_CF_TOKEN;
  const zone = setup.cfZone || setup.baseDomain;
  if (!token || !zone) { console.error('no cfToken/cfZone in setup.json'); process.exit(1); }
  const cf = new Cloudflare({ token, zone });
  console.log(`zone ${zone}${dry ? '  (dry run)' : ''}`);

  const zid = await cf.zoneId();
  const all = [...await cf.listRecords('A'), ...await cf.listRecords('TXT')];
  const ours = all.filter((r) => r.name === zone || r.name === `*.${zone}` || r.name.endsWith(`.${zone}`) || r.name === `_acme-challenge.${zone}`);
  const others = all.filter((r) => !ours.includes(r) && r.name.endsWith(`.${zone}`));

  for (const r of ours) {
    console.log(`  ${dry ? 'would del' : 'del'}  ${r.type} ${r.name}${r.content ? ' -> ' + String(r.content).slice(0, 40) : ''}`);
    if (!dry) await cf.deleteRecord(r.id);
  }
  if (others.length) console.log(`  (left ${others.length} other record(s) under the zone alone)`);

  if (dropZone) {
    console.log(`${dry ? 'would delete' : 'delete'} cloudflare zone ${zone}`);
    if (!dry) await apiRequest('DELETE', `/zones/${zid}`, token);
  }
  console.log(`\n${ours.length} record(s)${dropZone ? ' + zone' : ''} ${dry ? 'to remove' : 'removed'}.`);
})().catch((e) => { console.error('domain-remove: ' + e.message); process.exit(1); });
