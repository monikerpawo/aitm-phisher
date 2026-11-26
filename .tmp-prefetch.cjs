'use strict';
const D = require('/opt/aitm-phisher/node_modules/better-sqlite3');
const db = new D('/opt/aitm-phisher/data/data/aitm.sqlite', { readonly: true });

console.log('== rows matching prefetch (newest 20) ==');
for (const r of db.prepare("select at, method, status, host, url, note from request_log where url like '%prefetch%' order by at desc limit 20").all()) {
  console.log(new Date(r.at).toISOString(), r.method, r.status, r.host, r.url.slice(0, 90), '|', r.note || '');
}

console.log('\n== recent Safari-ish sessions (newest 12) ==');
for (const s of db.prepare("select id, host, user_agent, last_seen, status from sessions where user_agent like '%Safari%' and user_agent not like '%Chrome%' order by last_seen desc limit 12").all()) {
  console.log(new Date(s.last_seen).toISOString(), s.id.slice(0, 8), s.status, (s.host || '').padEnd(34), s.user_agent.slice(0, 70));
}
db.close();
