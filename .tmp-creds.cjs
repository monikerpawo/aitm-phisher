'use strict';
const Database = require('better-sqlite3');
const db = new Database('/data/data/sable.sqlite', { readonly: true, fileMustExist: true });
const f = (ms) => new Date(ms).toISOString().slice(11, 19);
console.log('=== most recent credential captures ===');
for (const r of db.prepare("select at, session_id, name, substr(value,1,45) v from captures where kind='credential' order by at desc limit 12").all()) console.log(' ', f(r.at), r.session_id.slice(0, 8), r.name, r.v);
console.log('=== most recent 12 sessions by last_seen ===');
for (const s of db.prepare('select id, phishlet, host, first_seen, last_seen, creds_count, cookie_count, status from sessions order by last_seen desc limit 12').all()) console.log(' ', f(s.first_seen), '->', f(s.last_seen), s.id.slice(0, 8), s.phishlet, s.host, 'creds', s.creds_count, 'ck', s.cookie_count, s.status);
console.log('=== credential captures total ===', db.prepare("select count(*) n from captures where kind='credential'").get().n);
