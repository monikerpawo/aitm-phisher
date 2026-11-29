'use strict';
const path = require('path');
const Database = require('better-sqlite3');
const db = new Database(path.join(process.env.DATA || 'data', 'sable.sqlite'), { readonly: true, fileMustExist: true });
const sid = process.env.SID;
const f = (ms) => new Date(ms).toISOString().slice(11, 19);
const rows = db.prepare('select at, method, status, host, url, upstream, note from request_log where session_id = ? order by at asc').all(sid);
console.log('request_log rows:', rows.length);
// collapse consecutive identical url repeats
let last = ''; let n = 0;
const emit = () => { if (last) console.log('  x' + n, last); };
for (const r of rows) {
  const key = `${f(r.at)} ${r.status} ${r.method} ${r.host}${String(r.url).slice(0, 70)}`;
  const k2 = `${r.status} ${r.method} ${r.host}${String(r.url).slice(0, 70)}`;
  if (k2 === global._lastk) { n++; continue; }
  emit(); global._lastk = k2; last = key; n = 1;
}
emit();
const nonToken = rows.filter((r) => !/\/token/.test(r.url));
console.log('--- non-token, chronological ---');
for (const r of nonToken.slice(0, 50)) console.log(' ', f(r.at), String(r.status).padEnd(4), r.method, (r.host || '') + String(r.url).slice(0, 80), '|', r.note || '');
