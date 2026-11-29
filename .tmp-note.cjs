'use strict';
const Database = require('better-sqlite3');
const db = new Database('/data/data/sable.sqlite', { readonly: true, fileMustExist: true });
const f = (ms) => new Date(ms).toISOString().slice(11, 19);
console.log('--- recent rows with a note ---');
for (const r of db.prepare("select at, status, method, host, url, note from request_log where length(coalesce(note,''))>0 order by at desc limit 25").all()) console.log(' ', f(r.at), r.status, r.method, (r.host || '') + String(r.url).slice(0, 40), '|', r.note);
console.log('--- recent target-host document rows ---');
for (const r of db.prepare("select at, status, host, url, note from request_log where host like 'outlook.cloud%' and url like '/mail/%' order by at desc limit 8").all()) console.log(' ', f(r.at), r.status, String(r.url).slice(0, 55), '|', r.note || '');
