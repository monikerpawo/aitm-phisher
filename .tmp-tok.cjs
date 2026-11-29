'use strict';
const Database = require('better-sqlite3');
const db = new Database('/data/data/sable.sqlite', { readonly: true, fileMustExist: true });
const sid = process.env.SID;
const f = (ms) => new Date(ms).toISOString().slice(11, 19);
const rows = db.prepare('select at, status, bytes, ms, url from request_log where session_id = ? and url like ? order by at asc').all(sid, '%/token%');
console.log('token rows:', rows.length);
const bySize = {};
for (const r of rows) { const k = r.status + ':' + (r.bytes > 5000 ? 'big' : r.bytes > 500 ? 'med' : 'small'); bySize[k] = (bySize[k] || 0) + 1; }
console.log('status:size distribution', JSON.stringify(bySize));
for (const r of rows.slice(0, 5).concat(rows.slice(-3))) console.log(' ', f(r.at), r.status, 'bytes=', r.bytes, 'ms=', r.ms);
