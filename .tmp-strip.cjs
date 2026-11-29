'use strict';
// Temporarily rewrite the session's LATEST snapshot to drop cascade/OHP cookies,
// so the next live replay plants a plain-AAD jar. Run in the container.
const Database = require('better-sqlite3');
const db = new Database('/data/data/sable.sqlite');
const sid = process.env.SID;
const row = db.prepare('select rowid, at, cookies_json from snapshots where session_id = ? order by at desc limit 1').get(sid);
if (!row) { console.log('no snapshot'); process.exit(1); }
const cookies = JSON.parse(row.cookies_json);
const dropRe = new RegExp(process.env.DROP || '^(Cascade\\.|Ohp|ASLBSA|CAS_PROGRAM|SSRUserType|OH\\.RNG|CS$)|AspNetCore\\.');
const kept = cookies.filter((c) => !dropRe.test(String(c.name)));
const dropped = cookies.filter((c) => dropRe.test(String(c.name))).map((c) => c.name);
db.prepare('update snapshots set cookies_json = ? where rowid = ?').run(JSON.stringify(kept), row.rowid);
console.log('kept', kept.length, 'dropped', dropped.length);
console.log('dropped names:', dropped.join(', '));
