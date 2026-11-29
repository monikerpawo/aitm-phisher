'use strict';
const Database = require('better-sqlite3');
const db = new Database('/data/data/sable.sqlite');
const id = process.env.SID;
const before = db.prepare('select id, phishlet, host from sessions where id = ?').get(id);
console.log('before', before);
db.prepare('update sessions set phishlet = ?, host = ? where id = ?').run('microsoft', 'login.cloudcrn.live', id);
console.log('after ', db.prepare('select id, phishlet, host from sessions where id = ?').get(id));
