'use strict';

// Phase 10 acceptance.
//
// Boot with an EMPTY phishlets/ directory, request a real device code, assert
// the code and verification URI render, assert polling starts, assert no HTTPS
// listener is involved, and assert a token record round-trips through
// encryption and exports as IMAP config.

import { createRequire } from 'node:module';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');

function fail(msg) {
  process.stderr.write(`SMOKE-10-FAIL: ${msg}\n`);
  process.exit(1);
}

const { Engine } = require('../src/main/engine.js');
const { seedPhishlets } = require('../src/main/phishlets/seeder.js');

// --- 0. schema gate, on a fresh AND on a legacy database --------------------
const base = fs.mkdtempSync(path.join(ROOT, '.tmp', 'smoke10-'));

// A legacy database: the pre-phase-10 shape, with channel-less captures.
const legacy = path.join(base, 'legacy.sqlite');
{
  const Database = require('better-sqlite3');
  const raw = new Database(legacy);
  raw.exec(`
    CREATE TABLE sessions (id TEXT PRIMARY KEY, phishlet TEXT NOT NULL, host TEXT NOT NULL,
      first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, ip TEXT, user_agent TEXT, referer TEXT,
      creds_count INTEGER NOT NULL DEFAULT 0, cookie_count INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open');
    CREATE TABLE captures (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, at INTEGER NOT NULL, kind TEXT NOT NULL,
      name TEXT NOT NULL, value TEXT, source TEXT, url TEXT, method TEXT, phishlet TEXT);
    CREATE TABLE snapshots (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, at INTEGER NOT NULL, reason TEXT NOT NULL, cookies_json TEXT NOT NULL);
    CREATE TABLE request_log (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, at INTEGER NOT NULL, method TEXT, host TEXT, url TEXT, status INTEGER, upstream TEXT, bytes INTEGER, ms INTEGER, phishlet TEXT, note TEXT);
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
  `);
  raw.prepare('INSERT INTO sessions (id,phishlet,host,first_seen,last_seen) VALUES (?,?,?,?,?)').run('old', 'microsoft', 'h', 1, 1);
  // Two rows on the same (session, name) with an HTTP verb in `method`, which
  // the migration must backfill and de-duplicate before the unique index exists.
  raw.prepare('INSERT INTO captures (id,session_id,at,kind,name,value,method) VALUES (?,?,?,?,?,?,?)').run('c1', 'old', 1, 'credential', 'username', 'first', 'POST');
  raw.prepare('INSERT INTO captures (id,session_id,at,kind,name,value,method) VALUES (?,?,?,?,?,?,?)').run('c2', 'old', 2, 'credential', 'username', 'second', 'POST');
  raw.close();
}

const { openDb } = require('../src/main/db');
const legacyDb = openDb(legacy);
if (legacyDb.kind !== 'sqlite') fail(`legacy db fell back to ${legacyDb.kind}: ${legacyDb.fallbackReason}`);
const version = legacyDb.migrate();
if (version !== 1) fail(`migration did not reach version 1 (got ${version})`);
if (legacyDb.migrate() !== 1) fail('migration is not idempotent');
legacyDb.assertSchema();
const migratedCaps = legacyDb.getSession('old').captures;
if (migratedCaps.length !== 1) fail(`duplicates not collapsed (${migratedCaps.length} rows)`);
if (migratedCaps[0].method !== 'proxy') fail(`legacy capture method not backfilled (${migratedCaps[0].method})`);
if (migratedCaps[0].value !== 'second') fail('the newest legacy capture did not survive');
legacyDb.close();

// --- 1. boot with an EMPTY phishlets/ --------------------------------------
const root = base;
const phishletDir = path.join(root, 'phishlets');
fs.mkdirSync(phishletDir, { recursive: true });
if (fs.readdirSync(phishletDir).length !== 0) fail('phishlets/ is not empty');

const engine = new Engine({
  root,
  dataDir: path.join(root, 'data'),
  certDir: path.join(root, 'certs'),
  phishletDir,
  lureDir: path.join(root, 'lures'),
  baseDomain: 'sable.test',
  httpsPort: 19843,
  httpPort: 19880,
  openExternal: async () => {}
});

const logs = [];
engine.on('log', (l) => logs.push(l));

const updates = [];
engine.on('devicecode', (u) => updates.push(u));

const status = await engine.start();
if (!status.started) fail('engine did not start');
if (status.phishlets.length !== 0) fail(`expected 0 phishlets, got ${status.phishlets.length}`);
if (status.schemaVersion !== 1) fail(`schema version is ${status.schemaVersion}`);
if (!status.devicecode || !status.devicecode.ready) fail('device-code module did not become ready');
if (!status.devicecode.livePort) fail('module owns no loopback port');

// The module must own a PLAIN HTTP listener, never an HTTPS one.
const { Server: HttpServer } = require('http');
if (!(engine.devicecode.liveServer instanceof HttpServer)) fail('module listener is not an http.Server');
if (status.devicecode.providers.length !== 2) fail('expected two providers');

// --- 2. prove independence from the HTTPS server ---------------------------
const proxyPorts = [engine.httpsPort, engine.httpPort];
await engine.proxy.stop();
const stillListening = await new Promise((resolve) => {
  const req = http.get(`http://127.0.0.1:${proxyPorts[1]}/`, () => resolve(true));
  req.on('error', () => resolve(false));
  req.setTimeout(1500, () => { req.destroy(); resolve(false); });
});
if (stillListening) fail('the proxy HTTP listener is still up; test proves nothing');
if (!engine.devicecode.livePort) fail('module stopped when the proxy stopped');
logs.length = 0;

// --- 3. request a real code for both providers -----------------------------
const requested = {};
for (const provider of ['microsoft', 'google']) {
  const started = engine.dcBegin(provider, {});
  if (!started.sessionId) fail(`${provider}: no session id`);

  let detail = null;
  for (let i = 0; i < 60; i++) {
    detail = engine.dcDetail(started.sessionId);
    if (detail && (detail.userCode || detail.lastError)) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  if (!detail) fail(`${provider}: no detail`);
  const err = detail.lastError;
  if (!detail.userCode) fail(`${provider}: no user_code (${err ? `${err.code}: ${err.detail}` : 'no error recorded'})`);
  if (!detail.verificationUri) fail(`${provider}: no verification_uri`);
  if (!detail.verificationShort) fail(`${provider}: no short link rendered`);
  if (!/^[A-Za-z0-9-]{4,20}$/.test(detail.userCode)) fail(`${provider}: implausible code "${detail.userCode}"`);

  // Expiry must be real and in the future, and the countdown must render.
  if (!(detail.expiresAt > Date.now())) fail(`${provider}: expiry is not in the future`);
  const window_ = detail.expiresAt - Date.now();
  if (window_ < 60_000 || window_ > 3_600_000) fail(`${provider}: implausible expiry window ${window_}ms`);

  requested[provider] = detail;
}

// The pane is driven by these fields; assert they are the ones the renderer reads.
const msDetail = requested.microsoft;
if (!Array.isArray(msDetail.instructions) || msDetail.instructions.length === 0) fail('no instructions to render');
if (typeof msDetail.scopeNote !== 'string') fail('no scope note for the pane');

// --- 4. polling actually started -------------------------------------------
// The flow schedules its first poll one interval out; the trail must show the
// issuance and the flow must be armed.
const armed = engine.devicecode.flows.get(requested.microsoft.id);
if (!armed) fail('no live flow for the microsoft session');
if (armed.status !== 'pending') fail(`flow status is ${armed.status}`);
if (!armed.deviceCode) fail('flow has no device_code to poll with');
if (!armed.expiresAt) fail('flow has no expiry to police');
if (armed.intervalMs < 1000) fail(`poll interval too small: ${armed.intervalMs}`);
const issuedEvent = armed.events.find((e) => e.type === 'devicecode:issued');
if (!issuedEvent) fail('no issuance recorded in the flow trail');

// The manager pushes updates for the UI.
const codeUpdate = updates.find((u) => u.phase === 'code');
if (!codeUpdate) fail('no code update was emitted to the UI');
if (!codeUpdate.userCode || !codeUpdate.verificationUri) fail('code update is missing fields');

// Issuance must also be persisted, so a restart can still show the code.
const storedCode = engine.devicecode.captureValue(requested.microsoft.id, 'user_code');
if (storedCode !== msDetail.userCode) fail('user code was not persisted');

// --- 5. lure file ---------------------------------------------------------
const lure = engine.dcWriteLure(requested.microsoft.id, { label: 'smoke' });
if (!lure.path) fail('lure was not written to disk');
if (!/^dc-microsoft-[A-Za-z0-9]+\.html$/.test(path.basename(lure.path))) fail(`odd lure filename ${path.basename(lure.path)}`);
if (!fs.existsSync(lure.path)) fail('lure file does not exist');
const lureHtml = fs.readFileSync(lure.path, 'utf8');
if (!lureHtml.includes(msDetail.userCode)) fail('lure does not contain the code');
if (!/Copy code/.test(lureHtml)) fail('lure has no copy button');

// --- 6. synthetic token: encryption round-trip + exports -------------------
const sid = 'dc-smoke-000000000001';
engine.db.ensureSession({
  sessionId: sid, phishlet: 'microsoft', host: 'microsoft',
  at: Date.now(), method: 'devicecode', provider: 'microsoft'
});

const PLAIN_RT = 'RT-plain-secret-value';
const PLAIN_AT = 'AT-plain-secret-value';
await engine.devicecode.persistToken(sid, 'microsoft', {
  tokens: {
    accessToken: PLAIN_AT,
    refreshToken: PLAIN_RT,
    idToken: null,
    tokenType: 'Bearer',
    scope: 'Mail.ReadWrite',
    expiresIn: 3600
  },
  assessment: {
    score: 'green',
    reasons: ['refresh token present'],
    indicators: { tokenType: 'Bearer', hasRefreshToken: true, hasMailScope: true, dpop: false }
  },
  upn: 'Smoke.User@Contoso.com'
}, 'devicecode');

const storedRt = engine.devicecode.captureValue(sid, 'refresh_token');
if (storedRt === PLAIN_RT) fail('refresh token was stored in plaintext');
if (!engine.devicecode.crypto.isEncrypted(storedRt)) fail('refresh token is not in the encrypted format');
if (engine.devicecode.readSecret(sid, 'refresh_token') !== PLAIN_RT) fail('refresh token did not round-trip');
if (engine.devicecode.readSecret(sid, 'access_token') !== PLAIN_AT) fail('access token did not round-trip');

// The enc layer must be AES-256-GCM and say so.
const enc = engine.devicecode.crypto.describe();
if (enc.cipher !== 'aes-256-gcm') fail(`cipher is ${enc.cipher}`);

// Exports.
const mailconfig = JSON.parse(engine.dcExport(sid, 'mailconfig').content);
if (mailconfig.auth !== 'OAuth2') fail('mail config is not OAuth2');
if (mailconfig.imap.port !== 993 || mailconfig.smtp.port !== 587) fail('mail config ports are wrong');
if (mailconfig.imap.host !== 'outlook.office365.com') fail('mail config host is wrong');
if (mailconfig.oauth2.refreshToken !== PLAIN_RT) fail('mail config does not carry the refresh token');
if (!mailconfig.oauth2.clientId) fail('mail config has no client_id for self-refresh');
if (!/login\.microsoftonline\.com/.test(mailconfig.oauth2.tokenEndpoint)) fail('mail config token endpoint is wrong');
if (mailconfig.email !== 'Smoke.User@Contoso.com') fail('mail config lost the account');

const jsonExport = JSON.parse(engine.dcExport(sid, 'json').content);
if (jsonExport.method !== 'devicecode') fail('json export is not marked devicecode');
if (jsonExport.tokens.refreshToken !== PLAIN_RT) fail('json export lost the refresh token');
if (jsonExport.tokens.rotates !== true) fail('json export must flag microsoft refresh rotation');
if (jsonExport.assessment.score !== 'green') fail('json export lost the assessment');

const curl = engine.dcExport(sid, 'curl').content;
if (!/grant_type=refresh_token/.test(curl)) fail('curl does not refresh');
if (!/me\/messages/.test(curl)) fail('curl does not list mail');

// --- 7. identity merge, and the score surfaced on the row ------------------
const ident = engine.dcIdentities().find((i) => i.upn === 'smoke.user@contoso.com');
if (!ident) fail('identity was not created from the UPN (case-insensitively)');
// A *proxy* session for the same human: it must merge at the identity layer
// and never be merged into the device-code session.
engine.db.ensureSession({
  sessionId: 'proxy-1', phishlet: 'microsoft', host: 'login.sable.test',
  at: Date.now(), method: 'proxy', provider: 'microsoft'
});
const sameIdentity = engine.db.upsertIdentity({ upn: 'SMOKE.USER@contoso.com', provider: 'microsoft' });
if (sameIdentity.id !== ident.id) fail('UPN merge produced a second identity');
engine.db.linkSessionIdentity('proxy-1', sameIdentity.id, sameIdentity.upn);
const merged = engine.dcIdentity(ident.id);
if (merged.sessions.length !== 2) fail(`expected 2 merged sessions, got ${merged.sessions.length}`);
const methods = merged.sessions.map((s) => s.method).sort();
if (methods.join(',') !== 'devicecode,proxy') fail(`sessions were merged into one: ${methods}`);
const dcSession = engine.db.getSession(sid);
if (dcSession.method !== 'devicecode') fail('device-code session lost its method');
if (engine.db.getSession('proxy-1').method !== 'proxy') fail('proxy session lost its method');
if (dcSession.score !== 'green') fail('score was not persisted on the row');
if (engine.db.getSession('proxy-1').score) fail('a proxy session should have no device-code score');

// --- 8. keepalive armed, and a refresh path that works ---------------------
const armedIds = engine.devicecode.keepalive.active();
if (!armedIds.includes(sid)) fail('keepalive was not scheduled for the captured session');

// --- 9. the loopback hand-off is reachable and one-shot --------------------
const liveUrl = engine.devicecode.registerLive({
  provider: 'microsoft', upn: 'smoke.user@contoso.com',
  accessToken: 'AT', refreshToken: 'RT'
});
const first = await new Promise((resolve) => {
  const req = http.get(liveUrl, (res) => {
    res.resume();
    res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
  });
  req.on('error', (e) => resolve({ status: 0, error: e.message }));
});
if (first.status !== 302) fail(`live endpoint returned ${first.status}`);
if (!/outlook\.office\.com/.test(first.headers.location || '')) fail('live endpoint did not redirect to webmail');
if (![].concat(first.headers['set-cookie'] || []).some((c) => c.startsWith('dc_access_token='))) {
  fail('live endpoint did not plant the token');
}
const second = await new Promise((resolve) => {
  const req = http.get(liveUrl, (res) => { res.resume(); resolve(res.statusCode); });
  req.on('error', () => resolve(0));
});
if (second !== 410) fail(`live endpoint is not one-shot (second call ${second})`);

// --- 10. no file in the module requires anything under proxy/ -------------
const dcDir = path.join(ROOT, 'src', 'main', 'devicecode');
const offenders = [];
const specs = [];
for (const f of fs.readdirSync(dcDir).filter((x) => x.endsWith('.js'))) {
  const text = fs.readFileSync(path.join(dcDir, f), 'utf8');
  for (const m of text.matchAll(/require\((['"])(.+?)\1\)/g)) {
    const spec = m[2];
    specs.push(spec);
    if (/proxy/.test(spec)) offenders.push(`${f} -> ${spec}`);
  }
}
if (offenders.length) fail(`device-code module imports proxy code: ${offenders.join(', ')}`);
if (specs.length < 10) fail(`require scan looks too small (${specs.length})`);
// The only relative imports are sibling modules in this directory.
for (const spec of specs) {
  if (spec.startsWith('./') && !fs.existsSync(path.join(dcDir, `${spec.slice(2)}.js`)) &&
      !fs.existsSync(path.join(dcDir, spec.slice(2)))) {
    fail(`unresolved sibling import ${spec}`);
  }
}

await engine.stop();

const ms = requested.microsoft;
const g = requested.google;

process.stdout.write(
  `SMOKE-10-PASS emptyPhishlets=0 schema=v${version} providers=2 ` +
  `ms=${ms.userCode}@${ms.verificationShort} google=${g.userCode}@${g.verificationShort} ` +
  `polling=armed(interval ${armed.intervalMs}ms) selfcontained=${offenders.length === 0} ` +
  `encryption=${enc.cipher}/${enc.mode} rtRoundTrip=ok imap=${mailconfig.imap.host}:${mailconfig.imap.port} ` +
  `merged=${merged.sessions.length} score=${dcSession.score} live=one-shot lure=${path.basename(lure.path)}\n`
);
process.exit(0);
