'use strict';

// Phase 5 smoke: all three phishlets validate, compile, hot-reload, and reject
// bad documents with a field-level message.

import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');

function fail(msg) {
  process.stderr.write(`SMOKE-5-FAIL: ${msg}\n`);
  process.exit(1);
}

const { PhishletLoader, loadFile, validateDocument } = require('../src/main/phishlets/loader.js');
const { compilePhishlet } = require('../src/main/proxy/server.js');
const { mapHost } = require('../src/main/proxy/rewrite.js');

const dir = path.join(ROOT, 'phishlets');
const loader = new PhishletLoader({
  dir,
  baseDomain: 'sable.test',
  compile: (doc) => compilePhishlet(doc)
});

const report = loader.loadAll();
if (report.errors.length) {
  fail(`validation errors: ${report.errors.map((e) => e.message).join(' | ')}`);
}
if (report.loaded.length !== 3) fail(`expected 3 phishlets, loaded ${report.loaded.length}`);

const names = report.loaded.map((p) => p.name).sort();
if (names.join(',') !== 'google,microsoft,yahoo') fail(`unexpected phishlets: ${names}`);

const expectations = {
  microsoft: {
    target: 'microsoft.com',
    hosts: [
      'login.microsoftonline.com', 'login.live.com', 'login.microsoft.com',
      'aadcdn.msftauth.net', 'logincdn.msauth.net',
      // office/outlook/sharepoint entry points
      'outlook.office.com', 'office.com', 'outlook.live.com', 'sharepoint.com',
      // drift targets the above redirect into
      'cloud.microsoft', 'outlook.office365.com'
    ],
    cookies: [
      'ESTSAUTH', 'ESTSAUTHPERSISTENT', 'RefreshToken',
      // PRT + device-bound artefacts, both session-typed
      'x-ms-RefreshTokenCredential', 'x-ms-DeviceCredential'
    ],
    sessionCookies: ['x-ms-RefreshTokenCredential', 'ESTSAUTHPERSISTENT', 'x-ms-DeviceCredential'],
    formFields: { username: 'loginfmt', password: 'passwd' },
    injectMust: ['loginfmt', 'passwd', 'MutationObserver', '.sable/beacon'],
    botguard: false
  },
  google: {
    target: 'google.com',
    hosts: ['accounts.google.com', 'accounts.youtube.com', 'myaccount.google.com', 'ssl.gstatic.com', 'www.gstatic.com'],
    cookies: ['SAPISID', '__Secure-1PSID', '__Secure-3PSID', 'ACCOUNT_CHOOSER', '__Host-GAPS', '__Host-1PLSID'],
    sessionCookies: [],
    formFields: { username: 'identifier', password: 'Passwd' },
    injectMust: ['identifier', 'Passwd', '.sable/botguard', 'bframe', 'postMessage'],
    botguard: true
  },
  yahoo: {
    target: 'yahoo.com',
    hosts: ['login.yahoo.com', 'api.login.yahoo.com', 'guce.yahoo.com', 's.yimg.com', 'mail.yahoo.com'],
    cookies: ['A1', 'A1S', 'T', 'Y'],
    sessionCookies: [],
    formFields: { username: 'username', password: 'password' },
    injectMust: ['username', 'password'],
    botguard: false
  }
};

const summary = [];
const hostOwners = new Map();
for (const [name, spec] of Object.entries(expectations)) {
  const p = loader.get(name);
  if (!p) fail(`${name} did not compile`);

  // host map covers each seed host
  for (const orig of spec.hosts) {
    const mapped = mapHost(orig, p.hostMap);
    if (!mapped) fail(`${name}: seed host ${orig} is not in the host map`);
    if (mapped === orig) fail(`${name}: seed host ${orig} maps to itself`);
  }

  // required cookie captures
  const cookieNames = p.capture.filter((c) => c.where === 'cookie').map((c) => c.path);
  for (const c of spec.cookies) {
    if (!cookieNames.includes(c)) fail(`${name}: missing cookie capture ${c}`);
  }

  // Session-typed artefacts must be declared as such, not left as plain cookies.
  for (const artefact of spec.sessionCookies) {
    const rule = p.capture.find((c) => c.name === artefact);
    if (!rule) fail(`${name}: missing capture for session artefact ${artefact}`);
    if (rule.kind !== 'session') fail(`${name}: ${artefact} should be kind: session`);
    if (rule.session !== true) fail(`${name}: ${artefact} should be flagged session: true`);
  }

  // BotGuard: the target must tell us when the challenge frame is around.
  if (spec.botguard) {
    if (!p.injectJs.includes('.sable/botguard')) fail(`${name}: no botguard beacon in inject_js`);
  }

  // required form fields
  for (const [field, formName] of Object.entries(spec.formFields)) {
    const rule = p.capture.find((c) => c.name === field && c.where === 'body_form' && c.path === formName);
    if (!rule) fail(`${name}: no ${field} rule for body_form ${formName}`);
  }

  // refresh_token from JSON where the IdP provides one
  const hasRefresh = p.capture.some((c) => c.name === 'refresh_token' && c.where === 'body_json');
  if (!hasRefresh) fail(`${name}: no refresh_token body_json rule`);

  // inject_js references the field names it mirrors
  for (const needle of spec.injectMust) {
    if (!p.injectJs.includes(needle)) fail(`${name}: inject_js does not reference ${needle}`);
  }

  // Phish hosts must not collide across phishlets: they share one namespace.
  const loginSub = { microsoft: 'login', yahoo: 'ylogin', google: 'accounts' }[name];
  const expectedHost = `${loginSub}.${p.baseDomain}`;
  const phishHosts = p.hosts.map((h) => (h.phish_sub ? `${h.phish_sub}.${p.baseDomain}` : p.baseDomain));
  if (!phishHosts.includes(expectedHost)) fail(`${name}: expected a phish host at ${expectedHost}`);
  for (const host of phishHosts) {
    if (hostOwners.has(host)) fail(`${name}: phish host ${host} already claimed by ${hostOwners.get(host)}`);
    hostOwners.set(host, name);
  }

  // every capture rule is a typed extractor
  for (const rule of p.capture) {
    if (rule.where && !['body_form', 'body_json', 'header', 'cookie', 'url'].includes(rule.where)) {
      fail(`${name}: capture ${rule.name} uses ${rule.where}`);
    }
  }

  summary.push(`${name}(${p.hosts.length}h/${p.capture.length}c/${p.authUrls.length}a)`);
}

// --- hot reload ------------------------------------------------------------
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-pl-'));
const hotLoader = new PhishletLoader({
  dir: tmpDir,
  baseDomain: 'sable.test',
  compile: (doc) => compilePhishlet(doc),
  debounceMs: 60
});
const changes = [];
hotLoader.onChange = (e) => changes.push(e);
hotLoader.loadAll();
hotLoader.watch();

const hotFile = path.join(tmpDir, 'sample.yaml');
fs.writeFileSync(hotFile, [
  'name: sample',
  'target_domain: example.com',
  'proxy_hosts:',
  '  - phish_sub: login',
  '    orig_sub: login',
  '    domain: example.com',
  '    landing: /',
  'inject_js: ""'
].join('\n'));

const waitFor = (predicate, ms) => new Promise((resolve, reject) => {
  const started = Date.now();
  const tick = () => {
    if (predicate()) return resolve();
    if (Date.now() - started > ms) return reject(new Error('timeout'));
    setTimeout(tick, 25);
  };
  tick();
});

try {
  await waitFor(() => hotLoader.get('sample'), 5000);
} catch (err) {
  fail('hot reload did not pick up a new phishlet');
}

// Invalid edit must be reported and must retire the phishlet, not crash.
fs.writeFileSync(hotFile, 'name: sample\ntarget_domain: example.com\nproxy_hosts: []\n');
try {
  await waitFor(() => hotLoader.errors.size > 0, 5000);
} catch (err) {
  fail('hot reload did not report a validation error');
}
if (hotLoader.get('sample')) fail('invalid phishlet stayed loaded');
const err = [...hotLoader.errors.values()][0];
if (!/proxy_hosts/.test(err.message)) fail(`error message did not name the field: ${err.message}`);

// Fixing it must bring the phishlet back.
fs.writeFileSync(hotFile, [
  'name: sample',
  'target_domain: example.com',
  'proxy_hosts:',
  '  - phish_sub: login',
  '    orig_sub: login',
  '    domain: example.com',
  '    landing: /',
  'inject_js: ""'
].join('\n'));
try {
  await waitFor(() => hotLoader.get('sample') && hotLoader.errors.size === 0, 5000);
} catch (err) {
  fail('hot reload did not recover after a fix');
}

hotLoader.unwatch();

// --- validation rejects bad documents --------------------------------------
const badDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-bad-'));
const cases = [
  ['missing name', 'target_domain: x.com\nproxy_hosts: [{domain: x.com}]'],
  ['bad where', 'name: t\ntarget_domain: x.com\nproxy_hosts: [{domain: x.com}]\ncapture: [{name: a, where: telepathy, path: p}]'],
  ['missing path', 'name: t\ntarget_domain: x.com\nproxy_hosts: [{domain: x.com}]\ncapture: [{name: a, where: body_form}]'],
  ['unknown top field', 'name: t\ntarget_domain: x.com\nproxy_hosts: [{domain: x.com}]\nbogus: 1'],
  ['duplicate phish_sub', 'name: t\ntarget_domain: x.com\nproxy_hosts: [{phish_sub: a, domain: x.com}, {phish_sub: a, domain: y.com}]'],
  ['bad regex', 'name: t\ntarget_domain: x.com\nproxy_hosts: [{domain: x.com}]\ncapture: [{name: a, regex: "("}]']
];
for (const [label, text] of cases) {
  const f = path.join(badDir, `${label.replace(/\s+/g, '-')}.yaml`);
  fs.writeFileSync(f, text);
  let threw = null;
  try {
    loadFile(f);
  } catch (e) {
    threw = e;
  }
  if (!threw) fail(`validation accepted a bad document: ${label}`);
  if (!threw.pathName) fail(`error for "${label}" did not report a field path`);
}

// Valid doc with a comment-only file must fail cleanly.
const emptyFile = path.join(badDir, 'empty.yaml');
fs.writeFileSync(emptyFile, '# nothing here\n');
try {
  loadFile(emptyFile);
  fail('empty document was accepted');
} catch (e) {
  if (!/empty/.test(e.message)) fail(`empty file error unclear: ${e.message}`);
}

process.stdout.write(
  `SMOKE-5-PASS phishlets=${summary.join(' ')} hotReload=${changes.length} ` +
  `rejected=${cases.length + 1}\n`
);
process.exit(0);
