'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { AcmeManager, AcmeError, STAGING, PRODUCTION } = require('../src/main/certs/acme');
const { CertAuthority } = require('../src/main/certs');

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sable-acme-'));
}

test('directory URLs point at staging and production', () => {
  assert.match(STAGING, /staging/);
  assert.match(PRODUCTION, /acme-v02/);
  assert.ok(!/staging/.test(PRODUCTION));
});

test('account key is generated once and persisted', async () => {
  const dir = tmpDir();
  const acme = new AcmeManager({ dir });
  const a = await acme.accountKey();
  const b = await acme.accountKey();
  assert.strictEqual(a, b);
  assert.match(a, /BEGIN PRIVATE KEY/);
  const file = path.join(dir, 'acme-account.key');
  assert.ok(fs.existsSync(file));
  assert.strictEqual(fs.readFileSync(file, 'utf8'), a);
});

test('the key file is created 0600 where the platform honours it', async () => {
  if (process.platform === 'win32') return;
  const dir = tmpDir();
  await new AcmeManager({ dir }).accountKey();
  const mode = fs.statSync(path.join(dir, 'acme-account.key')).mode & 0o777;
  assert.strictEqual(mode, 0o600);
});

test('getClient caches a single client', async () => {
  const acme = new AcmeManager({ dir: tmpDir() });
  const a = await acme.getClient();
  const b = await acme.getClient();
  assert.strictEqual(a, b);
  assert.strictEqual(typeof a.auto, 'function');
});

test('challenge handler serves a planted token and 404s an unknown one', () => {
  const acme = new AcmeManager({ dir: tmpDir() });
  const tokens = new Map([['tok', 'tok.keyauth']]);
  const handler = acme.challengeHandler(tokens);

  const served = { headers: null, body: '', writeHead(code, headers) { this.code = code; this.headers = headers; }, end(b) { this.body = b || ''; } };
  assert.strictEqual(handler({}, served, '/.well-known/acme-challenge/tok'), true);
  assert.strictEqual(served.code, 200);
  assert.strictEqual(served.body, 'tok.keyauth');
  assert.match(served.headers['content-type'], /text\/plain/);

  const missing = { writeHead(code) { this.code = code; }, end() {} };
  assert.strictEqual(handler({}, missing, '/.well-known/acme-challenge/nope'), true);
  assert.strictEqual(missing.code, 404);

  // A non-challenge path is left to the caller.
  assert.strictEqual(handler({}, missing, '/other'), false);
});

test('inspect reports daysLeft for each certificate', () => {
  const dir = tmpDir();
  const ca = new CertAuthority({ dir }).load();
  ca.leafFor('sable.test');
  const report = new AcmeManager({ dir }).inspect(ca);
  assert.strictEqual(report.length, 1);
  assert.strictEqual(report[0].domain, 'sable.test');
  assert.ok(report[0].daysLeft > 300);
  assert.match(report[0].notAfter, /^\d{4}-/);
});

test('install() replaces a local leaf and records the ACME source', () => {
  const dir = tmpDir();
  const ca = new CertAuthority({ dir }).load();
  const local = ca.leafFor('sable.test');
  assert.strictEqual(ca.list()[0].source, 'local');
  ca.install('sable.test', local.certPem, local.keyPem);
  assert.strictEqual(ca.list()[0].source, 'acme');
});

test('a wildcard SAN survives install()', () => {
  const dir = tmpDir();
  const ca = new CertAuthority({ dir }).load();
  const leaf = ca.leafFor('sable.test');
  const installed = ca.install('sable.test', leaf.certPem, leaf.keyPem);
  assert.ok(installed.altNames.some((n) => n.startsWith('*.')));
});

test('AcmeError carries the failing stage', () => {
  const err = new AcmeError('dns-01', 'no hook');
  assert.strictEqual(err.stage, 'dns-01');
  assert.match(err.message, /ACME dns-01: no hook/);
  assert.ok(err instanceof Error);
});
