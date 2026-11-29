'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Setup, validateDomain, validatePorts } = require('../src/main/setup');

function tmpFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-setup-'));
  return path.join(dir, 'setup.json');
}

// --- domain ----------------------------------------------------------------

test('accepts a normal campaign domain', () => {
  assert.deepStrictEqual(validateDomain('contoso-sso.example'), { ok: true });
  assert.deepStrictEqual(validateDomain('login.contoso-sso.example'), { ok: true });
  assert.strictEqual(validateDomain('A.B.CO.UK').ok, true);
});

test('rejects a single label', () => {
  assert.strictEqual(validateDomain('localhost').ok, false);
  assert.strictEqual(validateDomain('intranet').ok, false);
});

test('rejects an empty value', () => {
  assert.strictEqual(validateDomain('').ok, false);
  assert.strictEqual(validateDomain('   ').ok, false);
}); 

test('rejects a wildcard as the apex', () => {
  const res = validateDomain('*.example.com');
  assert.strictEqual(res.ok, false);
  assert.match(res.reason, /wildcard/);
});

test('rejects a label that starts or ends with a hyphen', () => {
  assert.strictEqual(validateDomain('-bad.example').ok, false);
  assert.strictEqual(validateDomain('bad-.example').ok, false);
});

test('rejects a domain with no TLD', () => {
  assert.strictEqual(validateDomain('example').ok, false);
});

test('warns about reserved TLDs but does not reject them', () => {
  const local = validateDomain('sable.test');
  assert.strictEqual(local.ok, true);
  assert.match(local.warning, /reserved/);
  const invalid = validateDomain('sable.invalid');
  assert.strictEqual(invalid.ok, true);
  assert.ok(invalid.warning);
});

test('rejects junk characters', () => {
  assert.strictEqual(validateDomain('bad domain.example').ok, false);
  assert.strictEqual(validateDomain('bad_domain.example').ok, false);
  assert.strictEqual(validateDomain('http://example.com').ok, false);
});

// --- ports -----------------------------------------------------------------

test('accepts 80/443, warning only about the elevation requirement', () => {
  const res = validatePorts(80, 443);
  assert.strictEqual(res.ok, true);
  // 80/443 are still privileged ports, so the elevation note is correct.
  assert.match(res.warning, /elevation/);
  assert.doesNotMatch(res.warning, /port 80/, 'HTTP *is* 80, so no ACME note');
});

test('warns when HTTP is not 80 (ACME needs it)', () => {
  const res = validatePorts(8080, 8443);
  assert.strictEqual(res.ok, true);
  assert.match(res.warning, /port 80/);
});

test('warns when only the HTTPS port is privileged', () => {
  const res = validatePorts(8080, 443);
  assert.strictEqual(res.ok, true);
  assert.match(res.warning, /elevation/);
  assert.match(res.warning, /port 80/);
});

test('rejects equal ports', () => {
  assert.strictEqual(validatePorts(8443, 8443).ok, false);
});

test('rejects out-of-range and non-integer ports', () => {
  assert.strictEqual(validatePorts(0, 443).ok, false);
  assert.strictEqual(validatePorts(80, 70000).ok, false);
  assert.strictEqual(validatePorts('eighty', 443).ok, false);
  assert.strictEqual(validatePorts(80.5, 443).ok, false);
});

// --- persistence -----------------------------------------------------------

test('defaults are sane and need setup', async () => {
  const setup = new Setup({ file: tmpFile() });
  const status = await setup.status();
  assert.strictEqual(status.baseDomain, 'sable.test');
  assert.strictEqual(status.httpPort, 8080);
  assert.strictEqual(status.httpsPort, 8443);
  assert.strictEqual(status.certMode, 'self-signed');
  assert.strictEqual(status.needsSetup, true);
  assert.strictEqual(status.domainCheck.ok, true);
  assert.strictEqual(status.portCheck.ok, true);
});

test('save writes atomically and survives a restart', async () => {
  const file = tmpFile();
  const setup = new Setup({ file });
  setup.save({ baseDomain: 'campaign.example', httpPort: 80, httpsPort: 443 });
  assert.ok(fs.existsSync(file));
  assert.ok(!fs.existsSync(`${file}.tmp`), 'temp file must be renamed away');

  const reopened = new Setup({ file });
  assert.strictEqual(reopened.get().baseDomain, 'campaign.example');
  assert.strictEqual(reopened.get().httpPort, 80);
});

test('complete stamps completedAt and clears needsSetup', async () => {
  const setup = new Setup({ file: tmpFile() });
  await setup.complete({ baseDomain: 'campaign.example' });
  const status = await setup.status();
  assert.strictEqual(status.needsSetup, false);
  assert.match(status.completedAt, /^\d{4}-\d{2}-\d{2}T/);
});

test('a corrupt setup file falls back to defaults instead of throwing', () => {
  const file = tmpFile();
  fs.writeFileSync(file, '{ this is not json');
  const setup = new Setup({ file });
  assert.strictEqual(setup.get().baseDomain, 'sable.test');
  assert.strictEqual(setup.get().completed, false);
});

test('setup status carries live validation for the stored values', async () => {
  const setup = new Setup({ file: tmpFile() });
  setup.save({ baseDomain: 'bad_domain', httpPort: 80, httpsPort: 80 });
  const status = await setup.status();
  assert.strictEqual(status.domainCheck.ok, false);
  assert.strictEqual(status.portCheck.ok, false);
});
