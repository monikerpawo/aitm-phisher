'use strict';

const test = require('node:test');
const assert = require('node:assert');

const { sessionWarnings, indicatorsFor, INDICATORS } = require('../src/main/session-indicators');

function session(phishlet, captures = []) {
  return { id: 's1', phishlet, captures };
}

function cookie(name, value = 'v') {
  return { name, value, domain: 'sable.test', path: '/' };
}

test('a Microsoft session with nothing captured warns about all three', () => {
  const codes = sessionWarnings(session('microsoft'), []).map((w) => w.code);
  assert.deepStrictEqual(codes, ['no-prt', 'no-device-binding', 'no-persistence']);
});

test('a Microsoft session with a PRT and device credential is quiet', () => {
  const cookies = [
    cookie('x-ms-RefreshTokenCredential', `%7B%22a%22%3A1%7D${'A'.repeat(300)}`),
    cookie('x-ms-DeviceCredential'),
    cookie('ESTSAUTHPERSISTENT')
  ];
  assert.deepStrictEqual(sessionWarnings(session('microsoft'), cookies), []);
});

test('warns specifically about a missing PRT', () => {
  const warnings = sessionWarnings(session('microsoft'), [cookie('ESTSAUTHPERSISTENT')]);
  const prt = warnings.find((w) => w.code === 'no-prt');
  assert.ok(prt, 'expected a no-prt warning');
  assert.match(prt.title, /refresh token/i);
  assert.ok(prt.missing.includes('x-ms-RefreshTokenCredential'));
  assert.ok(prt.detail.includes('mint access tokens'));
});

test('warns specifically about missing device binding', () => {
  const warnings = sessionWarnings(session('microsoft'), [cookie('x-ms-RefreshTokenCredential', 'A'.repeat(200))]);
  const dev = warnings.find((w) => w.code === 'no-device-binding');
  assert.ok(dev, 'expected a device-binding warning');
  assert.match(dev.title, /not device-bound/);
  assert.match(dev.detail, /Conditional Access/);
  assert.ok(dev.missing.includes('x-ms-DeviceCredential'));
});

test('names captured as fields (not cookies) still count', () => {
  const captures = [
    { kind: 'session', name: 'x-ms-RefreshTokenCredential', value: 'A'.repeat(300) },
    { kind: 'session', name: 'device_id', value: 'dev-1' },
    { kind: 'session', name: 'ESTSAUTHPERSISTENT', value: 'p' }
  ];
  assert.deepStrictEqual(sessionWarnings(session('microsoft', captures), []), []);
});

test('a truncated PRT is called out', () => {
  const warnings = sessionWarnings(session('microsoft'), [
    cookie('x-ms-RefreshTokenCredential', 'short'),
    cookie('x-ms-DeviceCredential'),
    cookie('ESTSAUTHPERSISTENT')
  ]);
  const codes = warnings.map((w) => w.code);
  assert.ok(codes.includes('prt-truncated'), codes.join(','));
  assert.strictEqual(warnings.find((w) => w.code === 'prt-truncated').level, 'warn');
});

test('an URL-encoded PRT is not flagged as unencoded', () => {
  const warnings = sessionWarnings(session('microsoft'), [
    cookie('x-ms-RefreshTokenCredential', `%7B%22a%22%3A1%7D${'x'.repeat(200)}`),
    cookie('x-ms-DeviceCredential'),
    cookie('ESTSAUTHPERSISTENT')
  ]);
  assert.ok(!warnings.some((w) => w.code === 'prt-unencoded'), warnings.map((w) => w.code).join(','));
});

test('a missing persistent cookie is info, not a warning', () => {
  const warnings = sessionWarnings(session('microsoft'), [
    cookie('x-ms-RefreshTokenCredential', 'A'.repeat(300)),
    cookie('x-ms-DeviceCredential')
  ]);
  const persist = warnings.find((w) => w.code === 'no-persistence');
  assert.ok(persist);
  assert.strictEqual(persist.level, 'info');
});

test('Google and Yahoo have their own indicator sets', () => {
  assert.ok(indicatorsFor('google'));
  assert.ok(indicatorsFor('yahoo'));
  const google = sessionWarnings(session('google'), [cookie('SAPISID'), cookie('NID'), cookie('__Secure-1PSIDTS'), cookie('__Secure-1PSID')]);
  assert.deepStrictEqual(google, []);
  const yahoo = sessionWarnings(session('yahoo'), [cookie('A1'), cookie('A1S'), cookie('T'), cookie('Y')]);
  assert.deepStrictEqual(yahoo, []);
});

test('Google with none of the long-lived tokens warns', () => {
  const warnings = sessionWarnings(session('google'), [cookie('ACCOUNT_CHOOSER'), cookie('NID'), cookie('__Secure-1PSIDTS')]);
  assert.ok(warnings.some((w) => w.code === 'no-prt'), warnings.map((w) => w.code).join(','));
});

test('one PSID is enough to count as a Google session token', () => {
  // Deliberate: the check is "none present", not "all present". A Google
  // session holding __Secure-1PSID is genuinely usable even without SAPISID.
  const cookies = [
    cookie('__Secure-1PSID'),
    cookie('NID'),
    cookie('__Secure-1PSIDTS'),
    cookie('ACCOUNT_CHOOSER'),
    cookie('__Secure-3PSIDTS')
  ];
  const warnings = sessionWarnings(session('google'), cookies);
  assert.deepStrictEqual(warnings, []);
});

test('the shipped phishlets all declare an indicator set', () => {
  for (const name of ['microsoft', 'google', 'yahoo']) {
    const spec = INDICATORS[name];
    assert.ok(spec, `${name} has no indicator set`);
    assert.ok(spec.prt.length > 0, `${name} has no PRT indicators`);
    assert.ok(spec.deviceBound.length > 0, `${name} has no device-bound indicators`);
    assert.ok(spec.label, `${name} has no label`);
  }
});

test('an unknown phishlet produces no warnings', () => {
  assert.deepStrictEqual(sessionWarnings(session('okta'), []), []);
  assert.strictEqual(indicatorsFor('okta'), null);
});

test('a null session is tolerated', () => {
  assert.deepStrictEqual(sessionWarnings(null, []), []);
});

test('warnings carry a level and a non-empty detail', () => {
  for (const w of sessionWarnings(session('microsoft'), [])) {
    assert.ok(['warn', 'info'].includes(w.level), w.level);
    assert.ok(w.detail.length > 20, w.detail);
    assert.ok(w.title.length > 5);
  }
});
