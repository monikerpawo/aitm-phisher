'use strict';

// The MSAL instance-discovery payload. MSAL matches its authority's
// `hostnameAndPort` against `metadata[].aliases`; if our rewritten authority is
// absent it treats the authority as untrusted and never mints a token (see
// src/main/proxy/aad.js).

const test = require('node:test');
const assert = require('node:assert');

const { discoveryPayload, REAL_METADATA } = require('../src/main/proxy/aad');

test('the rewritten authority is listed as an alias so MSAL trusts it', () => {
  const p = JSON.parse(discoveryPayload('login.bobelocks.com:8443'));
  const aliases = p.metadata.flatMap((m) => m.aliases);
  assert.ok(aliases.includes('login.bobelocks.com:8443'), aliases);
  assert.strictEqual(p.metadata[0].preferred_network, 'login.bobelocks.com:8443');
  assert.match(p.tenant_discovery_endpoint, /^https:\/\/login\.bobelocks\.com:8443\//);
});

test('the real AAD aliases are preserved', () => {
  const p = JSON.parse(discoveryPayload('login.bobelocks.com:8443'));
  const aliases = p.metadata.flatMap((m) => m.aliases);
  for (const real of ['login.microsoftonline.com', 'login.windows.net', 'sts.windows.net']) {
    assert.ok(aliases.includes(real), real);
  }
  assert.strictEqual(p['api-version'], '1.1');
});

test('a portless authority is listed verbatim', () => {
  const p = JSON.parse(discoveryPayload('login.sable.test'));
  assert.ok(p.metadata[0].aliases.includes('login.sable.test'));
  assert.match(p.tenant_discovery_endpoint, /^https:\/\/login\.sable\.test\//);
});

test('REAL_METADATA always names login.microsoftonline.com', () => {
  assert.ok(REAL_METADATA.some((m) => m.aliases.includes('login.microsoftonline.com')));
});
