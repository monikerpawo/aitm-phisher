'use strict';

const test = require('node:test');
const assert = require('node:assert');

const { txtName, aRecordBody, txtRecordBody } = require('../src/main/certs/cloudflare');

test('acme TXT record is named _acme-challenge.<domain>', () => {
  assert.strictEqual(txtName('login.example.com'), '_acme-challenge.login.example.com');
  const body = txtRecordBody('example.com', 'abc');
  assert.strictEqual(body.type, 'TXT');
  assert.strictEqual(body.name, '_acme-challenge.example.com');
  assert.strictEqual(body.content, 'abc');
});

test('A records are DNS-only by default (grey cloud)', () => {
  const b = aRecordBody('*.example.com', '203.0.113.9');
  assert.strictEqual(b.type, 'A');
  assert.strictEqual(b.proxied, false);
  assert.strictEqual(b.content, '203.0.113.9');
});

test('A records can be proxied (orange cloud)', () => {
  const b = aRecordBody('login.example.com', '203.0.113.9', 300, true);
  assert.strictEqual(b.proxied, true);
  // Proxy mode is per-name: called out explicitly so a mixed grey/orange zone
  // stays possible while Total TLS catches up.
  assert.strictEqual(aRecordBody('login.example.com', '203.0.113.9').proxied, false);
});
