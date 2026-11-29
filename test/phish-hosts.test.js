'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { phishHosts, readHosts, readCertHosts } = require('../src/main/certs/phish-hosts');

function dir(files) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-hosts-'));
  for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(d, name), body);
  return d;
}

test('declared phish_sub entries become hosts, apex only when owned', () => {
  const d = dir({
    'ms.yaml': 'name: ms\napex_owner: true\nproxy_hosts:\n  - phish_sub: login\n    domain: microsoftonline.com\n  - phish_sub: ""\n    domain: www.microsoft.com\n',
    'other.yaml': 'name: other\nproxy_hosts:\n  - phish_sub: ylogin\n    domain: yahoo.com\n'
  });
  const hosts = readHosts(d, 'base.test');
  assert.ok(hosts.has('base.test'));
  assert.ok(hosts.has('login.base.test'));
  assert.ok(hosts.has('ylogin.base.test'));
  assert.strictEqual(hosts.size, 3);
});

test('deep phish_sub keeps every label', () => {
  const d = dir({ 'ms.yaml': 'name: ms\nproxy_hosts:\n  - phish_sub: browser.events.data\n    domain: microsoft.com\n' });
  assert.deepStrictEqual([...readHosts(d, 'base.test')], ['browser.events.data.base.test']);
});

test('cert SANs and drift hosts are picked up, foreign names dropped', () => {
  const d = dir({
    'leaf-base.test.json': JSON.stringify({ altNames: ['base.test', '*.base.test', 'copilot.cloud.base.test', 'evil.test'] }),
    'host-www.browser.events.data.base.test.json': '{}',
    'ca.json': '{}'
  });
  const got = readCertHosts(d, 'base.test');
  assert.ok(got.has('base.test'));
  assert.ok(got.has('copilot.cloud.base.test'));
  assert.ok(got.has('www.browser.events.data.base.test'));
  assert.ok(!got.has('evil.test'));
  assert.ok(!got.has('*.base.test'), 'wildcard names are stripped to their parents');
});

test('phishHosts unions phishlets and certs and is sorted + unique', () => {
  const p = dir({ 'ms.yaml': 'name: ms\nproxy_hosts:\n  - phish_sub: login\n    domain: microsoftonline.com\n' });
  const c = dir({ 'leaf-base.test.json': JSON.stringify({ altNames: ['login.base.test', 'deep.base.test'] }) });
  assert.deepStrictEqual(phishHosts({ phishletDir: p, certDir: c, baseDomain: 'base.test' }), [
    'base.test', 'deep.base.test', 'login.base.test'
  ]);
});
