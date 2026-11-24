'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { loadFile, validateDocument, PhishletLoader } = require('../src/main/phishlets/loader');
const { compilePhishlet } = require('../src/main/proxy/server');

function tmpYaml(name, text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aitm-pl-'));
  const file = path.join(dir, name);
  fs.writeFileSync(file, text);
  return file;
}

const MINIMAL = `
name: demo
target_domain: example.com
proxy_hosts:
  - phish_sub: login
    orig_sub: login
    domain: example.com
    landing: /
inject_js: ""
`;

test('the three shipped phishlets validate', () => {
  for (const name of ['microsoft', 'google', 'yahoo']) {
    const file = path.resolve(__dirname, '..', 'phishlets', `${name}.yaml`);
    const doc = loadFile(file);
    assert.strictEqual(doc.name, name);
    assert.ok(doc.proxy_hosts.length >= 5, `${name} should have 5+ hosts`);
  }
});

test('a minimal phishlet validates and compiles', () => {
  const doc = loadFile(tmpYaml('demo.yaml', MINIMAL));
  const p = compilePhishlet(doc);
  assert.strictEqual(p.name, 'demo');
  assert.strictEqual(p.baseDomain, 'aitm.test');
  assert.strictEqual(p.hosts.length, 1);
});

test('base_domain can be injected from options', () => {
  const doc = loadFile(tmpYaml('demo.yaml', MINIMAL), { baseDomain: 'phish.example' });
  assert.strictEqual(doc.base_domain, 'phish.example');
});

test('YAML front-loaded values keep their types (JSON schema)', () => {
  const file = tmpYaml('t.yaml', MINIMAL + '\nnotes: yes\n');
  const doc = loadFile(file);
  assert.strictEqual(doc.notes, 'yes', 'JSON_SCHEMA must not turn "yes" into true');
});

test('unknown top-level field is rejected by name', () => {
  const file = tmpYaml('t.yaml', `${MINIMAL}\nwhatever: 1\n`);
  assert.throws(() => loadFile(file), /whatever: unknown field/);
});

test('missing required fields name the field', () => {
  assert.throws(() => loadFile(tmpYaml('t.yaml', 'target_domain: x.com\nproxy_hosts: [{domain: x.com}]\n')), /name/);
  assert.throws(() => loadFile(tmpYaml('t.yaml', 'name: t\nproxy_hosts: [{domain: x.com}]\n')), /target_domain/);
  assert.throws(() => loadFile(tmpYaml('t.yaml', 'name: t\ntarget_domain: x.com\n')), /proxy_hosts/);
});

test('name must be slug-safe', () => {
  assert.throws(() => loadFile(tmpYaml('t.yaml', 'name: "Bad Name"\ntarget_domain: x.com\nproxy_hosts: [{domain: x.com}]\n')), /lowercase/);
});

test('capture rules require a typed where or a regex', () => {
  assert.throws(
    () => loadFile(tmpYaml('t.yaml', MINIMAL + 'capture:\n  - name: a\n')),
    /needs either "where" or "regex"/
  );
});

test('capture where must be one of the five extractors', () => {
  assert.throws(
    () => loadFile(tmpYaml('t.yaml', MINIMAL + 'capture:\n  - name: a\n    where: telepathy\n    path: x\n')),
    /must be one of/
  );
});

test('capture transform must be known', () => {
  assert.throws(
    () => loadFile(tmpYaml('t.yaml', MINIMAL + 'capture:\n  - name: a\n    where: body_form\n    path: x\n    transform: [explode]\n')),
    /unknown transform/
  );
});

test('invalid regex is reported, not thrown raw', () => {
  assert.throws(
    () => loadFile(tmpYaml('t.yaml', MINIMAL + 'capture:\n  - name: a\n    regex: "("\n')),
    /invalid regex/
  );
});

test('duplicate phish_sub values are rejected', () => {
  const text = `
name: t
target_domain: x.com
proxy_hosts:
  - phish_sub: a
    domain: x.com
  - phish_sub: a
    domain: y.com
`;
  assert.throws(() => loadFile(tmpYaml('t.yaml', text)), /duplicate phish_sub/);
});

test('landing must be root-relative', () => {
  const text = `
name: t
target_domain: x.com
proxy_hosts:
  - domain: x.com
    landing: common/login
`;
  assert.throws(() => loadFile(tmpYaml('t.yaml', text)), /must start with/);
});

test('empty document fails with a clear message', () => {
  assert.throws(() => loadFile(tmpYaml('t.yaml', '# only a comment\n')), /empty/);
});

test('broken YAML reports the yaml position', () => {
  assert.throws(() => loadFile(tmpYaml('t.yaml', 'name: [unclosed\n')), /yaml/);
});

test('loader keeps good files when one is bad', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aitm-pl-'));
  fs.writeFileSync(path.join(dir, 'good.yaml'), MINIMAL);
  fs.writeFileSync(path.join(dir, 'bad.yaml'), 'name: bad\n');
  const loader = new PhishletLoader({ dir, compile: compilePhishlet });
  const report = loader.loadAll();
  assert.deepStrictEqual(report.loaded.map((p) => p.name), ['demo']);
  assert.strictEqual(report.errors.length, 1);
  assert.match(report.errors[0].message, /target_domain/);
});

test('loader prunes a phishlet whose file is deleted', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aitm-pl-'));
  const file = path.join(dir, 'one.yaml');
  fs.writeFileSync(file, MINIMAL);
  const loader = new PhishletLoader({ dir, compile: compilePhishlet });
  loader.loadAll();
  assert.ok(loader.get('demo'));
  fs.unlinkSync(file);
  loader.loadAll();
  assert.strictEqual(loader.get('demo'), null);
  assert.strictEqual(loader.names().length, 0);
});

test('a bad edit retires the previously loaded phishlet', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aitm-pl-'));
  const file = path.join(dir, 'one.yaml');
  fs.writeFileSync(file, MINIMAL);
  const loader = new PhishletLoader({ dir, compile: compilePhishlet });
  loader.loadAll();
  assert.ok(loader.get('demo'));
  fs.writeFileSync(file, 'name: demo\n');
  loader.loadAll();
  assert.strictEqual(loader.get('demo'), null, 'half-valid phishlet must not be served');
  assert.strictEqual(loader.errors.size, 1);
});

test('validateDocument rejects a list at the root', () => {
  assert.throws(() => validateDocument([], 'f.yaml'), /expected a mapping/);
});

test('no two shipped phishlets claim the same phish host', () => {
  // Phish hosts share one namespace on the base domain. Two phishlets claiming
  // `login.<base>` would silently make one target unreachable.
  const seen = new Map();
  for (const name of ['microsoft', 'google', 'yahoo']) {
    const doc = loadFile(path.resolve(__dirname, '..', 'phishlets', `${name}.yaml`));
    const compiled = compilePhishlet(doc);
    for (const h of compiled.hosts) {
      const host = h.phish_sub ? `${h.phish_sub}.${compiled.baseDomain}` : compiled.baseDomain;
      assert.ok(!seen.has(host), `${name} claims ${host}, already used by ${seen.get(host)}`);
      seen.set(host, name);
    }
  }
});

test('ProxyServer.addPhishlet rejects a cross-phishlet host collision', () => {
  const { ProxyServer } = require('../src/main/proxy/server');
  const server = new ProxyServer({ phishlets: [] });
  server.addPhishlet(compilePhishlet({
    name: 'a',
    base_domain: 'aitm.test',
    proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: '/' }]
  }));
  assert.throws(
    () => server.addPhishlet(compilePhishlet({
      name: 'b',
      base_domain: 'aitm.test',
      proxy_hosts: [{ orig_sub: 'login', domain: 'yahoo.com', phish_sub: 'login', landing: '/' }]
    })),
    /already used by "a"/
  );
});

test('replacing a phishlet under the same name is allowed', () => {
  const { ProxyServer } = require('../src/main/proxy/server');
  const server = new ProxyServer({ phishlets: [] });
  const doc = {
    name: 'a',
    base_domain: 'aitm.test',
    proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: '/' }]
  };
  server.addPhishlet(compilePhishlet(doc));
  server.addPhishlet(compilePhishlet({ ...doc, auth_urls: ['/x'] }));
  assert.strictEqual(server.phishlets.length, 1);
  assert.deepStrictEqual(server.phishlets[0].authUrls, ['/x']);
});

test('phishlet host maps rewrite their own origins', () => {
  const doc = loadFile(path.resolve(__dirname, '..', 'phishlets', 'google.yaml'));
  const p = compilePhishlet(doc);
  assert.strictEqual(p.rewriteText('https://ssl.gstatic.com/x.css'), 'https://ssl.aitm.test/x.css');
  assert.match(p.rewriteText('continue=https%3A%2F%2Fmyaccount.google.com'), /myaccount\.aitm\.test/);
});
