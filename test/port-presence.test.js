'use strict';

// Absolute URLs to our own hosts must carry the proxy's real port. Before
// this, a browser following an absolute Location header (or clicking an
// absolute link on a rewritten page) dialled 443, where nothing listens, and
// got ERR_CONNECTION_REFUSED - the "Redirecting" page that never redirects.

const test = require('node:test');
const assert = require('node:assert');

const { buildHostMap, rewriteUrl, buildTextReplacer } = require('../src/main/proxy/rewrite');
const { compilePhishlet } = require('../src/main/proxy/server');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');

// A map carrying the proxy port, the way compilePhishlet builds it on 8443.
const MAP = buildHostMap([
  { orig: 'accounts.google.com', phish: 'accounts.bobelocks.com' },
  { orig: 'ssl.gstatic.com', phish: 'ssl.bobelocks.com' }
], 'bobelocks.com');
MAP.port = 8443;

test('an absolute URL to a mapped host gains the proxy port', () => {
  assert.strictEqual(
    rewriteUrl('https://accounts.google.com/ServiceLogin?passive=1', MAP),
    'https://accounts.bobelocks.com:8443/ServiceLogin?passive=1'
  );
});

test('a URL that already names our port is not doubled', () => {
  const out = rewriteUrl('https://accounts.google.com:8443/ServiceLogin', MAP);
  assert.strictEqual(out, 'https://accounts.bobelocks.com:8443/ServiceLogin');
  assert.strictEqual((out.match(/:8443/g) || []).length, 1);
});

test('an explicit upstream :443 is replaced by ours', () => {
  const out = rewriteUrl('https://accounts.google.com:443/ServiceLogin', MAP);
  assert.strictEqual(out, 'https://accounts.bobelocks.com:8443/ServiceLogin');
});

test('scheme-relative URLs get the port too', () => {
  assert.strictEqual(
    rewriteUrl('//accounts.google.com/ServiceLogin', MAP),
    '//accounts.bobelocks.com:8443/ServiceLogin'
  );
});

test('http links pair with the plain listener and get no TLS port', () => {
  const out = rewriteUrl('http://accounts.google.com/ServiceLogin', MAP);
  assert.strictEqual(out, 'http://accounts.bobelocks.com/ServiceLogin');
});

test('a foreign (unmapped) host is untouched', () => {
  assert.strictEqual(
    rewriteUrl('https://www.w3.org/1999/xlink', MAP),
    'https://www.w3.org/1999/xlink'
  );
});

test('the query-string redirect target also gains the port', () => {
  const out = rewriteUrl('https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Faccounts.google.com%2F', MAP);
  assert.match(out, /continue=https%3A%2F%2Faccounts\.bobelocks\.com:8443%2F/, out);
});

test('textual hosts in JS/JSON gain the port too', () => {
  const rep = buildTextReplacer(MAP);
  assert.strictEqual(
    rep('window.location = "https://accounts.google.com/ServiceLogin"'),
    'window.location = "https://accounts.bobelocks.com:8443/ServiceLogin"'
  );
  assert.strictEqual(
    rep('continue=https%3A%2F%2Faccounts.google.com%2F'),
    'continue=https%3A%2F%2Faccounts.bobelocks.com:8443%2F'
  );
});

test('textual replacement does not double an existing port', () => {
  const rep = buildTextReplacer(MAP);
  const src = 'https://accounts.google.com:8443/x';
  const out = rep(src);
  assert.strictEqual((out.match(/:8443/g) || []).length, 1, out);
});

test('on 443 nothing is appended', () => {
  const m = buildHostMap([{ orig: 'accounts.google.com', phish: 'accounts.bobelocks.com' }], 'bobelocks.com');
  m.port = 443;
  assert.strictEqual(
    rewriteUrl('https://accounts.google.com/ServiceLogin', m),
    'https://accounts.bobelocks.com/ServiceLogin'
  );
});

test('a map without a port keeps the historical output (backward compat)', () => {
  const bare = buildHostMap([{ orig: 'accounts.google.com', phish: 'accounts.bobelocks.com' }], 'bobelocks.com');
  assert.strictEqual(
    rewriteUrl('https://accounts.google.com/ServiceLogin', bare),
    'https://accounts.bobelocks.com/ServiceLogin'
  );
});

test('compilePhishlet threads the port onto the host map', () => {
  const doc = {
    name: 'g', base_domain: 'bobelocks.com',
    proxy_hosts: [{ phish_sub: 'accounts', orig_sub: 'accounts', domain: 'google.com', landing: '/ServiceLogin' }]
  };
  const withPort = compilePhishlet(doc, { httpsPort: 8443 });
  assert.strictEqual(withPort.hostMap.port, 8443);
  assert.strictEqual(
    rewriteUrl('https://accounts.google.com/ServiceLogin', withPort.hostMap),
    'https://accounts.bobelocks.com:8443/ServiceLogin'
  );
  const without = compilePhishlet(doc);
  assert.strictEqual(without.hostMap.port, undefined);
});

test('the JS/CSS text path adds the port too (one shared replacer)', () => {
  // compilePhishlet used to carry its own ad-hoc host replacer, which mapped
  // hosts but dropped the port. Any JS bundle building an absolute URL then
  // dialled 443 and got ERR_CONNECTION_REFUSED.
  const fs = require('node:fs');
  const pathMod = require('node:path');
  const { loadFile } = require('../src/main/phishlets/loader');
  const doc = loadFile(pathMod.resolve(__dirname, '..', 'phishlets', 'microsoft.yaml'));
  const p = compilePhishlet(doc, { baseDomain: 'bobelocks.com', httpsPort: 8443 });

  assert.strictEqual(
    p.rewriteText('var h="browser.events.data.microsoft.com";'),
    'var h="browser.events.data.bobelocks.com:8443";'
  );
  assert.strictEqual(
    p.rewriteText('x="https://login.microsoftonline.com/common/login"'),
    'x="https://login.bobelocks.com:8443/common/login"'
  );
  assert.strictEqual(
    p.rewriteText('continue=https%3A%2F%2Flogin.microsoftonline.com%2F'),
    'continue=https%3A%2F%2Flogin.bobelocks.com:8443%2F'
  );
  // Nothing origin-side may survive in a string the page will use as a URL.
  const out = p.rewriteText('"aadcdn.msauth.net" "aadcdn.msftauth.net" "login.live.com"');
  assert.ok(!/\.(msauth|msftauth|microsoftonline|live)\.(net|com)/.test(out), out);
  assert.strictEqual((out.match(/bobelocks\.com:8443/g) || []).length, 3, out);
});

test('the engine exposes the port through the compiled phishlets', async () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { Engine } = require('../src/main/engine');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'aitm-port-'));
  fs.mkdirSync(path.join(root, 'data'), { recursive: true });
  fs.mkdirSync(path.join(root, 'certs'), { recursive: true });
  fs.mkdirSync(path.join(root, 'phishlets'), { recursive: true });
  const { portPair } = require('./wizard-domain.test.js.helper');
  const { httpPort, httpsPort } = portPair(3);
  fs.writeFileSync(path.join(root, 'data', 'setup.json'), JSON.stringify({
    completed: true, baseDomain: 'bobelocks.com', httpPort, httpsPort
  }));
  // Seed the shipped phishlets the way the packaged app does.
  const bundled = path.join(ROOT, 'phishlets');
  for (const f of fs.readdirSync(bundled).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(bundled, f), path.join(root, 'phishlets', f));
  }
  const engine = new Engine({
    root, dataDir: path.join(root, 'data'), certDir: path.join(root, 'certs'),
    phishletDir: path.join(root, 'phishlets'), openExternal: async () => {}
  });
  await engine.start();
  try {
    const ms = engine.listPhishlets().loaded.find((p) => p.name === 'microsoft');
    assert.ok(ms, 'microsoft loaded');
    const lure = engine.createLure({ phishlet: 'microsoft', path: '/' });
    assert.match(lure.url, new RegExp(`^https://login\\.bobelocks\\.com:${httpsPort}/\\?l=`), lure.url);
  } finally {
    await engine.stop();
  }
});
