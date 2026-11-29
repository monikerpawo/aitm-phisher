'use strict';

const test = require('node:test');
const assert = require('node:assert');

const {
  parseForm,
  parseMultipart,
  queryParam,
  getDotPath,
  safeJson,
  applyTransforms,
  runCapture,
  runCookieCapture,
  isAuthRequest
} = require('../src/main/proxy/capture');
const { CookieJar } = require('../src/main/proxy/cookies');

const JAR = (() => {
  const jar = new CookieJar({ clock: () => 1000 });
  const meta = {
    baseDomain: 'sable.test', phishHost: 'login.sable.test',
    origHost: 'login.microsoftonline.com', origDomains: ['microsoftonline.com']
  };
  jar.store('ESTSAUTH=abc; Path=/; Secure; Domain=login.microsoftonline.com', meta);
  jar.store('A1=yahoo; Path=/; Secure', { ...meta, origHost: 'login.yahoo.com', origDomains: ['yahoo.com'] });
  return jar;
})();

const formReq = {
  method: 'POST',
  url: '/common/login?client_id=x&redirect_uri=https%3A%2F%2Fx',
  headers: { 'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'UA' },
  bodyText: 'loginfmt=alice%40contoso.com&passwd=p%40ss&remember=1'
};

test('parseForm decodes names and values', () => {
  const f = parseForm('a=1&b=hello+world&c=%E2%9C%93');
  assert.strictEqual(f.get('a'), '1');
  assert.strictEqual(f.get('b'), 'hello world');
  assert.strictEqual(f.get('c'), '✓');
});

test('parseForm keeps the last value for duplicated keys', () => {
  assert.strictEqual(parseForm('a=1&a=2').get('a'), '2');
});

test('parseMultipart extracts named fields', () => {
  const body = [
    '------b',
    'Content-Disposition: form-data; name="username"',
    '',
    'alice@contoso.com',
    '------b',
    'Content-Disposition: form-data; name="password"',
    '',
    'p@ss',
    '------b--',
    ''
  ].join('\r\n');
  const f = parseMultipart(body, 'multipart/form-data; boundary=----b');
  assert.strictEqual(f.get('username'), 'alice@contoso.com');
  assert.strictEqual(f.get('password'), 'p@ss');
});

test('queryParam reads a URL parameter', () => {
  assert.strictEqual(queryParam('/a?x=1&y=two', 'y'), 'two');
  assert.strictEqual(queryParam('/a', 'y'), undefined);
});

test('getDotPath walks objects and arrays', () => {
  const obj = { a: { b: [{ c: 'hit' }] } };
  assert.strictEqual(getDotPath(obj, 'a.b.0.c'), 'hit');
  assert.strictEqual(getDotPath(obj, 'a.b.9.c'), undefined);
  assert.strictEqual(getDotPath(obj, 'a.x.c'), undefined);
  assert.strictEqual(getDotPath(null, 'a'), undefined);
});

test('safeJson refuses non-JSON and tolerates whitespace', () => {
  assert.strictEqual(safeJson('  {"a":1}  ').a, 1);
  assert.strictEqual(safeJson('<html>'), null);
  assert.strictEqual(safeJson(''), null);
  assert.strictEqual(safeJson('{broken'), null);
});

test('applyTransforms chains named transforms', () => {
  assert.strictEqual(applyTransforms('  x  ', ['trim', 'lower']), 'x');
  assert.strictEqual(applyTransforms('a b', ['urlencode']), 'a%20b');
  assert.strictEqual(applyTransforms('a%20b', [{ type: 'urldecode' }]), 'a b');
});

test('body_form rule extracts username and password', () => {
  const { hits } = runCapture({
    capture: [
      { name: 'username', where: 'body_form', path: 'loginfmt', kind: 'credential' },
      { name: 'password', where: 'body_form', path: 'passwd', kind: 'credential' }
    ]
  }, formReq, JAR);
  const m = Object.fromEntries(hits.map((h) => [h.name, h.value]));
  assert.strictEqual(m.username, 'alice@contoso.com');
  assert.strictEqual(m.password, 'p@ss');
});

test('header rule reads request headers case-insensitively', () => {
  const { hits } = runCapture({
    capture: [{ name: 'ua', where: 'header', path: 'user-agent' }]
  }, formReq, JAR);
  assert.strictEqual(hits[0].value, 'UA');
});

test('url rule reads the query string', () => {
  const { hits } = runCapture({
    capture: [{ name: 'cid', where: 'url', path: 'client_id' }]
  }, formReq, JAR);
  assert.strictEqual(hits[0].value, 'x');
});

test('cookie rule reads the live jar', () => {
  const { hits } = runCapture({
    capture: [{ name: 'ESTSAUTH', where: 'cookie', path: 'ESTSAUTH', kind: 'cookie' }]
  }, formReq, JAR);
  assert.strictEqual(hits[0].value, 'abc');
});

test('url rule reads a query string', () => {
  const { hits } = runCapture({
    capture: [{ name: 'c', where: 'url', path: 'client_id' }]
  }, formReq, JAR);
  assert.strictEqual(hits[0].value, 'x');
});

test('body_json rule reads nested dot paths', () => {
  const body = JSON.stringify({ refresh_token: 'rt', user: { email: 'a@b.c' } });
  const { hits } = runCapture({
    capture: [
      { name: 'refresh_token', where: 'body_json', path: 'refresh_token', kind: 'token' },
      { name: 'email', where: 'body_json', path: 'user.email' }
    ]
  }, { method: 'POST', url: '/t', headers: {}, bodyText: body, bodyJson: safeJson(body) }, JAR);
  const m = Object.fromEntries(hits.map((h) => [h.name, h.value]));
  assert.strictEqual(m.refresh_token, 'rt');
  assert.strictEqual(m.email, 'a@b.c');
});

test('response-session header rule reads response headers', () => {
  const { hits } = runCapture({
    capture: [{ name: 'ct', where: 'header', path: 'content-type', session: 'response' }]
  }, { method: 'GET', url: '/', headers: {}, responseHeaders: { 'content-type': 'application/json' } }, JAR);
  assert.strictEqual(hits[0].value, 'application/json');
});

test('session: true marks a hit as a session artefact', () => {
  const { hits } = runCapture({
    capture: [
      { name: 'prt', where: 'cookie', path: 'ESTSAUTH', session: true },
      { name: 'plain', where: 'body_form', path: 'loginfmt' }
    ]
  }, formReq, JAR);
  const prt = hits.find((h) => h.name === 'prt');
  const plain = hits.find((h) => h.name === 'plain');
  assert.strictEqual(prt.kind, 'session');
  assert.strictEqual(prt.session, true);
  assert.strictEqual(plain.kind, 'credential');
  assert.strictEqual(plain.session, false);
});

test('an explicit kind beats the session shorthand', () => {
  const { hits } = runCapture({
    capture: [{ name: 'prt', where: 'cookie', path: 'ESTSAUTH', session: true, kind: 'token' }]
  }, formReq, JAR);
  assert.strictEqual(hits[0].kind, 'token');
});

test('body_json and body_form rules both run over one request', () => {
  // The Beacon endpoint and a mirrored form post can describe the same
  // keystroke; both rule shapes must be able to fire independently.
  const body = JSON.stringify({ username: 'from-json', password: 'pw' });
  const { hits } = runCapture({
    capture: [
      { name: 'username', where: 'body_form', path: 'loginfmt' },
      { name: 'username', where: 'body_json', path: 'username' }
    ]
  }, { method: 'POST', url: '/', headers: {}, bodyText: body, bodyJson: safeJson(body) }, JAR);
  assert.deepStrictEqual(hits.map((h) => h.value), ['from-json']);
});

test('regex rule pulls a named group', () => {
  const { hits } = runCapture({
    capture: [{ name: 'rt', regex: 'refresh_token["\\s:]+([^"]+)', kind: 'token' }]
  }, { method: 'POST', url: '/', headers: {}, bodyText: '{"refresh_token":"abc.def"}' }, JAR);
  assert.strictEqual(hits[0].value, 'abc.def');
});

test('misses are reported with a reason', () => {
  const { hits, misses } = runCapture({
    capture: [{ name: 'nope', where: 'body_form', path: 'absent' }]
  }, formReq, JAR);
  assert.strictEqual(hits.length, 0);
  assert.match(misses[0].reason, /not present/);
});

test('unknown extractor is a miss, not a throw', () => {
  const { misses } = runCapture({ capture: [{ name: 'x', where: 'telepathy', path: 'p' }] }, formReq, JAR);
  assert.match(misses[0].reason, /unknown where/);
});

test('empty value after transform is a miss', () => {
  const { misses } = runCapture({
    capture: [{ name: 'blank', where: 'body_form', path: 'blank' }]
  }, { method: 'POST', url: '/', headers: {}, bodyText: 'blank=' }, JAR);
  assert.match(misses[0].reason, /empty/);
});

test('runCookieCapture returns only named cookies', () => {
  const cookies = runCookieCapture({
    capture: [{ name: 'ESTSAUTH', where: 'cookie', path: 'ESTSAUTH' }]
  }, JAR);
  assert.deepStrictEqual(cookies.map((c) => c.name), ['ESTSAUTH']);
});

test('isAuthRequest matches configured patterns as regex or substring', () => {
  assert.strictEqual(isAuthRequest({ authUrls: ['/common/login'] }, { url: '/common/login?x=1' }), true);
  assert.strictEqual(isAuthRequest({ authUrls: ['ProcessAuth'] }, { url: '/common/SAS/ProcessAuth' }), true);
  assert.strictEqual(isAuthRequest({ authUrls: ['/nope'] }, { url: '/other' }), false);
  assert.strictEqual(isAuthRequest({}, { url: '/common/login' }), false);
});
