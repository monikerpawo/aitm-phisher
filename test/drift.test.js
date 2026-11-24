'use strict';

// Regression: IdP drift produced double-prefixed hosts
// (`aadcdn.logincdn.<base>`), which the browser cannot resolve, so Microsoft's
// "Redirecting" interstitial never hydrated. Also: resolveUpstream referenced
// an undeclared `first` in its apex fallback.

const test = require('node:test');
const assert = require('node:assert');

const { buildHostMap, mapHost, rewriteUrl } = require('../src/main/proxy/rewrite');
const { resolveUpstream, compilePhishlet } = require('../src/main/proxy/server');

const MS_HOSTS = [
  { phish_sub: 'login', orig_sub: 'login', domain: 'microsoftonline.com', landing: '/common/login' },
  { phish_sub: 'aadcdn', orig_sub: 'aadcdn', domain: 'msftauth.net', landing: '/' },
  { phish_sub: 'logincdn', orig_sub: 'logincdn', domain: 'msauth.net', landing: '/' }
];

const MAP = buildHostMap(MS_HOSTS, 'bobelocks.com');

test('drift maps onto the BASE domain, never doubles a phish_sub', () => {
  // aadcdn.msauth.net is a real Microsoft host this page referenced; it is a
  // sub of the logincdn entry's parent, and must NOT become
  // aadcdn.logincdn.bobelocks.com.
  const mapped = mapHost('aadcdn.msauth.net', MAP);
  assert.strictEqual(mapped, 'aadcdn.bobelocks.com', mapped);
  assert.ok(!/logincdn/.test(mapped), 'no phish_sub glued on: ' + mapped);
});

test('drift keeps the incoming sub for other parents too', () => {
  assert.strictEqual(mapHost('newthing.msauth.net', MAP), 'newthing.bobelocks.com');
  assert.strictEqual(mapHost('brandnew.msftauth.net', MAP), 'brandnew.bobelocks.com');
});

test('exact entries still win over drift', () => {
  assert.strictEqual(mapHost('aadcdn.msftauth.net', MAP), 'aadcdn.bobelocks.com');
  assert.strictEqual(mapHost('logincdn.msauth.net', MAP), 'logincdn.bobelocks.com');
  assert.strictEqual(mapHost('login.microsoftonline.com', MAP), 'login.bobelocks.com');
});

test('drift of a deeper sub keeps its own labels', () => {
  assert.strictEqual(mapHost('a.b.msauth.net', MAP), 'a.b.bobelocks.com');
});

test('a URL containing a drifted host rewrites to a resolvable name', () => {
  const out = rewriteUrl('https://aadcdn.msauth.net/shared/1.0/css/x.css', MAP);
  assert.strictEqual(out, 'https://aadcdn.bobelocks.com/shared/1.0/css/x.css');
});

test('the drifted host must be servable: upstream resolves by label', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  const r = resolveUpstream(p, 'aadcdn.bobelocks.com', '/x');
  assert.ok(r, 'drift host must not 404');
  assert.strictEqual(r.origHost, 'aadcdn.msftauth.net', 'label aadcdn -> the aadcdn entry');
});

test('unknown label under our base falls back to the first host, not null', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  const r = resolveUpstream(p, 'anythingelse.bobelocks.com', '/x');
  assert.ok(r, 'unknown drift must not 404');
  assert.strictEqual(r.origHost, 'login.microsoftonline.com');
});

test('the apex still resolves to the first host (and does not crash)', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  const r = resolveUpstream(p, 'bobelocks.com', '/');
  assert.ok(r, 'apex must resolve');
  assert.strictEqual(r.origHost, 'login.microsoftonline.com');
});

test('a host outside every base domain still returns null', () => {
  const p = compilePhishlet({ name: 'ms', base_domain: 'bobelocks.com', proxy_hosts: MS_HOSTS });
  assert.strictEqual(resolveUpstream(p, 'unrelated.example', '/x'), null);
});
