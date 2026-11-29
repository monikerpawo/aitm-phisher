'use strict';

// The session cookie is scoped to the phishlet (name suffix), so a returning
// visitor who signs into a DIFFERENT phishlet gets a fresh session row instead
// of attaching to the previous phishlet's row (whose label/host are fixed).

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { ProxyServer, compilePhishlet, isOwnCookie } = require('../src/main/proxy/server');

const docs = [
  { name: 'microsoft', base_domain: 'sable.test', proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login' }], cloak: { enabled: false } },
  { name: 'yahoo', base_domain: 'sable.test', proxy_hosts: [{ orig_sub: 'login', domain: 'yahoo.com', phish_sub: 'ylogin' }], cloak: { enabled: false } }
];

function server() {
  return new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-sid-')),
    phishlets: docs.map((d) => compilePhishlet(d))
  });
}
function mkRes() { const h = {}; return { getHeader: (k) => h[String(k).toLowerCase()], setHeader: (k, v) => { h[String(k).toLowerCase()] = v; } }; }
function mkReq(cookie) { return { headers: cookie ? { cookie } : {}, socket: { remoteAddress: '1.2.3.4' } }; }
const ID = 'abcdefghij1234567890'; // 20 chars, valid

test('the session cookie name is per-phishlet', () => {
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const yh = s.phishlets.find((p) => p.name === 'yahoo');
  assert.strictEqual(s.sessionCookieName(ms), '__sable_sid_microsoft');
  assert.strictEqual(s.sessionCookieName(yh), '__sable_sid_yahoo');
});

test('a microsoft session cookie is reused for microsoft but not for yahoo', () => {
  const s = server();
  const ms = s.phishlets.find((p) => p.name === 'microsoft');
  const yh = s.phishlets.find((p) => p.name === 'yahoo');

  const res1 = mkRes();
  assert.strictEqual(s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), res1, 'login.sable.test', ms), ID);
  assert.strictEqual(res1.getHeader('set-cookie'), undefined, 'an existing cookie is not re-set');

  // same client, but yahoo: the microsoft cookie must NOT be reused
  const res2 = mkRes();
  const yid = s.sessionFrom(mkReq(`__sable_sid_microsoft=${ID}`), res2, 'ylogin.sable.test', yh);
  assert.notStrictEqual(yid, ID);
  const set = [].concat(res2.getHeader('set-cookie') || []);
  assert.ok(set.some((c) => c.startsWith(`__sable_sid_yahoo=${yid}`)), 'sets the yahoo-named cookie');
});

test('isOwnCookie recognises the proxy namespace and ignores upstream deletes of it', () => {
  assert.strictEqual(isOwnCookie('__sable_sid_microsoft=DELETE; Max-Age=0; Domain=x'), true);
  assert.strictEqual(isOwnCookie('__sable_chal=zzz; Path=/'), true);
  assert.strictEqual(isOwnCookie('__sable_fp='), true);
  assert.strictEqual(isOwnCookie('A1=xx; path=/'), false);
  assert.strictEqual(isOwnCookie('ESTSAUTH=abc'), false);
  assert.strictEqual(isOwnCookie('__Host-Foo=1'), false);
});

test('the minted cookie carries the phishlet name and the base-domain scope', () => {
  const s = server();
  const yh = s.phishlets.find((p) => p.name === 'yahoo');
  const res = mkRes();
  const id = s.sessionFrom(mkReq(), res, 'ylogin.sable.test', yh);
  const set = [].concat(res.getHeader('set-cookie') || []);
  assert.ok(set.some((c) => c.startsWith(`__sable_sid_yahoo=${id}`) && /Domain=sable\.test/i.test(c)));
});
