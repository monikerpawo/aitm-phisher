'use strict';

// Microsoft re-sets ESTSAUTH/esctx/gateway cookies without an expiry, which makes
// the browser drop them the moment the tab closes - so a replayed login could not
// outlive its tab no matter what lifetime we planted. Upstream cookies without a
// lifetime get one stamped on the way out; deletions keep theirs.

const test = require('node:test');
const assert = require('node:assert');

const { ProxyServer } = require('../src/main/proxy/server');

function make(ms) {
  // The constructor tolerates an options bag; persistCookie needs nothing else.
  return new ProxyServer({ cookieLifetimeMs: ms });
}

test('a lifetime-less upstream cookie is made persistent', () => {
  const s = make(3600e3);
  const out = s.persistCookie('ESTSAUTH=abc; Path=/; Secure; HttpOnly');
  assert.match(out, /^ESTSAUTH=abc; Path=\/; Secure; HttpOnly; Expires=/);
  const at = Date.parse(/Expires=([^;]+)/.exec(out)[1]);
  assert.ok(at > Date.now() + 3000e3, 'roughly the configured hour ahead');
});

test('an upstream deletion is not extended', () => {
  const s = make(3600e3);
  assert.strictEqual(
    s.persistCookie('ESTSAUTH=; Max-Age=0; Path=/'),
    'ESTSAUTH=; Max-Age=0; Path=/'
  );
  const old = 'fpc=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/';
  assert.strictEqual(s.persistCookie(old), old);
});

test('a cookie that already has a lifetime keeps it', () => {
  const s = make(3600e3);
  const keep = 'fpc=zzz; Expires=Tue, 29 Dec 2026 18:41:30 GMT; Path=/';
  assert.strictEqual(s.persistCookie(keep), keep);
});
