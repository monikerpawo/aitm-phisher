'use strict';

// Regression: the account picker / passkey branch left the phish domain.
//
// Entra's GetCredentialType answers with
//   {"AcmaProperties":{"SignInUrl":"https://login.microsoft.com/common/bridge/fido?cancelUrl=..."}}
// and the client navigates there. The JSON body was never rewritten (only
// html/js/css were), so the browser jumped onto the real Microsoft hosts and the
// rest of the flow bypassed the proxy.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Readable } = require('node:stream');
const { EventEmitter } = require('node:events');

const { ProxyServer, compilePhishlet } = require('../src/main/proxy/server');

const DOC = {
  name: 'microsoft',
  base_domain: 'sable.test',
  proxy_hosts: [
    { orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: '/common/login' },
    { orig_sub: 'login', domain: 'microsoft.com', phish_sub: 'mslogin', landing: '/' }
  ],
  auth_urls: ['/common/login'],
  capture: [],
  cloak: { enabled: false }
};

class MockRes extends EventEmitter {
  constructor() { super(); this.headers = {}; this.chunks = []; this.statusCode = 0; }
  setHeader(k, v) { this.headers[k.toLowerCase()] = v; }
  getHeader(k) { return this.headers[k.toLowerCase()]; }
  removeHeader(k) { delete this.headers[k.toLowerCase()]; }
  write(c) { this.chunks.push(Buffer.from(c)); return true; }
  end(c) { if (c) this.chunks.push(Buffer.from(c)); this.emit('finish'); }
  body() { return Buffer.concat(this.chunks).toString('utf8'); }
}

function server() {
  return new ProxyServer({
    certDir: fs.mkdtempSync(path.join(os.tmpdir(), 'sable-json-')),
    phishlets: [compilePhishlet(DOC)]
  });
}

async function relayJson(s, payload, contentType = 'application/json; charset=utf-8') {
  const phishlet = s.phishlets[0];
  const upRes = Readable.from([Buffer.from(payload, 'utf8')]);
  upRes.statusCode = 200;
  upRes.headers = { 'content-type': contentType, 'content-length': String(Buffer.byteLength(payload)) };
  const res = new MockRes();
  const done = new Promise((r) => res.on('finish', r));
  s.relay(upRes, res, { url: '/common/GetCredentialType', method: 'POST', host: 'login.sable.test' },
    { phishlet, origHost: 'login.microsoftonline.com', host: 'login.sable.test', jar: s.jars.get('sess') }, Buffer.from(''));
  await done;
  return res;
}

test('a JSON response has its embedded hosts rewritten', async () => {
  const s = server();
  const payload = JSON.stringify({
    AcmaProperties: {
      // The nested, percent-encoded cancelUrl must be rewritten too.
      SignInUrl: 'https://login.microsoft.com/common/bridge/fido?cancelUrl=https%3a%2f%2flogin.microsoftonline.com%2fcommon%2freprocess%3fctx%3dABC'
    }
  });
  const res = await relayJson(s, payload);
  const out = res.body();
  assert.ok(out.includes('mslogin.sable.test'), 'the fido host must point at our phish host');
  assert.ok(out.includes('login.sable.test'), 'the encoded cancelUrl must point at our phish host');
  assert.ok(!out.includes('login.microsoft.com'), 'no real Microsoft host may survive');
  assert.ok(!out.includes('login.microsoftonline.com'), 'no real Microsoft host may survive');
  // Still valid JSON.
  assert.doesNotThrow(() => JSON.parse(out));
  await s.stop();
});

test('a plain text/plain body is still host-rewritten', async () => {
  const s = server();
  const res = await relayJson(s, 'see https://login.microsoftonline.com/common/login now', 'text/plain');
  assert.ok(res.body().includes('login.sable.test'));
  await s.stop();
});
