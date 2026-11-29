'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  DEFAULT_SCOPES,
  buildAuthUrl,
  exchangeCode,
  claimsFromIdToken
} = require('../src/main/devicecode/oauth');
const { DeviceCodeManager } = require('../src/main/devicecode');
const { openDb } = require('../src/main/db');

const ID_TOKEN = [
  'x',
  Buffer.from(JSON.stringify({ email: 'victim@gmail.com', email_verified: true })).toString('base64url'),
  'sig'
].join('.');

function manager() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-oa-'));
  const db = openDb(path.join(dir, 'sable.sqlite'));
  db.migrate();
  let now = 1_700_000_000_000;
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, body: opts && opts.body });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        access_token: 'at-1',
        refresh_token: 'rt-1',
        id_token: ID_TOKEN,
        token_type: 'Bearer',
        scope: 'openid email https://mail.google.com/',
        expires_in: 3600
      })
    };
  };
  const m = new DeviceCodeManager({
    db,
    dataDir: dir,
    baseDomain: 'sable.test',
    fetch: fetchImpl,
    clock: () => now,
    log: () => {}
  });
  m.saveOAuth({ google: { clientId: 'cid.apps.googleusercontent.com', clientSecret: 'sec' } });
  return { m, db, calls, tick: (ms) => { now += ms; } };
}

test('buildAuthUrl requests offline access with a forced consent', () => {
  const url = new URL(buildAuthUrl({
    clientId: 'cid', redirectUri: 'https://oauth.sable.test/oauth/cb', state: 'st8'
  }));
  assert.strictEqual(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.strictEqual(url.searchParams.get('response_type'), 'code');
  assert.strictEqual(url.searchParams.get('access_type'), 'offline');
  assert.strictEqual(url.searchParams.get('prompt'), 'consent');
  assert.strictEqual(url.searchParams.get('state'), 'st8');
  assert.strictEqual(url.searchParams.get('redirect_uri'), 'https://oauth.sable.test/oauth/cb');
  assert.ok(url.searchParams.get('scope').includes('https://mail.google.com/'));
  assert.ok(DEFAULT_SCOPES.includes('https://www.googleapis.com/auth/gmail.readonly'));
});

test('buildAuthUrl refuses missing parts', () => {
  assert.throws(() => buildAuthUrl({ redirectUri: 'https://x/cb', state: 's' }), /client_id/);
  assert.throws(() => buildAuthUrl({ clientId: 'c', state: 's' }), /redirect_uri/);
});

test('exchangeCode posts the code and returns normalised tokens', async () => {
  const calls = [];
  const res = await exchangeCode({
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: opts.body });
      return { ok: true, status: 200, json: async () => ({ access_token: 'a', refresh_token: 'r', expires_in: 10 }) };
    },
    clientId: 'c', clientSecret: 's', redirectUri: 'https://o/cb', code: 'CODE'
  });
  assert.strictEqual(res.ok, true);
  assert.strictEqual(res.tokens.refreshToken, 'r');
  assert.strictEqual(calls[0].url, 'https://oauth2.googleapis.com/token');
  const body = new URLSearchParams(calls[0].body);
  assert.strictEqual(body.get('grant_type'), 'authorization_code');
  assert.strictEqual(body.get('code'), 'CODE');
  assert.strictEqual(body.get('client_secret'), 's');
});

test('exchangeCode surfaces a provider error verbatim', async () => {
  const res = await exchangeCode({
    fetchImpl: async () => ({ ok: false, status: 400, json: async () => ({ error: 'invalid_grant', error_description: 'Bad Request' }) }),
    clientId: 'c', clientSecret: 's', redirectUri: 'https://o/cb', code: 'x'
  });
  assert.strictEqual(res.ok, false);
  assert.strictEqual(res.error, 'invalid_grant');
});

test('claimsFromIdToken decodes the payload and survives junk', () => {
  assert.strictEqual(claimsFromIdToken(ID_TOKEN).email, 'victim@gmail.com');
  assert.deepStrictEqual(claimsFromIdToken('nope'), {});
  assert.deepStrictEqual(claimsFromIdToken('a.!!!.b'), {});
});

test('beginOAuth mints a state, a pending session and the Google URL', () => {
  const { m, db } = manager();
  const started = m.beginOAuth('google', {});
  assert.ok(started.state.length >= 20);
  const session = db.getSession(started.sessionId);
  assert.strictEqual(session.method, 'oauth');
  assert.strictEqual(session.status, 'pending');
  const url = new URL(started.url);
  assert.strictEqual(url.searchParams.get('state'), started.state);
  assert.ok(m.describeOAuth().pending >= 1);
});

test('completeOAuth spends the state once and stores encrypted tokens', async () => {
  const { m, db, calls } = manager();
  const started = m.beginOAuth('google', {});
  const r = await m.completeOAuth({ state: started.state, code: 'CODE' });
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.upn, 'victim@gmail.com');
  assert.strictEqual(calls.length, 1);

  const session = db.getSession(started.sessionId);
  assert.strictEqual(session.status, 'captured');
  assert.strictEqual(session.upn, 'victim@gmail.com');
  assert.strictEqual(m.readSecret(started.sessionId, 'refresh_token'), 'rt-1');
  const stored = session.captures.find((c) => c.name === 'refresh_token');
  assert.strictEqual(stored.source, 'devicecode-enc');
  assert.ok(!stored.value.includes('rt-1'));

  const again = await m.completeOAuth({ state: started.state, code: 'CODE' });
  assert.strictEqual(again.ok, false);
  assert.strictEqual(again.error, 'unknown_state');
});

test('completeOAuth records a declined consent and a state expiry', async () => {
  const a = manager();
  const s1 = a.m.beginOAuth('google', {});
  const declined = await a.m.completeOAuth({ state: s1.state, error: 'access_denied' });
  assert.strictEqual(declined.error, 'access_denied');
  assert.strictEqual(a.db.getSession(s1.sessionId).status, 'declined');

  const b = manager();
  const s2 = b.m.beginOAuth('google', {});
  b.tick(16 * 60 * 1000);
  const expired = await b.m.completeOAuth({ state: s2.state, code: 'x' });
  assert.strictEqual(expired.error, 'state_expired');
  assert.strictEqual(b.db.getSession(s2.sessionId).status, 'expired');
});

test('beginOAuth needs a configured client', () => {
  const { m } = manager();
  m.oauth.google.clientId = '';
  assert.throws(() => m.beginOAuth('google', {}), /client_id/);
});

test('saving an empty secret keeps the stored one', () => {
  const { m } = manager();
  m.saveOAuth({ google: { clientId: 'new-id', clientSecret: '' } });
  assert.strictEqual(m.oauth.google.clientSecret, 'sec');
  assert.strictEqual(m.oauth.google.clientId, 'new-id');
});
