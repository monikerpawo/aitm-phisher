'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { classify, extractCodes, caSubtype, isCa, CODES, ACTIONS } = require('../src/main/devicecode/errors');
const { getProvider, normaliseDeviceResponse, shortLink, endpoints, PROVIDERS } = require('../src/main/devicecode/providers');
const { assess } = require('../src/main/devicecode/indicators');
const { render } = require('../src/main/devicecode/lure');
const { buildMailConfig, buildJson, buildCurl } = require('../src/main/devicecode/exports');
const { decodeJwtPayload, upnFromIdToken, DeviceCodeFlow } = require('../src/main/devicecode/flow');
const { DeviceCodeManager } = require('../src/main/devicecode');
const { openDb } = require('../src/main/db');

// --- error taxonomy --------------------------------------------------------

test('every documented code is mapped with a usable action', () => {
  for (const [code, spec] of Object.entries(CODES)) {
    assert.ok(ACTIONS.has(spec.action), `${code} has action ${spec.action}`);
    assert.ok(spec.title && spec.detail, `${code} is missing copy`);
    assert.ok(['info', 'warn', 'error'].includes(spec.severity), `${code} severity`);
  }
});

test('classifies a bare provider error', () => {
  const r = classify(400, { error: 'authorization_pending' });
  assert.strictEqual(r.code, 'authorization_pending');
  assert.strictEqual(r.action, 'continue');
  assert.strictEqual(r.severity, 'info');
  assert.strictEqual(r.known, true);
});

test('finds the specific AADSTS code inside error_description', () => {
  const r = classify(400, {
    error: 'invalid_grant',
    error_description: 'AADSTS53003: Access has been blocked by Conditional Access policies.'
  });
  assert.strictEqual(r.code, 'AADSTS53003', 'the specific code must win over the generic one');
  assert.strictEqual(r.action, 'stop');
  assert.match(r.detail, /CA policy|Conditional Access/);
});

test('53003 is subtyped from the prose, and every subtype is terminal', () => {
  const flow = classify(400, {
    error: 'access_denied',
    error_description: 'AADSTS53003: ... blocked by an authentication flow policy.'
  });
  assert.strictEqual(flow.subtype, 'CA_BLOCKED_FLOW');
  assert.strictEqual(flow.requiresDevice, false);
  assert.strictEqual(flow.action, 'stop');
  assert.match(flow.detail, /browser flow|Sable/);

  const device = classify(400, {
    error: 'access_denied',
    error_description: 'AADSTS53003: ... device state: Unregistered. Requires a compliant or hybrid Azure AD joined device.'
  });
  assert.strictEqual(device.subtype, 'CA_REQUIRES_DEVICE');
  assert.strictEqual(device.requiresDevice, true);
  assert.strictEqual(device.action, 'stop');
  assert.match(device.detail, /Sable/);

  const bare = classify(400, { error: 'access_denied', error_description: 'AADSTS53003: blocked.' });
  assert.strictEqual(bare.subtype, 'CA_BLOCKED');
  assert.strictEqual(bare.requiresDevice, false);

  for (const e of [flow, device, bare]) {
    assert.strictEqual(isCa(e), true);
    assert.ok(e.victimCopy && !/Conditional Access/.test(e.victimCopy), 'victim copy must be plain language');
    assert.ok(e.raw, 'the raw body must be carried on the error');
  }
  assert.strictEqual(isCa({ code: 'authorization_pending' }), false);
  assert.strictEqual(caSubtype({ error_description: 'nothing' }).subtype, 'CA_BLOCKED');
});

test('the non-53003 taxonomy is untouched and still carries the raw body', () => {
  const r = classify(400, { error: 'authorization_pending' });
  assert.strictEqual(r.subtype, undefined);
  assert.deepStrictEqual(r.raw, { error: 'authorization_pending' });
});

test('reads error_codes arrays too', () => {
  const r = classify(400, { error: 'invalid_grant', error_codes: [50158] });
  assert.strictEqual(r.code, 'AADSTS50158');
});

test('each required taxonomy entry maps to the right action', () => {
  const expectations = {
    authorization_pending: 'continue',
    slow_down: 'backoff',
    expired_token: 'restart',
    authorization_declined: 'stop',
    bad_verification_code: 'continue',
    AADSTS50076: 'continue',
    AADSTS50158: 'continue',
    AADSTS53003: 'stop',
    AADSTS7000218: 'stop'
  };
  for (const [code, action] of Object.entries(expectations)) {
    assert.strictEqual(CODES[code].action, action, code);
  }
});

test('an unknown code is kept verbatim, not swallowed', () => {
  const r = classify(400, { error: 'weird_new_code', error_description: 'something happened' });
  assert.strictEqual(r.code, 'weird_new_code');
  assert.strictEqual(r.known, false);
  assert.strictEqual(r.detail, 'something happened');
  assert.match(r.title, /Unrecognised/);
});

test('a bodyless failure still classifies', () => {
  const r = classify(503, {});
  assert.strictEqual(r.code, 'http_503');
  assert.strictEqual(r.known, false);
});

test('extractCodes tolerates junk', () => {
  assert.deepStrictEqual(extractCodes(null), []);
  assert.deepStrictEqual(extractCodes({}), []);
  assert.deepStrictEqual(extractCodes({ error: 'x', error_description: 'AADSTS50076: y' }), ['x', 'AADSTS50076']);
});

// --- providers ------------------------------------------------------------

test('providers expose the verified endpoints', () => {
  assert.strictEqual(endpoints(getProvider('microsoft')).device, 'https://login.microsoftonline.com/common/oauth2/v2.0/devicecode');
  assert.strictEqual(endpoints(getProvider('google')).device, 'https://oauth2.googleapis.com/device/code');
  assert.match(endpoints(getProvider('microsoft')).token, /oauth2\/v2\.0\/token$/);
  assert.match(endpoints(getProvider('google')).token, /^https:\/\/oauth2\.googleapis\.com\/token$/);
});

test('google scope excludes the rejected Gmail scopes', () => {
  const g = getProvider('google');
  assert.ok(!g.scopes.includes('https://mail.google.com/'), 'mail.google.com breaks the whole request');
  assert.ok(!g.scopes.some((s) => s.includes('gmail.')), 'gmail.* is rejected by the device flow');
  assert.ok(g.scopes.includes('openid'));
  assert.ok(g.scopes.includes('offline_access'));
  assert.match(g.scopeNote, /Gmail/);
});

test('microsoft scope includes offline_access and IMAP', () => {
  const m = getProvider('microsoft');
  assert.ok(m.scopes.includes('offline_access'));
  assert.ok(m.scopes.some((s) => s.includes('IMAP.AccessAsUser.All')));
  assert.ok(m.scopes.some((s) => s.includes('Mail.ReadWrite')));
});

test('both providers require offline_access or there is no refresh token', () => {
  for (const p of Object.values(PROVIDERS)) {
    assert.ok(p.scopes.includes('offline_access'), `${p.id} must ask for offline_access`);
  }
});

test('normalises both verification_uri and verification_url', () => {
  const ms = {
    user_code: 'A1', device_code: 'D1', verification_uri: 'https://x/device',
    expires_in: 900, interval: 5
  };
  const g = {
    user_code: 'B2', device_code: 'D2', verification_url: 'https://y/device',
    expires_in: 1800, interval: 5
  };
  assert.strictEqual(normaliseDeviceResponse(getProvider('microsoft'), ms).verificationUri, 'https://x/device');
  assert.strictEqual(normaliseDeviceResponse(getProvider('google'), g).verificationUri, 'https://y/device');
  assert.strictEqual(normaliseDeviceResponse(getProvider('microsoft'), ms).expiresInSeconds, 900);
});

test('normalise tolerates missing interval and expiry', () => {
  const r = normaliseDeviceResponse(getProvider('microsoft'), { user_code: 'a', device_code: 'b', verification_uri: 'c' });
  assert.strictEqual(r.intervalSeconds, 5);
  assert.strictEqual(r.expiresInSeconds, 900);
});

test('shortLink strips the scheme only', () => {
  assert.strictEqual(shortLink('https://www.google.com/device'), 'www.google.com/device');
  assert.strictEqual(shortLink('http://login.microsoft.com/device'), 'login.microsoft.com/device');
});

test('unknown provider throws', () => {
  assert.throws(() => getProvider('okta'), /unknown device-code provider/);
});

// --- indicators -----------------------------------------------------------

test('green when everything is present', () => {
  const a = assess({
    provider: 'microsoft',
    token: { token_type: 'Bearer', refresh_token: 'rt', scope: 'Mail.ReadWrite', expires_in: 3600 }
  });
  assert.strictEqual(a.score, 'green');
  assert.strictEqual(a.indicators.hasRefreshToken, true);
  assert.strictEqual(a.indicators.hasMailScope, true);
});

test('red when the token is DPoP bound', () => {
  const a = assess({ provider: 'microsoft', token: { token_type: 'DPoP', refresh_token: 'rt', scope: 'Mail.ReadWrite' } });
  assert.strictEqual(a.score, 'red');
  assert.match(a.reasons.join(' '), /DPoP/);
});

test('red when CA blocked, even with a refresh token', () => {
  const a = assess({
    provider: 'microsoft',
    token: { token_type: 'Bearer', refresh_token: 'rt', scope: 'Mail.ReadWrite' },
    caOutcome: 'AADSTS53003'
  });
  assert.strictEqual(a.score, 'red');
  assert.match(a.reasons.join(' '), /53003/);
});

test('amber with no refresh token', () => {
  const a = assess({ provider: 'microsoft', token: { token_type: 'Bearer', scope: 'Mail.ReadWrite' } });
  assert.strictEqual(a.score, 'amber');
  assert.match(a.reasons.join(' '), /no refresh_token/);
});

test('amber on a partial CA outcome', () => {
  const a = assess({
    provider: 'microsoft',
    token: { token_type: 'Bearer', refresh_token: 'rt', scope: 'Mail.ReadWrite' },
    caOutcome: 'AADSTS50158'
  });
  assert.strictEqual(a.score, 'amber');
});

test('amber when no mail scope was granted', () => {
  const a = assess({ provider: 'google', token: { token_type: 'Bearer', refresh_token: 'rt', scope: 'openid email' } });
  assert.strictEqual(a.score, 'amber');
  assert.strictEqual(a.indicators.hasMailScope, false);
});

test('records the raw indicators regardless of score', () => {
  const a = assess({ provider: 'microsoft', token: { token_type: 'Bearer', refresh_token: 'rt', scope: 'Mail.ReadWrite', expires_in: 1200 } });
  assert.strictEqual(a.indicators.tokenType, 'Bearer');
  assert.strictEqual(a.indicators.expiresIn, 1200);
  assert.strictEqual(a.indicators.refreshTokenRotates, true);
  assert.ok(a.advice);
});

// --- lure -----------------------------------------------------------------

test('lure is self-contained with no remote assets', () => {
  const html = render({
    provider: 'microsoft',
    userCode: 'ABCD-EFGH',
    verificationUri: 'https://login.microsoft.com/device',
    issuedAt: Date.now(),
    expiresAt: Date.now() + 900_000
  });
  assert.match(html, /ABCD-EFGH/);
  assert.match(html, /login\.microsoft\.com\/device/);
  assert.match(html, /Microsoft/);
  assert.match(html, /Copy code/);
  assert.match(html, /Still waiting/);
  // Countdown is seeded with a real number of seconds.
  assert.match(html, /Date\.now\(\) \+ 900 \* 1000/);
  assert.ok(!/<script src=/.test(html), 'no external script');
  assert.ok(!/<link[^>]+href="http/.test(html), 'no external stylesheet');
});

test('lure countdown anchors to the real expiry, not to open time', () => {
  const now = Date.now();
  const html = render({
    provider: 'google',
    userCode: 'X',
    verificationUri: 'https://www.google.com/device',
    issuedAt: now,
    expiresAt: now + 300_000
  });
  assert.match(html, /Date\.now\(\) \+ 300 \* 1000/);
});

test('lure escapes hostile values', () => {
  const html = render({
    provider: 'google',
    userCode: '<b>c</b>',
    verificationUri: 'https://x/?a=1&b=2',
    expiresAt: Date.now() + 1000
  });
  assert.match(html, /&lt;b&gt;c&lt;\/b&gt;/);
  assert.match(html, /a=1&amp;b=2/);
});

test('a CA-blocked lure shows the victim copy in plain language', () => {
  const html = render({
    provider: 'microsoft',
    userCode: 'WXYZ-1234',
    verificationUri: 'https://login.microsoft.com/device',
    expiresAt: Date.now() + 900_000,
    blocked: 'CA_REQUIRES_DEVICE',
    victimCopy: "Your organisation requires a managed device. This sign-in won't complete - use the link instead."
  });
  assert.match(html, /managed device/);
  assert.match(html, /This sign-in can't complete/);
  assert.match(html, /Blocked by policy/);
  assert.ok(!/Still waiting/.test(html), 'the spinner copy is replaced when blocked');
});

test('a plain lure is unchanged by the blocked path', () => {
  const html = render({
    provider: 'microsoft', userCode: 'A', verificationUri: 'https://login.microsoft.com/device', expiresAt: Date.now() + 1000
  });
  assert.match(html, /Still waiting/);
  assert.ok(!/This sign-in can't complete/.test(html));
});

test('a transport blip during code re-minting does not kill the flow', async () => {
  const flow = new DeviceCodeFlow({ provider: 'microsoft', clientId: 'x' });
  flow.status = 'pending';
  flow.expiresAt = Date.now() - 1;
  flow.retriesAfterExpiry = 1;
  let calls = 0;
  flow.requestCode = async () => {
    calls++;
    if (calls === 1) throw new Error('getaddrinfo ENOTFOUND login.microsoftonline.com');
    return { ok: true, userCode: 'AAAA-BBBB', deviceCode: 'd', verificationUri: 'u', expiresAt: Date.now() + 900_000, intervalMs: 5000 };
  };
  const updates = [];
  await flow.handleExpiry((u) => updates.push(u));
  assert.strictEqual(flow.status, 'pending', 'a thrown re-mint must stay pending, not latch expired');
  assert.strictEqual(calls, 1);
  await flow.handleExpiry((u) => updates.push(u));
  assert.ok(updates.some((u) => u.phase === 'code'), 'the retry must re-issue a code');
  assert.strictEqual(flow.regenerations, 1, 'only a successful re-mint counts');
  flow.stopTimer();
});

// --- CA operator mark ------------------------------------------------------
test('markCa records a terminal operator verdict with no token', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-ca-'));
  const db = openDb(path.join(dir, 't.sqlite'));
  const mgr = new DeviceCodeManager({ db, dataDir: dir, log: () => {} });
  const sid = 'dc-ca-1';
  db.ensureSession({ sessionId: sid, phishlet: 'microsoft', host: 'microsoft', at: Date.now(), method: 'devicecode', provider: 'microsoft' });

  const detail = mgr.markCa(sid, 'CA_REQUIRES_DEVICE', 'AADSTS53003: device state: Unregistered');
  assert.strictEqual(detail.ca.subtype, 'CA_REQUIRES_DEVICE');
  assert.strictEqual(detail.ca.requiresDevice, true);
  assert.strictEqual(detail.ca.source, 'operator');
  assert.match(detail.ca.victimCopy, /managed device/);
  assert.match(detail.ca.raw, /AADSTS53003/);
  assert.strictEqual(db.getSession(sid).status, 'blocked');
  // The row carries it too, for the list/verdict column.
  assert.strictEqual(mgr.listSessions().find((s) => s.id === sid).ca.subtype, 'CA_REQUIRES_DEVICE');

  // An unknown subtype falls back to the safe default rather than throwing.
  assert.strictEqual(mgr.markCa(sid, 'nonsense').ca.subtype, 'CA_REQUIRES_DEVICE');
});

// --- exports --------------------------------------------------------------

const EXPORT_INPUT = {
  provider: 'microsoft',
  upn: 'alice@contoso.com',
  refreshToken: 'RT-1',
  clientId: 'client-1',
  clientSecret: '',
  accessToken: 'AT-1',
  expiresAt: Date.now() + 3600_000,
  session: { id: 'dc-1', status: 'captured', first_seen: 1, last_seen: 2, score: 'green', expires_at: null },
  tokens: {
    accessToken: 'AT-1', refreshToken: 'RT-1', tokenType: 'Bearer', scope: 'Mail.ReadWrite',
    expiresAt: Date.now() + 3600_000, clientId: 'client-1'
  },
  assessment: { score: 'green', reasons: [], indicators: {} }
};

test('mail config has everything a client needs to self-refresh', () => {
  const cfg = buildMailConfig(EXPORT_INPUT);
  assert.strictEqual(cfg.auth, 'OAuth2');
  assert.strictEqual(cfg.imap.host, 'outlook.office365.com');
  assert.strictEqual(cfg.imap.port, 993);
  assert.strictEqual(cfg.smtp.port, 587);
  assert.strictEqual(cfg.oauth2.refreshToken, 'RT-1');
  assert.strictEqual(cfg.oauth2.clientId, 'client-1');
  assert.match(cfg.oauth2.tokenEndpoint, /login\.microsoftonline\.com/);
  assert.strictEqual(cfg.oauth2.grantType, 'refresh_token');
  assert.strictEqual(cfg.email, 'alice@contoso.com');
});

test('google mail config points at the google endpoints', () => {
  const cfg = buildMailConfig({ ...EXPORT_INPUT, provider: 'google' });
  assert.strictEqual(cfg.imap.host, 'imap.gmail.com');
  assert.match(cfg.oauth2.tokenEndpoint, /oauth2\.googleapis\.com/);
  assert.match(cfg.note, /mail\.google\.com/);
});

test('json export is the full record and flags rotation', () => {
  const j = buildJson(EXPORT_INPUT);
  assert.strictEqual(j.method, 'devicecode');
  assert.strictEqual(j.account, 'alice@contoso.com');
  assert.strictEqual(j.tokens.refreshToken, 'RT-1');
  assert.strictEqual(j.tokens.rotates, true);
  assert.strictEqual(j.assessment.score, 'green');
  assert.strictEqual(j.session.id, 'dc-1');
});

test('curl export refreshes then lists mail', () => {
  const sh = buildCurl(EXPORT_INPUT);
  assert.match(sh, /^#!\/bin\/sh/);
  assert.match(sh, /grant_type=refresh_token/);
  assert.match(sh, /refresh_token=RT-1/);
  assert.match(sh, /graph\.microsoft\.com\/v1\.0\/me\/messages/);
  assert.match(sh, /Authorization: Bearer \$TOKEN/);
});

test('google curl uses the gmail endpoints', () => {
  const sh = buildCurl({ ...EXPORT_INPUT, provider: 'google' });
  assert.match(sh, /gmail\.googleapis\.com/);
});

test('curl includes the secret only when present', () => {
  assert.doesNotMatch(buildCurl(EXPORT_INPUT), /client_secret/);
  assert.match(buildCurl({ ...EXPORT_INPUT, provider: 'google', clientSecret: 'sec' }), /client_secret=sec/);
});

// --- jwt ------------------------------------------------------------------

test('decodes a JWT payload', () => {
  const payload = Buffer.from(JSON.stringify({ preferred_username: 'a@b.c' })).toString('base64url');
  assert.strictEqual(decodeJwtPayload(`h.${payload}.s`).preferred_username, 'a@b.c');
  assert.strictEqual(decodeJwtPayload('nope'), null);
});

test('pulls a UPN from the configured claims', () => {
  const payload = Buffer.from(JSON.stringify({ preferred_username: 'Alice@Contoso.com' })).toString('base64url');
  assert.strictEqual(upnFromIdToken(getProvider('microsoft'), `h.${payload}.s`), 'Alice@Contoso.com');
  assert.strictEqual(upnFromIdToken(getProvider('microsoft'), 'garbage'), null);
});
