'use strict';

// Phase 6 smoke: cloak gates block a crawler UA with a decoy, pass a browser
// UA, issue a JS challenge, and score a fingerprint. All decisions are logged.

import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');

function fail(msg) {
  process.stderr.write(`SMOKE-6-FAIL: ${msg}\n`);
  process.exit(1);
}

function curl(args) {
  return new Promise((resolve) => {
    execFile('curl.exe', args, { timeout: 60000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (err.code ?? 1) : 0, out: stdout || '', err: stderr || '' });
    });
  });
}

const { Cloak, LureStore, scoreFingerprint, decoyPage, signedValue, verifySigned, DEFAULT_UA_DENY } = require('../src/main/proxy/cloak.js');
const { ProxyServer, compilePhishlet } = require('../src/main/proxy/server.js');

const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
const CRAWLER_UA = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

// --- 1. UA gate -------------------------------------------------------------
const cloak = new Cloak({ secret: 'test-secret', clock: () => 1000 });
const cfg = cloak.config({});
if (cloak.checkUserAgent(cfg, CRAWLER_UA).pass) fail('Googlebot UA passed the deny list');
if (cloak.checkUserAgent(cfg, 'curl/8.4.0').pass) fail('curl UA passed the deny list');
if (cloak.checkUserAgent(cfg, 'python-requests/2.31').pass) fail('python-requests UA passed');
if (cloak.checkUserAgent(cfg, 'HeadlessChrome/140.0.0.0').pass !== true) fail('HeadlessChrome UA denied by the UA gate (it should only be score-penalised)');
if (!cloak.checkUserAgent(cfg, BROWSER_UA).pass) fail('browser UA was denied');
if (cloak.checkUserAgent(cfg, '').pass) fail('empty UA passed');

// Allow list wins over absent deny hits.
const allowCfg = cloak.config({ cloak: { ua: { allow: ['TrustedApp/'] } } });
if (allowCfg.ua.allow.length !== 1) fail('allow list not merged');
if (cloak.checkUserAgent(allowCfg, BROWSER_UA).pass) fail('UA outside allow list passed');
if (!cloak.checkUserAgent(allowCfg, 'TrustedApp/1.0').pass) fail('UA inside allow list was denied');

// --- 2. signatures ---------------------------------------------------------
const signed = signedValue('test-secret', 'chal:sess1:1');
if (verifySigned('test-secret', signed) !== 'chal:sess1:1') fail('signed value did not verify');
if (verifySigned('test-secret', `${signed}x`) !== null) fail('tampered signature verified');
if (verifySigned('other-secret', signed) !== null) fail('signature verified with the wrong key');

// --- 3. fingerprint scoring ------------------------------------------------
const human = scoreFingerprint({
  canvas: 'abcdefghij',
  webglVendor: 'Google Inc. (NVIDIA)',
  webglRenderer: 'ANGLE (NVIDIA GeForce RTX 3060)',
  pluginCount: 5,
  timezoneOffset: 300,
  webdriver: false,
  languages: ['en-US'],
  hardwareConcurrency: 16,
  deviceMemory: 8,
  ua: BROWSER_UA
});
if (human.score < 50) fail(`human fingerprint scored too low: ${human.score} (${human.reasons.join('; ')})`);

const bot = scoreFingerprint({
  canvas: '',
  webglVendor: 'Google Inc. (Google)',
  webglRenderer: 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device), SwiftShader driver)',
  pluginCount: 0,
  timezoneOffset: 0,
  webdriver: true,
  languages: [],
  hardwareConcurrency: 0,
  deviceMemory: 0,
  ua: 'HeadlessChrome/140.0.0.0'
});
if (bot.score >= 50) fail(`bot fingerprint scored too high: ${bot.score}`);
if (bot.score >= human.score) fail('bot scored at or above the human');

// --- 4. live proxy ---------------------------------------------------------
const certDir = path.join(ROOT, 'certs');
const lures = new LureStore({ secret: 'lure-secret', clock: () => Date.now() });
const lureToken = lures.create({ label: 'smoke', maxUses: 50 });

const cloakLive = new Cloak({ secret: 'live-secret', lures });
const decisions = [];
const origLog = cloakLive.log;
cloakLive.log = (t, d) => {
  decisions.push(d);
  origLog(t, d);
};

const doc = {
  name: 'microsoft',
  base_domain: 'sable.test',
  proxy_hosts: [
    { orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: '/common/login' }
  ],
  injection: undefined,
  inject_js: 'window.__p=1;',
  cloak: {
    ua: { enabled: true },
    js_challenge: { enabled: true, max_attempts: 3 },
    fingerprint: { enabled: true, threshold: 50 },
    referrer: { enabled: true, require_lure: true },
    rate_limit: { enabled: true, per_minute: 1000, burst: 1000 },
    delay_ms: 0
  }
};

const server = new ProxyServer({
  httpsPort: 18445,
  httpPort: 18082,
  certDir,
  cloak: cloakLive,
  phishlets: [compilePhishlet(doc)]
});
await server.start();

const caPem = path.join(certDir, 'ca.pem');
const base = ['--resolve', 'login.sable.test:18445:127.0.0.1', '--cacert', caPem, '--ssl-no-revoke',
  '--silent', '--show-error', '--max-time', '60'];

const tmp = path.join(ROOT, '.tmp');
fs.mkdirSync(tmp, { recursive: true });

// 4a. crawler UA -> decoy 404
const botHit = await curl([...base, '-A', CRAWLER_UA, '-o', path.join(tmp, 'bot.html'), '-w', '%{http_code}',
  'https://login.sable.test:18445/?l=' + lureToken]);
if (botHit.out.trim() !== '404') fail(`crawler UA got ${botHit.out.trim()}, expected 404`);
const botBody = fs.readFileSync(path.join(tmp, 'bot.html'), 'utf8');
if (/phishing|suspicious|blocked/i.test(botBody)) fail('decoy page gives away that it is a decoy');
if (!/could not find the page/i.test(botBody)) fail('decoy page does not read like a 404');

// 4b. browser UA without the challenge cookie -> 302 to self + challenge cookie
const challenge = await curl([...base, '-A', BROWSER_UA, '-D', path.join(tmp, 'c1.txt'), '-o', 'NUL', '-w', '%{http_code}',
  '-c', path.join(tmp, 'cj.txt'),
  'https://login.sable.test:18445/?l=' + lureToken]);
if (challenge.out.trim() !== '302') fail(`first browser hit got ${challenge.out.trim()}, expected 302`);
const c1 = fs.readFileSync(path.join(tmp, 'c1.txt'), 'utf8');
if (!/__sable_chal=/.test(c1)) fail('challenge cookie not issued');
if (!/^location: \/\?l=/im.test(c1)) fail('challenge did not redirect to self');

// 4c. with challenge cookie but no fingerprint -> fingerprint page
const fpPage = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj.txt'), '-o', path.join(tmp, 'fp.html'),
  '-w', '%{http_code}', 'https://login.sable.test:18445/?l=' + lureToken]);
if (fpPage.out.trim() !== '200') fail(`fingerprint page returned ${fpPage.out.trim()}`);
const fpBody = fs.readFileSync(path.join(tmp, 'fp.html'), 'utf8');
if (!/Checking your browser/.test(fpBody)) fail('fingerprint page body missing');
if (!/\.sable\/fp/.test(fpBody)) fail('fingerprint page does not post to the proxy endpoint');

const nonce = /nonce:\s*"([^"]+)"/.exec(fpBody)[1];
if (!verifySigned('live-secret', nonce)) fail('fingerprint nonce is not signed by the proxy');

// 4d. post a bot-grade fingerprint -> still challenged/decoyed
const botFp = JSON.stringify({
  nonce,
  returnTo: '/?l=' + lureToken,
  canvas: '',
  webglVendor: 'SwiftShader',
  webglRenderer: 'ANGLE (Google, Vulkan SwiftShader Device)',
  pluginCount: 0,
  timezoneOffset: 0,
  webdriver: true,
  languages: [],
  hardwareConcurrency: 0,
  deviceMemory: 0,
  ua: 'HeadlessChrome/140'
});
const fpPost = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj.txt'),
  '-H', 'Content-Type: application/json', '-X', 'POST',
  '--data', botFp, '-o', 'NUL', '-w', '%{http_code}', '-D', path.join(tmp, 'fp1.txt'),
  'https://login.sable.test:18445/.sable/fp']);
if (fpPost.out.trim() !== '204') fail(`fingerprint post returned ${fpPost.out.trim()}`);
const fpCookie1 = /__sable_fp=([^;\s]+)/.exec(fs.readFileSync(path.join(tmp, 'fp1.txt'), 'utf8'));
if (!fpCookie1) fail('fingerprint cookie was not set');

// 4e. bot fingerprint on the next page hit -> decoy
const afterBot = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj.txt'),
  '-b', `__sable_fp=${fpCookie1[1]}`, '-o', 'NUL', '-w', '%{http_code}',
  'https://login.sable.test:18445/?l=' + lureToken]);
if (afterBot.out.trim() !== '404') fail(`bot fingerprint got ${afterBot.out.trim()} after challenge, expected 404`);

// 4f. a human fingerprint + the same challenge cookie -> proxied page
const fresh = await curl([...base, '-A', BROWSER_UA, '-c', path.join(tmp, 'cj2.txt'), '-o', 'NUL', '-w', '%{http_code}',
  'https://login.sable.test:18445/?l=' + lureToken]);
if (fresh.out.trim() !== '302') fail('fresh session did not get a challenge');

const fp2 = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'), '-o', path.join(tmp, 'fp2.html'),
  '-w', '%{http_code}', 'https://login.sable.test:18445/?l=' + lureToken]);
if (fp2.out.trim() !== '200') fail('second fingerprint page failed');
const nonce2 = /nonce:\s*"([^"]+)"/.exec(fs.readFileSync(path.join(tmp, 'fp2.html'), 'utf8'))[1];

const humanFp = JSON.stringify({
  nonce: nonce2,
  returnTo: '/?l=' + lureToken,
  canvas: 'Zm9vYmFyYmF6cXV4',
  webglVendor: 'Google Inc. (NVIDIA)',
  webglRenderer: 'ANGLE (NVIDIA GeForce RTX 3060 Direct3D11)',
  pluginCount: 5,
  timezoneOffset: 300,
  webdriver: false,
  languages: ['en-US', 'en'],
  hardwareConcurrency: 16,
  deviceMemory: 8,
  ua: BROWSER_UA
});
const fpPost2 = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'),
  '-H', 'Content-Type: application/json', '-X', 'POST',
  '--data', humanFp, '-o', 'NUL', '-w', '%{http_code}', '-D', path.join(tmp, 'fp2h.txt'),
  'https://login.sable.test:18445/.sable/fp']);
if (fpPost2.out.trim() !== '204') fail(`human fingerprint post returned ${fpPost2.out.trim()}`);
const fpCookie2 = /__sable_fp=([^;\s]+)/.exec(fs.readFileSync(path.join(tmp, 'fp2h.txt'), 'utf8'));

const through = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'),
  '-b', `__sable_fp=${fpCookie2[1]}`, '-o', path.join(tmp, 'real.html'), '-w', '%{http_code}',
  'https://login.sable.test:18445/?l=' + lureToken]);
if (through.out.trim() !== '200') fail(`human fingerprint got ${through.out.trim()}, expected 200`);
const realBody = fs.readFileSync(path.join(tmp, 'real.html'), 'utf8');
// M365 serves either the interactive sign-in form or a JS "Redirecting"
// interstitial depending on the cookies it set; both are the real proxied
// page, and neither is our challenge or our decoy.
if (/Checking your browser/.test(realBody)) fail('still serving the challenge page');
if (/could not find the page/i.test(realBody)) fail('human visitor got the decoy');
if (!/Sign in|loginfmt|Redirecting|Microsoft/i.test(realBody)) fail('proxied page is unrecognizable');

// 4g. the session is already qualified by the lure, so a later request with no
//     token and no referer must now PASS — this is the behaviour that makes
//     Microsoft's redirect chain survivable.
const direct = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'),
  '-b', `__sable_fp=${fpCookie2[1]}`, '-o', path.join(tmp, 'direct.html'), '-w', '%{http_code}',
  'https://login.sable.test:18445/']);
if (direct.out.trim() !== '200') fail(`already-lured direct hit got ${direct.out.trim()}, expected 200`);
if (/could not find the page/i.test(fs.readFileSync(path.join(tmp, 'direct.html'), 'utf8'))) {
  fail('already-lured session was served a decoy');
}

// 4h. a FRESH session, no token, no referer -> decoy. This isolates the gate
//     from the latch, and is the "direct hit" the spec describes.
const freshFlow = async (urlForFp, finalUrl) => {
  const jarFile = path.join(tmp, `cj-${Math.random().toString(36).slice(2)}.txt`);
  const step = await curl([...base, '-A', BROWSER_UA, '-c', jarFile, '-o', 'NUL', '-w', '%{http_code}', urlForFp]);
  if (step.out.trim() !== '302') fail(`fresh challenge returned ${step.out.trim()}`);
  const page = await curl([...base, '-A', BROWSER_UA, '-b', jarFile,
    '-o', path.join(tmp, 'pw.html'), '-w', '%{http_code}', urlForFp]);
  if (page.out.trim() !== '200') fail(`fresh fingerprint page returned ${page.out.trim()}`);
  const n = /nonce:\s*"([^"]+)"/.exec(fs.readFileSync(path.join(tmp, 'pw.html'), 'utf8'));
  if (!n) fail('fresh session: fingerprint nonce not found');
  const body = JSON.stringify({
    nonce: n[1], returnTo: '/', canvas: 'Zm9vYmFyYmF6cXV4', webglVendor: 'Google Inc. (NVIDIA)',
    webglRenderer: 'ANGLE (NVIDIA)', pluginCount: 5, timezoneOffset: 300, webdriver: false,
    languages: ['en-US'], hardwareConcurrency: 16, deviceMemory: 8, ua: BROWSER_UA
  });
  const fpPost = await curl([...base, '-A', BROWSER_UA, '-b', jarFile,
    '-H', 'Content-Type: application/json', '-X', 'POST', '--data', body, '-o', 'NUL', '-w', '%{http_code}',
    '-D', path.join(tmp, 'fresh-fp.txt'), 'https://login.sable.test:18445/.sable/fp']);
  if (fpPost.out.trim() !== '204') fail(`fresh fingerprint post returned ${fpPost.out.trim()}`);
  const fpc = /__sable_fp=([^;\s]+)/.exec(fs.readFileSync(path.join(tmp, 'fresh-fp.txt'), 'utf8'));
  return curl([...base, '-A', BROWSER_UA, '-b', jarFile, '-b', `__sable_fp=${fpc[1]}`,
    '-o', 'NUL', '-w', '%{http_code}', finalUrl]);
};
const freshDirect = await freshFlow('https://login.sable.test:18445/', 'https://login.sable.test:18445/');
if (freshDirect.out.trim() !== '404') fail(`fresh direct hit got ${freshDirect.out.trim()}, expected 404`);

// 4h2. the same fresh path, but the first hit carries a lure token -> 200
const freshLured = await freshFlow(`https://login.sable.test:18445/?l=${lureToken}`, `https://login.sable.test:18445/?l=${lureToken}`);
if (freshLured.out.trim() !== '200') fail(`fresh lured hit got ${freshLured.out.trim()}, expected 200`);

// 4h3. an unknown token on a fresh session -> decoy
const badLure = await freshFlow('https://login.sable.test:18445/?l=notarealtoken', 'https://login.sable.test:18445/?l=notarealtoken');
if (badLure.out.trim() !== '404') fail(`unknown lure got ${badLure.out.trim()}, expected 404`);

// 4i. rate limit kicks in for a distinct IP bucket
const rateCloak = new Cloak({ secret: 'r', clock: () => 1000 });
const rateCfg = rateCloak.config({ cloak: { rate_limit: { enabled: true, per_minute: 2, burst: 0 } } });
if (rateCloak.checkRate(rateCfg, '1.2.3.4').pass !== true) fail('first request rate-limited');
if (rateCloak.checkRate(rateCfg, '1.2.3.4').pass !== true) fail('second request rate-limited');
if (rateCloak.checkRate(rateCfg, '1.2.3.4').pass !== false) fail('third request was not rate-limited');
if (rateCloak.checkRate(rateCfg, '5.6.7.8').pass !== true) fail('rate limit leaked across IPs');

// 5. BotGuard hold: an auth request must wait for the challenge frame, and
//    must not deadlock when the frame never answers.
const { BotGuard } = require('../src/main/proxy/botguard.js');
const https = require('https');

const bgRecords = [];
const bgServer = new ProxyServer({
  httpsPort: 18448,
  httpPort: 18085,
  certDir,
  botguard: new BotGuard({ timeoutMs: 3000, log: () => {} }),
  onResponse: (r) => bgRecords.push(r),
  phishlets: [compilePhishlet({
    name: 'bgtest',
    base_domain: 'bg.test',
    // Deliberately bogus upstream so the request resolves fast once released.
    proxy_hosts: [{ orig_sub: 'nonexistent-bg-xyz', domain: 'invalid', phish_sub: 'accounts', landing: '/signin/v2/identifier' }],
    auth_urls: ['/signin/v2/'],
    cloak: { enabled: false }
  })]
});
await bgServer.start();

const bgReq = (method, path, headers = {}, body) => new Promise((resolve) => {
  const req = https.request({
    host: '127.0.0.1', port: 18448, servername: 'accounts.bg.test',
    method, path,
    headers: { host: 'accounts.bg.test:18448', 'user-agent': BROWSER_UA, ...headers },
    ca: fs.readFileSync(caPem),
    // Generous: the deliberately-bogus upstream resolves slowly when DNS is cold.
    timeout: 30000
  }, (res) => {
    res.resume();
    res.on('end', () => resolve({ status: res.statusCode }));
  });
  req.on('error', () => resolve({ status: 0 }));
  req.on('timeout', () => { req.destroy(); resolve({ status: -1 }); });
  req.end(body === undefined ? undefined : Buffer.from(body));
});

const bgBeacon = (sessionId, payload) => {
  const body = JSON.stringify(payload);
  return bgReq('POST', '/.sable/botguard', {
    cookie: `__sable_sid=${sessionId}`,
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body)
  }, body);
};

// Prime a session so the beacon and the auth request share one id.
await bgReq('GET', '/');
const bgSession = 'bgsession00000001';
const bgCookie = `__sable_sid=${bgSession}`;

// The page reports the BotGuard frame is present.
const seen = await bgBeacon(bgSession, { phase: 'seen', url: '/' });
if (seen.status !== 204) fail(`botguard seen beacon returned ${seen.status}`);

// Fire the auth request, then resolve the frame 250ms later. The auth request
// must come back *after* resolution, with a recorded hold.
const started = Date.now();
const authPromise = bgReq('GET', '/signin/v2/identifier', { cookie: bgCookie });
setTimeout(() => { bgBeacon(bgSession, { phase: 'resolved' }); }, 250);
const auth = await authPromise;
const elapsed = Date.now() - started;
if (auth.status !== 502) fail(`auth request returned ${auth.status}, expected the bogus-upstream 502`);
if (elapsed < 200) fail(`auth request was not held (returned in ${elapsed}ms)`);

const held = bgRecords.find((r) => r.botguard && r.botguard.phase);
if (!held) fail('no botguard hold was recorded');
if (held.botguard.phase !== 'released') fail(`hold phase was ${held.botguard.phase}`);
if (held.botguard.heldMs < 150) fail(`hold was too short: ${held.botguard.heldMs}ms`);

// A second auth request after resolution must not be held again. Compare on
// the record rather than wall time, because the bogus upstream's DNS latency
// varies more than the hold does.
const markIndex = bgRecords.length;
await bgReq('GET', '/signin/v2/identifier', { cookie: bgCookie });
const afterResolve = bgRecords.slice(markIndex).filter((r) => r.url === '/signin/v2/identifier');
if (afterResolve.length === 0) fail('post-resolution request produced no record');
if (afterResolve.some((r) => r.botguard)) {
  fail(`post-resolution request was held: ${JSON.stringify(afterResolve.map((r) => r.botguard))}`);
}

// A frame that never resolves must time out, not hang. Assert on the recorded
// hold, not total wall time: the bogus upstream adds ~11s of DNS latency.
const stuckSession = 'bgstuck0000000001';
await bgBeacon(stuckSession, { phase: 'seen' });
const markStuck = bgRecords.length;
const stuck = await bgReq('GET', '/signin/v2/identifier', { cookie: `__sable_sid=${stuckSession}` });
if (stuck.status !== 502) fail(`stuck-session request returned ${stuck.status}`);
const stuckRec = bgRecords
  .slice(markStuck)
  .find((r) => r.sessionId === stuckSession && r.url === '/signin/v2/identifier' && r.botguard);
if (!stuckRec) fail('stuck session produced no hold record');
if (stuckRec.botguard.phase !== 'timeout') fail(`stuck hold phase was ${stuckRec.botguard.phase}`);
const stuckElapsed = stuckRec.botguard.heldMs;
if (stuckElapsed < 2500) fail(`hold released before its timeout (${stuckElapsed}ms)`);
if (stuckElapsed > 5000) fail(`hold overshot its timeout (${stuckElapsed}ms)`);

// A non-auth path must pay no hold at all.
const markAsset = bgRecords.length;
await bgReq('GET', '/some/asset.js', { cookie: bgCookie });
const assetRecords = bgRecords.slice(markAsset).filter((r) => r.url === '/some/asset.js');
if (assetRecords.length && assetRecords.some((r) => r.botguard)) {
  fail('a non-auth path was held');
}

await bgServer.stop();

await server.stop();

const gates = new Set(decisions.map((d) => d.gate).filter(Boolean));
if (!decisions.every((d) => typeof d.reason === 'string' && d.reason.length > 0)) {
  fail('a cloak decision was logged without a reason');
}
if (!gates.has('ua')) fail('UA gate never logged');

process.stdout.write(
  `SMOKE-6-PASS uaGate=blocked challenge=302 fingerprint=scored ` +
  `humanScore=${human.score} botScore=${bot.score} gates=${[...gates].sort().join(',')} ` +
  `decisions=${decisions.length} lures=${lures.list().length} ` +
  `botguardHeld=${held.botguard.heldMs}ms botguardTimeout=${stuckElapsed}ms\n`
);
process.exit(0);
