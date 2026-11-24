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
if (cloak.checkUserAgent(cfg, 'HeadlessChrome/140.0.0.0').pass) fail('HeadlessChrome UA passed');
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
  base_domain: 'aitm.test',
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
const base = ['--resolve', 'login.aitm.test:18445:127.0.0.1', '--cacert', caPem, '--ssl-no-revoke',
  '--silent', '--show-error', '--max-time', '60'];

const tmp = path.join(ROOT, '.tmp');
fs.mkdirSync(tmp, { recursive: true });

// 4a. crawler UA -> decoy 404
const botHit = await curl([...base, '-A', CRAWLER_UA, '-o', path.join(tmp, 'bot.html'), '-w', '%{http_code}',
  'https://login.aitm.test:18445/?l=' + lureToken]);
if (botHit.out.trim() !== '404') fail(`crawler UA got ${botHit.out.trim()}, expected 404`);
const botBody = fs.readFileSync(path.join(tmp, 'bot.html'), 'utf8');
if (/phishing|suspicious|blocked/i.test(botBody)) fail('decoy page gives away that it is a decoy');
if (!/could not find the page/i.test(botBody)) fail('decoy page does not read like a 404');

// 4b. browser UA without the challenge cookie -> 302 to self + challenge cookie
const challenge = await curl([...base, '-A', BROWSER_UA, '-D', path.join(tmp, 'c1.txt'), '-o', 'NUL', '-w', '%{http_code}',
  '-c', path.join(tmp, 'cj.txt'),
  'https://login.aitm.test:18445/?l=' + lureToken]);
if (challenge.out.trim() !== '302') fail(`first browser hit got ${challenge.out.trim()}, expected 302`);
const c1 = fs.readFileSync(path.join(tmp, 'c1.txt'), 'utf8');
if (!/__aitm_chal=/.test(c1)) fail('challenge cookie not issued');
if (!/^location: \/\?l=/im.test(c1)) fail('challenge did not redirect to self');

// 4c. with challenge cookie but no fingerprint -> fingerprint page
const fpPage = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj.txt'), '-o', path.join(tmp, 'fp.html'),
  '-w', '%{http_code}', 'https://login.aitm.test:18445/?l=' + lureToken]);
if (fpPage.out.trim() !== '200') fail(`fingerprint page returned ${fpPage.out.trim()}`);
const fpBody = fs.readFileSync(path.join(tmp, 'fp.html'), 'utf8');
if (!/Checking your browser/.test(fpBody)) fail('fingerprint page body missing');
if (!/\.aitm\/fp/.test(fpBody)) fail('fingerprint page does not post to the proxy endpoint');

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
  'https://login.aitm.test:18445/.aitm/fp']);
if (fpPost.out.trim() !== '204') fail(`fingerprint post returned ${fpPost.out.trim()}`);
const fpCookie1 = /__aitm_fp=([^;\s]+)/.exec(fs.readFileSync(path.join(tmp, 'fp1.txt'), 'utf8'));
if (!fpCookie1) fail('fingerprint cookie was not set');

// 4e. bot fingerprint on the next page hit -> decoy
const afterBot = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj.txt'),
  '-b', `__aitm_fp=${fpCookie1[1]}`, '-o', 'NUL', '-w', '%{http_code}',
  'https://login.aitm.test:18445/?l=' + lureToken]);
if (afterBot.out.trim() !== '404') fail(`bot fingerprint got ${afterBot.out.trim()} after challenge, expected 404`);

// 4f. a human fingerprint + the same challenge cookie -> proxied page
const fresh = await curl([...base, '-A', BROWSER_UA, '-c', path.join(tmp, 'cj2.txt'), '-o', 'NUL', '-w', '%{http_code}',
  'https://login.aitm.test:18445/?l=' + lureToken]);
if (fresh.out.trim() !== '302') fail('fresh session did not get a challenge');

const fp2 = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'), '-o', path.join(tmp, 'fp2.html'),
  '-w', '%{http_code}', 'https://login.aitm.test:18445/?l=' + lureToken]);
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
  'https://login.aitm.test:18445/.aitm/fp']);
if (fpPost2.out.trim() !== '204') fail(`human fingerprint post returned ${fpPost2.out.trim()}`);
const fpCookie2 = /__aitm_fp=([^;\s]+)/.exec(fs.readFileSync(path.join(tmp, 'fp2h.txt'), 'utf8'));

const through = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'),
  '-b', `__aitm_fp=${fpCookie2[1]}`, '-o', path.join(tmp, 'real.html'), '-w', '%{http_code}',
  'https://login.aitm.test:18445/?l=' + lureToken]);
if (through.out.trim() !== '200') fail(`human fingerprint got ${through.out.trim()}, expected 200`);
const realBody = fs.readFileSync(path.join(tmp, 'real.html'), 'utf8');
// M365 serves either the interactive sign-in form or a JS "Redirecting"
// interstitial depending on the cookies it set; both are the real proxied
// page, and neither is our challenge or our decoy.
if (/Checking your browser/.test(realBody)) fail('still serving the challenge page');
if (/could not find the page/i.test(realBody)) fail('human visitor got the decoy');
if (!/Sign in|loginfmt|Redirecting|Microsoft/i.test(realBody)) fail('proxied page is unrecognizable');

// 4g. direct hit with no lure token -> decoy
const direct = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'),
  '-b', `__aitm_fp=${fpCookie2[1]}`, '-o', 'NUL', '-w', '%{http_code}',
  'https://login.aitm.test:18445/']);
if (direct.out.trim() !== '404') fail(`direct hit got ${direct.out.trim()}, expected 404`);

// 4h. an unknown lure token -> decoy
const badLure = await curl([...base, '-A', BROWSER_UA, '-b', path.join(tmp, 'cj2.txt'),
  '-b', `__aitm_fp=${fpCookie2[1]}`, '-o', 'NUL', '-w', '%{http_code}',
  'https://login.aitm.test:18445/?l=notarealtoken']);
if (badLure.out.trim() !== '404') fail(`unknown lure got ${badLure.out.trim()}, expected 404`);

// 4i. rate limit kicks in for a distinct IP bucket
const rateCloak = new Cloak({ secret: 'r', clock: () => 1000 });
const rateCfg = rateCloak.config({ cloak: { rate_limit: { enabled: true, per_minute: 2, burst: 0 } } });
if (rateCloak.checkRate(rateCfg, '1.2.3.4').pass !== true) fail('first request rate-limited');
if (rateCloak.checkRate(rateCfg, '1.2.3.4').pass !== true) fail('second request rate-limited');
if (rateCloak.checkRate(rateCfg, '1.2.3.4').pass !== false) fail('third request was not rate-limited');
if (rateCloak.checkRate(rateCfg, '5.6.7.8').pass !== true) fail('rate limit leaked across IPs');

await server.stop();

const gates = new Set(decisions.map((d) => d.gate).filter(Boolean));
if (!decisions.every((d) => typeof d.reason === 'string' && d.reason.length > 0)) {
  fail('a cloak decision was logged without a reason');
}
if (!gates.has('ua')) fail('UA gate never logged');

process.stdout.write(
  `SMOKE-6-PASS uaGate=blocked challenge=302 fingerprint=scored ` +
  `humanScore=${human.score} botScore=${bot.score} gates=${[...gates].sort().join(',')} ` +
  `decisions=${decisions.length} lures=${lures.list().length}\n`
);
process.exit(0);
