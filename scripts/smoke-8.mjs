'use strict';

// Phase 8 smoke: HTTP-01 challenge tokens are served on plain HTTP, the
// HTTP→HTTPS redirect still works, ACME is wired to the cert cache, and the
// runbook covers every required topic.

import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');

function fail(msg) {
  process.stderr.write(`SMOKE-8-FAIL: ${msg}\n`);
  process.exit(1);
}

function curl(args) {
  return new Promise((resolve) => {
    execFile('curl.exe', args, { timeout: 60000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (err.code ?? 1) : 0, out: stdout || '', err: stderr || '' });
    });
  });
}

const { ProxyServer, compilePhishlet } = require('../src/main/proxy/server.js');
const { AcmeManager, STAGING, PRODUCTION } = require('../src/main/certs/acme.js');
const { CertAuthority } = require('../src/main/certs/index.js');
const { Engine } = require('../src/main/engine.js');

// --- 1. HTTP-01 tokens + redirect ------------------------------------------
const certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-acme-certs-'));
const server = new ProxyServer({
  httpsPort: 18446,
  httpPort: 18083,
  certDir,
  phishlets: [compilePhishlet({
    name: 'microsoft',
    base_domain: 'sable.test',
    proxy_hosts: [{ orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: '/common/login' }],
    cloak: { enabled: false }
  })]
});
await server.start();

// Plant a token exactly as the ACME challengeCreateFn would.
const TOKEN = 'smoke-token-abc123';
const KEYAUTH = `${TOKEN}.thumbprint-signature`;
server.acmeTokens.set(TOKEN, KEYAUTH);

const tokenHit = await curl(['-sS', '--max-time', '15', '-o', '-',
  '--resolve', 'login.sable.test:18083:127.0.0.1',
  `http://login.sable.test:18083/.well-known/acme-challenge/${TOKEN}`]);
if (tokenHit.code !== 0) fail(`challenge curl failed: ${tokenHit.err}`);
if (tokenHit.out !== KEYAUTH) fail(`challenge body was "${tokenHit.out}", expected the key authorization`);

const tokenHeaders = await curl(['-sS', '--max-time', '15', '-o', 'NUL', '-D', '-',
  '--resolve', 'login.sable.test:18083:127.0.0.1',
  `http://login.sable.test:18083/.well-known/acme-challenge/${TOKEN}`]);
if (!/content-type: text\/plain/i.test(tokenHeaders.out)) fail('challenge content-type is not text/plain');
if (/location:/i.test(tokenHeaders.out)) fail('challenge was redirected instead of answered');

// Unknown token -> 404, not a redirect to HTTPS.
const missing = await curl(['-sS', '--max-time', '15', '-o', 'NUL', '-w', '%{http_code}',
  '--resolve', 'login.sable.test:18083:127.0.0.1',
  'http://login.sable.test:18083/.well-known/acme-challenge/absent']);
if (missing.out.trim() !== '404') fail(`unknown challenge token returned ${missing.out.trim()}`);

// Normal HTTP path still redirects.
const redirect = await curl(['-sS', '--max-time', '15', '-o', 'NUL', '-D', '-',
  '--resolve', 'login.sable.test:18083:127.0.0.1', 'http://login.sable.test:18083/common/login']);
if (!/^HTTP\/[\d.]+ 301/m.test(redirect.out)) fail('normal HTTP request did not 301');
if (!/location: https:\/\/login\.sable\.test:18446\/common\/login/i.test(redirect.out)) {
  fail('redirect target wrong');
}

// Removing the token (the ACME cleanup step) makes it 404 again.
server.acmeTokens.delete(TOKEN);
const afterCleanup = await curl(['-sS', '--max-time', '15', '-o', 'NUL', '-w', '%{http_code}',
  '--resolve', 'login.sable.test:18083:127.0.0.1',
  `http://login.sable.test:18083/.well-known/acme-challenge/${TOKEN}`]);
if (afterCleanup.out.trim() !== '404') fail('cleaned-up token still served');

await server.stop();

// --- 2. AcmeManager surface ------------------------------------------------
const acme = new AcmeManager({ dir: certDir, directoryUrl: STAGING });
if (acme.directoryUrl !== STAGING) fail('staging directory not honoured');
if (!PRODUCTION.includes('acme-v02')) fail('production directory URL looks wrong');
if (acme.constructor.name !== 'AcmeManager') fail('AcmeManager did not construct');

const key1 = await acme.accountKey();
if (typeof key1 !== 'string' || !key1.includes('BEGIN')) fail('account key is not PEM');
const key2 = await acme.accountKey();
if (key1 !== key2) fail('account key is not persisted between calls');
if (!fs.existsSync(path.join(certDir, 'acme-account.key'))) fail('account key file not written');

const client = await acme.getClient();
if (!client || typeof client.auto !== 'function') fail('acme client missing auto()');
if (typeof require('acme-client').crypto.createPrivateKey !== 'function') fail('acme crypto helpers missing');

// --- 3. install() puts an ACME-shaped cert in the SNI cache ----------------
const ca = new CertAuthority({ dir: certDir }).load();
const selfLeaf = ca.leafFor('sable.test');
const installed = ca.install('sable.test', selfLeaf.certPem, selfLeaf.keyPem);
if (installed.source !== 'acme') fail('install() did not record the source');
const listed = ca.list().find((c) => c.domain === 'sable.test');
if (!listed || listed.source !== 'acme') fail('installed cert not visible in list()');
const tls = require('tls');
const ctx = ca.secureContextFor('login.sable.test', tls);
if (!ctx) fail('SNI did not resolve a context after install()');

const report = acme.inspect(ca);
if (report.length === 0) fail('cert report is empty');
if (typeof report[0].daysLeft !== 'number') fail('cert report has no daysLeft');
if (report[0].daysLeft < 0) fail('cert report shows a negative lifetime');

// --- 4. Engine exposes certs + docs exist ---------------------------------
const engineDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sable-acme-engine-'));
const engine = new Engine({
  root: ROOT,
  dataDir: path.join(engineDir, 'data'),
  certDir: path.join(engineDir, 'certs'),
  phishletDir: path.join(ROOT, 'phishlets'),
  baseDomain: 'sable.test',
  httpsPort: 18447,
  httpPort: 18084,
  openExternal: async () => {}
});
const status = await engine.start();
if (!status.started) fail('engine did not start');
if (!Array.isArray(status.certReport)) fail('engine status has no certReport');
if (status.certReport.length === 0) fail('engine cert report is empty');
engine.proxy.acmeTokens.set('engine-token', 'engine-keyauth');
const engineToken = await curl(['-sS', '--max-time', '15', '-o', '-',
  '--resolve', 'accounts.sable.test:18084:127.0.0.1',
  'http://accounts.sable.test:18084/.well-known/acme-challenge/engine-token']);
if (engineToken.out !== 'engine-keyauth') fail('engine did not serve the ACME token');
await engine.stop();

// --- 5. Runbook coverage --------------------------------------------------
const docPath = path.join(ROOT, 'docs', 'HOSTING.md');
if (!fs.existsSync(docPath)) fail('docs/HOSTING.md missing');
const doc = fs.readFileSync(docPath, 'utf8');

const required = [
  ['domain choice', /domain choice/i],
  ['subdomain spoofing rationale', /subdomain (spoofing|matters)/i],
  ['apex A record', /\bA\b.*apex|apex.*\bA\b/is],
  ['wildcard DNS', /\*\.contoso-sso\.example/],
  ['AAAA records', /AAAA/],
  ['port 80 firewall', / 80 /],
  ['port 443 firewall', /443/],
  ['DNS-01 vs HTTP-01', /DNS-01 vs HTTP-01|HTTP-01 \(default/i],
  ['systemd', /systemd/i],
  ['NSSM', /nssm/i],
  ['log rotation', /log rotation|AppRotateBytes|MaxRetentionSec/i],
  ['DB backup', /\.backup '/],
  ['IdP host change loop', /When an IdP changes its hosts/i],
  ['pre-campaign checklist', /Pre-campaign checklist/i],
  ['__Host- cookie note', /__Host-/]
];
for (const [label, re] of required) {
  if (!re.test(doc)) fail(`HOSTING.md does not cover: ${label}`);
}

// Every checklist item must be a checkbox.
const checkboxes = (doc.match(/^- \[ \] /gm) || []).length;
if (checkboxes < 20) fail(`checklist is too thin (${checkboxes} items)`);

process.stdout.write(
  `SMOKE-8-PASS http01=served redirect=301 cleanup=404 accountKey=persisted ` +
  `install=acme certReport=${report.length} docs=${doc.length}B checklist=${checkboxes}\n`
);
process.exit(0);
