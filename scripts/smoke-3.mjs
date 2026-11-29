'use strict';

// Phase 3 smoke: start the proxy with a Microsoft phishlet, then route real
// traffic through it with curl (TLS verified against our own CA). Asserts the
// through-proxy response is a rewritten sign-in page, not an error page.
//
// curl must be spawned *asynchronously*: the proxy lives in this process, so a
// synchronous child blocks the event loop and the proxy never accepts.

import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import zlib from 'node:zlib';
import path from 'node:path';

let assetInfo = 'n/a';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');
const TMP = path.join(ROOT, '.tmp');
fs.mkdirSync(TMP, { recursive: true });

function fail(msg) {
  process.stderr.write(`SMOKE-3-FAIL: ${msg}\n`);
  process.exit(1);
}

function curl(args) {
  return new Promise((resolve) => {
    execFile('curl.exe', args, { timeout: 90000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (err.code ?? 1) : 0, out: stdout || '', err: stderr || '' });
    });
  });
}

const certDir = path.join(ROOT, 'certs');
fs.mkdirSync(certDir, { recursive: true });

const { ProxyServer, compilePhishlet } = require('../src/main/proxy/server.js');

const doc = {
  name: 'microsoft',
  base_domain: 'sable.test',
  proxy_hosts: [
    { orig_sub: 'login', domain: 'microsoftonline.com', phish_sub: 'login', landing: '/common/login' },
    { orig_sub: 'login', domain: 'live.com', phish_sub: 'live', landing: '/' },
    { orig_sub: 'aadcdn', domain: 'msftauth.net', phish_sub: 'aadcdn', landing: '/' }
  ],
  inject_js: 'window.__sable_probe=1;',
  cloak: { enabled: false },
  rewrite_policy: { strip_integrity: true, rewrite_js: true, rewrite_css: true }
};

const phishlet = compilePhishlet(doc);
const log = [];
const server = new ProxyServer({
  httpsPort: 18443,
  httpPort: 18080,
  certDir,
  phishlets: [phishlet],
  log: (t, r) => log.push([t, r && r.status, r && r.host, r && r.url])
});

await server.start();

const caPem = path.join(certDir, 'ca.pem');
if (!fs.existsSync(caPem)) fail('ca.pem was not generated');
const leaf = server.ca.leafFor('sable.test');
if (!/BEGIN CERTIFICATE/.test(leaf.certPem)) fail('leaf certificate not issued');
if (!leaf.altNames.includes('*.sable.test')) fail('leaf is missing the wildcard SAN');

const resolveArgs = [
  '--resolve', 'login.sable.test:18443:127.0.0.1',
  '--cacert', caPem,
  '--ssl-no-revoke',
  '--silent', '--show-error', '--max-time', '60',
  '--compressed'
];

// 1. Live Microsoft sign-in page, through the proxy.
const headerFile = path.join(TMP, 'h3.txt');
const bodyFile = path.join(TMP, 'b3.html');
const page = await curl([...resolveArgs, '-D', headerFile, '-o', bodyFile, 'https://login.sable.test:18443/']);
if (page.code !== 0) fail(`curl failed: ${page.err}`);
const headers = fs.readFileSync(headerFile, 'utf8');
const body = fs.readFileSync(bodyFile, 'utf8');

const status = (headers.match(/^HTTP\/[\d.]+ (\d{3})/) || [])[1];
if (status !== '200') fail(`expected 200 from M365 login, got ${status}\n${headers.slice(0, 500)}`);
if (!/Sign in|loginfmt|Microsoft/i.test(body)) fail('body does not look like a Microsoft sign-in page');
if (!/data-sable="1"/.test(body)) fail('inject_js marker missing from rewritten page');
if (/integrity=/.test(body)) fail('integrity attribute survived');

// 2. Origin hostnames must not survive inside URL-bearing attributes.
const hrefs = [...body.matchAll(/(?:src|href|action)="(https?:\/\/[^"]+)"/g)].map((m) => m[1]);
if (hrefs.length === 0) fail('page has no absolute URLs to check');
const leaked = hrefs.filter((u) => /microsoftonline\.com|msftauth\.net/.test(u));
if (leaked.length) fail(`unrewritten URLs leaked: ${leaked.slice(0, 5).join(', ')}`);

// 3. Cookie domains rewritten to our apex.
const setCookies = [...headers.matchAll(/^set-cookie:\s*(.+)$/gim)].map((m) => m[1]);
if (setCookies.length === 0) fail('no Set-Cookie headers from M365');
const badCookie = setCookies.find((c) => /domain=[^;]*(microsoftonline|msftauth)/i.test(c));
if (badCookie) fail(`Set-Cookie kept an origin domain: ${badCookie.slice(0, 160)}`);

// 4. Plain HTTP must 301 to the HTTPS port.
const plain = await curl(['-sS', '-o', 'NUL', '-D', '-', '--max-time', '20',
  '--resolve', 'login.sable.test:18080:127.0.0.1', 'http://login.sable.test:18080/some/path']);
if (plain.code !== 0) fail(`plain HTTP curl failed: ${plain.err}`);
const plainStatus = (plain.out.match(/^HTTP\/[\d.]+ (\d{3})/) || [])[1];
if (plainStatus !== '301') fail(`plain HTTP did not redirect: ${plain.out.slice(0, 200)}`);
if (!/https:\/\/login\.sable\.test:18443\/some\/path/.test(plain.out)) fail('redirect target wrong');

// 5. A subdomain of the base that no phishlet named is IdP drift, so it is
//    proxied (302 challenge) rather than decoyed - otherwise the page's own
//    drift hosts 404 mid-flow.
const driftHost = await curl(['-k', '--ssl-no-revoke', '-sS', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '20',
  '--resolve', 'nope.sable.test:18443:127.0.0.1', 'https://nope.sable.test:18443/']);
if (!['200', '302'].includes(driftHost.out.trim())) {
  fail(`drift host returned ${driftHost.out.trim()}, expected a proxied response`);
}

// A host outside the base entirely is still a decoy.
const foreign = await curl(['-k', '--ssl-no-revoke', '-sS', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '20',
  '--resolve', 'nope.example.com:18443:127.0.0.1', 'https://nope.example.com:18443/']);
if (foreign.out.trim() !== '404') fail(`foreign host returned ${foreign.out.trim()}, expected 404`);

// 6. Upstream failure path must stay a clean 502 (no hang, no stack trace).
server.addPhishlet(compilePhishlet({
  name: 'broken',
  base_domain: 'broken.test',
  proxy_hosts: [{ orig_sub: 'nonexistent-host-xyz', domain: 'invalid', phish_sub: 'x', landing: '/' }],
  cloak: { enabled: false }
}));
const broken = await curl(['-k', '--ssl-no-revoke', '-sS', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '40',
  '--resolve', 'x.broken.test:18443:127.0.0.1', 'https://x.broken.test:18443/']);
if (broken.out.trim() !== '502') fail(`broken upstream returned ${broken.out.trim()}`);

// 7. Binary pass-through keeps bytes AND framing intact. A real browser asks
//    for gzip, so the Content-Encoding header must survive or the browser reads
//    gzip as an image and paints nothing.
//
//    These two fetches deliberately omit curl's --compressed: with it, curl
//    decompresses while the header still claims gzip, which proves nothing.
const plainArgs = ['--resolve', 'aadcdn.sable.test:18443:127.0.0.1', '--cacert', caPem,
  '--ssl-no-revoke', '--silent', '--show-error', '--max-time', '60'];
const gzArgs = [...plainArgs, '-H', 'Accept-Encoding: gzip'];
const idArgs = [...plainArgs, '-H', 'Accept-Encoding: identity'];
const ASSET_PATH = '/shared/1.0/content/images/microsoft_logo_564db913a7fa0ca42727161c6d031bef.svg';

const gz = await curl([...gzArgs, '-D', path.join(TMP, 'gz.txt'), '-o', path.join(TMP, 'gz.bin'),
  '-w', '%{http_code}', `https://aadcdn.sable.test:18443${ASSET_PATH}`]);
const identity = await curl([...idArgs, '-o', path.join(TMP, 'id.bin'),
  '-w', '%{http_code}', `https://aadcdn.sable.test:18443${ASSET_PATH}`]);

if (gz.out.trim() === '200' && identity.out.trim() === '200') {
  const gzHeaders = fs.readFileSync(path.join(TMP, 'gz.txt'), 'utf8');
  const gzBody = fs.readFileSync(path.join(TMP, 'gz.bin'));
  const idBody = fs.readFileSync(path.join(TMP, 'id.bin'));
  const enc = (/^content-encoding:\s*(\S+)/im.exec(gzHeaders) || [])[1];
  if (!enc) fail('binary response dropped its Content-Encoding header');
  if (enc === 'gzip') {
    const gunzipped = zlib.gunzipSync(gzBody);
    if (!gunzipped.equals(idBody)) fail('gzipped and identity bodies differ after gunzip');
  }
  assetInfo = `${status}/${gzBody.length}B enc=${enc}`;
}

await server.stop();

const recorded = log.filter((l) => l[0] === 'request').length;
if (recorded < 5) fail(`request log recorded only ${recorded} requests`);

process.stdout.write(
  `SMOKE-3-PASS status=${status} urls=${hrefs.length} bytes=${body.length} ` +
  `cookies=${setCookies.length} asset=${assetInfo} ` +
  `requests=${server.requests} upstreamErrors=${server.upstreamErrors} ` +
  `leaf="${leaf.domain}" san=${leaf.altNames.join(',')}\n`
);
process.exit(0);
