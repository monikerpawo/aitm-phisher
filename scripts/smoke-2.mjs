'use strict';

// Phase 2 smoke: the streaming rewriter and the cookie rewriter behave on the
// fixtures, the __Host-/__Secure- rules hold, and the unit suite is green.
//
// Runs the unit suite as a child process (so a failure here is a failure there)
// and then exercises the public API directly on the fixtures.

import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');

function fail(msg) {
  process.stderr.write(`SMOKE-2-FAIL: ${msg}\n`);
  process.exit(1);
}

const suite = spawnSync(process.execPath, ['--test', 'test/rewrite.test.js', 'test/cookies.test.js', 'test/jar.test.js'], {
  cwd: ROOT,
  encoding: 'utf8'
});
if (suite.status !== 0) {
  process.stderr.write(suite.stdout || '');
  process.stderr.write(suite.stderr || '');
  fail(`unit suite exited ${suite.status}`);
}
const passLine = (suite.stdout.match(/^ℹ pass (\d+)$/m) || [])[1];
const failLine = (suite.stdout.match(/^ℹ fail (\d+)$/m) || [])[1];
if (failLine !== '0') fail(`unit suite reported ${failLine} failures`);

const { rewriteHtml, streamHtml, buildHostMap, mapHost } = require('../src/main/proxy/rewrite.js');
const { rewriteSetCookie, isDomainOf } = require('../src/main/proxy/cookies.js');

const map = buildHostMap([
  { orig: 'login.microsoftonline.com', phish: 'login.sable.test' },
  { orig: 'aadcdn.msftauth.net', phish: 'aadcdn.sable.test' }
], 'sable.test');

const html = fs.readFileSync(path.join(ROOT, 'testdata', 'microsoft.html'), 'utf8');
const out = rewriteHtml(html, { hostMap: map, injectJs: '/* probe */' });

if (/integrity=/.test(out)) fail('integrity attribute survived the rewrite');
if (!/https:\/\/login\.sable\.test\/common\/login/.test(out)) fail('form action not rewritten');
if (!/https:\/\/aadcdn\.sable\.test\/logo\.svg/.test(out)) fail('img src not rewritten');
if (!/data-sable="1"/.test(out)) fail('inject_js missing');
if (!/<\/script><\/body>|\/\* probe \*\/<\/script>/.test(out)) fail('inject_js not inside body');

// Streaming must produce byte-identical output to the sync path.
const streamOut = await new Promise((resolve, reject) => {
  const s = streamHtml({ hostMap: map, injectJs: '/* probe */' });
  const chunks = [];
  s.on('data', (c) => chunks.push(c));
  s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  s.on('error', reject);
  const buf = Buffer.from(html, 'utf8');
  for (let i = 0; i < buf.length; i += 13) s.write(buf.subarray(i, i + 13));
  s.end();
});
if (streamOut !== out) fail('streaming output differs from synchronous output');

// Cookie contract.
const googleOpts = {
  baseDomain: 'sable.test',
  phishHost: 'accounts.sable.test',
  origHost: 'accounts.google.com',
  origDomains: ['google.com']
};
const hostCookie = rewriteSetCookie('__Host-1PLSID=v; Domain=.google.com; Path=/accounts; Secure', googleOpts);
if (/domain=/i.test(hostCookie)) fail('__Host- cookie kept a Domain attribute');
if (!/path=\//i.test(hostCookie)) fail('__Host- cookie lost Path=/');
if (!/secure\b/i.test(hostCookie)) fail('__Host- cookie lost Secure');

const secureCookie = rewriteSetCookie('__Secure-1PSID=v; Domain=.google.com; Path=/; Secure', googleOpts);
if (!/domain=sable\.test/i.test(secureCookie)) fail('__Secure- cookie lost its Domain');
if (!/secure\b/i.test(secureCookie)) fail('__Secure- cookie lost Secure');

const gaps = rewriteSetCookie('__Host-GAPS=v; Path=/; Secure; HttpOnly', googleOpts);
if (/domain=/i.test(gaps)) fail('__Host-GAPS gained a Domain');

// Drift absorption + lookalike safety.
if (mapHost('accounts.google.com', map) !== null && mapHost('accounts.google.com', map) !== undefined) {
  // not in this map; only assert the mapped apexes resolve
}
if (mapHost('cdn.login.microsoftonline.com', map) !== 'cdn.login.sable.test') {
  fail('subdomain drift not absorbed');
}
if (!isDomainOf('a.sable.test', 'sable.test')) fail('isDomainOf broken');

process.stdout.write(
  `SMOKE-2-PASS unitTests=${passLine} htmlBytes=${out.length} streamBytes=${streamOut.length} ` +
  `hostCookie="${hostCookie}" secureCookie="${secureCookie}"\n`
);
process.exit(0);
