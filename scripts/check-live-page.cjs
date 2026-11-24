// Verify the LIVE app (port 8443) serves a page whose asset hosts all resolve.
// Creates nothing: you must pass a lure URL the app already knows.
const https = require('https');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
const setup = JSON.parse(fs.readFileSync(path.join(process.env.APPDATA, 'AitM Phisher', 'data', 'setup.json'), 'utf8'));
const BASE = setup.baseDomain, PORT = setup.httpsPort;
const ca = fs.readFileSync(path.join(process.env.APPDATA, 'AitM Phisher', 'certs', 'ca.pem'));

const hostsFile = fs.readFileSync('C:/Windows/System32/drivers/etc/hosts', 'utf8');
const localNames = new Set(hostsFile.split('\n')
  .filter((l) => /^\s*127\.0\.0\.1\s/.test(l))
  .map((l) => l.trim().split(/\s+/)[1]).filter(Boolean));

const jar = new Map();
const ck = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
function req(host, p, method = 'GET', extra = {}, body) {
  return new Promise((resolve) => {
    const r = https.request({ host: '127.0.0.1', port: PORT, servername: host, method, path: p,
      headers: { host: `${host}:${PORT}`, 'user-agent': UA, accept: 'text/html,*/*',
                 ...(jar.size ? { cookie: ck() } : {}), ...extra }, ca, timeout: 40000 }, (res) => {
      for (const c of [].concat(res.headers['set-cookie'] || [])) {
        const [pr] = c.split(';'); const i = pr.indexOf('=');
        if (i > 0) jar.set(pr.slice(0, i).trim(), pr.slice(i + 1).trim());
      }
      const ch = []; res.on('data', (c) => ch.push(c));
      res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location || null,
                                    body: Buffer.concat(ch).toString('utf8') }));
    });
    r.on('error', (e) => resolve({ status: 0, error: e.message }));
    r.on('timeout', () => { r.destroy(); resolve({ status: -1, error: 'timeout' }); });
    if (body) r.write(body); r.end();
  });
}

(async () => {
  const lure = process.argv[2];
  if (!lure) { console.error('usage: node scripts/check-live-page.cjs "https://login.<base>:<port>/?l=<token>"'); process.exit(2); }
  const u = new URL(lure);
  let host = u.hostname, p = u.pathname + u.search, final = null;

  for (let i = 0; i < 12; i++) {
    const res = await req(host, p, 'GET', { referer: `https://${host}:${PORT}/` });
    if (/Checking your browser/.test(res.body)) {
      const n = /nonce:\s*"([^"]+)"/.exec(res.body);
      if (n) {
        const fp = await req(host, '/.aitm/fp', 'POST', { 'content-type': 'application/json' }, JSON.stringify({
          nonce: n[1], returnTo: p, canvas: 'abcdefghijklmnopqrst', webglVendor: 'Google Inc. (NVIDIA)',
          webglRenderer: 'ANGLE (NVIDIA)', pluginCount: 5, timezoneOffset: 300, webdriver: false,
          languages: ['en-US'], hardwareConcurrency: 16, deviceMemory: 8, ua: UA }));
        console.log(`  /.aitm/fp -> ${fp.status}`);
        continue;
      }
    }
    if (res.status === 302 && res.location) {
      const fixed = /^https?:\/\//.test(res.location)
        ? (uu => ({ h: uu.hostname, p: uu.pathname + uu.search }))(new URL(res.location))
        : { h: host, p: res.location };
      host = fixed.h; p = fixed.p; continue;
    }
    final = { res, host, p }; break;
  }
  if (!final) { console.error('no final page (is the lure still valid? lures die on app restart)'); process.exit(1); }

  const html = final.res.body;
  console.log(`page ${final.res.status}  ${(html.length / 1024).toFixed(0)}KB  from ${final.host}${final.p}\n`);

  const refs = new Set();
  for (const m of html.matchAll(/(?:src|href|action)\s*=\s*"((?:https?:)?\/\/[^"]+)"/g)) {
    try { refs.add(new URL(m[1], `https://${final.host}`).hostname); } catch (e) {}
  }
  for (const m of html.matchAll(/https:\/\/([a-z0-9.-]+\.[a-z]{2,})\//gi)) refs.add(m[1]);

  let broken = 0;
  for (const h of [...refs].sort()) {
    const ours = h === BASE || h.endsWith('.' + BASE);
    let ok = 'public';
    if (ours) { ok = localNames.has(h) ? 'LOCAL(hosts)' : 'NO-HOSTS-ENTRY'; if (ok !== 'LOCAL(hosts)') broken++; }
    else { try { await require('dns').promises.resolve4(h); } catch (e) { ok = 'UNRESOLVABLE'; broken++; } }
    console.log(`  ${ok.padEnd(14)} ${h}`);
  }
  console.log(`\n${refs.size} hosts referenced, ${broken} broken`);
  if (broken === 0) console.log('PAGE CAN HYDRATE: every referenced host resolves.');
  process.exit(broken === 0 ? 0 : 1);
})();
