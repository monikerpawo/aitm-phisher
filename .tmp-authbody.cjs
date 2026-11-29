'use strict';
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9670); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(process.env.SID), { headers: { authorization: BASIC }, redirect: 'manual' });
  const live = r.headers.get('location');
  const profile = path.join(os.tmpdir(), 'sable-ab-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const tracked = {}; const out = [];
  await new Promise((r2) => { ws.onopen = r2; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  ws.onmessage = async (e) => {
    const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Network.responseReceived' && /authorize|silentauth|cascadeauth|reprocess|kmsi/i.test(p.response.url)) {
      tracked[p.requestId] = p.response.url;
    }
    if (m.method === 'Network.loadingFinished' && tracked[p.requestId]) {
      try { const b = await cmd('Network.getResponseBody', { requestId: p.requestId }); out.push({ url: tracked[p.requestId], body: b && b.body }); }
      catch (err) { out.push({ url: tracked[p.requestId], body: null }); }
    }
  };
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable', { maxResourceBufferSize: 20 * 1024 * 1024, maxTotalBufferSize: 80 * 1024 * 1024 }); await cmd('Page.enable');
  if (process.env.PRE === '2') { await cmd('Page.navigate', { url: 'https://outlook.cloud.cloudcrn.live/mail/' }); await sleep(8000); }
  await cmd('Page.navigate', { url: live }); await sleep(45000);
  console.log('final:', String(await ev('location.href') || '').slice(0, 110));
  for (const o of out) {
    const txt = String(o.body || '');
    const aadsts = (txt.match(/AADSTS\d+/) || [])[1];
    const errcode = (txt.match(/["']error["']\s*[:=]\s*["']([^"']+)["']/) || [])[1];
    const errdesc = (txt.match(/["']error_description["']\s*[:=]\s*["']([^"']{0,200})/) || [])[1];
    const plain = txt.replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/\s+/g, ' ').trim();
    console.log('---', o.url.slice(0, 95), '| body', txt.length);
    const action = (txt.match(/action="([^"]+)"/) || [])[1] || (txt.match(/urlPost['":\s]+([^'"\s,]+)/) || [])[1];
    if (action) console.log('    form action:', String(action).slice(0, 160).replace(/&amp;/g, '&'));
    if (aadsts || errcode || errdesc) console.log('    AADSTS:', aadsts || '-', '| error:', errcode || '-', '| desc:', errdesc || '-');
    if (plain) console.log('    text:', plain.slice(0, 280));
  }
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
