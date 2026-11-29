'use strict';
// Open a live session and dump the body of any AAD authorize / error response.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9685); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(process.env.SID), { headers: { authorization: BASIC }, redirect: 'manual' });
  const live = r.headers.get('location');
  const profile = path.join(os.tmpdir(), 'sable-ar-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const hits = {}; const bodies = [];
  await new Promise((r2) => { ws.onopen = r2; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Network.responseReceived' && /authorize|silentauth|cascadeauth|kmsi/i.test(p.response.url)) {
      hits[p.requestId] = { url: p.response.url, status: p.response.status, loc: (p.response.headers || {}).location || '' };
      bodies.push(cmd('Network.getResponseBody', { requestId: p.requestId }).then((b) => ({ rid: p.requestId, body: b && b.body })).catch(() => ({ rid: p.requestId, body: null })));
    }
  };
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: live }); await sleep(40000);
  console.log('final:', (await ev('location.href') || '').slice(0, 130));
  console.log('title:', JSON.stringify(await ev('document.title')));
  const got = {};
  for (const b of await Promise.all(bodies)) got[b.rid] = b.body;
  for (const [rid, h] of Object.entries(hits)) {
    console.log('---', h.status, h.url.slice(0, 100), h.loc ? ('\n    loc: ' + h.loc.slice(0, 120)) : '');
    const txt = String(got[rid] || '');
    if (!txt) { console.log('    (no body)'); continue; }
    const code = (txt.match(/AADSTS\d+/) || [])[0];
    const errCode = (txt.match(/"error"\s*:\s*"([^"]+)"/) || [])[1];
    const plain = txt.replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim().slice(0, 240);
    console.log('    AADSTS:', code || '-', '| errCode:', errCode || '-');
    console.log('    text:', plain);
  }
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
