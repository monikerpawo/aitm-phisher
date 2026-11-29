'use strict';
// One live replay with full network trace: prints every request to our login/
// apex/mail hosts with status, plus the final URL/title. SID=<id>.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9660); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const s = (await (await fetch('https://admin.cloudcrn.live/api/sessions.json', { headers: { authorization: BASIC } })).json()).find((x) => x.id === process.env.SID);
  console.log('session', s.id, s.phishlet);
  const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(s.id), { headers: { authorization: BASIC }, redirect: 'manual' });
  const live = r.headers.get('location');
  const profile = path.join(os.tmpdir(), 'sable-di-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const lines = []; const st = {}; const meta = {}; const fails = [];
  await new Promise((res) => { ws.onopen = res; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Network.loadingFailed') { const r = st[p.requestId]; fails.push((r ? r.u : p.requestId) + ' :: ' + (p.errorText || '')); }
    if (m.method === 'Network.requestWillBeSent') { const u = p.request.url; if (/cloudcrn\.live/.test(u)) { st[p.requestId] = { u, m: p.request.method, res: p.redirectResponse ? p.redirectResponse.status : null, type: p.type }; } }
    if (m.method === 'Network.responseReceived') { const u = p.response.url; if (/cloudcrn\.live/.test(u)) meta[p.requestId] = { status: p.response.status, u }; }
  };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: live }); await sleep(38000);
  console.log('final:', await ev('location.href'));
  console.log('title:', JSON.stringify(await ev('document.title')));
  const rows = Object.entries(st).map(([rid, v]) => ({ url: v.u, m: v.m, status: (meta[rid] || {}).status || v.res, type: v.type }));
  const interesting = rows.filter((x) => /login\.|ylogin|mail\.|logo|apex|microsoftonline|yahoo|oauth|authorize|consumers|common|kmsi|login\.live|\.live\./.test(x.url) || x.type === 'Document');
  interesting.slice(0, 40).forEach((x) => console.log(`  ${String(x.status || '').padEnd(4)} ${x.m.padEnd(4)} ${x.url.slice(0, 110)}`));
  console.log('--- loadingFailed ---'); fails.slice(0, 20).forEach((f) => console.log('  ', f.slice(0, 140)));
  console.log('--- authorize chain ---');
  rows.filter((x) => /authorize|organizations|consumers|common\/oauth|kmsi|reprocess|discovery|well-known/i.test(x.url)).forEach((x) => console.log(`  ${String(x.status || 'pending').padEnd(7)} ${x.m.padEnd(4)} ${x.url.slice(0, 130)}`));
  try { const all = (await cmd('Network.getAllCookies')).cookies || []; const sable = all.filter((c) => /__sable/.test(c.name)); console.log('--- __sable cookies ---'); sable.forEach((c) => console.log('  ', c.name, 'domain=' + (c.domain || '(host)'), 'path=' + c.path, 'len=' + String(c.value).length)); } catch (e) { console.log('cookie dump err', e.message); }
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
