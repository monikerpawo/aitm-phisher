'use strict';
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9970); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function live(sid) { const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(sid), { headers: { authorization: BASIC }, redirect: 'manual' }); return r.headers.get('location'); }
async function jarMap(sid) {
  const d = await (await fetch('https://admin.cloudcrn.live/api/session/' + encodeURIComponent(sid), { headers: { authorization: BASIC } })).json();
  const m = new Map(); for (const c of (d.latestCookies && d.latestCookies.cookies) || []) m.set(c.name, c.value); return m;
}
(async () => {
  const A = process.env.SID_A, B = process.env.SID_B;
  const jarA = await jarMap(A), jarB = await jarMap(B);
  const profile = path.join(os.tmpdir(), 'sable-s2-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable');
  await cmd('Page.navigate', { url: await live(A) }); await sleep(28000);
  console.log('A:', JSON.stringify(await ev('document.title')));
  await cmd('Page.navigate', { url: await live(B) }); await sleep(30000);
  console.log('B:', JSON.stringify(await ev('document.title')));
  const all = (await cmd('Network.getAllCookies')).cookies || [];
  const stale = all.filter((c) => jarB.has(c.name) && c.value !== jarB.get(c.name) && jarA.get(c.name) === c.value);
  console.log('cookies NOT overwritten by B (still A values):', stale.length);
  stale.forEach((c) => console.log('   ', c.name, 'dom=' + (c.domain || '(host)'), 'path=' + c.path, 'len=' + String(c.value).length));
  const based = all.filter((c) => !jarB.has(c.name));
  console.log('cookies present but not in B jar:', based.length);
  based.slice(0, 20).forEach((c) => console.log('   ', c.name, 'dom=' + (c.domain || '(host)'), 'path=' + c.path));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
