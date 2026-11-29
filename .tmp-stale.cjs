'use strict';
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9960); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const A = process.env.SID_A, B = process.env.SID_B;
async function live(sid) { const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(sid), { headers: { authorization: BASIC }, redirect: 'manual' }); return r.headers.get('location'); }
async function jarNames(sid) {
  const d = await (await fetch('https://admin.cloudcrn.live/api/session/' + encodeURIComponent(sid), { headers: { authorization: BASIC } })).json();
  return (d.latestCookies && d.latestCookies.cookies || []).map((c) => c.name);
}
(async () => {
  const ja = await jarNames(A), jb = await jarNames(B);
  const profile = path.join(os.tmpdir(), 'sable-st-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable');
  const urls = { A: await live(A), B: await live(B) };
  await cmd('Page.navigate', { url: urls.A }); await sleep(30000);
  console.log('A title:', JSON.stringify(await ev('document.title')));
  await cmd('Page.navigate', { url: urls.B }); await sleep(32000);
  console.log('B title:', JSON.stringify(await ev('document.title')));
  const all = await cmd('Network.getAllCookies');
  const cks = (all && all.cookies) || [];
  console.log('browser cookie count:', cks.length);
  // leftovers = names that A set but B does not, still present
  const setA = new Set(ja), setB = new Set(jb);
  const leftover = cks.filter((c) => setA.has(c.name) && !setB.has(c.name));
  console.log('leftovers (A-only names, still present):', leftover.length);
  leftover.slice(0, 30).forEach((c) => console.log('   ', c.name, 'dom=' + (c.domain || '(host)'), 'path=' + c.path));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
