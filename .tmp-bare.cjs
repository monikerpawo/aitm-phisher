'use strict';
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9250); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const URL0 = process.env.U || 'https://login.cloudcrn.live/';
(async () => {
  const profile = path.join(os.tmpdir(), 'sable-bare-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const chain = [];
  await new Promise((r) => { ws.onopen = r; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Network.responseReceived' && /login\.cloudcrn\.live/.test(p.response.url)) chain.push(p.response.status + ' ' + p.response.url.slice(0, 90));
  };
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: URL0 }); await sleep(25000);
  console.log('final:', String(await ev('location.href')).slice(0, 110));
  console.log('title:', JSON.stringify(await ev('document.title')));
  const body = String(await ev("document.body?document.body.innerText:''")).replace(/\s+/g, ' ').slice(0, 200);
  console.log('body:', body);
  console.log('AADSTS:', (body.match(/AADSTS\d+/) || [])[0] || '-');
  console.log('chain:'); chain.slice(0, 8).forEach((c) => console.log('  ', c));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
