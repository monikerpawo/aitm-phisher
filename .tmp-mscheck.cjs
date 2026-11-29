'use strict';
// End-to-end: mint a microsoft lure, load it like a victim, confirm the login
// form renders ON OUR HOST with the inject running and no console errors.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9730); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const l = await (await fetch('https://admin.cloudcrn.live/api/lure/new', { method: 'POST', headers: { authorization: BASIC, 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: 'microsoft', label: 'e2e' }) })).json();
  console.log('lure:', l.url);
  const profile = path.join(os.tmpdir(), 'sable-e2e-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const ll = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = ll.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const errs = []; const fails = [];
  await new Promise((r) => { ws.onopen = r; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Runtime.exceptionThrown') errs.push(((p.exceptionDetails.exception || {}).description || '').slice(0, 110));
    if (m.method === 'Network.loadingFailed') fails.push(p.errorText || '');
  };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: l.url }); await sleep(Number(process.env.W||16000));
  const href = await ev('location.href');
  console.log('final host:', (() => { try { return new URL(href).host } catch (e) { return href } })());
  console.log('title:', JSON.stringify(await ev('document.title')));
  console.log('on our host:', /cloudcrn\.live/.test(String(href)));
  console.log('username field present:', await ev("!!document.querySelector('input[type=email],input[name=loginfmt],input[type=text]')"));
  console.log('inject marker __sableFluent:', await ev('typeof window.__sableFluent'));
  console.log('console errors:', errs.length); errs.slice(0, 5).forEach((e) => console.log('   ', e));
  const rf = fails.filter((f) => f && !/favicon|ERR_ABORTED/.test(f));
  console.log('net failures:', rf.length); rf.slice(0, 6).forEach((f) => console.log('   ', f));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
