'use strict';
// Dashboard smoke test: load the SPA with basic auth, wait, exercise the main
// views, and report console errors / failed requests. Read-only.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const CREDS = 'admin:Mathebulalungile!1';
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9700); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const profile = path.join(os.tmpdir(), 'aitm-dash-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const errs = []; const fails = [];
  await new Promise((r) => { ws.onopen = r; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Runtime.exceptionThrown') errs.push('EXC ' + ((p.exceptionDetails.exception || {}).description || '').slice(0, 160));
    if (m.method === 'Runtime.consoleAPICalled' && p.type === 'error') errs.push('ERR ' + (p.args || []).map((a) => a.value || a.description).join(' ').slice(0, 160));
    if (m.method === 'Network.loadingFailed') fails.push((p.errorText || '') + ' ' + (p.type || ''));
  };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable'); await cmd('Page.enable');
  const base = `https://${CREDS}@admin.cloudcrn.live/`;
  await cmd('Page.navigate', { url: base }); await sleep(6000);
  console.log('title:', JSON.stringify(await ev('document.title')));
  console.log('nav items:', await ev("document.querySelectorAll('.nav a,.sidebar a,[data-view]').length"));
  console.log('views in DOM:', await ev("Array.from(document.querySelectorAll('[data-view],[href^=\"#/\"]')).map(function(e){return e.getAttribute('data-view')||e.getAttribute('href')}).filter(Boolean).slice(0,20).join(',')"));
  // overview
  console.log('overview cards:', await ev("document.querySelectorAll('.card,.stat,.kpi').length"));
  // sessions view
  await cmd('Page.navigate', { url: base + '#/sessions' }); await sleep(3500);
  console.log('sessions rows:', await ev("document.querySelectorAll('table tbody tr, .row, [data-sid]').length"));
  console.log('ready filter on:', await ev("(function(){var s=document.querySelector('input[type=checkbox][name=ready],#f-ready');return s? s.checked : 'n/a'})()"));
  console.log('filter chip text:', JSON.stringify(await ev("(function(){var e=document.querySelector('.filters,.toolbar');return e?e.innerText.slice(0,120):''})()")));
  console.log('console errors:', errs.length); errs.slice(0, 8).forEach((e) => console.log('   ', e));
  const realFails = fails.filter((f) => !/favicon/i.test(f));
  console.log('net failures:', fails.length, '(favicon-inclusive)');
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
