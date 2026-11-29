'use strict';
// Focused sessions-view check: load SPA, go to #/sessions, read the pill + rows.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const CREDS = 'admin:Mathebulalungile!1';
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9705); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const profile = path.join(os.tmpdir(), 'sable-d2-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const errs = [];
  await new Promise((r) => { ws.onopen = r; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Runtime.exceptionThrown') errs.push(((p.exceptionDetails.exception || {}).description || '').slice(0, 160));
  };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: `https://${CREDS}@admin.cloudcrn.live/#/sessions` }); await sleep(7000);
  console.log('pill (X of Y):', JSON.stringify(await ev("(function(){var p=[].find.call(document.querySelectorAll('.ph .pill'),function(e){return / of /.test(e.textContent)});return p?p.textContent:''})()")));
  console.log('row count:', await ev("document.querySelectorAll('tbody tr').length"));
  console.log('ready rows:', await ev("document.querySelectorAll('tbody tr.ready').length"));
  console.log('fReady checked:', await ev("(document.getElementById('fReady')||{}).checked"));
  // toggle fCreds to check interaction
  console.log('rows after click Creds filter:', await ev("(function(){document.getElementById('fCreds').click();return document.querySelectorAll('tbody tr').length})()"));
  console.log('errors:', errs.length); errs.slice(0, 5).forEach((e) => console.log('   ', e));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
