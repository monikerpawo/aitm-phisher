'use strict';
// Delete a session through the dashboard UI: uncheck Ready, click the row trash,
// confirm, assert the row count drops. Read/only-except-one-nonready.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const CREDS = 'admin:Mathebulalungile!1';
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9680); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const profile = path.join(os.tmpdir(), 'sable-dd-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const errs = [];
  await new Promise((r) => { ws.onopen = r; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.method === 'Runtime.exceptionThrown') errs.push(((m.params.exceptionDetails.exception || {}).description || '').slice(0, 140)); };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: `https://${CREDS}@admin.cloudcrn.live/#/sessions` }); await sleep(7000);
  await ev("(function(){var f=document.getElementById('fReady'); if(f&&f.checked){f.click();} return f?f.checked:'none'})()"); await sleep(1500);
  const before = await ev("document.querySelectorAll('tbody tr').length");
  const sid = await ev("(function(){var r=document.querySelector('tbody tr'); return r?r.getAttribute('data-sid'):''})()");
  await ev("(function(){var b=document.querySelector('tbody tr [data-del]'); if(b) b.click(); return !!b})()"); await sleep(500);
  console.log('modal open:', await ev("document.getElementById('modal').classList.contains('open')"));
  console.log('modal title:', JSON.stringify(await ev("(document.querySelector('#modalBox h3')||{}).textContent")));
  await ev("(function(){var y=document.getElementById('mYes'); if(y) y.click(); return !!y})()"); await sleep(2500);
  const after = await ev("document.querySelectorAll('tbody tr').length");
  console.log('sid clicked:', sid);
  console.log('rows before/after delete:', before, '/', after);
  console.log('gone from DOM:', await ev(`!!!document.querySelector('tbody tr[data-sid="${sid}"]')`));
  console.log('errors:', errs.length); errs.slice(0, 4).forEach((e) => console.log('  ', e));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
