'use strict';
// Dashboard: confirm the account email shows in the list and drawer, and the pw badge.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const CREDS = 'admin:Mathebulalungile!1';
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9620); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const profile = path.join(os.tmpdir(), 'sable-ui-' + Math.random().toString(36).slice(2, 7));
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
  // uncheck Ready so the credential sessions (not necessarily ready) are visible, then search
  await ev("(function(){var f=document.getElementById('fReady'); if(f&&f.checked) f.click();})()"); await sleep(1200);
  await ev("(function(){var s=document.getElementById('globalSearch'); if(s){s.value='marinespowerusa'; s.dispatchEvent(new Event('input',{bubbles:true}));}})()"); await sleep(1500);
  console.log('rows after search:', await ev("document.querySelectorAll('tbody tr').length"));
  console.log('account cell:', JSON.stringify(await ev("(function(){var td=document.querySelector('tbody tr td:nth-child(4)');return td?td.innerText:''})()")));
  console.log('pw badge present:', await ev("!!document.querySelector('tbody tr .badge.ok')"));
  // open the drawer
  await ev("(function(){var r=document.querySelector('tbody tr'); if(r){r.click();}})()"); await sleep(2500);
  console.log('drawerTitle:', JSON.stringify(await ev("document.getElementById('drawerTitle').textContent")));
  console.log('drawerSub:', JSON.stringify(await ev("document.getElementById('drawerSub').textContent")));
  console.log('logins block has email:', await ev("(document.getElementById('drawerBody')||{}).innerText.indexOf('@')>=0"));
  // cookies tab header attribution
  await ev("(function(){var b=document.querySelector('[data-tab=cookies]'); if(b)b.click();})()"); await sleep(1800);
  console.log('cookie header:', JSON.stringify(await ev("(function(){var h=document.querySelector('#drawerBody .sec-h');return h?h.innerText:''})()")));
  console.log('errors:', errs.length); errs.slice(0, 4).forEach((e) => console.log('  ', e));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
