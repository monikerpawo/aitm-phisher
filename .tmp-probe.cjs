'use strict';
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const CREDS = 'admin:Mathebulalungile!1';
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9710); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const profile = path.join(os.tmpdir(), 'sable-p-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? (r.result.value !== undefined ? r.result.value : JSON.stringify(r.result)) : (r && r.exceptionDetails ? 'EXC ' + r.exceptionDetails.text : undefined); };
  await cmd('Runtime.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: `https://${CREDS}@admin.cloudcrn.live/` }); await sleep(6000);
  console.log('localStorage sable_auth:', await ev("localStorage.getItem('sable_auth')"));
  console.log('fetch status:', await ev("fetch('/api/sessions.json').then(function(r){return r.status}).catch(function(e){return 'THROW '+e.message})"));
  console.log('S.sessions len:', await ev("(document.querySelector('#pillReady')||{}).textContent"));
  console.log('raw api throw:', await ev("fetch('/api/sessions.json').then(function(r){return r.status+' '+r.headers.get('content-type')}).catch(function(e){return 'THROW '+e.message})"));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
