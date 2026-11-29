'use strict';
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9900); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(process.env.SID), { headers: { authorization: BASIC }, redirect: 'manual' });
  const live = r.headers.get('location');
  const profile = path.join(os.tmpdir(), 'sable-dg-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 60 && !t; i++) { await sleep(300); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const hits = []; const errs = [];
  await new Promise((res) => { ws.onopen = res; });
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Network.requestWillBeSent' && /login\.(microsoftonline|cloudcrn)\./.test(p.request.url)) hits.push('REQ ' + p.request.url.slice(0, 70));
    if (m.method === 'Runtime.exceptionThrown') errs.push('EXC ' + ((p.exceptionDetails.exception || {}).description || '').slice(0, 120));
    if (m.method === 'Runtime.consoleAPICalled' && p.type === 'error') errs.push('ERR ' + (p.args || []).map((a) => a.value || a.description).join(' ').slice(0, 140));
  };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Network.enable');
  await cmd('Page.navigate', { url: live });
  await sleep(45000);
  console.log('final:', await ev('location.href'));
  console.log('title:', JSON.stringify(await ev('document.title')));
  console.log('inject marker __sableFluent:', await ev('typeof window.__sableFluent'));
  console.log('inject marker __sableSeen  :', await ev('typeof window.__sableSeen'));
  console.log('meta aadAuthorityUrl:', await ev('(document.querySelector("meta[name=aadAuthorityUrl]")||{}).content||"none"'));
  console.log('login host hits:'); hits.slice(0, 14).forEach((h) => console.log('  ', h));
  console.log('errors:', errs.length); errs.slice(0, 6).forEach((e) => console.log('  ', e));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
