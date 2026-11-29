'use strict';
// Pre-visit the apex (to earn cloak cookies), then run the live replay.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9460); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(process.env.SID), { headers: { authorization: BASIC }, redirect: 'manual' });
  const live = r.headers.get('location');
  const profile = path.join(os.tmpdir(), 'sable-pre-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((res) => { ws.onopen = res; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Page.enable');
  if (process.env.PRE === '1') { await cmd('Page.navigate', { url: 'https://cloudcrn.live/' }); await sleep(6000); }
  if (process.env.PRE === '2') { await cmd('Page.navigate', { url: 'https://outlook.cloud.cloudcrn.live/mail/' }); await sleep(7000); }
  if (process.env.PRE === '5') { await cmd('Page.navigate', { url: 'https://outlook.cloud.cloudcrn.live/mail/' }); await sleep(7000); await cmd('Network.clearBrowserCookies'); console.log('  (cookies cleared)'); }
  if (process.env.PRE === '6') { await cmd('Page.navigate', { url: 'https://outlook.cloud.cloudcrn.live/mail/' }); await sleep(2000); }
  await cmd('Page.navigate', { url: live }); await sleep(35000);
  console.log((/^Mail - /.test(String(await ev('document.title'))) ? 'OK' : 'FAIL').padEnd(5), process.env.SID, '::', await ev('document.title'));
  try {
    const ls = await ev("Object.keys(localStorage).sort().join(',')");
    console.log('  localStorage keys:', String(ls).slice(0, 400));
    const ck = ((await cmd('Network.getAllCookies')).cookies || []).filter((c) => /cloudcrn/.test(c.domain || '')).map((c) => c.name);
    console.log('  cloudcrn cookies:', ck.length, ck.filter((n) => !/^__sable_/.test(n)).slice(0, 20).join(','));
  } catch (e) { console.log('  dump err', e.message); }
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
