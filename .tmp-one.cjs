'use strict';
// Fresh profile per session, longer wait. SID env -> prints final host/title.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SIDS = String(process.env.SIDS || process.env.SID || '').split(',').filter(Boolean);
(async () => {
  for (const sid of SIDS) {
    const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(sid), { headers: { authorization: BASIC }, redirect: 'manual' });
    const live = r.headers.get('location');
    const port = 9500 + Math.floor(Math.random() * 400);
    const profile = path.join(os.tmpdir(), 'sable-one-' + Math.random().toString(36).slice(2, 7));
    const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${port}`, 'about:blank'], { stdio: 'ignore' });
    const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
    let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
    const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
    await new Promise((res) => { ws.onopen = res; });
    const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
    const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
    await cmd('Runtime.enable'); await cmd('Page.enable');
    await cmd('Page.navigate', { url: live }); await sleep(Number(process.env.W || 35000));
    const title = await ev('document.title');
    const cls = /^Mail - /.test(String(title)) ? 'OK' : (/AI Email|Login Verify/.test(String(title)) ? 'MARKETING' : 'OTHER');
    let dbg = '';
    if (cls !== 'OK') dbg = ' | fluent=' + (await ev('typeof window.__sableFluent')) + ' name=' + String(await ev('(window.name||"").slice(0,60)'));
    console.log(cls.padEnd(9), sid, '::', title, dbg);
    ws.close(); cleanup();
  }
  process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
