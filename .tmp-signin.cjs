'use strict';
// Drive a real Microsoft sign-in through a lure to seed a capture, then report
// the newest session's ready state. Env: U, P (creds), CDP_PORT.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9230); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const U = process.env.U, P = process.env.P;
(async () => {
  const lure = (await (await fetch('https://admin.cloudcrn.live/api/lure/new', { method: 'POST', headers: { authorization: BASIC, 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: 'microsoft', label: 'signin' }) })).json()).url;
  console.log('lure:', lure);
  const profile = path.join(os.tmpdir(), 'sable-si-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Page.enable');
  await cmd('Page.navigate', { url: lure });
  const step = `(function(){function vis(e){if(!e)return false;var r=e.getBoundingClientRect();var s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none';}function setv(e,v){var d=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;d.call(e,v);e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));}var u=document.querySelector('input[name=loginfmt],input#i0116,input[type=email]');var p=document.querySelector('input[name=passwd],input#i0118,input[type=password]');var act='';if(u&&vis(u)&&!u.value){setv(u,${JSON.stringify(U)});act='user';}else if(p&&vis(p)&&!p.value){setv(p,${JSON.stringify(P)});act='pass';}else{var b=document.querySelector('#idSIButton9,input#idSIButton9,button[type=submit],input[type=submit]');if(b&&vis(b)){b.click();act='click';}}return act;})()`;
  let last = '';
  for (let i = 0; i < 60; i++) {
    await sleep(2500);
    const href = String(await ev('location.href'));
    const title = String(await ev('document.title'));
    const act = await ev(step);
    if (act) console.log('  ', i, act, '|', title, '|', href.slice(0, 70));
    if (/Mail - |Outlook/i.test(title) && !/Sign in/i.test(title)) { console.log('reached:', title); break; }
    if (!/login\.cloudcrn\.live|microsoftonline/.test(href) && act === '') { if (title && title !== last) { console.log('off-host:', title, href.slice(0, 80)); } }
    last = title;
  }
  console.log('final:', String(await ev('location.href')).slice(0, 100), '|', JSON.stringify(await ev('document.title')));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
