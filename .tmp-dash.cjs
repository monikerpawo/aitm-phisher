'use strict';
// Load the dashboard, go to #/domains, screenshot, report console errors.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || 9297);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const AUTH = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');

(async () => {
  const profile = path.join(os.tmpdir(), 'sable-dash-' + Math.random().toString(36).slice(2, 8));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, '--window-size=1500,950', 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null;
  for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  if (!t) { console.error('no chrome'); cleanup(); process.exit(1); }
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  let id = 0; const cons = []; const exc = [];
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = (e) => cmd('Runtime.evaluate', { expression: e, returnByValue: true, awaitPromise: true }).then((r) => r && r.result && r.result.value);
  await new Promise((r) => { ws.onopen = r; });
  ws.addEventListener('message', (e) => { try { const m = JSON.parse(e.data); if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') cons.push((m.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ').slice(0, 160)); if (m.method === 'Runtime.exceptionThrown') exc.push(String(((m.params.exceptionDetails || {}).exception || {}).description || '').slice(0, 200)); } catch (err) {} });
  await cmd('Runtime.enable'); await cmd('Page.enable'); await cmd('Network.enable');
  await cmd('Network.setExtraHTTPHeaders', { headers: { Authorization: AUTH } });
  await cmd('Page.navigate', { url: 'https://admin.cloudcrn.live/#/domains' });
  await sleep(6000);
  console.log('url  :', await ev('location.href'));
  console.log('title:', await ev('document.title'));
  console.log('navHasDomains:', await ev("!!document.querySelector('[data-nav=domains]')"));
  console.log('viewText:', JSON.stringify(String(await ev('(document.querySelector("#view")||{}).innerText || ""')).slice(0, 240)));
  await ev('(function(){var b=document.querySelector("[data-doctor]");if(b)b.click();return 1;})()');
  await sleep(4000);
  console.log('modalText:', JSON.stringify(String(await ev('(document.querySelector("#modalBox")||{}).innerText || ""')).slice(0, 120)));
  await ev('(function(){var c=document.querySelector("#modalBox [data-close]");if(c)c.click();var b=document.querySelector("[data-suggest]");if(b)b.click();return 1;})()');
  await sleep(500);
  await ev('(function(){var i=document.querySelector("#sgBase");if(i){i.value="acme";}var b=document.querySelector("[data-do-suggest]");if(b)b.click();return 1;})()');
  await sleep(9000);
  console.log('suggest:', JSON.stringify(String(await ev('(document.querySelector("#sgBody")||{}).innerText || ""')).slice(0, 200)));
  const shot = await cmd('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(__dirname, '.tmp-dash.png'), Buffer.from(shot.data, 'base64'));
  console.log('console errors:', cons.slice(0, 8).join(' | ') || '(none)');
  console.log('exceptions:', exc.slice(0, 5).join(' | ') || '(none)');
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
