'use strict';
// In ONE browser profile, visit a microsoft lure then a yahoo lure. The session
// cookie must be per-phishlet (two distinct __sable_sid_* cookies, distinct ids),
// so the microsoft capture can't attach to a yahoo session row.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP = Number(process.env.CDP_PORT || '9630'); const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function mint(ph) { return (await (await fetch('https://admin.cloudcrn.live/api/lure/new', { method: 'POST', headers: { authorization: BASIC, 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: ph, label: 'sidtest' }) })).json()).url; }
(async () => {
  const ms = await mint('microsoft'); const yh = await mint('yahoo');
  console.log('ms lure', ms); console.log('yh lure', yh);
  const profile = path.join(os.tmpdir(), 'sable-sid-' + Math.random().toString(36).slice(2, 7));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0; const sc = []; const urls = {};
  await new Promise((r) => { ws.onopen = r; });
  ws.onmessage = (e) => { const m = JSON.parse(e.data); const p = m.params || {};
    if (m.method === 'Network.requestWillBeSent' && p.request) urls[p.requestId] = p.request.url;
    if (m.method === 'Network.responseReceivedExtraInfo' && p.headers && p.headers['set-cookie'] && /__sable_sid/.test(p.headers['set-cookie'])) {
      sc.push((urls[p.requestId] || p.requestId).slice(0, 70) + ' :: ' + p.headers['set-cookie'].split('\n').filter((l) => /__sable_sid/.test(l)).slice(0, 1).join(''));
    }
  };
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  const sidCookies = async () => ((await cmd('Network.getAllCookies')).cookies || []);
  await cmd('Runtime.enable'); await cmd('Network.enable'); await cmd('Page.enable');
  const dump = async (label) => { const all = await sidCookies(); const cc = all.filter((c) => /cloudcrn/.test(c.domain || '')); console.log(label, 'total=' + all.length, 'cloudcrn=' + cc.length, JSON.stringify(cc.filter((c) => /^__sable/.test(c.name)).map((c) => c.name))); };
  await cmd('Page.navigate', { url: ms }); await sleep(12000);
  console.log('after microsoft, title:', JSON.stringify(await ev('document.title')));
  await dump('after-ms');
  await cmd('Page.navigate', { url: yh }); await sleep(12000);
  await dump('after-yh');
  const all = await sidCookies();
  const msv = all.find((c) => c.name === '__sable_sid_microsoft');
  const yhv = all.find((c) => c.name === '__sable_sid_yahoo');
  console.log('DISTINCT phishlet sids:', Boolean(msv && yhv && msv.value !== yhv.value));
  console.log('--- __sable_sid Set-Cookie seen ---'); sc.forEach((l) => console.log('  ', l));
  ws.close(); cleanup(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
