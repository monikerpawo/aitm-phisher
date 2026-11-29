'use strict';
// Triage every READY session: open live in a reused profile and classify where
// it lands. Marketing/blank ones are re-tested in a FRESH profile. Writes
// .tmp-triage.json.
const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawn } = require('child_process');
const BASIC = 'Basic ' + Buffer.from('admin:Mathebulalungile!1').toString('base64');
const CHROME = process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const WAIT = Number(process.env.WAIT || 16000);

async function liveUrl(sid) {
  const r = await fetch('https://admin.cloudcrn.live/live/' + encodeURIComponent(sid), { headers: { authorization: BASIC }, redirect: 'manual' });
  return r.headers.get('location');
}

async function withChrome(fn) {
  const profile = path.join(os.tmpdir(), 'sable-tri-' + Math.random().toString(36).slice(2, 7));
  const port = 9600 + Math.floor(Math.random() * 300);
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${port}`, 'about:blank'], { stdio: 'ignore' });
  const cleanup = () => { try { chrome.kill(); } catch (e) {} try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) {} };
  let t = null; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { const l = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(); t = l.find((x) => x.type === 'page'); } catch (e) {} }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((res) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); res(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const r = await cmd('Runtime.evaluate', { expression: x, returnByValue: true, awaitPromise: true }); return r && r.result ? r.result.value : undefined; };
  await cmd('Runtime.enable'); await cmd('Page.enable');
  try { return await fn({ cmd, ev }); } finally { ws.close(); cleanup(); }
}

function classify(phishlet, href, title) {
  title = String(title || ''); href = String(href || '');
  let host = ''; try { host = new URL(href).host; } catch (e) {}
  const marketing = /AI Email|Free Calendar|microsoft\.com$/i.test(title) || /^www\.microsoft\.com$/.test(host);
  if (phishlet === 'yahoo') {
    if (/Yahoo/i.test(title) && /cloudcrn\.live$/.test(host)) return 'ok';
    return marketing ? 'marketing' : (/Yahoo/i.test(title) ? 'ok' : 'other');
  }
  if (/^Mail - /.test(title) && /Outlook/i.test(title)) return 'ok';
  return marketing ? 'marketing' : (/Mail -/.test(title) ? 'ok' : 'other');
}

(async () => {
  const all = await (await fetch('https://admin.cloudcrn.live/api/sessions.json', { headers: { authorization: BASIC } })).json();
  const ready = all.filter((s) => s.ready).sort((a, b) => b.last_seen - a.last_seen);
  console.log('ready sessions to test:', ready.length, '(wait ' + WAIT + 'ms each)');
  const results = [];
  await withChrome(async ({ cmd, ev }) => {
    for (const s of ready) {
      const url = await liveUrl(s.id);
      await cmd('Page.navigate', { url });
      await sleep(WAIT);
      const href = await ev('location.href'); const title = await ev('document.title');
      const cls = classify(s.phishlet, href, title);
      results.push({ id: s.id, phishlet: s.phishlet, cls, title, host: (() => { try { return new URL(href).host } catch (e) { return href } })(), last_seen: s.last_seen });
      console.log(`${cls.toUpperCase().padEnd(9)} ${s.id} ${s.phishlet} :: ${title}`);
    }
  });
  // Re-confirm non-ok in a FRESH profile (rule out shared-profile cross-talk).
  const bad = results.filter((r) => r.cls !== 'ok');
  console.log('\n-- re-testing', bad.length, 'non-ok in fresh profiles --');
  for (const r of bad) {
    await withChrome(async ({ cmd, ev }) => {
      const url = await liveUrl(r.id);
      await cmd('Page.navigate', { url }); await sleep(WAIT + 6000);
      const href = await ev('location.href'); const title = await ev('document.title');
      r.fresh_cls = classify(r.phishlet, href, title); r.fresh_title = title;
      console.log(`FRESH ${r.fresh_cls.toUpperCase().padEnd(9)} ${r.id} :: ${title}`);
    });
  }
  fs.writeFileSync('.tmp-triage.json', JSON.stringify(results, null, 2));
  const summary = {}; for (const r of results) summary[r.cls + (r.fresh_cls ? '/' + r.fresh_cls : '')] = (summary[r.cls + (r.fresh_cls ? '/' + r.fresh_cls : '')] || 0) + 1;
  console.log('\nSUMMARY', JSON.stringify(summary));
  console.log('irredeemable (marketing on both):', results.filter((r) => r.cls === 'marketing' && r.fresh_cls === 'marketing').map((r) => r.id).join(', '));
  process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
