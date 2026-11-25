// Verify the whole flow in a REAL browser: fresh Chrome profile, no cookies,
// driven over CDP so console errors and failed requests are visible.
//
// This is the check that catches what curl-based smokes cannot: the page paints
// blank under a correct title, an asset 302-loops, or a CSP/header blocks the
// bundle. Exit 0 only if the Microsoft sign-in form actually renders.
//
// Usage: node scripts/verify-real-browser.cjs [lureUrl]
// With no argument it takes the newest Microsoft lure from the app's own DB
// (lures persist across restarts now).

const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CHROME = process.env.CHROME_PATH ||
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.8127.38 Safari/537.36';
const PORT = Number(process.env.CDP_PORT || 9333);

function lureFromDb() {
  try {
    const Database = require('better-sqlite3');
    const appData = process.env.APPDATA;
    const db = new Database(path.join(appData, 'AitM Phisher', 'data', 'aitm.sqlite'), { readonly: true });
    const row = db.prepare('SELECT value FROM meta WHERE key=?').get('lures');
    const setup = JSON.parse(fs.readFileSync(path.join(appData, 'AitM Phisher', 'data', 'setup.json'), 'utf8'));
    db.close();
    const list = row ? JSON.parse(row.value) : [];
    const lure = list.find((x) => x.phishlet === 'microsoft') || list[0];
    if (!lure) return null;
    const port = setup.httpsPort === 443 ? '' : `:${setup.httpsPort}`;
    return `https://login.${setup.baseDomain}${port}/?l=${lure.token}`;
  } catch (err) {
    return null;
  }
}

const URL_TO_LOAD = process.argv[2] || lureFromDb();
if (!URL_TO_LOAD) {
  console.error('no lure URL (pass one, or create a lure in the app)');
  process.exit(1);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  if (!fs.existsSync(CHROME)) { console.error('chrome not found at ' + CHROME); process.exit(1); }

  const profile = path.join(os.tmpdir(), 'aitm-verify-' + Math.random().toString(36).slice(2, 10));
  const chrome = spawn(CHROME, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    `--user-agent=${UA}`, `--user-data-dir=${profile}`,
    `--remote-debugging-port=${PORT}`, 'about:blank'
  ], { stdio: 'ignore' });

  const cleanup = () => {
    try { chrome.kill(); } catch (e) { /* gone */ }
    try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) { /* locked */ }
  };

  let target = null;
  for (let i = 0; i < 60 && !target; i++) {
    await sleep(300);
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      target = list.find((t) => t.type === 'page');
    } catch (err) { /* debugger not up yet */ }
  }
  if (!target) { console.error('chrome debugger never came up'); cleanup(); process.exit(1); }

  const ws = new WebSocket(target.webSocketDebuggerUrl);
  let id = 0;
  const send = (method, params = {}) => ws.send(JSON.stringify({ id: ++id, method, params }));
  const consoleErrors = [];
  const failed = [];
  const responses = [];
  const requestUrls = new Map(); // requestId -> url, so a failure can name it
  const missingHosts = new Set();

  await new Promise((res) => { ws.onopen = res; });
  ws.onmessage = (ev) => {
    let msg; try { msg = JSON.parse(ev.data); } catch (e) { return; }
    const { method, params: p } = msg;
    if (method === 'Runtime.consoleAPICalled' && (p.type === 'error' || p.type === 'warning')) {
      consoleErrors.push(p.type + ': ' + (p.args || []).map((a) => a.value ?? a.description ?? a.type).join(' ').slice(0, 240));
    }
    if (method === 'Runtime.exceptionThrown') {
      const d = (p.exceptionDetails && p.exceptionDetails.exception || {}).description || '';
      if (d) consoleErrors.push('exception: ' + d.slice(0, 240));
    }
    if (method === 'Log.entryAdded' && p.entry.level === 'error') {
      consoleErrors.push('log/' + p.entry.source + ': ' + String(p.entry.text).slice(0, 240));
    }
    if (method === 'Network.requestWillBeSent') {
      requestUrls.set(p.requestId, p.request.url);
    }
    if (method === 'Network.loadingFailed' && !/favicon/.test(p.type)) {
      const url = requestUrls.get(p.requestId) || '(unknown)';
      failed.push(`${p.errorText} ${url}`);
      if (/ERR_NAME_NOT_RESOLVED/.test(p.errorText)) {
        try { missingHosts.add(new URL(url).hostname); } catch (e) { /* opaque */ }
      }
    }
    if (method === 'Network.responseReceived') {
      responses.push(`${p.response.status} ${p.type} ${p.response.url.slice(0, 100)}`);
    }
  };

  send('Runtime.enable'); send('Log.enable'); send('Network.enable'); send('Page.enable');
  await sleep(400);
  send('Page.navigate', { url: URL_TO_LOAD });
  await sleep(15000);

  const evalJs = (expression) => new Promise((resolve) => {
    const myId = ++id;
    const onMsg = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id === myId) {
        ws.removeEventListener('message', onMsg);
        resolve(msg.result && msg.result.result ? msg.result.result.value : undefined);
      }
    };
    ws.addEventListener('message', onMsg);
    ws.send(JSON.stringify({ id: myId, method: 'Runtime.evaluate', params: { expression, returnByValue: true } }));
  });

  const state = {
    userField: await evalJs("!!document.querySelector('input[name=loginfmt], input[type=email]')"),
    passwordField: await evalJs("!!document.querySelector('input[type=password]')"),
    title: await evalJs('document.title'),
    body: await evalJs('(document.body ? document.body.innerText : "").slice(0,160)'),
    // Images that actually DECODED. A forwarded-but-unlabelled gzip body shows
    // up here as naturalWidth 0 while still logging a 200.
    images: await evalJs('JSON.stringify(Array.from(document.images).map(function(i){return (i.naturalWidth>0?1:0)+\" \"+(i.currentSrc||i.src).slice(-40)}))')
  };
  const imgList = JSON.parse(state.images || '[]');
  const decoded = imgList.filter((x) => x.startsWith('1')).length;

  // Walk the flow: type an address, press Next, and keep clicking the primary
  // action, reporting the rendered state at every step. A blank step anywhere
  // (the reported "blank after submit") shows up as a short body.
  const steps = [];
  if (state.userField) {
    await evalJs(`
      (function () {
        var i = document.querySelector('input[name=loginfmt], input[type=email]');
        i.focus();
        i.value = 'someone@example.com';
        i.dispatchEvent(new Event('input', { bubbles: true }));
        i.dispatchEvent(new Event('change', { bubbles: true }));
        var b = document.querySelector('#idSIButton9, button[type=submit], input[type=submit]');
        if (b) b.click();
        return true;
      })()
    `);
    for (let step = 0; step < 3; step++) {
      await sleep(7000);
      const snap = {
        url: await evalJs('location.href'),
        title: await evalJs('document.title'),
        len: await evalJs('document.body ? document.body.innerText.length : 0'),
        text: await evalJs('(document.body ? document.body.innerText : "").slice(0,120)'),
        next: await evalJs(`(function(){
          var b = document.querySelector('#idSIButton9, button[type=submit], input[type=submit], .table[role=button], .tile');
          if (b && b.offsetParent !== null) { b.click(); return true; }
          return false;
        })()`)
      };
      snap.blank = snap.len < 20;
      steps.push(snap);
      if (!snap.next) break;
    }
  }

  const nonOk = responses.filter((r) => !/^(200|204|302|304) /.test(r));
  console.log(`url: ${URL_TO_LOAD}\n`);
  console.log(`title    : ${JSON.stringify(state.title)}`);
  console.log(`body     : ${JSON.stringify(state.body)}`);
  console.log(`userinput: ${state.userField} | password: ${state.passwordField}`);
  console.log(`images   : ${decoded}/${imgList.length} decoded`);
  for (const i of imgList) if (!i.startsWith('1')) console.log('   BROKEN ' + i.slice(2));
  console.log(`assets   : ${responses.length} responses, ${nonOk.length} non-200/302`);
  for (const r of nonOk.slice(0, 8)) console.log('   ' + r);
  if (failed.length) { console.log('failed:'); failed.slice(0, 8).forEach((f) => console.log('   ' + f)); }
  if (missingHosts.size) {
    console.log('hosts missing from the hosts file (add these):');
    for (const h of missingHosts) console.log('   127.0.0.1\t' + h);
  }
  if (consoleErrors.length) { console.log('console:'); consoleErrors.slice(0, 8).forEach((c) => console.log('   ' + c)); }

  if (steps.length) {
    console.log('\n=== flow walk (each step after a click) ===');
    steps.forEach((s, i) => {
      console.log(`  step ${i + 1}: ${s.blank ? 'BLANK' : 'ok'} len=${s.len} ${s.url.replace(/^https:\/\/[^/]+/, '')}`);
      console.log(`           ${JSON.stringify(s.text.slice(0, 100))}`);
    });
    if (steps.some((s) => s.blank)) console.log('  >> a step rendered blank');
  }

  const ok = state.userField && state.passwordField &&
    !/could not find the page/.test(state.body || '') && !steps.some((s) => s.blank);
  console.log('\n' + (ok ? 'PASS - real browser renders the form and walks the flow' : 'FAIL'));
  if (imgList.length && decoded !== imgList.length) {
    console.log(`       ${imgList.length - decoded} image(s) failed to decode`);
  }

  ws.close();
  cleanup();
  process.exit(ok ? 0 : 1);
})().catch((err) => { console.error('ERR', err); process.exit(1); });
