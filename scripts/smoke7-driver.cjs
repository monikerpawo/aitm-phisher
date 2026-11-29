'use strict';

// Phase 7 smoke driver. Runs inside Electron's main process.
//
// Boots the real renderer against a real Engine (seeded with one captured
// session), then asserts the UI painted it and every export action works.

const { app, BrowserWindow, ipcMain, clipboard, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const http = require('http');
const https = require('https');

const ROOT = path.resolve(process.env.SMOKE7_ROOT);
const RESULT = path.join(ROOT, '.tmp', 'smoke7-result.json');
const ERRORS = [];

const log = (...a) => { try { process.stdout.write('[smoke7] ' + a.join(' ') + '\n'); } catch (e) {} };
process.on('uncaughtException', (e) => { ERRORS.push(String((e && e.stack) || e)); log('UNCAUGHT', e && e.stack); });
process.on('unhandledRejection', (e) => { ERRORS.push('unhandled: ' + String((e && e.stack) || e)); log('UNHANDLED', e && e.stack); });

function done(result) {
  try {
    fs.writeFileSync(RESULT, JSON.stringify({ ...result, errorLog: ERRORS }, null, 2));
  } catch (err) {
    fs.writeFileSync('smoke7-result.json', JSON.stringify({ ...result, errorLog: ERRORS }, null, 2));
  }
  log('done', result.ok, result.stage);
  app.exit(result.ok ? 0 : 1);
}

setTimeout(() => done({ ok: false, stage: 'global-timeout', errorLog: ERRORS }), 110000);

app.setPath('userData', path.join(ROOT, '.tmp', 'smoke7-userdata'));

app.whenReady().then(async () => {
  log('ready');
  const { Engine } = require(path.join(ROOT, 'src/main/engine.js'));

  const engine = new Engine({
    root: ROOT,
    dataDir: path.join(ROOT, '.tmp', 'smoke7-data'),
    certDir: path.join(ROOT, '.tmp', 'smoke7-certs'),
    phishletDir: path.join(ROOT, 'phishlets'),
    baseDomain: 'sable.test',
    httpsPort: 19143,
    httpPort: 19180,
    openExternal: async () => {}
  });
  await engine.start();
  log('engine started');

  try {
    const dns = require('dns');
    dns.resolve4('login.microsoftonline.com', (e, a) => log('dns-probe', e ? (e.code || e.message) : 'ok', a ? a.join(',') : ''));
  } catch (e) { log('dns-probe-threw', e.message); }

  // Seed one captured session exactly as the proxy would.
  const at = Date.now();
  const sid = 'smoke7session0001';
  engine.db.ensureSession({
    sessionId: sid, phishlet: 'google', host: 'accounts.sable.test',
    at, ip: '203.0.113.9',
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
    referer: 'https://intranet.example/mail'
  });
  engine.db.addCapture({ sessionId: sid, at, kind: 'credential', name: 'username', value: 'alice@example.com', source: 'body_form', phishlet: 'google' });
  engine.db.addCapture({ sessionId: sid, at, kind: 'credential', name: 'password', value: 'Hunter2!', source: 'body_form', phishlet: 'google' });
  engine.db.addCapture({ sessionId: sid, at, kind: 'token', name: 'refresh_token', value: '1//0abc', source: 'body_json', phishlet: 'google' });
  engine.db.addSnapshot({
    sessionId: sid, at, reason: 'credential',
    cookies: [
      { name: '__Host-GAPS', value: 'gapsvalue', domain: '', path: '/', secure: true, httpOnly: true },
      { name: '__Secure-1PSID', value: 'secure1', domain: 'sable.test', path: '/', secure: true, httpOnly: true },
      { name: 'SAPISID', value: 'sapisidvalue', domain: 'sable.test', path: '/', secure: true, httpOnly: false },
      { name: 'ACCOUNT_CHOOSER', value: 'chooser', domain: 'sable.test', path: '/', secure: true, httpOnly: false }
    ]
  });
  engine.db.markCaptured(sid, at);
  log('seeded');

  // A second session with no PRT and no device binding, to prove the warning
  // banner renders. Deliberately microsoft, where those artefacts are expected.
  const bareSid = 'smoke7bare000001';
  engine.db.ensureSession({
    sessionId: bareSid, phishlet: 'microsoft', host: 'login.sable.test',
    at, ip: '203.0.113.10', ua: 'Mozilla/5.0', referer: 'https://intranet.example/'
  });
  engine.db.addCapture({ sessionId: bareSid, at, kind: 'credential', name: 'username', value: 'bob@example.com', source: 'body_form', phishlet: 'microsoft' });
  engine.db.addCapture({ sessionId: bareSid, at, kind: 'credential', name: 'password', value: 'pw', source: 'body_form', phishlet: 'microsoft' });
  engine.db.addSnapshot({
    sessionId: bareSid, at, reason: 'credential',
    cookies: [
      { name: 'ESTSAUTH', value: 'ests', domain: 'sable.test', path: '/', secure: true, httpOnly: true }
    ]
  });
  engine.db.markCaptured(bareSid, at);

  // And a fully-loaded microsoft session so the banner must disappear.
  const richSid = 'smoke7rich000001';
  engine.db.ensureSession({
    sessionId: richSid, phishlet: 'microsoft', host: 'login.sable.test',
    at, ip: '203.0.113.11', ua: 'Mozilla/5.0', referer: 'https://intranet.example/'
  });
  engine.db.addCapture({ sessionId: richSid, at, kind: 'credential', name: 'username', value: 'carol@example.com', source: 'body_form', phishlet: 'microsoft' });
  engine.db.addCapture({ sessionId: richSid, at, kind: 'session', name: 'x-ms-RefreshTokenCredential', value: `%7B%22a%22%3A1%7D${'A'.repeat(300)}`, source: 'cookie', phishlet: 'microsoft' });
  engine.db.addCapture({ sessionId: richSid, at, kind: 'session', name: 'x-ms-DeviceCredential', value: 'dev', source: 'cookie', phishlet: 'microsoft' });
  engine.db.addSnapshot({
    sessionId: richSid, at, reason: 'credential',
    cookies: [
      { name: 'x-ms-RefreshTokenCredential', value: `%7B%22a%22%3A1%7D${'A'.repeat(300)}`, domain: 'sable.test', path: '/', secure: true, httpOnly: true },
      { name: 'x-ms-DeviceCredential', value: 'dev', domain: 'sable.test', path: '/', secure: true, httpOnly: true },
      { name: 'ESTSAUTHPERSISTENT', value: 'persist', domain: 'sable.test', path: '/', secure: true, httpOnly: true }
    ]
  });
  engine.db.markCaptured(richSid, at);
  log('seeded warning sessions');

  // Register the same IPC surface the app uses, backed by this engine.
  ipcMain.handle('app:info', () => ({ version: '1.0.0', platform: process.platform, electron: process.versions.electron, packaged: false, root: ROOT }));
  ipcMain.handle('engine:start', async () => { if (!engine.started) await engine.start(); return engine.status(); });
  ipcMain.handle('engine:stop', async () => { await engine.stop(); return { started: false }; });
  ipcMain.handle('engine:status', () => engine.status());
  ipcMain.handle('phishlets:list', () => engine.listPhishlets());
  ipcMain.handle('phishlets:read', (_e, name) => engine.readPhishlet(name));
  ipcMain.handle('phishlets:save', (_e, { name, text }) => engine.savePhishlet(name, text));
  ipcMain.handle('phishlets:create', (_e, { text }) => engine.createPhishlet(text));
  ipcMain.handle('lures:list', () => engine.listLures());
  ipcMain.handle('lures:create', (_e, spec) => engine.createLure(spec));
  ipcMain.handle('lures:revoke', (_e, token) => engine.revokeLure(token));
  ipcMain.handle('sessions:list', (_e, { limit = 200, offset = 0 } = {}) => engine.listSessions(limit, offset));
  ipcMain.handle('sessions:detail', (_e, id) => engine.sessionDetail(id));
  ipcMain.handle('sessions:export', (_e, { id, format }) => {
    const r = engine.exportSession(id, format);
    clipboard.writeText(r.content);
    return { ...r, copied: true };
  });
  ipcMain.handle('sessions:saveExport', (_e, { id, format }) => ({ canceled: true, id, format }));
  ipcMain.handle('sessions:openLive', (_e, id) => engine.openLiveSession(id));
  ipcMain.handle('log:tail', (_e, limit) => engine.requestLog(limit));
  ipcMain.handle('certs:list', () => engine.certReport());
  ipcMain.handle('certs:ca', () => engine.caPem());
  ipcMain.handle('certs:issue', () => ({ ok: true }));
  ipcMain.handle('setup:status', () => engine.setupStatus());
  ipcMain.handle('setup:save', (_e, patch) => engine.saveSetup(patch || {}));
  ipcMain.handle('setup:dns', (_e, d) => engine.setupDnsCheck(d));
  ipcMain.handle('setup:complete', (_e, patch) => engine.saveSetup(patch || {}));

  // --- device code (phase 10) ---------------------------------------------
  ipcMain.handle('dc:describe', () => engine.dcDescribe());
  ipcMain.handle('dc:begin', (_e, { provider, options }) => engine.dcBegin(provider, options));
  ipcMain.handle('dc:cancel', (_e, sessionId) => engine.dcCancel(sessionId));
  ipcMain.handle('dc:detail', (_e, sessionId) => engine.dcDetail(sessionId));
  ipcMain.handle('dc:reissue', (_e, sessionId) => engine.devicecode.reissue(sessionId));
  ipcMain.handle('dc:lure', (_e, { sessionId, options }) => engine.dcWriteLure(sessionId, options));
  ipcMain.handle('dc:saveLure', (_e, { sessionId, options }) => ({ ...engine.dcWriteLure(sessionId, options), canceled: true }));
  ipcMain.handle('dc:config', (_e, patch) => engine.dcSaveConfig(patch));
  ipcMain.handle('dc:export', (_e, { sessionId, format }) => ({ ...engine.dcExport(sessionId, format), copied: true }));
  ipcMain.handle('dc:openWebmail', (_e, sessionId) => engine.dcOpenWebmail(sessionId));
  ipcMain.handle('dc:listMail', (_e, { sessionId, limit }) => engine.dcListMail(sessionId, limit));
  ipcMain.handle('dc:readMail', (_e, { sessionId, id }) => engine.dcReadMail(sessionId, id));
  ipcMain.handle('dc:identities', () => engine.dcIdentities());
  ipcMain.handle('dc:identity', (_e, id) => engine.dcIdentity(id));
  ipcMain.handle('log:recent', () => engine.recentRequests());
  ipcMain.handle('clipboard:write', (_e, text) => { clipboard.writeText(String(text || '')); return true; });
  ipcMain.handle('shell:openExternal', async (_e, url) => { await shell.openExternal(url); return true; });
  log('ipc registered');

  const win = new BrowserWindow({
    show: false,
    width: 1500,
    height: 960,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      preload: path.join(ROOT, 'src/renderer/preload.js')
    }
  });

  win.webContents.on('console-message', (_e, level, message) => {
    if (level >= 2) ERRORS.push(`renderer: ${message}`);
  });

  // Mirror the app's engine->renderer wiring for the device-code push events,
  // so the pane updates by event exactly as it does in the real app.
  engine.on('log', (entry) => { if (!win.isDestroyed()) win.webContents.send('engine:log', entry); if (/devicecode|error|transport|discovery/i.test(entry.type || '')) log('engine-log', entry.type, String(entry.message || entry.detail || '').slice(0, 160)); });
  engine.on('devicecode', (update) => { if (!win.isDestroyed()) win.webContents.send('engine:devicecode', update); });
  engine.on('started', (status) => { if (!win.isDestroyed()) win.webContents.send('engine:status', status); });
  engine.on('stopped', () => { if (!win.isDestroyed()) win.webContents.send('engine:status', { started: false }); });
  await win.loadFile(path.join(ROOT, 'src/renderer/index.html'));
  log('file loaded');
  const js = (code) => win.webContents.executeJavaScript(code, true);

  let ready = false;
  for (let i = 0; i < 100; i++) {
    ready = await js('document.documentElement.dataset.ready === "true"');
    if (ready) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  log('ready attr', ready);
  if (!ready) return done({ ok: false, stage: 'boot' });

  let sessions = [];
  for (let i = 0; i < 80; i++) {
    sessions = await js('window.__sableRenderer.state.sessions.map(s => s.id)');
    if (sessions.includes(sid)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!sessions.includes(sid)) return done({ ok: false, stage: 'session-list', sessions });
  log('session listed');

  await js(`window.__sableRenderer.selectSession(${JSON.stringify(sid)})`);
  await new Promise((r) => setTimeout(r, 250));

  const detailText = await js('document.querySelector("#session-detail").innerText');
  if (!/alice@example\.com/.test(detailText)) return done({ ok: false, stage: 'detail-creds', detailText: detailText.slice(0, 800) });
  if (!/Hunter2!/.test(detailText)) return done({ ok: false, stage: 'detail-password' });
  if (!/SAPISID/.test(detailText)) return done({ ok: false, stage: 'detail-cookies' });

  const hostTagged = await js('document.querySelectorAll(".cookie-table .tag.host").length');
  const secureTagged = await js('document.querySelectorAll(".cookie-table .tag.secure").length');
  if (hostTagged < 1) return done({ ok: false, stage: 'host-tag' });
  if (secureTagged < 1) return done({ ok: false, stage: 'secure-tag' });
  log('detail painted');

  // Warning banner: the bare Microsoft session must warn about the missing PRT
  // and device binding.
  await js(`window.__sableRenderer.selectSession(${JSON.stringify('smoke7bare000001')})`);
  await new Promise((r) => setTimeout(r, 250));
  const bareText = await js('document.querySelector("#session-detail").innerText');
  const warningCount = await js('document.querySelectorAll("#session-detail .warning").length');
  if (warningCount < 2) return done({ ok: false, stage: 'warning-count', warningCount, bareText: bareText.slice(0, 600) });
  if (!/refresh token/i.test(bareText)) return done({ ok: false, stage: 'warning-prt', bareText: bareText.slice(0, 600) });
  if (!/device-bound/i.test(bareText)) return done({ ok: false, stage: 'warning-device', bareText: bareText.slice(0, 600) });
  const warnCodes = await js(`window.api.sessions.detail(${JSON.stringify('smoke7bare000001')}).then(d => d.warnings.map(w => w.code))`);
  if (!warnCodes.includes('no-prt')) return done({ ok: false, stage: 'warning-codes', warnCodes });

  // A fully-loaded session must be quiet, and must show its artefacts.
  await js(`window.__sableRenderer.selectSession(${JSON.stringify('smoke7rich000001')})`);
  await new Promise((r) => setTimeout(r, 250));
  const richWarnings = await js(`window.api.sessions.detail(${JSON.stringify('smoke7rich000001')}).then(d => d.warnings)`);
  if (richWarnings.length !== 0) return done({ ok: false, stage: 'rich-warnings', richWarnings });
  const richHtml = await js('document.querySelector("#session-detail").innerText');
  // `innerText` reflects rendered text, and the section heading is uppercased
  // by CSS, so match case-insensitively.
  if (!/session artefacts/i.test(richHtml)) return done({ ok: false, stage: 'artefacts-section', richHtml: richHtml.slice(0, 400) });
  log('warnings ok');

  // Back to the original session for the remaining assertions.
  await js(`window.__sableRenderer.selectSession(${JSON.stringify(sid)})`);
  await new Promise((r) => setTimeout(r, 200));

  for (const id of ['act-live', 'act-cookies', 'act-curl', 'act-json']) {
    const exists = await js(`!!document.getElementById(${JSON.stringify(id)})`);
    if (!exists) return done({ ok: false, stage: 'action-missing', id });
  }
  log('actions present');

  const exported = await js(`
    (async () => {
      const json = await window.api.sessions.export("smoke7session0001", "json");
      const cookiesTxt = await window.api.sessions.export("smoke7session0001", "cookies.txt");
      const curl = await window.api.sessions.export("smoke7session0001", "curl");
      const live = await window.api.sessions.openLive("smoke7session0001");
      return { json: json.content, cookies: cookiesTxt.content, curl: curl.content, live };
    })()
  `);

  const parsed = JSON.parse(exported.json);
  if (parsed.credentials.username !== 'alice@example.com') return done({ ok: false, stage: 'export-json-user' });
  if (parsed.credentials.password !== 'Hunter2!') return done({ ok: false, stage: 'export-json-pass' });
  if (parsed.tokens.refresh_token !== '1//0abc') return done({ ok: false, stage: 'export-json-token' });
  if (parsed.cookies.length !== 4) return done({ ok: false, stage: 'export-json-cookies', n: parsed.cookies.length });
  const hostCookie = parsed.cookies.find((c) => c.name === '__Host-GAPS');
  if (!hostCookie || hostCookie.prefix !== '__Host-' || hostCookie.domain !== '') {
    return done({ ok: false, stage: 'export-host-prefix', hostCookie });
  }

  if (!/^# Netscape HTTP Cookie File/m.test(exported.cookies)) return done({ ok: false, stage: 'export-cookies-header' });
  if (!/SAPISID/.test(exported.cookies)) return done({ ok: false, stage: 'export-cookies-body' });
  if (/\t\.?sable\.test\tTRUE\t\/\tTRUE\t0\t__Host-GAPS/.test(exported.cookies)) {
    return done({ ok: false, stage: 'export-host-domain', txt: exported.cookies });
  }

  if (!/^curl 'https:\/\//m.test(exported.curl)) return done({ ok: false, stage: 'export-curl' });
  if (!/Cookie: .*SAPISID=sapisidvalue/.test(exported.curl)) return done({ ok: false, stage: 'export-curl-cookie' });
  log('exports ok');

  if (!exported.live.url) return done({ ok: false, stage: 'live-no-url' });
  const navigated = await new Promise((resolve) => {
    // The live injector is served from the base domain over TLS, so the driver
    // follows the same scheme the browser would. `sable.test` may not be in this
    // harness's DNS, so connect by IP; the leaf is CA-signed but this harness has
    // no trust store, hence rejectUnauthorized:false.
    const parsed = new URL(exported.live.url);
    const mod = parsed.protocol === 'https:' ? https : http;
    parsed.hostname = '127.0.0.1';
    const req = mod.get(parsed.toString(), { rejectUnauthorized: false }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
    });
    req.on('error', (e) => resolve({ error: e.message }));
    req.setTimeout(5000, () => { req.destroy(); resolve({ error: 'timeout' }); });
  });
  if (navigated.error) return done({ ok: false, stage: 'live-fetch', err: navigated.error });
  if (navigated.status !== 302) return done({ ok: false, stage: 'live-status', status: navigated.status });
  const liveLoc = navigated.headers.location || '';
  if (!/^https:\/\/accounts\.sable\.test/.test(liveLoc)) {
    return done({ ok: false, stage: 'live-location', loc: liveLoc });
  }
  // The cloak's referrer gate 404s a first hit without a lure token, so the live
  // target must carry one.
  if (!/[?&]l=[A-Za-z0-9_-]+/.test(liveLoc)) return done({ ok: false, stage: 'live-lure', loc: liveLoc });
  const planted = [].concat(navigated.headers['set-cookie'] || []);
  if (planted.length !== 4) return done({ ok: false, stage: 'live-cookies', n: planted.length, planted });
  const gaps = planted.find((c) => c.startsWith('__Host-GAPS='));
  if (!gaps) return done({ ok: false, stage: 'live-host-cookie' });
  if (/domain=/i.test(gaps)) return done({ ok: false, stage: 'live-host-domain', gaps });

  const replay = await new Promise((resolve) => {
    const parsed = new URL(exported.live.url);
    const mod = parsed.protocol === 'https:' ? https : http;
    parsed.hostname = '127.0.0.1';
    const req = mod.get(parsed.toString(), { rejectUnauthorized: false }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', () => resolve(0));
  });
  if (replay !== 410) return done({ ok: false, stage: 'live-one-shot', status: replay });
  log('live session ok');

  // Engine Start/Stop toggle: the header button used to always read "Stop
  // engine", leaving a stopped engine with no way back up from the UI.
  const toggle = await js(`
    (async () => {
      const btn = () => document.getElementById('btn-engine');
      if (!btn()) return { stage: 'no-engine-button' };
      btn().click(); // stop
      await new Promise((r) => setTimeout(r, 1200));
      const afterStop = btn().textContent;
      btn().click(); // start
      await new Promise((r) => setTimeout(r, 5000));
      return { afterStop, afterStart: btn().textContent, started: window.__sableRenderer.state.status.started };
    })()
  `);
  if (toggle.stage) return done({ ok: false, stage: toggle.stage });
  if (!/start/i.test(toggle.afterStop)) return done({ ok: false, stage: 'engine-toggle-stop', toggle });
  if (!/stop/i.test(toggle.afterStart) || !toggle.started) return done({ ok: false, stage: 'engine-toggle-restart', toggle });
  log('engine toggle ok');

  // Phishlet editor: read one back and confirm the pane is populated.
  const editorOk = await js(`
    (async () => {
      const list = await window.api.phishlets.list();
      if (!list.loaded.length) return { ok: false, reason: 'no phishlets' };
      const file = await window.api.phishlets.read(list.loaded[0].name);
      return { ok: !!file.text, name: list.loaded[0].name, bytes: file.text.length };
    })()
  `);
  if (!editorOk.ok) return done({ ok: false, stage: 'phishlet-editor', editorOk });

  // First-run wizard: must open, walk all four steps, and finish.
  const wizard = await js(`
    (async () => {
      await window.__sableRenderer.openWizard();
      const dialog = document.getElementById('wizard');
      const opened = dialog.open;
      const pages = Array.from(document.querySelectorAll('.wizard-page')).length;
      const domainInput = document.getElementById('wz-domain');
      const domainValue = domainInput.value;
      const phishletRows = document.querySelectorAll('#wz-phishlets li').length;
      const next = document.getElementById('wz-next');
      const label = next.textContent;
      // Walk to the last step. Each Next click runs an async validation +
      // IPC save, and the handler ignores clicks while busy. So: wait for the
      // button to be enabled, click, then wait for the wizard's own step
      // counter to increase. Retry only if the click was genuinely dropped.
      const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
      const currentStep = () => window.__sableRenderer.wizard.step;
      const advance = async () => {
        const target = currentStep() + 1;
        for (let attempt = 0; attempt < 8; attempt++) {
          for (let t = 0; t < 100 && document.getElementById('wz-next').disabled; t++) await sleep(50);
          if (currentStep() >= target) return true;
          document.getElementById('wz-next').click();
          for (let t = 0; t < 100 && currentStep() < target; t++) await sleep(50);
          if (currentStep() >= target) return true;
        }
        return false;
      };
      for (let i = 0; i < 3; i++) {
        if (!(await advance())) break;
      }
      const finalLabel = document.getElementById('wz-next').textContent;
      const checkText = ['wz-domain-check','wz-port-check','wz-cert-check','wz-final-check'].map((id)=>{const e=document.getElementById(id);return id+'='+JSON.stringify(e?e.textContent+'|'+e.className:'missing')});
      const finalHidden = Array.from(document.querySelectorAll('.wizard-page'))
        .filter((p) => !p.hidden).map((p) => p.dataset.page);
      window.__sableRenderer.closeWizard();
      return { opened, pages, domainValue, phishletRows, label, finalLabel, finalHidden, checkText };
    })()
  `);
  if (!wizard.opened) return done({ ok: false, stage: 'wizard-open', wizard });
  if (wizard.pages !== 4) return done({ ok: false, stage: 'wizard-steps', wizard });
  if (!wizard.domainValue) return done({ ok: false, stage: 'wizard-domain-field', wizard });
  if (wizard.phishletRows < 1) return done({ ok: false, stage: 'wizard-phishlets', wizard });
  if (wizard.finalLabel !== 'Finish setup') return done({ ok: false, stage: 'wizard-final-label', wizard });
  if (wizard.finalHidden.join(',') !== '4') return done({ ok: false, stage: 'wizard-nav', wizard });
  log('wizard ok');

  // Device-code pane: the tab exists, switching to it renders, and requesting a
  // code paints the code + verification link.
  const dcPane = await js(`
    (async () => {
      const tab = document.querySelector('[data-tab="devicecode"]');
      if (!tab) return { ok: false, stage: 'tab-missing' };
      tab.click();
      await new Promise((r) => setTimeout(r, 400));
      const btn = document.querySelector('[data-dc-new="microsoft"]');
      if (!btn) return { ok: false, stage: 'new-button-missing' };
      btn.click();
      const detail = document.getElementById('dc-detail');
      for (let i = 0; i < 80; i++) {
        if (document.getElementById('dc-code')) break;
        await new Promise((r) => setTimeout(r, 200));
      }
      const code = document.getElementById('dc-code');
      const list = document.querySelectorAll('#dc-list li[data-dc]').length;
      const countdown = document.getElementById('dc-countdown');
      const actions = ['dc-lure', 'dc-savelure'].filter((id) => document.getElementById(id));
      const detailEl = document.getElementById('dc-detail');
      return {
        ok: Boolean(code),
        code: code ? code.textContent.trim() : null,
        link: (document.querySelector('#dc-open-verify') || {}).textContent || null,
        countdown: countdown ? countdown.textContent.trim() : null,
        list,
        actions,
        sessions: window.__sableRenderer.dc.list().length,
        sessionsState: window.__sableRenderer.dc.list().map((s) => ({ id: s.id, status: s.status, userCode: s.userCode || null })),
        detail: window.__sableRenderer.dc.detail(),
        detailText: detailEl ? detailEl.innerText.slice(0, 240) : null
      };
    })()
  `);
  if (!dcPane.ok) return done({ ok: false, stage: 'devicecode-pane', dcPane });
  if (!/\d\d:\d\d/.test(dcPane.countdown || '')) {
    return done({ ok: false, stage: 'devicecode-countdown', dcPane });
  }
  if (dcPane.actions.length !== 2) return done({ ok: false, stage: 'devicecode-actions', dcPane });
  if (!/^[A-Za-z0-9-]{4,20}$/.test(dcPane.code)) return done({ ok: false, stage: 'devicecode-code', dcPane });
  if (dcPane.list < 1) return done({ ok: false, stage: 'devicecode-list', dcPane });
  log('devicecode pane ok');

  return done({
    ok: true,
    stage: 'complete',
    sessions,
    hostTagged,
    secureTagged,
    editor: editorOk,
    wizard,
    devicecode: dcPane,
    warnings: { count: warningCount, codes: warnCodes },
    exports: {
      jsonKeys: Object.keys(parsed),
      cookies: parsed.cookies.length,
      curlLength: exported.curl.length,
      liveCookies: planted.length
    }
  });
}).catch((err) => {
  log('FATAL', err && err.stack);
  done({ ok: false, stage: 'fatal', err: String(err && err.stack || err) });
});

