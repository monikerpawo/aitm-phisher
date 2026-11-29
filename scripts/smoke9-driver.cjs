'use strict';

// Phase 9 smoke driver: boots the PACKAGED app (dist/win-unpacked), waits for
// its engine to report ready, then reads real values out of the live window —
// proving the asar, the unpacked native binding, the bundled phishlets and the
// cert cache all work from the installed layout.

const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');

const ROOT = path.resolve(process.env.SMOKE9_ROOT);
const RESULT = path.join(ROOT, '.tmp', 'smoke9-result.json');
const ERRORS = [];

const log = (...a) => { try { process.stdout.write('[smoke9] ' + a.join(' ') + '\n'); } catch (e) {} };
process.on('uncaughtException', (e) => { ERRORS.push(String((e && e.stack) || e)); log('UNCAUGHT', e && e.stack); });
process.on('unhandledRejection', (e) => { ERRORS.push('unhandled: ' + String((e && e.stack) || e)); log('UNHANDLED', e && e.stack); });

function done(result) {
  try {
    fs.writeFileSync(RESULT, JSON.stringify({ ...result, errorLog: ERRORS }, null, 2));
  } catch (err) {
    /* best effort */
  }
  log('done', result.ok, result.stage);
  app.exit(result.ok ? 0 : 1);
}

setTimeout(() => done({ ok: false, stage: 'global-timeout' }), 120000);

app.setPath('userData', path.join(ROOT, '.tmp', 'smoke9-userdata'));

app.whenReady().then(async () => {
  log('ready');
  // The packaged app's resources directory: <...>/resources
  const resourcesDir = process.env.SMOKE9_RESOURCES;
  const asar = path.join(resourcesDir, 'app.asar');
  if (!fs.existsSync(asar)) return done({ ok: false, stage: 'asar-missing', asar });

  // Prove we can require out of the asar exactly as the packaged main does.
  const pkg = JSON.parse(fs.readFileSync(path.join(asar, 'package.json'), 'utf8'));
  const enginePath = path.join(asar, pkg.main.replace(/index\.js$/, 'engine.js'));
  let Engine;
  try {
    ({ Engine } = require(enginePath));
  } catch (err) {
    return done({ ok: false, stage: 'require-engine-from-asar', err: String(err && err.stack || err) });
  }
  log('required engine from asar');

  const dataDir = path.join(ROOT, '.tmp', 'smoke9-data');
  const certDir = path.join(ROOT, '.tmp', 'smoke9-certs');
  const phishletDir = path.join(ROOT, '.tmp', 'smoke9-phishlets');

  // Seed the writable phishlet dir the way the packaged app does on first run.
  fs.mkdirSync(phishletDir, { recursive: true });
  const bundled = path.join(asar, 'phishlets');
  for (const f of fs.readdirSync(bundled).filter((x) => /\.ya?ml$/i.test(x))) {
    fs.copyFileSync(path.join(bundled, f), path.join(phishletDir, f));
  }

  const engine = new Engine({
    root: ROOT,
    dataDir,
    certDir,
    phishletDir,
    baseDomain: 'sable.test',
    httpsPort: 19343,
    httpPort: 19380,
    openExternal: async () => {}
  });
  await engine.start();
  log('engine started from packaged layout');
  const status = engine.status();

  if (status.dbKind !== 'sqlite') {
    return done({ ok: false, stage: 'native-binding', dbKind: status.dbKind, fallback: status.storeFallback });
  }
  if (!status.phishlets || status.phishlets.length !== 3) {
    return done({ ok: false, stage: 'bundled-phishlets', phishlets: status.phishlets });
  }
  if (!status.certReport || status.certReport.length === 0) {
    return done({ ok: false, stage: 'cert-cache', cert: status.certReport });
  }

  // Exercise a real capture end-to-end from the packaged code path.
  const at = Date.now();
  engine.db.ensureSession({ sessionId: 'pack9', phishlet: 'yahoo', host: 'login.sable.test', at, ua: 'UA', referer: 'r' });
  engine.db.addCapture({ sessionId: 'pack9', at, kind: 'credential', name: 'username', value: 'u@example.com', source: 'body_form', phishlet: 'yahoo' });
  engine.db.addSnapshot({ sessionId: 'pack9', at, reason: 'credential', cookies: [{ name: 'A1', value: 'v', domain: 'sable.test', path: '/', secure: true }] });
  engine.db.markCaptured('pack9', at);
  const exported = engine.exportSession('pack9', 'json');
  const parsed = JSON.parse(exported.content);
  if (parsed.credentials.username !== 'u@example.com') return done({ ok: false, stage: 'export' });

  // Renderer from the asar, against this engine.
  ipcMain.handle('app:info', () => ({ version: pkg.version, platform: process.platform, electron: process.versions.electron, packaged: true, root: ROOT }));
  ipcMain.handle('engine:start', () => status);
  ipcMain.handle('engine:stop', async () => ({ started: false }));
  ipcMain.handle('engine:status', () => engine.status());
  ipcMain.handle('phishlets:list', () => engine.listPhishlets());
  ipcMain.handle('phishlets:read', (_e, name) => engine.readPhishlet(name));
  ipcMain.handle('phishlets:save', () => ({ ok: true }));
  ipcMain.handle('phishlets:create', () => ({ ok: true }));
  ipcMain.handle('lures:list', () => engine.listLures());
  ipcMain.handle('lures:create', (_e, s) => engine.createLure(s));
  ipcMain.handle('lures:revoke', () => true);
  ipcMain.handle('sessions:list', (_e, { limit = 50, offset = 0 } = {}) => engine.listSessions(limit, offset));
  ipcMain.handle('sessions:detail', (_e, id) => engine.sessionDetail(id));
  ipcMain.handle('sessions:export', (_e, { id, format }) => ({ ...engine.exportSession(id, format), copied: true }));
  ipcMain.handle('sessions:saveExport', () => ({ canceled: true }));
  ipcMain.handle('sessions:openLive', (_e, id) => engine.openLiveSession(id));
  ipcMain.handle('certs:list', () => engine.certReport());
  ipcMain.handle('certs:ca', () => engine.caPem());
  ipcMain.handle('certs:issue', () => ({ ok: true }));
  ipcMain.handle('log:tail', (_e, n) => engine.requestLog(n));
  ipcMain.handle('log:recent', () => engine.recentRequests());
  ipcMain.handle('clipboard:write', () => true);
  ipcMain.handle('shell:openExternal', () => true);

  const win = new BrowserWindow({
    show: false,
    width: 1400,
    height: 900,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      preload: path.join(asar, 'src', 'renderer', 'preload.js')
    }
  });
  win.webContents.on('console-message', (_e, level, message) => {
    if (level >= 2) ERRORS.push(`renderer: ${message}`);
  });

  await win.loadFile(path.join(asar, 'src', 'renderer', 'index.html'));
  const js = (code) => win.webContents.executeJavaScript(code, true);

  let ready = false;
  for (let i = 0; i < 100; i++) {
    ready = await js('document.documentElement.dataset.ready === "true"');
    if (ready) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!ready) return done({ ok: false, stage: 'renderer-boot' });

  let sessions = [];
  for (let i = 0; i < 60; i++) {
    sessions = await js('window.__sableRenderer.state.sessions.map(s => s.id)');
    if (sessions.includes('pack9')) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!sessions.includes('pack9')) return done({ ok: false, stage: 'renderer-sessions', sessions });

  await js('window.__sableRenderer.selectSession("pack9")');
  await new Promise((r) => setTimeout(r, 200));
  const detail = await js('document.querySelector("#session-detail").innerText');
  if (!/u@example\.com/.test(detail)) return done({ ok: false, stage: 'renderer-detail' });

  const version = await js('window.api.info().then(i => i.version)');
  const ports = await js('document.querySelector("#ports").innerText');

  await engine.stop();
  const caPem = fs.readFileSync(path.join(certDir, 'ca.pem'), 'utf8');
  if (!/BEGIN CERTIFICATE/.test(caPem)) return done({ ok: false, stage: 'ca-pem' });

  return done({
    ok: true,
    stage: 'complete',
    version,
    ports: ports.replace(/\s+/g, ' ').trim(),
    dbKind: status.dbKind,
    phishlets: status.phishlets,
    certs: status.certReport.length,
    sessions
  });
}).catch((err) => {
  log('FATAL', err && err.stack);
  done({ ok: false, stage: 'fatal', err: String(err && err.stack || err) });
});
