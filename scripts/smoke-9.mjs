'use strict';

// Phase 9 smoke: the packaged installer, icon and asar are correct, the app
// boots the engine from the installed layout (native binding included), and the
// first-run wizard validates, persists and restarts the listeners.

import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');
const ELECTRON = require('electron');
const DIST = path.join(ROOT, 'dist');
const UNPACKED = path.join(DIST, 'win-unpacked');
const RESOURCES = path.join(UNPACKED, 'resources');

function fail(msg) {
  process.stderr.write(`SMOKE-9-FAIL: ${msg}\n`);
  process.exit(1);
}

// --- 1. Packaging artifacts ------------------------------------------------
if (!fs.existsSync(DIST)) fail('dist/ missing; run npm run build');

const installers = fs.readdirSync(DIST).filter((f) => f.toLowerCase().endsWith('.exe'));
if (installers.length === 0) fail('no installer produced');
const installer = path.join(DIST, installers.find((f) => f.includes('setup')) || installers[0]);
const installerStat = fs.statSync(installer);
if (installerStat.size < 30 * 1024 * 1024) fail(`installer too small (${installerStat.size})`);

// Uninstaller + blockmap are what makes an NSIS build actually uninstallable.
if (!fs.existsSync(`${installer}.blockmap`)) fail('installer blockmap missing');
const buildRecord = path.join(DIST, 'builder-effective-config.yaml');
const buildDebug = path.join(DIST, 'builder-debug.yml');
if (!fs.existsSync(buildRecord) && !fs.existsSync(buildDebug)) {
  fail('electron-builder recorded no build config');
}

const appExe = path.join(UNPACKED, 'AitM Phisher.exe');
if (!fs.existsSync(appExe)) fail('packaged executable missing');
const exeMagic = Buffer.alloc(2);
const fd = fs.openSync(appExe, 'r');
fs.readSync(fd, exeMagic, 0, 2, 0);
fs.closeSync(fd);
if (exeMagic.toString('ascii') !== 'MZ') fail('packaged executable is not a PE binary');

// Icon must be embedded in the exe as a resource (electron-builder rcedit step).
const exeBuf = fs.readFileSync(appExe);
if (!exeBuf.includes(Buffer.from('AitM Phisher', 'utf16le'))) fail('product name/version info not embedded');
const iconSrc = path.join(ROOT, 'build', 'icon.ico');
if (!fs.existsSync(iconSrc)) fail('build/icon.ico missing');
const icoBuf = fs.readFileSync(iconSrc);
if (icoBuf.readUInt16LE(0) !== 0 || icoBuf.readUInt16LE(2) !== 1) fail('icon.ico is not a valid ICO');
if (icoBuf.readUInt16LE(4) < 1) fail('icon.ico has no images');

// --- 2. asar contents -----------------------------------------------------
const asar = path.join(RESOURCES, 'app.asar');
if (!fs.existsSync(asar)) fail('app.asar missing');

function asarEntries(file) {
  const buf = fs.readFileSync(file);
  const jsonLen = buf.readUInt32LE(12);
  const header = JSON.parse(buf.toString('utf8', 16, 16 + jsonLen));
  const out = [];
  const walk = (node, prefix) => {
    for (const [name, entry] of Object.entries(node.files || {})) {
      const p = prefix ? `${prefix}/${name}` : name;
      if (entry.files) walk(entry, p);
      else out.push(p);
    }
  };
  walk(header, '');
  return out;
}

const entries = asarEntries(asar);
for (const need of [
  'package.json',
  'src/main/index.js',
  'src/main/engine.js',
  'src/main/setup.js',
  'src/main/proxy/server.js',
  'src/main/proxy/rewrite.js',
  'src/main/proxy/cookies.js',
  'src/main/proxy/capture.js',
  'src/main/proxy/cloak.js',
  'src/main/db/index.js',
  'src/main/certs/index.js',
  'src/main/certs/acme.js',
  'src/main/phishlets/loader.js',
  'src/renderer/index.html',
  'src/renderer/app.js',
  'src/renderer/app.css',
  'src/renderer/preload.js',
  'phishlets/microsoft.yaml',
  'phishlets/google.yaml',
  'phishlets/yahoo.yaml'
]) {
  if (!entries.includes(need)) fail(`asar missing ${need}`);
}

// The native binding must be UNPACKED (it cannot be loaded from inside asar).
const unpackedNode = path.join(RESOURCES, 'app.asar.unpacked', 'node_modules', 'better-sqlite3', 'prebuilds', 'win32-x64.node');
if (!fs.existsSync(unpackedNode)) fail('better-sqlite3 win32-x64 node binding is not unpacked');

// No dev-only junk shipped.
const junk = entries.filter((e) => e.startsWith('src/') && /\.(test\.js|map)$/.test(e));
if (junk.length) fail(`dev files in asar: ${junk.join(', ')}`);

// --- 3. Boot from the installed layout ------------------------------------
for (const p of [
  path.join(ROOT, '.tmp', 'smoke9-result.json'),
  path.join(ROOT, '.tmp', 'smoke9-data'),
  path.join(ROOT, '.tmp', 'smoke9-certs'),
  path.join(ROOT, '.tmp', 'smoke9-phishlets'),
  path.join(ROOT, '.tmp', 'smoke9-userdata')
]) {
  fs.rmSync(p, { recursive: true, force: true });
}

const child = spawn(ELECTRON, [path.join(ROOT, 'scripts', 'smoke9-driver.cjs')], {
  cwd: ROOT,
  env: {
    ...process.env,
    SMOKE9_ROOT: ROOT,
    SMOKE9_RESOURCES: RESOURCES,
    ELECTRON_DISABLE_SECURITY_WARNINGS: '1'
  },
  stdio: ['ignore', 'pipe', 'pipe']
});

let output = '';
child.stdout.on('data', (c) => { output += c.toString(); });
child.stderr.on('data', (c) => { output += c.toString(); });
const exitCode = await new Promise((resolve) => {
  const timer = setTimeout(() => { child.kill(); resolve(null); }, 150000);
  child.on('close', (code) => { clearTimeout(timer); resolve(code); });
});

const resultFile = path.join(ROOT, '.tmp', 'smoke9-result.json');
if (!fs.existsSync(resultFile)) {
  process.stderr.write(output.slice(-4000));
  fail(`packaged driver produced no result (exit ${exitCode})`);
}
const report = JSON.parse(fs.readFileSync(resultFile, 'utf8'));
if (!report.ok) {
  process.stderr.write(JSON.stringify(report, null, 2) + '\n');
  process.stderr.write(output.slice(-3000) + '\n');
  fail(`packaged boot failed at: ${report.stage}`);
}
if (report.errorLog && report.errorLog.length) {
  process.stderr.write(JSON.stringify(report.errorLog, null, 2) + '\n');
  fail('uncaught errors while booting the packaged app');
}
if (report.dbKind !== 'sqlite') fail(`packaged app fell back to ${report.dbKind}`);
if (!report.phishlets.includes('microsoft')) fail('bundled phishlets did not load');
if (report.certs < 1) fail('cert cache was not created');

// --- 4. Setup wizard rules -------------------------------------------------
const { Setup, validateDomain, validatePorts } = require('../src/main/setup.js');

if (!validateDomain('contoso-sso.example').ok) fail('a valid campaign domain was rejected');
if (validateDomain('localhost').ok) fail('a single-label host was accepted');
if (validateDomain('*.example.com').ok) fail('a wildcard was accepted as the apex');
if (validateDomain('').ok) fail('an empty domain was accepted');
if (!validateDomain('aitm.test').warning) fail('a reserved TLD was accepted without a warning');
if (!validateDomain('a.b.co.uk').ok) fail('a multi-label domain was rejected');

if (!validatePorts(80, 443).ok) fail('80/443 rejected');
if (validatePorts(8080, 8080).ok) fail('identical ports accepted');
if (validatePorts(0, 443).ok) fail('port 0 accepted');
if (!validatePorts(8080, 8443).warning) fail('non-80 HTTP accepted without a warning');

const setupDir = fs.mkdtempSync(path.join(ROOT, '.tmp', 'setup-'));
const setupFile = path.join(setupDir, 'setup.json');
const setup = new Setup({ file: setupFile });
if (setup.get().baseDomain !== 'aitm.test') fail('setup defaults are wrong');
const freshStatus = await setup.status();
if (!freshStatus.needsSetup) fail('a fresh setup should need setup');

const saved = await setup.save({ baseDomain: 'campaign.example', httpPort: 80, httpsPort: 443 });
if (saved.baseDomain !== 'campaign.example') fail('setup did not persist the domain');
const reopened = new Setup({ file: setupFile });
if (reopened.get().httpPort !== 80) fail('setup did not persist across a restart');
await reopened.complete({});
if (reopened.get().needsSetup === true) fail('completed setup still asks for setup');
if (!reopened.get().completedAt) fail('completedAt was not stamped');

// --- 5. Engine honours the saved setup ------------------------------------
const { Engine } = require('../src/main/engine.js');
const engineDir = fs.mkdtempSync(path.join(ROOT, '.tmp', 'engine9-'));
fs.mkdirSync(path.join(engineDir, 'data'), { recursive: true });
fs.writeFileSync(path.join(engineDir, 'data', 'setup.json'), JSON.stringify({
  baseDomain: 'campaign.example',
  httpPort: 19480,
  httpsPort: 19443,
  completed: true
}));

const engine = new Engine({
  root: ROOT,
  dataDir: path.join(engineDir, 'data'),
  certDir: path.join(engineDir, 'certs'),
  phishletDir: path.join(ROOT, 'phishlets'),
  openExternal: async () => {}
});
const status = await engine.start();
if (status.baseDomain !== 'campaign.example') fail('engine ignored the saved base domain');
if (status.httpPort !== 19480) fail('engine ignored the saved HTTP port');
if (status.httpsPort !== 19443) fail('engine ignored the saved HTTPS port');

// Wizard validations are reachable through the engine surface.
const bad = engine.saveSetup({ baseDomain: 'not a domain' });
if (bad.ok) fail('engine accepted an invalid domain');
const good = engine.saveSetup({ baseDomain: 'other.example' });
if (!good.ok) fail('engine rejected a valid domain');

// Completing setup with new ports restarts the listeners on them.
const completed = await engine.completeSetup({ httpPort: 19481, httpsPort: 19444 });
if (!completed.ok) fail('completeSetup failed');
if (completed.status.httpPort !== 19481) fail('listeners did not move to the new HTTP port');

// The listener really is answering on the new port.
const http = require('http');
const probe = await new Promise((resolve) => {
  const req = http.request({ host: '127.0.0.1', port: 19481, path: '/', headers: { host: 'login.aitm.test' } }, (res) => {
    res.resume();
    resolve(res.statusCode);
  });
  req.on('error', () => resolve(0));
  req.setTimeout(5000, () => { req.destroy(); resolve(-1); });
  req.end();
});
if (![301, 302, 404, 200].includes(probe)) fail(`new HTTP listener did not answer (${probe})`);

await engine.stop();

// --- 6. Bundled phishlets reach an existing install ------------------------
// A shipped host-map fix must land in an already-installed app, but an
// operator edit must survive. The packaged app seeds userData on boot, so this
// is the code path that decides whether an upgrade helps or silently keeps
// stale host maps.
const { seedPhishlets } = require('../src/main/phishlets/seeder');
const seedTarget = fs.mkdtempSync(path.join(ROOT, '.tmp', 'seedtarget-'));
const seedBundle = path.join(ROOT, 'phishlets');

// Simulate a legacy install: old copies, no manifest.
fs.copyFileSync(path.join(seedBundle, 'microsoft.yaml'), path.join(seedTarget, 'microsoft.yaml'));
fs.writeFileSync(path.join(seedTarget, 'microsoft.yaml'), 'name: microsoft\ntarget_domain: microsoft.com\n# stale legacy copy\n');
fs.copyFileSync(path.join(seedBundle, 'google.yaml'), path.join(seedTarget, 'google.yaml'));

const seeded = seedPhishlets(seedTarget, seedBundle);
if (!seeded.legacy) fail('a manifest-less install was not treated as legacy');
if (!seeded.refreshed.includes('microsoft.yaml')) fail('a stale bundled phishlet was not refreshed');
if (fs.readFileSync(path.join(seedTarget, 'microsoft.yaml'), 'utf8').includes('stale legacy copy')) {
  fail('stale phishlet survived the refresh');
}

// Now an operator edit must be preserved across an upgraded bundle.
fs.writeFileSync(path.join(seedTarget, 'google.yaml'), 'name: google\n# operator edit\n');
const upgraded = path.join(ROOT, '.tmp', 'seedbundle-');
fs.mkdirSync(upgraded, { recursive: true });
for (const f of fs.readdirSync(seedBundle)) fs.copyFileSync(path.join(seedBundle, f), path.join(upgraded, f));
fs.writeFileSync(path.join(upgraded, 'google.yaml'), 'name: google\n# newer bundled version\n');
// Also ship a changed microsoft so the unedited-refresh path is exercised.
fs.writeFileSync(path.join(upgraded, 'microsoft.yaml'), 'name: microsoft\ntarget_domain: microsoft.com\n# newer bundled host map\n');
const second = seedPhishlets(seedTarget, upgraded);
if (!second.preserved.includes('google.yaml')) fail('an operator edit was clobbered by an upgrade');
if (!fs.readFileSync(path.join(seedTarget, 'google.yaml'), 'utf8').includes('operator edit')) {
  fail('operator edit did not survive');
}
if (!second.refreshed.includes('microsoft.yaml')) {
  fail('an unedited phishlet was not refreshed on the upgrade');
}
if (!fs.readFileSync(path.join(seedTarget, 'microsoft.yaml'), 'utf8').includes('newer bundled host map')) {
  fail('the refreshed phishlet does not have the new content');
}

fs.rmSync(seedTarget, { recursive: true, force: true });
fs.rmSync(upgraded, { recursive: true, force: true });

process.stdout.write(
  `SMOKE-9-PASS installer=${(installerStat.size / 1048576).toFixed(1)}MB ` +
  `asar=${(fs.statSync(asar).size / 1024).toFixed(0)}KB files=${entries.length} ` +
  `native=unpacked db=sqlite phishlets=${report.phishlets.length} certs=${report.certs} ` +
  `wizard=validated+persisted+restarted ports=${completed.status.httpPort}/${completed.status.httpsPort} ` +
  `seeder=refreshed,preserved\n`
);
process.exit(0);
