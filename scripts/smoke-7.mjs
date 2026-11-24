'use strict';

// Phase 7 smoke: drive the real Electron app, seed a captured session into its
// database, then verify the renderer paints it and every export action works —
// including "Open live session", whose one-shot endpoint is fetched for real.
//
// The Electron side lives in scripts/smoke7-driver.cjs because it must run
// inside Electron's main process (the renderer's preload needs a real app).

import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, '..');
const ELECTRON = require('electron');

function fail(msg) {
  process.stderr.write(`SMOKE-7-FAIL: ${msg}\n`);
  process.exit(1);
}

const resultFile = path.join(ROOT, '.tmp', 'smoke7-result.json');

// Clear prior artifacts so a stale result can never pass this smoke.
for (const p of [
  resultFile,
  path.join(ROOT, '.tmp', 'smoke7-data'),
  path.join(ROOT, '.tmp', 'smoke7-certs'),
  path.join(ROOT, '.tmp', 'smoke7-userdata')
]) {
  fs.rmSync(p, { recursive: true, force: true });
}
fs.mkdirSync(path.join(ROOT, '.tmp'), { recursive: true });

const child = spawn(ELECTRON, [path.join(ROOT, 'scripts', 'smoke7-driver.cjs')], {
  cwd: ROOT,
  env: { ...process.env, SMOKE7_ROOT: ROOT, ELECTRON_DISABLE_SECURITY_WARNINGS: '1' },
  stdio: ['ignore', 'pipe', 'pipe']
});

let output = '';
child.stdout.on('data', (c) => { output += c.toString(); });
child.stderr.on('data', (c) => { output += c.toString(); });

const exitCode = await new Promise((resolve) => {
  const timer = setTimeout(() => {
    child.kill();
    resolve(null);
  }, 150000);
  child.on('close', (code) => {
    clearTimeout(timer);
    resolve(code);
  });
});

if (!fs.existsSync(resultFile)) {
  process.stderr.write(output.slice(-4000));
  fail(`driver produced no result (exit ${exitCode})`);
}

const report = JSON.parse(fs.readFileSync(resultFile, 'utf8'));
if (!report.ok) {
  process.stderr.write(JSON.stringify(report, null, 2) + '\n');
  process.stderr.write(output.slice(-2000) + '\n');
  fail(`renderer stage failed: ${report.stage}`);
}
if (report.errorLog && report.errorLog.length) {
  process.stderr.write(JSON.stringify(report.errorLog, null, 2) + '\n');
  fail('uncaught errors while driving the app');
}
if (exitCode !== 0) fail(`driver exited ${exitCode}`);
if (!report.wizard || !report.wizard.opened) fail('first-run wizard did not open');if (report.wizard.pages !== 4) fail(`wizard has ${report.wizard.pages} steps, expected 4`);
if (report.wizard.finalHidden.join(',') !== '4') fail('wizard did not reach the final step');
const checks = report.wizard.checkText || [];
const domainCheck = checks.find((c) => c.startsWith('wz-domain-check=')) || '';
if (!domainCheck) fail('wizard reported no domain check');
if (domainCheck.includes('|wizard-check bad')) fail(`wizard domain check failed: ${domainCheck}`);
if (!/(wizard-check ok|wizard-check warn)/.test(domainCheck)) {
  fail(`wizard domain check did not validate: ${domainCheck}`);
}

if (!report.devicecode) fail('device-code pane was not exercised');
if (!report.devicecode.code) fail('device-code pane rendered no code');
if (report.devicecode.list < 1) fail('device-code session did not appear in the list');
if (!/\d\d:\d\d/.test(report.devicecode.countdown)) fail(`countdown not rendered: ${report.devicecode.countdown}`);

process.stdout.write(
  `SMOKE-7-PASS sessions=${report.sessions.length} hostTag=${report.hostTagged} ` +
  `secureTag=${report.secureTagged} jsonKeys=${report.exports.jsonKeys.length} ` +
  `cookies=${report.exports.cookies} liveCookies=${report.exports.liveCookies} ` +
  `editor=${report.editor.name}/${report.editor.bytes}B wizard=${report.wizard.steps || 4}steps ` +
  `warnings=${report.warnings.count}(${report.warnings.codes.join(',')}) ` +
  `devicecode=${report.devicecode.code}\n`
);
process.exit(0);
