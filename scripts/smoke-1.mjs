'use strict';

// Phase 1 smoke: the packaged executable exists, is a real PE file, and the
// unpacked app carries the renderer + main entry points it needs to boot.

import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');

function fail(msg) {
  process.stderr.write(`SMOKE-1-FAIL: ${msg}\n`);
  process.exit(1);
}

// Minimal asar reader: uint32 header sizes at 4 and 12, JSON at offset 16.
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

if (!fs.existsSync(DIST)) fail('dist/ missing; run npm run build');

const exes = fs.readdirSync(DIST).filter((f) => f.toLowerCase().endsWith('.exe'));
if (exes.length === 0) fail(`no .exe in ${DIST}`);

const preferred = exes.find((f) => f.toLowerCase().includes('setup')) || exes[0];
const installer = path.join(DIST, preferred);

const st = fs.statSync(installer);
if (st.size < 30 * 1024 * 1024) fail(`installer too small: ${st.size} bytes`);

const magic = Buffer.alloc(2);
const fd = fs.openSync(installer, 'r');
fs.readSync(fd, magic, 0, 2, 0);
fs.closeSync(fd);
if (magic[0] !== 0x4d || magic[1] !== 0x5a) fail('installer is not a PE (MZ) binary');

const unpacked = path.join(DIST, 'win-unpacked');
if (!fs.existsSync(unpacked)) fail('win-unpacked/ missing');

const appExe = path.join(unpacked, 'AitM Phisher.exe');
if (!fs.existsSync(appExe)) fail('win-unpacked/AitM Phisher.exe missing');

const asar = path.join(unpacked, 'resources', 'app.asar');
if (!fs.existsSync(asar)) fail('resources/app.asar missing');

const entries = asarEntries(asar);
const must = [
  'package.json',
  'src/main/index.js',
  'src/renderer/index.html',
  'src/renderer/app.js',
  'src/renderer/app.css',
  'src/renderer/preload.js'
];
for (const need of must) {
  if (!entries.includes(need)) fail(`asar missing ${need}`);
}

// Main entry declared in package.json must resolve inside the asar.
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
if (entries.includes(pkg.main) === false) fail(`package.json main ${pkg.main} not in asar`);

const leaks = entries.filter((e) => e.startsWith('src/') && /\.(md|map|test\.js)$/.test(e));
if (leaks.length) fail(`junk in asar: ${leaks.join(', ')}`);

process.stdout.write(
  `SMOKE-1-PASS installer=${path.basename(installer)} size=${(st.size / 1048576).toFixed(1)}MB ` +
  `asarFiles=${entries.length}\n`
);
process.exit(0);
