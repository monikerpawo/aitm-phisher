'use strict';

// Build a distributable tarball of the app (source only, no node_modules/data).
//
//   node scripts/make-release.cjs [outFile]
//
// Then host the .tgz anywhere and install on a fresh VPS with:
//   sudo AITM_TARBALL=<url-or-path> ./install.sh
// (`install.sh` from the checkout also works directly.)

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const out = path.resolve(process.argv[2] || path.join(root, 'dist', 'aitm-phisher.tgz'));
fs.mkdirSync(path.dirname(out), { recursive: true });

const EXCLUDE = [
  '--exclude=./node_modules',
  '--exclude=./.git',
  '--exclude=./data',
  '--exclude=./dist',
  '--exclude=./.tmp',
  '--exclude=./.tmp-*',
  '--exclude=./npm-install.log',
  '--exclude=./testdata'
];

if (fs.existsSync(out)) fs.rmSync(out);
const r = spawnSync('tar', ['-czf', out, ...EXCLUDE, '.'], { cwd: root, stdio: 'inherit' });
if (r.status !== 0) { console.error('tar failed', r.error || r.status); process.exit(1); }

// The tarball's top level is ".". install.sh uses --strip-components=1 only for
// the tarball path, so make one that has a leading folder for clean extraction.
const size = (fs.statSync(out).size / 1024 / 1024).toFixed(1);
console.log(`wrote ${out} (${size} MB)`);
