'use strict';

// Seeds the writable phishlet directory from the copies bundled in the app,
// and keeps them current across an upgrade.
//
// The naive version of this ("copy if the directory is empty") means a new
// build ships fresh host maps for a moved IdP and every existing install keeps
// serving the stale ones — which is precisely the drift the runbook is about.
//
// So: record the hash of what we delivered in a manifest. On the next boot, a
// file is refreshed only when it is still byte-identical to what we delivered
// (the operator has not edited it) and the bundled version differs. An edited
// file is never clobbered, and both outcomes are reported so the seeder can
// tell the operator what it did.
//
// A legacy install (no manifest) is refreshed on the first run of this version:
// a stale host map is a worse default than losing an unrecorded edit, and from
// then on edits are preserved.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const MANIFEST = '.bundled.json';

function sha(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function phishletFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => /\.ya?ml$/i.test(f)).sort();
}

function readManifest(targetDir) {
  try {
    const raw = fs.readFileSync(path.join(targetDir, MANIFEST), 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && parsed.files ? parsed : { files: {} };
  } catch (err) {
    // Missing or corrupt: treat as a legacy install.
    return { files: {}, legacy: true };
  }
}

function writeManifest(targetDir, files) {
  const payload = { version: 1, writtenAt: new Date().toISOString(), files };
  const tmp = path.join(targetDir, `${MANIFEST}.tmp`);
  fs.writeFileSync(tmp, JSON.stringify(payload, null, 2));
  fs.renameSync(tmp, path.join(targetDir, MANIFEST));
}

// Returns { installed, refreshed, preserved, unchanged, legacy } with file names.
function seedPhishlets(targetDir, bundledDir) {
  const result = { installed: [], refreshed: [], preserved: [], unchanged: [], legacy: false };
  fs.mkdirSync(targetDir, { recursive: true });

  const bundled = phishletFiles(bundledDir);
  if (bundled.length === 0) return result;

  const manifest = readManifest(targetDir);
  result.legacy = Boolean(manifest.legacy);
  const next = { ...manifest.files };

  for (const name of bundled) {
    const target = path.join(targetDir, name);
    const bundledBuf = fs.readFileSync(path.join(bundledDir, name));
    const bundledSha = sha(bundledBuf);

    if (!fs.existsSync(target)) {
      fs.writeFileSync(target, bundledBuf);
      next[name] = bundledSha;
      result.installed.push(name);
      continue;
    }

    const currentSha = sha(fs.readFileSync(target));
    if (currentSha === bundledSha) {
      next[name] = bundledSha;
      result.unchanged.push(name);
      continue;
    }

    const delivered = manifest.files[name];
    const edited = delivered !== undefined && currentSha !== delivered;
    if (edited && !manifest.legacy) {
      // The operator changed this file; a newer bundle must not overwrite it.
      result.preserved.push(name);
      continue;
    }

    fs.writeFileSync(target, bundledBuf);
    next[name] = bundledSha;
    result.refreshed.push(name);
  }

  writeManifest(targetDir, next);
  return result;
}

module.exports = { seedPhishlets, MANIFEST, sha, phishletFiles };
