'use strict';

// Where an install keeps its writable data (setup.json, sqlite, certs).
//
// Electron uses the OS app-data dir; the headless scripts/service share this
// resolver so they read and write the SAME place. Windows keeps the existing
// `%APPDATA%\AitM Phisher`; Linux uses `$AITM_HOME` or `$XDG_CONFIG_HOME`.

const os = require('os');
const path = require('path');

function dataRoot() {
  if (process.env.AITM_HOME) return process.env.AITM_HOME;
  if (process.platform === 'win32' && process.env.APPDATA) {
    return path.join(process.env.APPDATA, 'AitM Phisher');
  }
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(base, 'aitm-phisher');
}

function dataDir() { return path.join(dataRoot(), 'data'); }
function certDir() { return path.join(dataRoot(), 'certs'); }

module.exports = { dataRoot, dataDir, certDir };
