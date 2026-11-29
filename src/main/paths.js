'use strict';

// Where an install keeps its writable data (setup.json, sqlite, certs).
//
// Electron uses the OS app-data dir; the headless scripts/service share this
// resolver so they read and write the SAME place. Windows keeps the existing
// `%APPDATA%\Sable`; Linux uses `$SABLE_HOME` or `$XDG_CONFIG_HOME`.

const os = require('os');
const path = require('path');

function dataRoot() {
  if (process.env.SABLE_HOME) return process.env.SABLE_HOME;
  if (process.platform === 'win32' && process.env.APPDATA) {
    return path.join(process.env.APPDATA, 'Sable');
  }
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(base, 'sable');
}

function dataDir() { return path.join(dataRoot(), 'data'); }
function certDir() { return path.join(dataRoot(), 'certs'); }

module.exports = { dataRoot, dataDir, certDir };
