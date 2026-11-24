'use strict';
// Helper shared by tests that need unique listen ports per process.
const ROOT = require('path').resolve(__dirname, '..');
function portPair(offset = 0) {
  const base = 21000 + ((process.pid % 1500) * 4) + offset;
  return { httpPort: base, httpsPort: base + 1 };
}
module.exports = { portPair, ROOT };
