'use strict';

// Per-target SSO cookie names that mean "the mailbox will open". Shared by the
// dashboard's READY badge and by the burn/drain reporter so a session is judged
// the same way in both places. Keyed by phishlet so Yahoo (A1/A1S/T/Y) and
// Google aren't judged by the Microsoft ESTSAUTH set.
const READY_NAMES = {
  microsoft: ['ESTSAUTH', 'ESTSAUTHPERSISTENT', 'ESTSAUTHLIGHT'],
  yahoo: ['A1', 'A1S', 'T', 'Y'],
  google: ['SAPISID', '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PSIDTS']
};

function readyNames(phishlet) {
  return READY_NAMES[phishlet] || READY_NAMES.microsoft;
}

// A cookie jar is ready when it carries any of the target's SSO cookies.
function isReady(cookies, phishlet) {
  if (!Array.isArray(cookies) || cookies.length === 0) return false;
  const want = new Set(readyNames(phishlet).map((n) => String(n).toLowerCase()));
  return cookies.some((c) => c && want.has(String(c.name).toLowerCase()));
}

module.exports = { READY_NAMES, readyNames, isReady };
