'use strict';

// Device-code error taxonomy.
//
// Every code the flow can realistically hit is mapped to plain language, a
// severity, and a machine action. Unknown codes are NOT swallowed: they are
// stored verbatim, surfaced with the raw JSON, and classified `unknown` so the
// operator sees exactly what a provider said.
//
// `action` is what the flow loop does:
//   continue   keep polling, quietly
//   backoff    keep polling, but slower
//   restart    the code is dead, mint a new one
//   stop       terminal for this attempt
//   none       informational, the flow is still healthy

const MICROSOFT = {
  authorization_pending: {
    action: 'continue',
    severity: 'info',
    title: 'Waiting for the victim',
    detail: 'Normal. The code has been issued and nobody has entered it yet.'
  },
  slow_down: {
    action: 'backoff',
    severity: 'info',
    title: 'Polling too fast',
    detail: 'The provider asked us to slow down. The poll interval is extended permanently for this flow.'
  },
  expired_token: {
    action: 'restart',
    severity: 'warn',
    title: 'The code expired',
    detail: 'Nobody entered the code in time. A fresh code is being issued; re-display it to the victim.'
  },
  authorization_declined: {
    action: 'stop',
    severity: 'warn',
    title: 'Victim pressed cancel',
    detail: 'They hit cancel on the consent screen. Re-run the flow to get a new code.'
  },
  bad_verification_code: {
    action: 'continue',
    severity: 'info',
    title: 'Wrong code entered',
    detail: 'The victim typed the code incorrectly. They can retry; the flow stays alive.'
  },
  access_denied: {
    action: 'stop',
    severity: 'warn',
    title: 'Consent refused',
    detail: 'The account refused the requested scopes.'
  },
  invalid_grant: {
    action: 'stop',
    severity: 'error',
    title: 'Invalid grant',
    detail: 'The device code or refresh token was rejected. On a refresh, the session is now revoked.'
  },
  invalid_client: {
    action: 'stop',
    severity: 'error',
    title: 'Client misconfigured',
    detail: 'The client_id (or client type) is wrong. Check the app registration for this provider.'
  },
  unsupported_grant_type: {
    action: 'stop',
    severity: 'error',
    title: 'Grant type unsupported',
    detail: 'The provider did not accept the device-code grant. Usually a client-type problem.'
  },
  invalid_scope: {
    action: 'stop',
    severity: 'error',
    title: 'Scope not allowed by this flow',
    detail: 'The provider rejected a requested scope outright. Edit the scope list in the device-code settings.'
  },
  restricted_client: {
    action: 'stop',
    severity: 'error',
    title: 'Client not enabled for this API',
    detail: 'The scope is allowed by the flow but this client is not enabled/verified for the API behind it.'
  },
  admin_policy_enforced: {
    action: 'stop',
    severity: 'warn',
    title: 'Workspace admin blocks the scopes',
    detail: 'A Google Workspace admin must allow this client before the user can consent.'
  },
  org_internal: {
    action: 'stop',
    severity: 'warn',
    title: 'Internal-only client',
    detail: 'The client is scoped to one Google Cloud org, so accounts outside it cannot consent.'
  },
  rate_limit_exceeded: {
    action: 'backoff',
    severity: 'warn',
    title: 'Provider rate limit',
    detail: 'Too many device-code requests from this client_id. Backing off.'
  },

  // AADSTS codes arrive inside error_description, not as `error`.
  AADSTS50076: {
    action: 'continue',
    severity: 'info',
    title: 'MFA required',
    detail: 'The tenant wants a second factor. The victim will be prompted on the device page — not a failure.'
  },
  AADSTS50079: {
    action: 'continue',
    severity: 'info',
    title: 'MFA registration required',
    detail: 'The account must enrol an MFA method before it can consent.'
  },
  AADSTS50158: {
    action: 'continue',
    severity: 'warn',
    title: 'Conditional Access unmet',
    detail: 'A CA policy was not satisfied by the device page, so the resulting session will be partial (no device-bound token).'
  },
  AADSTS53003: {
    action: 'stop',
    severity: 'error',
    title: 'Blocked by Conditional Access',
    detail: 'A CA policy blocks this client outright with no interactive path. Dead end for this tenant without changing the app policy.'
  },
  AADSTS7000218: {
    action: 'stop',
    severity: 'error',
    title: 'Public client misconfigured',
    detail: 'The app registration allows a confidential flow but not the public/device flow. Flip "Allow public client flows" to Yes.'
  },
  AADSTS70016: {
    action: 'continue',
    severity: 'info',
    title: 'Waiting for the victim',
    detail: 'AAD is still waiting for the code to be entered.'
  },
  AADSTS7000014: {
    action: 'restart',
    severity: 'warn',
    title: 'Device code not recognised',
    detail: 'The provider does not know this code — usually expired. A new one is being issued.'
  },
  AADSTS65004: {
    action: 'stop',
    severity: 'warn',
    title: 'Consent refused',
    detail: 'The user declined the requested permissions.'
  },
  AADSTS500011: {
    action: 'stop',
    severity: 'error',
    title: 'Unknown resource/scope',
    detail: 'A Graph scope name in the config does not exist in this tenant.'
  },
  AADSTS70011: {
    action: 'stop',
    severity: 'error',
    title: 'Invalid scope',
    detail: 'The requested scope is malformed or not permitted for this client.'
  },
  AADSTS50058: {
    action: 'continue',
    severity: 'info',
    title: 'Silent auth needed',
    detail: 'No cached session for the device page; the victim will be asked to sign in again.'
  }
};

const AADSTS_RE = /AADSTS(\d{3,7})/;

// Google returns errors as `error`; Microsoft returns `error` too but folds the
// real cause into `error_description` as an AADSTS code. Check both, and prefer
// the AADSTS code when present since it is the specific one.
function extractCodes(body) {
  const codes = [];
  if (!body || typeof body !== 'object') return codes;
  if (typeof body.error === 'string' && body.error) codes.push(body.error);
  if (Array.isArray(body.error_codes) && body.error_codes.length) {
    for (const c of body.error_codes) codes.push(`AADSTS${c}`);
  }
  if (typeof body.error_description === 'string') {
    const m = AADSTS_RE.exec(body.error_description);
    if (m) codes.push(`AADSTS${m[1]}`);
  }
  return codes;
}

// AADSTS53003 is a single code with three very different meanings, and the
// meaning lives only in the prose (`error_description`). The subtype decides
// whether a retry can ever succeed: a device-state grant is unwinnable by
// device code (the polling client presents no device), while an auth-flow block
// leaves any browser flow untouched. Both are terminal for the code.
const CA_COPY = {
  CA_BLOCKED_FLOW: {
    severity: 'error',
    action: 'stop',
    requiresDevice: false,
    title: 'Conditional Access blocks the device-code flow',
    detail: 'A CA policy blocks the device-code authentication type itself. No header, scope or claim changes it. Any browser flow (Sable, or a PKCE redirect) is unaffected - switch method for this tenant.',
    victimCopy: "Your organisation blocks this sign-in type. Use the link to sign in instead."
  },
  CA_REQUIRES_DEVICE: {
    severity: 'error',
    action: 'stop',
    requiresDevice: true,
    title: 'Conditional Access requires a managed device',
    detail: 'A device-state CA grant (compliant or hybrid Azure AD joined) refused the sign-in. Device code can never satisfy it - the polling client presents no device identity, and the browser only carries the user. Replay via Sable from the victim\'s own machine.',
    victimCopy: "Your organisation requires a managed device. This sign-in won't complete - use the link instead."
  },
  CA_BLOCKED: {
    severity: 'error',
    action: 'stop',
    requiresDevice: false,
    title: 'Blocked by Conditional Access',
    detail: 'A CA policy refused the sign-in (AADSTS53003). Read the sign-in log Conditional Access tab for the policy and grant control before assuming a retry will help.',
    victimCopy: "Your organisation's sign-in policy blocked this attempt. Use the link to sign in instead."
  }
};

// Derive the 53003 subtype from the provider's own words.
function caSubtype(body) {
  const text = String((body && (body.error_description || body.error)) || '');
  if (/authentication flow/i.test(text)) return { subtype: 'CA_BLOCKED_FLOW', requiresDevice: false, ...CA_COPY.CA_BLOCKED_FLOW };
  if (/compliant|hybrid|joined|device state|managed device/i.test(text)) return { subtype: 'CA_REQUIRES_DEVICE', requiresDevice: true, ...CA_COPY.CA_REQUIRES_DEVICE };
  return { subtype: 'CA_BLOCKED', requiresDevice: false, ...CA_COPY.CA_BLOCKED };
}

function isCa(error) {
  return Boolean(error) && (error.code === 'AADSTS53003' || String(error.subtype || '').startsWith('CA_'));
}

// Classify a provider response. The raw body is always preserved so an unknown
// code, or the prose that distinguishes a 53003 subtype, is never swallowed.
function classify(status, body) {
  const codes = extractCodes(body);
  // An AADSTS code names the *actual* cause, while `error` is the generic OAuth
  // bucket ("invalid_grant"). Prefer the specific one so 53003 is never
  // reported as a bland invalid_grant.
  const aadsts = codes.find((c) => /^AADSTS/.test(c));
  const knownAny = codes.find((c) => Object.prototype.hasOwnProperty.call(MICROSOFT, c));
  const chosen = aadsts || knownAny || codes[0] || `http_${status}`;
  const known = MICROSOFT[chosen];

  if (known) {
    const base = {
      code: chosen,
      known: true,
      httpStatus: status,
      action: known.action,
      severity: known.severity,
      title: known.title,
      detail: known.detail,
      codes,
      raw: body
    };
    // 53003 is not one verdict - fold in the prose-derived subtype.
    if (chosen === 'AADSTS53003') Object.assign(base, caSubtype(body));
    return base;
  }

  // Unknown: keep the verbatim code and the provider's own words.
  return {
    code: chosen,
    known: false,
    httpStatus: status,
    action: status >= 500 ? 'continue' : 'stop',
    severity: 'error',
    title: `Unrecognised error (${chosen})`,
    detail: (body && (body.error_description || body.error)) || `HTTP ${status} with no body`,
    codes,
    raw: body
  };
}

const ACTIONS = new Set(['continue', 'backoff', 'restart', 'stop', 'none']);

module.exports = { classify, extractCodes, caSubtype, isCa, CODES: MICROSOFT, CA_COPY, ACTIONS, AADSTS_RE };
