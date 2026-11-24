'use strict';

// Detection indicators + session score.
//
// The point of the score is to answer one question the operator actually cares
// about: "will this capture still work in an hour?" A refresh token and a plain
// bearer say yes. A DPoP-bound token, or a Conditional Access refusal, say no
// or "only here".
//
//   red    token is device-bound (DPoP) or CA blocked it — replay outside this
//          exact context will fail
//   amber  works, but degraded: no refresh token, or a CA policy went unmet
//   green  RT present, bearer token, no CA complaint
//
// Every input is recorded (not just the score) so a later reviewer can see why.

const RED = 'red';
const AMBER = 'amber';
const GREEN = 'green';

const RANK = { green: 0, amber: 1, red: 2 };

// Scopes whose absence materially limits the capture.
const MAIL_SCOPES = {
  microsoft: ['Mail.ReadWrite', 'Mail.Read', 'IMAP.AccessAsUser.All'],
  google: ['mail.google.com', 'gmail.readonly', 'gmail.modify']
};

function scopeGranted(scope, needles) {
  const text = String(scope || '').toLowerCase();
  return needles.some((n) => text.includes(n.toLowerCase()));
}

// `token` is the token-endpoint response. `caOutcome` comes from an error the
// flow already classified (AADSTS50158 / 53003), if any.
function assess({ provider, token, caOutcome = null, idToken = null }) {
  const indicators = {
    tokenType: token && token.token_type ? String(token.token_type) : 'unknown',
    dpop: Boolean(token && /dpop/i.test(String(token.token_type || ''))),
    hasRefreshToken: Boolean(token && token.refresh_token),
    refreshTokenRotates: provider === 'microsoft',
    scope: token && token.scope ? String(token.scope) : '',
    hasMailScope: false,
    caOutcome: caOutcome || null,
    idTokenPresent: Boolean(idToken),
    expiresIn: token && token.expires_in ? Number(token.expires_in) : null
  };

  indicators.hasMailScope = scopeGranted(indicators.scope, MAIL_SCOPES[provider] || []);

  const reasons = [];
  let score = GREEN;

  if (indicators.dpop) {
    score = RED;
    reasons.push('token_type is DPoP: the token is bound to a key pair, so it cannot be replayed as a plain bearer');
  }
  if (caOutcome === 'AADSTS53003') {
    score = RED;
    reasons.push('Conditional Access blocked the client (53003)');
  }
  if (!indicators.hasRefreshToken) {
    if (score !== RED) score = AMBER;
    reasons.push('no refresh_token returned: the capture dies when the access token expires');
  }
  if (caOutcome === 'AADSTS50158') {
    if (score !== RED) score = AMBER;
    reasons.push('Conditional Access was not met (50158): the session is partial');
  }
  if (!indicators.hasMailScope) {
    if (score !== RED) score = AMBER;
    reasons.push('no mail scope was granted, so the in-app reader and IMAP export will be refused');
  }
  if (score === GREEN && reasons.length === 0) {
    reasons.push('refresh token present, bearer token, mail scope granted');
  }

  return {
    score,
    reasons,
    indicators,
    // A red score is a warning, not a failure; the capture is still real.
    advice: score === RED
      ? 'Do not expect this token to work outside the captured context. Prefer the refresh token path where possible.'
      : score === AMBER
        ? 'Usable now, but re-capture sooner than usual.'
        : 'Healthy capture.'
  };
}

function worst(a, b) {
  return RANK[a] >= RANK[b] ? a : b;
}

module.exports = { assess, worst, RED, AMBER, GREEN, MAIL_SCOPES };
