'use strict';

// Google OAuth 2.0 authorization-code capture ("consent lure").
//
// Google's hosted sign-in is unreachable through the proxy (BotGuard binds its
// token to window.location.origin, D55). OAuth sidesteps it: the victim is sent
// to the REAL accounts.google.com with our client_id and a redirect back to a
// host we own. Nothing is proxied, so BotGuard, DBSC and the TLS fingerprint do
// not apply; the trophies are an authorization code (spent here) and an offline
// refresh token.
//
// Scopes: `https://mail.google.com/` is what makes IMAP/SMTP XOAUTH2 work, and
// `gmail.readonly` drives the in-app reader through the Gmail API. `prompt=consent`
// plus `access_type=offline` is what guarantees a refresh token even for a
// returning user, who otherwise gets an access token only.

const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';

// Never ask for less than mail; a consent without mail scope is not worth the
// victim's click. `openid email profile` identifies the account.
const DEFAULT_SCOPES = [
  'openid',
  'email',
  'profile',
  'https://mail.google.com/',
  'https://www.googleapis.com/auth/gmail.readonly'
];

// Google caps `state` at 255 chars; ours is a random token, never user input.
function buildAuthUrl({ clientId, redirectUri, state, scopes, loginHint }) {
  if (!clientId) throw new Error('client_id required');
  if (!redirectUri) throw new Error('redirect_uri required');
  if (!state) throw new Error('state required');
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: (scopes && scopes.length ? scopes : DEFAULT_SCOPES).join(' '),
    access_type: 'offline',
    // Force the consent screen: without it a second visit returns no
    // refresh_token and the session dies with the access token.
    prompt: 'consent',
    include_granted_scopes: 'true',
    state
  });
  if (loginHint) params.set('login_hint', loginHint);
  return `${AUTH_ENDPOINT}?${params.toString()}`;
}

// Exchange the one-time code. Google requires the secret for a "Web
// application" client; the redirect_uri must be byte-identical to the one the
// authorize call used.
async function exchangeCode({ fetchImpl, clientId, clientSecret, redirectUri, code }) {
  const body = new URLSearchParams({
    code,
    client_id: clientId,
    client_secret: clientSecret || '',
    redirect_uri: redirectUri,
    grant_type: 'authorization_code'
  });
  const res = await fetchImpl(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: body.toString()
  });
  let json = null;
  try {
    json = await res.json();
  } catch (err) {
    json = null;
  }
  if (!res.ok || !json || json.error) {
    const error = (json && json.error) || `http_${res.status}`;
    const description = (json && json.error_description) || '';
    return { ok: false, error, description, status: res.status };
  }
  return {
    ok: true,
    tokens: {
      accessToken: json.access_token || '',
      refreshToken: json.refresh_token || '',
      idToken: json.id_token || '',
      tokenType: json.token_type || 'Bearer',
      scope: json.scope || '',
      expiresIn: Number(json.expires_in) || 0
    }
  };
}

// The token came from Google over TLS, so decoding (not verifying) the ID token
// is enough to learn which account consented.
function claimsFromIdToken(idToken) {
  if (typeof idToken !== 'string' || idToken.split('.').length < 2) return {};
  try {
    const payload = Buffer.from(
      idToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'),
      'base64'
    ).toString('utf8');
    const json = JSON.parse(payload);
    return json && typeof json === 'object' ? json : {};
  } catch (err) {
    return {};
  }
}

module.exports = {
  AUTH_ENDPOINT,
  TOKEN_ENDPOINT,
  DEFAULT_SCOPES,
  buildAuthUrl,
  exchangeCode,
  claimsFromIdToken
};
