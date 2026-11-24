'use strict';

// Provider definitions for the device-code flow.
//
// Every endpoint and field name here was verified against the live providers,
// and three findings shape the file:
//
//  1. Microsoft returns `verification_uri`; Google returns `verification_url`.
//     Both are read.
//  2. Google's device flow only accepts a client of type "TVs and Limited Input
//     devices". A web/desktop client id is rejected with `invalid_client:
//     Invalid client type`, which reads like a bad id but is a bad *type*.
//  3. Google's device flow enforces a scope allow-list: openid, email, profile,
//     and (client permitting) drive/youtube scopes. `https://mail.google.com/`
//     and every `gmail.*` scope are rejected with `invalid_scope: Invalid
//     device flow scope`. The whole request 400s, so asking for a Gmail scope
//     alongside the working ones breaks the flow — hence the default list here
//     excludes them, and `scopeNote` says so out loud.
//
// Microsoft has no such allow-list, so its default scopes cover Graph, IMAP and
// SMTP, which makes the XOAUTH2 export genuinely usable.

const MICROSOFT = {
  id: 'microsoft',
  label: 'Microsoft 365',
  logoText: 'Microsoft',
  accent: '#0067b8',
  // `common` accepts work/school and personal accounts. An operator can pin a
  // tenant by editing the config.
  tenant: 'common',
  deviceEndpoint: () => `https://login.microsoftonline.com/${MICROSOFT.tenant}/oauth2/v2.0/devicecode`,
  tokenEndpoint: () => `https://login.microsoftonline.com/${MICROSOFT.tenant}/oauth2/v2.0/token`,
  scopes: [
    'openid',
    'profile',
    'email',
    'offline_access',
    'https://graph.microsoft.com/Mail.ReadWrite',
    'https://graph.microsoft.com/Files.Read',
    'https://outlook.office.com/IMAP.AccessAsUser.All',
    'https://outlook.office.com/SMTP.Send'
  ],
  defaultClientId: '04b07795-8ddb-461a-bbee-02f9e1bf7b46',
  defaultClientSecret: '',
  requiresSecret: false,
  verificationUriFields: ['verification_uri', 'verification_url'],
  userCodeField: 'user_code',
  deviceCodeField: 'device_code',
  intervalField: 'interval',
  expiresField: 'expires_in',
  mailApi: {
    label: 'Microsoft Graph',
    listUrl: 'https://graph.microsoft.com/v1.0/me/messages?$top=25&$select=subject,from,receivedDateTime,bodyPreview,id',
    messageUrl: (id) => `https://graph.microsoft.com/v1.0/me/messages/${encodeURIComponent(id)}?$select=subject,from,receivedDateTime,body,bodyPreview`,
    webmail: 'https://outlook.office.com/mail/',
    idTokenClaims: ['preferred_username', 'upn', 'email', 'unique_name']
  },
  imap: {
    host: 'outlook.office365.com',
    imapPort: 993,
    smtpHost: 'smtp.office365.com',
    smtpPort: 587,
    auth: 'XOAUTH2',
    scopeNote: 'Requires the IMAP.AccessAsUser.All and SMTP.Send scopes (included by default).'
  },
  instructions: [
    'Open the verification page on any device.',
    'Enter the code shown below.',
    'Sign in and approve the request.',
    'Come back here — this page updates itself.'
  ],
  scopeNote: 'Graph mail/files plus IMAP and SMTP, so the exported config can send and receive.'
};

const GOOGLE = {
  id: 'google',
  label: 'Google Workspace',
  logoText: 'Google',
  accent: '#1a73e8',
  deviceEndpoint: () => 'https://oauth2.googleapis.com/device/code',
  tokenEndpoint: () => 'https://oauth2.googleapis.com/token',
  scopes: [
    'openid',
    'email',
    'profile',
    'offline_access'
  ],
  // A public TV-type client. Google requires the secret on the token call for
  // this client type even though it is a "public" client.
  defaultClientId: '861556708454-d6dlm3lh05idd8npek18k6be8ba3oc68.apps.googleusercontent.com',
  defaultClientSecret: 'SboVhoG9s0rNafixCSGGKXAT',
  requiresSecret: true,
  verificationUriFields: ['verification_url', 'verification_uri'],
  userCodeField: 'user_code',
  deviceCodeField: 'device_code',
  intervalField: 'interval',
  expiresField: 'expires_in',
  mailApi: {
    label: 'Gmail API',
    listUrl: 'https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=25',
    messageUrl: (id) => `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=full`,
    webmail: 'https://mail.google.com/',
    idTokenClaims: ['email', 'preferred_username']
  },
  imap: {
    host: 'imap.gmail.com',
    imapPort: 993,
    smtpHost: 'smtp.gmail.com',
    smtpPort: 587,
    auth: 'XOAUTH2',
    scopeNote: 'Gmail IMAP/SMTP needs https://mail.google.com/, which the device flow rejects — see DEVICECODE.md.'
  },
  instructions: [
    'Open the verification page on any device.',
    'Enter the code shown below.',
    'Sign in and press Allow.',
    'Come back here — this page updates itself.'
  ],
  scopeNote:
    'Device flow accepts only openid/email/profile (plus Drive/YouTube if the client is enabled). ' +
    'Gmail and Gmail-IMAP scopes are rejected outright, so Gmail reads need a client where they are allowed.'
};

const PROVIDERS = { microsoft: MICROSOFT, google: GOOGLE };

function getProvider(name) {
  const p = PROVIDERS[String(name || '').toLowerCase()];
  if (!p) throw new Error(`unknown device-code provider: ${name}`);
  return p;
}

function endpoints(provider) {
  return {
    device: typeof provider.deviceEndpoint === 'function' ? provider.deviceEndpoint() : provider.deviceEndpoint,
    token: typeof provider.tokenEndpoint === 'function' ? provider.tokenEndpoint() : provider.tokenEndpoint
  };
}

// Normalise whatever the provider called the fields into one shape.
function normaliseDeviceResponse(provider, body) {
  const pick = (fields, fallback) => {
    for (const f of [].concat(fields)) if (body[f] !== undefined) return body[f];
    return fallback;
  };
  return {
    userCode: pick(provider.userCodeField, null),
    deviceCode: pick(provider.deviceCodeField, null),
    verificationUri: pick(provider.verificationUriFields, null),
    intervalSeconds: Number(pick(provider.intervalField, 5)) || 5,
    expiresInSeconds: Number(pick(provider.expiresField, 900)) || 900,
    message: body.message || null
  };
}

// Scheme-stripped form for display, per Google's own guidance.
function shortLink(uri) {
  return String(uri || '').replace(/^https?:\/\//i, '');
}

function scopeString(provider, extra = []) {
  return [...provider.scopes, ...extra].join(' ');
}

module.exports = {
  PROVIDERS,
  MICROSOFT,
  GOOGLE,
  getProvider,
  endpoints,
  normaliseDeviceResponse,
  shortLink,
  scopeString
};
