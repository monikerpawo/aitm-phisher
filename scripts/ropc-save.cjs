'use strict';
// ROPC capture + save: the browserless path. Gets tokens by password, reads the
// inbox to prove they work, and writes the full record to .tmp/captures/.
//
// Env: ROPC_USER, ROPC_PASS (required); ROPC_CLIENT_ID, ROPC_TENANT, ROPC_SCOPE.
const fs = require('fs');
const path = require('path');
const OUT = path.resolve(process.env.ROPC_OUT || path.join(__dirname, '..', '.tmp', 'captures'));

const TENANT = process.env.ROPC_TENANT || 'organizations';
const CLIENT = process.env.ROPC_CLIENT_ID || '1fec8e78-bce4-4aaf-ab1b-5451cc387264'; // Teams
const SCOPE = process.env.ROPC_SCOPE || 'openid profile email offline_access https://graph.microsoft.com/Mail.ReadWrite';
const user = process.env.ROPC_USER;
const pass = process.env.ROPC_PASS;

function claims(t) { try { return JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString('utf8')); } catch (e) { return {}; } }

(async () => {
  if (!user || !pass) { console.error('set ROPC_USER / ROPC_PASS'); process.exit(2); }
  const body = new URLSearchParams({ grant_type: 'password', client_id: CLIENT, username: user, password: pass, scope: SCOPE });
  const res = await fetch(`https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok || !json.access_token) { console.log('ROPC_FAIL', res.status, JSON.stringify(json).slice(0, 300)); process.exit(1); }

  const c = json.id_token ? claims(json.id_token) : {};
  const upn = c.preferred_username || c.upn || user;
  const mail = await fetch('https://graph.microsoft.com/v1.0/me/messages?$top=5&$select=subject,from,receivedDateTime', {
    headers: { authorization: `Bearer ${json.access_token}` }
  }).then((r) => r.json()).catch(() => ({}));

  fs.mkdirSync(OUT, { recursive: true });
  const file = path.join(OUT, `${upn.replace(/[^a-z0-9@.]/gi, '_')}.ropc.json`);
  fs.writeFileSync(file, JSON.stringify({
    method: 'ropc', at: new Date().toISOString(), upn, tenant: TENANT, client_id: CLIENT, scope: SCOPE,
    token_type: json.token_type, expires_in: json.expires_in,
    scope_granted: json.scope, access_token: json.access_token, refresh_token: json.refresh_token || null,
    id_token: json.id_token || null
  }, null, 2));

  console.log('ROPC_CAPTURED', JSON.stringify({ upn, refresh: Boolean(json.refresh_token), type: json.token_type, expired_in: json.expires_in }));
  console.log('MAIL', (mail.value || []).map((m) => m.subject).slice(0, 3).join(' | ') || '(none)');
  console.log('SAVED', file);
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
