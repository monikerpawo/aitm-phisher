'use strict';
// ROPC + mail proof: get a token by password, then actually read mail with it.
// Confirms the browserless path is not just a token, but a usable capture.
const TENANT = process.env.ROPC_TENANT || 'organizations';
const CLIENT = process.env.ROPC_CLIENT_ID || '04b07795-8ddb-461a-bbee-02f9e1bf7b46';
const SCOPE = process.env.ROPC_SCOPE || 'openid profile email offline_access https://graph.microsoft.com/.default';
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
  if (!res.ok || !json.access_token) {
    console.log('TOKEN_FAIL', res.status, JSON.stringify(json).slice(0, 300)); process.exit(1);
  }
  const c = json.id_token ? claims(json.id_token) : {};
  console.log('TOKEN_OK', JSON.stringify({
    upn: c.preferred_username || c.upn || null,
    type: json.token_type, refresh: Boolean(json.refresh_token),
    granted_scope: json.scope
  }));
  const g = await fetch('https://graph.microsoft.com/v1.0/me/messages?$top=3&$select=subject,from,receivedDateTime', {
    headers: { authorization: `Bearer ${json.access_token}` }
  });
  const gj = await g.json().catch(() => ({}));
  if (g.ok) {
    console.log('MAIL_OK', (gj.value || []).map((m) => `${(m.from && m.from.emailAddress && m.from.emailAddress.address) || '?'} :: ${m.subject}`).join(' | ') || '(empty mailbox)');
  } else {
    console.log('MAIL_FAIL', g.status, JSON.stringify(gj).slice(0, 200));
  }
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
