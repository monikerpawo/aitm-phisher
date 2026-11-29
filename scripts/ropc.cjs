'use strict';
// ROPC probe: username + password, no browser, no device code.
//
// Why: ROPC is not subject to device-state CA (no device is ever presented), so
// it walks past "require compliant device". It dies on MFA with AADSTS50076, so
// it is a probe, not a universal answer.
//
// Env:
//   ROPC_USER / ROPC_PASS   the account (required)
//   ROPC_CLIENT_ID          default = Azure CLI public client
//   ROPC_TENANT             default = common
//   ROPC_SCOPE              default = identity + Graph mail + IMAP/SMTP
const CLIENT = process.env.ROPC_CLIENT_ID || '04b07795-8ddb-461a-bbee-02f9e1bf7b46';
const TENANT = process.env.ROPC_TENANT || 'common';
const SCOPE = process.env.ROPC_SCOPE ||
  'openid profile email offline_access https://graph.microsoft.com/Mail.ReadWrite https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send';
const user = process.env.ROPC_USER;
const pass = process.env.ROPC_PASS;

function upnFrom(idToken) {
  try {
    const p = JSON.parse(Buffer.from(idToken.split('.')[1], 'base64url').toString('utf8'));
    return p.preferred_username || p.upn || p.email || null;
  } catch (e) { return null; }
}

(async () => {
  if (!user || !pass) { console.error('set ROPC_USER / ROPC_PASS'); process.exit(2); }
  const body = new URLSearchParams({ grant_type: 'password', client_id: CLIENT, username: user, password: pass, scope: SCOPE });
  const res = await fetch(`https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body
  });
  const json = await res.json().catch(() => ({}));
  if (res.ok && json.access_token) {
    console.log('ROPC_OK', JSON.stringify({
      upn: json.id_token ? upnFrom(json.id_token) : null,
      token_type: json.token_type,
      has_refresh: Boolean(json.refresh_token),
      expires_in: json.expires_in,
      scope: json.scope
    }));
    process.exit(0);
  }
  const desc = String(json.error_description || json.error || '');
  const code = (desc.match(/AADSTS(\d+)/) || [])[1];
  console.log('ROPC_FAIL', res.status, code ? `AADSTS${code}` : '', JSON.stringify(json).slice(0, 400));
  process.exit(1);
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
