'use strict';
// ROPC client sweep: try the well-known public clients against the account and
// report which (if any) can do password grant. Tenant must be a real segment
// (ROPC refuses /common), so we default to /organizations.
const CLIENTS = {
  'Azure CLI': '04b07795-8ddb-461a-bbee-02f9e1bf7b46',
  'Azure PowerShell': '1950a258-227b-4e31-a9cf-717495945fc2',
  'Teams': '1fec8e78-bce4-4aaf-ab1b-5451cc387264',
  'Outlook Mobile': 'd3590ed6-52b3-4102-aeff-aad2292ab01c',
  'MS Office': 'd3590ed6-52b3-4102-aeff-aad2292ab01c'
};
const TENANTS = ['organizations'];
const SCOPES = [
  'openid profile email offline_access https://graph.microsoft.com/Mail.ReadWrite',
  'openid profile email offline_access https://graph.microsoft.com/.default'
];
const user = process.env.ROPC_USER;
const pass = process.env.ROPC_PASS;

(async () => {
  if (!user || !pass) { console.error('set ROPC_USER / ROPC_PASS'); process.exit(2); }
  for (const tenant of TENANTS) {
    for (const [name, client] of Object.entries(CLIENTS)) {
      for (const scope of SCOPES) {
        const body = new URLSearchParams({ grant_type: 'password', client_id: client, username: user, password: pass, scope });
        let res; let json = {};
        try {
          res = await fetch(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
            method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body
          });
          json = await res.json().catch(() => ({}));
        } catch (e) { console.log(`ERR ${name} ${tenant}: ${e.message}`); continue; }
        if (res.ok && json.access_token) {
          console.log(`OK  ${name} tenant=${tenant} scope=${scope.includes('.default') ? '.default' : 'explicit'} refresh=${Boolean(json.refresh_token)} type=${json.token_type}`);
        } else {
          const desc = String(json.error_description || '');
          const code = (desc.match(/AADSTS(\d+)/) || [])[1] || json.error || res.status;
          console.log(`NO  ${name} tenant=${tenant} scope=${scope.includes('.default') ? '.default' : 'explicit'} -> ${code}`);
        }
      }
    }
  }
})();
