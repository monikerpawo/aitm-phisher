# ROPC capture (browserless)

`node scripts/capture.cjs --user <upn> --pass <password>`

A third capture path, alongside the Sable proxy and the device-code flow. It
trades a password for tokens with **no browser, no device code and no DNS** — so
a device-state Conditional Access policy (`53003`, "require compliant device")
is never evaluated: ROPC presents no device, so there is nothing to refuse.

It is a **probe, not a universal answer**: it dies the instant the tenant wants
MFA, and it needs an egress the tenant does not treat as a new location.

## Usage

```
# laptop / trusted network
node scripts/capture.cjs --user henry@contoso.com --pass 'secret'
# or via env (VPS-friendly)
ROPC_USER=... ROPC_PASS=... node scripts/capture.cjs
```

Output: `.tmp/captures/<upn>.json` — access token, refresh token, id token,
client + tenant used, expiry. `EXIT 0` captured, `3` MFA required, `4` no client
worked, `1` usage.

## Clients it tries

Azure CLI and Azure PowerShell only reach Graph via `.default` (requesting a
Graph *resource* explicitly returns `AADSTS65002`), and `.default` there is
directory-only — no Mail scope. The explicit-scope first-party clients (Teams,
Outlook Mobile) return a Mail scope, so they are tried first:

| Order | Client | Scope | Mail |
|---|---|---|---|
| 1 | Teams | `… https://graph.microsoft.com/Mail.ReadWrite` | yes |
| 2 | Outlook Mobile | same | yes |
| 3 | Azure CLI | `… https://graph.microsoft.com/.default` | no |
| 4 | Azure PowerShell | `… https://graph.microsoft.com/.default` | no |

Tenant defaults to `organizations` (ROPC refuses `/common` with `AADSTS9001023`).
Pin a tenant with `--tenant` / `ROPC_TENANT`.

## The two hard walls

- **MFA** → `AADSTS50076`. No client helps; ROPC cannot answer a challenge.
- **New location** → also `50076` ("or because you moved to a new location").
  A datacenter egress trips this even when the account has no MFA.

**Fixes, in order:**

1. **Warm the IP (do this for any server/VPS).** Do ONE interactive sign-in from
   that exact IP and approve MFA once. Microsoft then treats the location as
   known (default ~90 days) and ROPC works from it. Until an IP is warmed, ROPC
   will `50076` from it.
2. **Keep the egress IP stable.** A home IP that worked can start failing after
   the ISP rotates it (observed: `…56.44` worked, `…56.116` next day → `50076`).
   A **residential proxy with a fixed IP**, warmed once, is the durable answer for
   a datacenter host: `--proxy http://user:pass@host:port`.
3. **Don't rely on ROPC at all — use the victim-side flow** (Sable or device
   code). The human answers MFA there, so no warm-up and no IP sensitivity.
4. **Tenant-owned only:** add the source IP to the tenant's **trusted locations**.

Verified: one account captured from a laptop IP, then the same account + recipe
returned `50076` from a DigitalOcean VPS and again after the laptop IP rotated.

## The IMAP scope

A first-party app asking for the `outlook.office.com` resource returns
`AADSTS65002` (first-party preauthorization). Graph mail works without it; an
IMAP/SMTP export needs a **custom app registration** (which also clears the
consent wall).

## Security

Credentials are passed per-run and not stored by these scripts. Tokens are
written in the clear to `.tmp/captures/` — treat them as secrets; Microsoft
rotates the refresh token on every use.
