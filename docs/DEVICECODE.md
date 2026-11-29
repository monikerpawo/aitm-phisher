# Device-code capture

A second, independent capture path: no DNS, no certificate, no phishing page.
The victim opens the provider's *real* site, types a short code, and approves.
What comes back is a genuine OAuth grant — refresh token included.

Use it when:

- DNS is not available (the phish domain is not registered or delegated yet).
- The target already has a session and a normal Sable login would be a re-auth.
- You want **durable** access: the refresh token outlives the engagement and can
  be handed to a mail client that keeps refreshing on its own.
- The tenant is Conditional-Access heavy and you want to see exactly which
  policy fires (the error taxonomy tells you).

It shares only the database file, the session schema and the sidebar with the
proxy. It does not import the proxy, register a route, or need the HTTPS
listener — it works with an empty `phishlets/`.

---

## 1. App registration

### Entra ID (Microsoft)

1. **Entra admin center → App registrations → New registration.**
   - Name: anything (`device-code-capture`).
   - Supported account types: **Accounts in any organizational directory and
     personal Microsoft accounts** (this is what makes `common` work; pick a
     single-tenant option and set `tenant` in the config instead).
   - Redirect URI: leave empty. Device code does not use one.
2. **Authentication → Advanced settings → Allow public client flows → Yes.**
   This is the one that bites. Without it you get `AADSTS7000218` and the flow
   dies before the victim sees anything.
3. **API permissions → Add → Microsoft Graph → Delegated →** `Mail.ReadWrite`,
   `Files.Read`, and additionally `IMAP.AccessAsUser.All` + `SMTP.Send` if you
   want the mail-client export to work.
4. Grant admin consent if the tenant requires it, otherwise the victim sees a
   consent prompt (which is fine, and is itself information).
5. Copy the **Application (client) ID**. No secret is needed.

Default client id shipped here is the well-known Azure CLI public client
(`04b07795-…`). It works immediately for testing, but registering your own is
better: consent screens show *your* name, and rate limits are yours.

### Google Cloud

1. **Google Cloud console → APIs & Services → Credentials → Create credentials →
   OAuth client ID.**
2. Application type must be **TVs and Limited Input devices.** A web or desktop
   client is rejected by the device endpoint with
   `invalid_client: Invalid client type`, which reads like a bad id but is a bad
   *type*.
3. Copy the **client ID and client secret.** Google requires the secret on the
   token call for this client type even though it is a "public" client.
4. Enable the APIs you want to call (Gmail API if you plan to read mail).
5. If the app is unverified and you request restricted scopes, expect an
   "unverified app" warning on the consent screen.

A working public TV client is shipped as the default so the flow runs out of the
box.

---

## 2. Scopes: read this before editing them

**Microsoft** has no allow-list. The default set covers Graph, IMAP and SMTP:

```
openid profile email offline_access
https://graph.microsoft.com/Mail.ReadWrite
https://graph.microsoft.com/Files.Read
https://outlook.office.com/IMAP.AccessAsUser.All
https://outlook.office.com/SMTP.Send
```

**Google does have an allow-list, and it is enforced with a hard 400.** The
device flow accepts only:

```
openid  email  profile
https://www.googleapis.com/auth/drive.file        (client must be enabled)
https://www.googleapis.com/auth/youtube.readonly  (client must be enabled)
```

Consequences, verified against the live endpoint:

| Scope requested | Result |
|---|---|
| `openid email profile` | OK |
| `https://mail.google.com/` | `invalid_scope: Invalid device flow scope` |
| `https://www.googleapis.com/auth/gmail.readonly` | same |
| `https://www.googleapis.com/auth/gmail.modify` | same |
| `https://www.googleapis.com/auth/drive.file` | `restricted_client` (allowed by the flow, client not enabled) |

Two error codes that look similar mean different things:

- **`invalid_scope`** — the *flow* does not accept this scope. Asking for it
  breaks the whole request, so one bad scope kills the code request.
- **`restricted_client`** — the flow accepts it, but this client is not
  enabled/verified for the API behind it. Fixable by enabling the API.

**Therefore: for Google, `mail.google.com` is not requestable, so Gmail API and
Gmail IMAP both need a scope you cannot get from a stock TV client.** The
default Google scope list is `openid email profile offline_access`, and the
pane shows this note on every Google session. Google-side captures give you
identity and a refresh token; mail reads on the Google path need the scope
allow-list to change or a client where it is permitted. Google's own docs list
only OpenID/Drive/YouTube for this flow.

Both lists are editable in the pane (client id field) and persist to
`data/devicecode.json`.

---

## 3. What each error means, and what it tells you about the tenant

| Code | Meaning | What it tells you |
|---|---|---|
| `authorization_pending` | Nobody has entered the code yet | Flow is healthy; keep polling quietly |
| `slow_down` | Polling too fast | Interval extended by 5s permanently |
| `expired_token` | Code timed out | A fresh code is issued automatically; re-show it |
| `authorization_declined` | Victim pressed cancel | They saw the consent screen and refused |
| `bad_verification_code` | Wrong code typed | Victim typo; they can retry on the same code |
| `AADSTS50076` | MFA required | The tenant enforces a second factor for this client. Not a failure — the device page prompts |
| `AADSTS50158` | Conditional Access unmet | A CA policy was not satisfied by the device page. Session still issues, but is **partial** |
| `AADSTS53003` | Blocked by CA | Policy blocks this client with no interactive path. **Dead end** for this tenant without an app policy change |
| `AADSTS7000218` | Public client misconfigured | `Allow public client flows` is off. One checkbox |
| `AADSTS70016` | Still waiting | Provider's wording of `authorization_pending` |
| `AADSTS7000014` | Device code unknown | Usually expired; regeneration covers it |
| `invalid_client` | Wrong id **or wrong client type** | On Google this means "not a TV client" |
| `invalid_scope` | Flow rejects the scope | See §2 |

Unknown codes are stored verbatim with the raw JSON and shown as
"unrecognised" — never swallowed.

### Telling a flow-blocked tenant from a CA-blocked one in 10 seconds

Open the session and read the error block:

- **Code request succeeded, victim saw the Microsoft/Google page, then
  `AADSTS53003`** → **CA-blocked**. The tenant has a policy that names this app
  (or unmanaged devices) and refuses it. The victim never gets in. Ask the admin
  to add the app to the policy, or to exclude it.
- **Code request succeeded, victim signed in, `AADSTS50158`** → **CA-partial**.
  Something about the device was not good enough, so the token issues but is not
  device-bound. The capture works; it just will not satisfy a
  compliant-device rule later.
- **Code request itself failed (`invalid_client`, `AADSTS7000218`,
  `invalid_scope`)** → **flow-blocked**, i.e. your configuration, not the
  tenant. Nobody ever saw a page. Fix the app registration or the scope list.
- **Victim reports "admin has not approved the app"** with no error here → an
  admin-consent gate (Google `admin_policy_enforced`, or Entra user-consent
  disabled). Your config is fine; the tenant wants an admin.

The distinguishing question is always: **did the victim ever see a provider
page?** If no, it is you. If yes, it is the tenant.

---

## 4. Scoring

Every success records `token_type`, granted scope, whether a refresh token came
back, and the CA outcome, then scores the session:

| Score | Condition |
|---|---|
| **green** | refresh token present, bearer token, mail scope granted |
| **amber** | no refresh token, or a CA policy went unmet (50158), or no mail scope |
| **red** | `token_type` is DPoP (device-bound), or CA blocked (53003) |

Red is not "broken" — it means **do not expect this token to replay outside the
captured context**. DPoP tokens are bound to a key pair; 53003 means the token
was issued only for this exact situation.

---

## 5. Using the capture

All four actions are buttons on the session pane.

**Open webmail** — mints a fresh access token from the refresh token, then opens
a one-shot loopback URL which plants the tokens as cookies for that origin and
redirects to Outlook/Gmail. The bearer is on the page too, for pasting into a
REST client. Note: the browser cannot set cookies for `outlook.office.com`
itself from a `127.0.0.1` page, so the loopback hand-off page *is* the
mechanism — that is why it exists.

**Read mail in-app** — Graph `/me/messages` or Gmail `users/me/messages`, list
with subject/from/date, body on click. Provider errors are surfaced, not
swallowed: `401` means refresh, `403` means no mail scope.

**Export IMAP/SMTP (XOAUTH2)** — `auth=OAuth2`, host/port, the refresh token,
and the exact `client_id` + token endpoint so the client self-refreshes. This is
the durable path.

**Export JSON / curl** — full record, and a pasteable script that refreshes then
lists mail.

### Refresh-token rotation

Microsoft **rotates the refresh token on every refresh**. The module persists the
returned RT *before* anything else touches the response, and never reuses a spent
one. If you copy an RT out by hand while the keepalive is running, re-copy it
afterwards — the one you hold is dead.

### IMAP in Thunderbird

1. Account settings → **Add Mail Account** → fill in name/email → **Configure
   manually**.
2. Incoming: **IMAP**, host `outlook.office365.com` (MS) or `imap.gmail.com`
   (Google), port **993**, connection security **SSL/TLS**, authentication
   **OAuth2**.
3. Outgoing: SMTP, `smtp.office365.com` / `smtp.gmail.com`, port **587**,
   **STARTTLS**, authentication **OAuth2**.
4. Username = the captured UPN/email exactly.
5. Thunderbird will ask for OAuth credentials. Point it at the exported config:
   `oauth2.clientId`, `oauth2.tokenEndpoint`, `oauth2.refreshToken`. If it
   insists on its own browser flow, the **curl export** proves the RT works
   independently, and `Config Editor` (`oauth2.*` prefs) can pin the client id.
6. Gmail caveat: Gmail IMAP expects the `https://mail.google.com/` scope, which
   the device flow cannot request (see §2). Gmail IMAP will therefore be refused
   with a scope error until Google's allow-list includes it. Microsoft IMAP works
   because Entra has no allow-list.

### IMAP in FairEmail

1. **Add account → Other provider → IMAP.**
2. Host/port/security as above, username = UPN, authentication = **OAuth2**.
3. FairEmail's OAuth2 screen accepts a manual `client_id` and `client_secret`;
   paste them from the exported config, along with the refresh token.
4. FairEmail refreshes against `oauth2.tokenEndpoint` on its own schedule, so it
   will keep working after this tool is closed.

### If the client cannot do XOAUTH2

Use the JSON/curl export and script a refresh on a timer; the RT plus client id
is everything needed.

---

## 6. Pre-campaign probe checklist

Run this before any real send. It is five minutes and it saves a dead campaign.

- [ ] Pick **one mailbox you own** on the target tenant.
- [ ] Start a Microsoft code. Victim-side: enter it, sign in, approve.
- [ ] Score is **green** and a refresh token is present. If amber/red, read the
      indicator list before continuing.
- [ ] **Open webmail** lands in a live mailbox.
- [ ] **Read mail** lists at least one message and opens a body.
- [ ] **Export curl** runs (`sh file.sh`) and prints mail. This proves the RT is
      independent of this app.
- [ ] Keepalive log shows a `keepalive:refreshed` before expiry, and the RT in
      the DB changed (Microsoft rotates).
- [ ] Repeat for Google. Expect the scope note; expect identity + RT, and mail
      only if the scope allow-list permits it.
- [ ] If the tenant is CA-heavy: deliberately trigger it, and confirm you can
      tell 53003 (blocked) from 50158 (partial) from the error text alone.
- [ ] Confirm the encryption mode reads `os-keychain` on the target machine
      (`data/devicekey` starts with `wrapped:`). If it reads `file`, the OS
      keychain was unavailable and the key sits in a 0600 file — acceptable, but
      know which you have.
- [ ] Save one lure page and open it from disk on a phone. Code readable, copy
      button works, countdown ticks.
- [ ] Set a calendar reminder for the RT lifetime; a device-code grant does not
      expire on its own but does get revoked silently.
