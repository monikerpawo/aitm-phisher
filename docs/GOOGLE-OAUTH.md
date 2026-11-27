# Google / Gmail consent lure (OAuth)

The Gmail proxy path is blocked by Google's BotGuard origin check (DECISIONS D55):
the sign-in page refuses to look up an account when `window.location.origin` is
not `accounts.google.com`, so the victim never reaches the password page.

This mode does not proxy the sign-in at all. The victim is sent to the **real**
`accounts.google.com` with our OAuth client and a redirect back to
`https://oauth.<your-domain>/oauth/cb`. Google hosts the whole login, so BotGuard,
DBSC and TLS fingerprinting do not apply. What lands back is an authorization
code, which the engine exchanges for an **offline refresh token**.

Trade-off vs. the cookie proxy: you get durable API/IMAP access (mail read,
send via SMTP, token survives the browser) instead of a session cookie jar. It
does not capture the password.

## One-time client setup

Do this once per phishing domain (the redirect URI contains it).

1. <https://console.cloud.google.com> → create a project (or reuse one).
2. **APIs & Services → Library → Gmail API → Enable.**
3. **APIs & Services → OAuth consent screen**:
   - User type **External**, publishing status **Testing**.
   - App name/logo/support email as you like.
   - **Test users**: add every mailbox you will test (`max 100`). In Testing
     mode the consent screen also shows an "unverified app" warning instead of
     Google's verification review.
   - Scopes: `openid`, `email`, `profile`,
     `https://mail.google.com/`,
     `https://www.googleapis.com/auth/gmail.readonly`.
4. **APIs & Services → Credentials → Create credentials → OAuth client ID**.
   - Application type **Web application**.
   - Authorized redirect URI: the value the dashboard shows, e.g.
     `https://oauth.cloudcrn.live/oauth/cb` — byte for byte, `https`, no
     trailing slash.
5. Copy the **client ID** and **client secret** into
   **Dashboard → Device code → Gmail consent lure → Save**.

The dashboard then enables **Mint Gmail lure**, which produces a plain
`accounts.google.com` URL carrying a one-time `state`.

## What the victim sees

The real Google sign-in on a real certificate, then “`<app name>` wants access to
your Google Account” with the mail scopes, then `Allow`. Afterwards they bounce
to `mail.google.com`; the dashboard session flips to `captured` with the account
address.

## Operating

- `state` is single-use and expires after 15 minutes; a replayed or stale
  callback answers 400 without touching the store.
- Tokens are encrypted at rest with the same device-code key
  (`data/devicekey`, DPAPI-wrapped on Windows).
- The refresh token is renewed by the existing keepalive; a Google `invalid_grant`
  marks the session **revoked**.
- **Mail** opens the in-app reader (Gmail API); the JSON export carries
  `token_endpoint`, `client_id`/`secret`, `refresh_token` and the XOAUTH2
  IMAP/SMTP config (`imap.gmail.com:993`, `smtp.gmail.com:587`).
- A Google password change does **not** kill the token; only revoking the app
  (myaccount.google.com → Security → Third-party access) does.
- 100-user testing limit and the unverified-app warning are the price of not
  submitting the app for verification. Verification needs a verified domain, a
  privacy policy and, for restricted scopes like `gmail.readonly`, a paid
  security assessment — worth it only for long campaigns.
- Scopes can be tuned in `data/oauth.json` (`scopes`); `https://mail.google.com/`
  is the one that makes IMAP/SMTP work, `gmail.readonly` the API reader.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `redirect_uri_mismatch` | The registered URI differs from `setup.json`'s domain (scheme, host, path, trailing slash). |
| `invalid_client` at exchange | Wrong/rotated secret, or a non-Web client type. |
| `access_denied` | Victim cancelled, or is not on the test-user list. |
| No refresh token | `prompt=consent` / `access_type=offline` were dropped from the URL. |
| 400 with `unknown_state` | Callback opened twice, or the lure sat longer than 15 min. |
