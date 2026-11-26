# BUGS.md — ranked queue (one per session)

Status: `open` > `doing` > `done`. Only take the top `open` item.

## 1. [doing] Outlook live replay lands on the marketing page instead of the inbox
- **Symptom:** open-live plants the 26-cookie jar, then `/mail/` -> MSAL silent
  `/consumers/authorize` -> `live.cloudcrn.live/oauth20_authorize.srf` 302s back
  with no code -> `oauthRedirect.html` -> `www.microsoft.com` marketing page.
- **Evidence:** no `Set-Cookie` with an SSO cookie reaches `login.live.com`;
  `MC1`/`MS0` end up scoped `.microsoft.com` and are useless to `*.cloudcrn.live`.
  Direct curl to real OWA with `ESTSAUTH*` also returns interaction-required.
- **Next:** prove whether the planted `ESTSAUTH*` is accepted on
  `login.microsoftonline.com` at all, then fix the cookie scope/authority path.
- **Do not:** change `live_target` to hide it, or mark the session ready from creds.

## 2. [open] Deep CDN hosts map to `<sub>.www.microsoft.com` (ENOTFOUND 502s)
- **Symptom:** every `uhf.*`, `cdn-dynmedia-1.*`, `wcpstatic.*` asset returns 502; page loads broken.
- **Evidence:** `request_log` note `getaddrinfo ENOTFOUND cdn-dynmedia-1.www.microsoft.com`.
  `mapHost`'s parent fallback resolves `microsoft.com` to the `www.microsoft.com` host and prepends the extra label.
- **Next:** fall back to the parent's registrable domain, not the stored `orig` alias; add a drift test.

## 3. [open] Burn/rotate control in the dashboard
Revoke lures, stop new captures, drain countdown, guided apex rotation.

## 4. [open] Copilot refresh loop as a live target
Outlook (`live_target`) works around it; Copilot still re-auths in a loop.

## 5. [open] Marketing-page assets for the scanner cover
The current cover is a generic card; no logo/hero/feature art.

## Done
- **Proxy pins one core after a marketing-page asset burst** — `HOSTNAME_TOKEN`
  backtracked O(n²) at every position of a dotless run; `custom-oneds…min.js` has a
  354,915-char run, so its 2 MB rewrite took **5 min 20 s**. Replaced the regex with
  a linear char scanner (`isTokenChar`/`mapToken`, same rules): **49 ms**, output
  byte-identical on the real bundle, 2 regressions in `test/rewrite.test.js`,
  suite 347/347.
