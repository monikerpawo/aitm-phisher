# BUGS.md — ranked queue (one per session)

Status: `open` > `doing` > `done`. Only take the top `open` item.

## 1. [done] Outlook live replay lands on the marketing page instead of the inbox
- **Symptom:** open-live plants the 26-cookie jar, then `/mail/` -> MSAL silent
  `/consumers/authorize` -> `live.cloudcrn.live/oauth20_authorize.srf` 302s back
  with no code -> `oauthRedirect.html` -> `www.microsoft.com` marketing page.
- **Cause (proved):** the new Outlook web (outlook.cloud.microsoft) tells MSAL to
  use the MSA-only `consumers` tenant with the MSA resource scope
  (`service::outlook.office.com::MBI_SSL`). For a work/school account `consumers`
  302s to `login.live.com`, which does NOT honour the captured AAD `ESTSAUTH`
  (it answers `login_required`), so the silent auth fails and Outlook bounces to
  the marketing page. The same cookie mints a code on `common`, but the MSA
  resource is unprovisioned there (AADSTS500015), so the token 400s.
- **Fix:** the proxy swaps `/consumers/` -> `/common/` on the AAD upstream and
  rewrites that MSA scope to `https://outlook.office.com/.default` (query AND
  token form body). A small `inject_js` shim then attaches the cached MSAL access
  token to same-origin `/owa/` calls, because OWA's own `getAuthToken` hook is
  missing on a cold boot (its first `POST /owa/startupdata.ashx` otherwise 401s).
  Verified over CDP: the mailbox loads ("Mail - Marine Power USA ... - Outlook").
- **Do not:** change `live_target` to hide it, or mark the session ready from creds.

## 2. [open] Yahoo login page throws React #412 through the proxy
- **Symptom:** `https://ylogin.<apex>/?l=…` renders Yahoo's "Something went wrong" wall.
  The real `login.yahoo.com` renders fine in the same browser.
- **Cause (narrowed):** #412 is thrown by the RSC flight reader when the stream is
  closed **incomplete** (`chunk 3794 …function eg(e){…V(e,Error(a(412)))}`). Our served
  payload references `$L34`/`$L35` (an ads/soft-nav component the real page never
  renders) and defines `35:` but **not** `34:` → one pending boundary → throw. The extra
  component appears only when the page is fetched *through the proxy*, so the upstream
  request differs in some way that changes Yahoo's SSR branch.
- **Fixed already (all live):** guce consent host rewritten on the wire, upstream
  `Origin`/`Referer` unmapped to the real host, deep hosts declared + SAN'd
  (`opus.analytics`, `ups.analytics`), READY check per target, `yahoo.yaml` live_target.
  No network failures remain (no 4xx/5xx, no cert errors).
- **Next:** diff the proxy's upstream request against a direct browser request (headers
  the proxy adds/drops, cookies) to find what flips the SSR branch; then either match it
  or make the missing row arrive. Streaming HTML was already replaced with a buffered
  rewrite (no change).

## 3. [open] Deep CDN hosts map to `<sub>.www.microsoft.com` (ENOTFOUND 502s)
- **Symptom:** every `uhf.*`, `cdn-dynmedia-1.*`, `wcpstatic.*` asset returns 502; page loads broken.
- **Evidence:** `request_log` note `getaddrinfo ENOTFOUND cdn-dynmedia-1.www.microsoft.com`.
  `mapHost`'s parent fallback resolves `microsoft.com` to the `www.microsoft.com` host and prepends the extra label.
- **Next:** fall back to the parent's registrable domain, not the stored `orig` alias; add a drift test.

## 4. [open] Burn/rotate control in the dashboard
Revoke lures, stop new captures, drain countdown, guided apex rotation.

## 5. [open] Copilot refresh loop as a live target
Outlook (`live_target`) works around it; Copilot still re-auths in a loop.

## 6. [open] Marketing-page assets for the scanner cover
The current cover is a generic card; no logo/hero/feature art.

## Done
- **Outlook live replay reached the marketing page, not the inbox** — see #1.
  Root cause was the OWA/MSAL `consumers` authority + MSA scope against a work
  tenant; fixed by an AAD-tenant/scope remap in the proxy plus an `inject_js`
  token-attach shim for `/owa/`. Verified logged into the real mailbox over CDP.
- **Proxy pins one core after a marketing-page asset burst** — `HOSTNAME_TOKEN`
  backtracked O(n²) at every position of a dotless run; `custom-oneds…min.js` has a
  354,915-char run, so its 2 MB rewrite took **5 min 20 s**. Replaced the regex with
  a linear char scanner (`isTokenChar`/`mapToken`, same rules): **49 ms**, output
  byte-identical on the real bundle, 2 regressions in `test/rewrite.test.js`,
  suite 347/347.
