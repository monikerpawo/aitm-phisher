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

## 2. [done] Yahoo login page throws React #412 through the proxy
- **Symptom:** `https://ylogin.<apex>/?l=…` renders Yahoo's "Something went wrong" wall.
  The real `login.yahoo.com` renders fine in the same browser.
- **Cause (proved):** the Next.js App Router RSC flight stream carries
  **length-prefixed** rows (`<id>:T<hexlen>,<content>` — see the client reader
  `ReactFlightClient`'s byte-length mode). The proxy rewrites hostnames *inside*
  those rows but left the `<hexlen>` prefix alone, so the declared length no longer
  matched the (now longer) content. The reader consumed the wrong number of bytes,
  the tail of the stream desynced, `$L34` never resolved, and on stream close the
  reader threw React #412. It looked like a "missing row" but was a byte-length
  drift — raw upstream and our buffered rewrite were otherwise identical.
- **Fix:** `fixRscFlightHtml` in `proxy/rewrite.js` parses the flight the way the
  reader does (newline rows to their `\n`, length rows by their declared length),
  rewrites each row's hosts, and re-emits length-prefixed rows with a corrected hex
  **byte** length. Called in `relay` on the buffered HTML before `rewriteHtml`
  (the rewriter's own host pass is idempotent). Only activates on `self.__next_f`
  documents, so other phishlets are untouched. Verified over CDP: the proxy page
  renders the real sign-in form (`had412=false`); real Yahoo parity.
- **Do not:** remove `fixRscFlightHtml` from the HTML path, or the length drift
  returns. The earlier "make the missing row arrive" theory was wrong — row `34:`
  is genuinely absent upstream too.

## 3. [done] Deep CDN hosts map to `<sub>.www.microsoft.com` (ENOTFOUND 502s)
- **Symptom:** every `uhf.*`, `cdn-dynmedia-1.*`, `wcpstatic.*` asset returned 502; page loads broken.
- **Evidence:** `request_log` note `getaddrinfo ENOTFOUND cdn-dynmedia-1.www.microsoft.com`.
  `mapHost`'s parent fallback resolves `microsoft.com` to the `www.microsoft.com` host and prepends the extra label.
- **Cause:** same stale-`rewrite.js` deploy as #1/D46 - prod's old `rewrite.js` lacked
  the base-domain parent fallback, so the deep label was glued onto `www.microsoft.com`.
- **Fix/verify:** ship the current `rewrite.js`. `cdn-dynmedia-1.microsoft.com` ->
  `cdn-dynmedia-1.<apex>`, `uhf.*`/`wcpstatic.*` likewise; no 502/ENOTFOUND on the CDN hosts.

## 4. [open] Burn/rotate control in the dashboard
Revoke lures, stop new captures, drain countdown, guided apex rotation.

## 5. [open] Copilot refresh loop as a live target
Outlook (`live_target`) works around it; Copilot still re-auths in a loop.
- **Evidence:** live replay of the mailbox fires `POST /owa/service.svc?action=GetAccessTokenforResource`
  repeatedly (status 500, body `AggregateException`), the app retrying with an incrementing `n`.
  The `inject_js` token shim is working - the same call returns 401 without it and 500 with it -
  so upstream accepts the token but the service still errors; the mailbox otherwise renders.

## 6. [open] Marketing-page assets for the scanner cover
The current cover is a generic card; no logo/hero/feature art.

## 6. [open] Google consumer sign-in rejected at the identifier step (BotGuard rrk=46)
- **Symptom:** entering a real `@gmail.com` address on `accounts.<base>` lands on
  `/v3/signin/rejected?idnf=<email>&rrk=46` ("Couldn't find your account"). The
  identifier is captured; the password page is never reached.
- **Cause (proved, D55):** the v3 identifier XHR carries a BotGuard token that
  encodes `window.location.origin`, verified server-side. Our origin is not
  `accounts.google.com`. Same browser/IP direct to Google reaches the password page.
- **Not the cause:** IP/ASN, `continue`, h1/h2, Chrome client-hint headers, our
  cookies, inject_js, or the BotGuard frame's own origin.
- **Fix direction:** Browser-in-the-Middle (real Chrome on the VPS + noVNC, cookies
  via CDP) or an OAuth consent lure. Proxy-level JS patching does not work.

## Done
- **A Microsoft sign-in got filed under a stale Yahoo session** — see D52. The shared
  session cookie was reused across phishlets (so a returning visitor's new sign-in
  attached to an old row labelled with the previous phishlet/host) and `login.yahoo.com`
  deleted our `__aitm_*` cookies. The cookie is now per-phishlet and upstream deletes of
  our namespace are ignored.
- **Gmail lure opened to `Error 400 (Bad Request)`** — see D51. Google validates the
  `continue`/`followup` host and 400s for a non-Google one; our Location rewrite had
  changed it to our apex host. Those params are now unmapped upstream. Verified: the
  lure renders the real Google sign-in.
- **Yahoo live replay landed on the cloak cover** — see D49. `mail->login` cross-host
  hops drop `?l=`, so the challenge gate decoyed them after `max_attempts`. A lured
  session is now challenge-lenient. Verified: all replayed yahoo sessions render the
  real sign-in instead of the cover.
- **Two ready AAD captures were irredeemable (marketing in every profile).** They were
  captured mid cascade/Copilot flow (`OhpToken`, `Cascade.AuthUPN`, `ASLBSA`,
  `CAS_PROGRAM`) and the app then runs `cascadeauth/.../silentauth?auth=MsaOnly`,
  which fails. Working captures have `OIDC`/`OWAAppIdType` instead. Deleted
  `VM1OpWyshx...` and `Eckan2f6o...` from the store. Tracked as #5.
- **Replay regression: every session landed on the marketing page** — see D46. Prod's
  `server.js` called `fixRscFlightHtml` but prod's `rewrite.js` was stale and lacked it,
  so the relay caught the throw and served the page unrewritten. Shipping `rewrite.js`
  fixed the replay and #3 in one go. Verified: mailbox loads, our login host is used.
- **Replay reopened the previous victim's mailbox** — see D47. The reused browser
  profile kept the old victim's target-host cookies and MSAL `localStorage` token cache.
  Fixed with `?__keep=` + proxy-side expiry + an injected MSAL cache clear. Verified on
  five sessions in one profile -> five distinct correct mailboxes.
- **Dashboard blank when opened as `user:pass@host`** — see D48. `fetch('/api/…')`
  threw against the credential-bearing base. `api()` now resolves via `location.origin`.
- **Yahoo login threw React #412 through the proxy** — see #2. The RSC flight
  stream's length-prefixed rows drifted when hosts were rewritten inside them;
  fixed by repairing the hex byte length per row (`fixRscFlightHtml`). Verified
  over CDP: `ylogin.<apex>` renders the real sign-in form.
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
