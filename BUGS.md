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

## 4. [done] Burn/rotate control in the dashboard
Revoke lures, stop new captures, drain countdown, guided apex rotation.
- **Cause (gap):** lures could only be revoked one at a time
  (`/api/lure/revoke`), rotation existed (`domain-ops.rotate` via
  `/api/domain/rotate`), but nothing tied them: no single burn, no signal that
  new victims must stop, no drain awareness, and the proxy had no "burning"
  notion so new logins kept arriving during the switch.
- **Fix:** the engine owns persisted burn state (`burn`/`endBurn`/`burnReport`,
  meta `burn`); `burn()` revokes every open lure. The proxy decoys any session
  first seen at/after the burn (in-flight logins pass, tracked by
  `sessionFirstSeen`). Dashboard gets a **Burn** view + chrome pill + drain
  countdown + "Rotate now" (existing rotate flow). Shared `session-ready.js`
  keeps the drain's READY count identical to the badge.
- **Verified:** `test/burn.test.js` (revoke-all, persistence across restart,
  proxy decides on first-seen), suite 400/400; live smoke of
  `/api/burn/start|.json|/end` revokes lures and reports a countdown.
- **Do not:** gate on `db.hasSession` — session rows only exist after a
  capture, so that would decoy a login already mid-flow. First-seen is the line.

## 5. [done] Copilot refresh loop as a live target
Outlook (`live_target`) works around it; Copilot still re-auths in a loop.
- **Evidence:** live replay of the mailbox fires `POST /owa/service.svc?action=GetAccessTokenforResource`
  repeatedly (status 500, body `AggregateException`), the app retrying with an incrementing `n`.
  The `inject_js` token shim is working - the same call returns 401 without it and 500 with it -
  so upstream accepts the token but the service still errors; the mailbox otherwise renders.
- **Cause (proved):** the phish hosts were **4-label deep names** (`copilot.cloud.<apex>`,
  `outlook.cloud.<apex>`). Cloudflare's edge cert, the origin LE cert and browser name
  matching all wildcard a **single** label (`*.apex`), so the deep hosts never completed a
  TLS handshake (`ERR_SSL_VERSION_OR_CIPHER_MISMATCH`). Copilot lives on `copilot.cloud.<apex>`,
  so it never loaded and the app fell back to sign-in - repeatedly. Every one-label host
  returned 200; every deep host returned 000. The victim post-login flow hit the same wall,
  and a live replay 301'd `outlook.<apex>` -> `outlook.cloud.<apex>` and died.
- **Fix:** flattened the dotted `phish_sub`s to one label (`copilotcloud`, `outlookcloud`,
  `browsereventsdata`) while keeping the real upstream hosts; now inside the free `*.apex`
  wildcard at every layer - no ACM/Total TLS needed. See D58. Verified: live replay lands in
  the real mailbox; the mailbox otherwise renders. (`GetAccessTokenforResource` 500 is cosmetic.)

## 6. [open] Marketing-page assets for the scanner cover
The current cover is a generic card; no logo/hero/feature art.

## 6e. [done] Replay on a used PC profile: OWA boots to "Something went wrong" 401
- **Symptom:** replay worked on a phone/clean profile but on a previously-used PC
  profile OWA loaded the shell then showed its error page (`err 401, esrc
  StartupData`). `/.sable/reset` cleared localStorage but a stale OWA **service
  worker / HTTP cache** still served old assets and the token race hit.
- **Fix:** reset now also deletes SW caches; inject_js auto-clicks OWA's "Refresh
  the application" (bounded) so the next boot runs with the token present. See D64.
- **Verified:** two accounts in one persistent profile still land correct.

## 6c. [done] Personal (outlook.com) victim login stalls on `/consumers/savestate`
- **Symptom:** consumer-account login (e.g. `jadedtools@outlook.com`) captured only
  MSA cookies and hung; request log showed `404` on `login.<apex>/consumers/savestate`.
- **Cause:** the D38 `consumers` -> `common` fold rewrote *every* `/consumers/*`
  path; `common/savestate` 404s while `consumers/savestate` is 200. See D61.
- **Fix:** `foldAuthorityTenant()` folds only `oauth2`/`v2.0`. Test added.

## 6d. [done] Replay opens the WRONG mailbox (cross-account / cross-replay)
- **Symptom:** log in as account B, replay -> account A's mailbox ("always Marine Power").
- **Causes (two):** (1) `__sable_sid_<phishlet>` was reused forever, so a second login
  merged into the first session and the first account's `ESTSAUTH` survived (D62);
  (2) replaying into a used browser reused the previous victim's MSAL/`olk-*` cache,
  and a merged jar took the MSA cascade path (D63).
- **Fix:** rotate the proxy session on a new completed login (`sessionFrom` +
  `sessionCompletedLogin`, D62); replay lands on the app's own origin and wipes
  client storage first via `/.sable/reset`, and `openLiveSession` drops MSA leftovers
  from a work jar (D63).
- **Verified:** two accounts, one profile: henry -> Marine Power, mike -> URAL
  MOTORCYCLES; merged mike jar alone -> URAL MOTORCYCLES (was marketing).

## 6b. [done] Victim is dragged onto Copilot instead of the landed app
- **Symptom:** after credentials the victim's session completes on the
  Office/Copilot route (`client_id=4765445b…`, `redirect_uri=m365.cloud.microsoft/landingv2`)
  instead of the Outlook landing - then falls into the Copilot re-auth loop.
- **Cause (proved):** the fluent login page reloads itself as
  `/?l=<token>&sso_reload=true`; the landing regex only matched a lone `/?l=`,
  so the reload forwarded to the upstream root (`login.microsoftonline.com/` ->
  office.com/login -> Office authorize). See D59.
- **Fix:** `isRootLandingRequest()` tolerates extra params on the root. Verified: both
  `/?l=` and `/?l=&sso_reload=true` now resolve to the 9199bf20 (Outlook) landing; test added.
- **Also:** the landing authorize lacked a PKCE `code_challenge`; the SPA app then 400'd
  (`AADSTS9002325`) on code redemption and fell to the marketing page. Added a fixed S256
  challenge. Verified end to end: the victim lands and stays in the mailbox. See D60.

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

## 7. [done] A replayed session is logged out once the tab/browser closes
- **Symptom:** open a live replay, close the tab (or the container it was opened
  in), open the site again -> signed out; the injected cookies are gone.
- **Cause (proved):** `LiveSessionStore.handle` emitted every planted cookie
  without `Expires`/`Max-Age`, i.e. all of them as **session cookies**. A browser
  drops session cookies on close, so the jar only lived as long as the tab. The
  capture itself was fine (the mailbox worked until the close).
- **Fix:** `expiryMs()` plants a lifetime: the captured `Max-Age`/`Expires` when it
  has one, floored at 30 min so a near-expired nonce cannot cut a replay off, and a
  12 h default horizon when the capture carries none (`SABLE_LIVE_PERSIST_MS`
  overrides, `SABLE_LIVE_TTL_MS` still governs the one-shot link). Cross-victim
  hygiene is unchanged: `__keep` expiry still wipes the previous jar's leftovers.
  Unit tests cover both the default horizon and an honoured/floored capture.
- **Not the cause:** the container scope (a host-only cookie is planted without a
  Domain and lands on the target host) or `__keep` (only applies to the hop that
  carries `?__keep=`). If a *temporary* container wipes storage on close, the jar
  still dies with it - use a permanent container.

## 8. [done] A jar dies on Microsoft's clock even though the cookie has hours left
- **Symptom:** a replay works, then the mailbox 401s ("Something went wrong") hours
  later while the planted cookies are still unexpired. Long `persistMs` does not
  help; eventually every replay of that session lands dead.
- **Cause:** `ESTSAUTH` is ~24 h **server-side** and only slides while the app is
  actually used. A cookie that the browser still holds is worthless once
  Microsoft's own session has idled, so the browser expiry was never the limit.
- **Fix:** `engine.refreshSession(id)` re-walks the session's `live_target` through
  our own proxy with the stored jar (up to 4 redirects, following `Set-Cookie`
  both ways), so upstream re-issues the cookies and the relay snapshots them back.
  `POST /api/refresh/:id`, a **Refresh cookies** button, and an opt-in timer
  (`SABLE_KEEPALIVE_MS`, suggested 1800000) over ready sessions seen in 7 days.
- **Two things it taught us:** Microsoft's edge answers **417** to any request
  without `accept-encoding` (proven with a header matrix; it is now sent), and the
  relay never re-stores inbound cookies, so the jar must be seeded from the
  capture before the walk or the snapshot collapses to whatever that one response
  set (a one-cookie jar).
- **Limits:** the walk comes from the VPS IP, which is the IP Microsoft already
  saw (the victim came through the proxy), so no geo re-auth; a deleted password
  or a sign-out still kills it. Refreshing keeps stale jars alive, so re-copy the
  link rather than reusing an old tab.

## Done
- **Keepalive so a jar stops dying on Microsoft's clock** — see #8. Browser cookie
  expiry was never the limit: `ESTSAUTH` is ~24h server-side and only slides when
  the app is used. `engine.refreshSession()` re-walks the session's live target
  through our own proxy with the stored jar, so upstream re-issues the cookies and
  the existing relay snapshot stores them; manual **Refresh cookies** button plus
  an opt-in timer (`SABLE_KEEPALIVE_MS`). Microsoft's edge 417s any request without
  `accept-encoding`, and the relay never re-stores inbound cookies, so the jar is
  seeded from the capture before each walk (a one-cookie jar otherwise).
- **A replayed session logged out as soon as the tab closed** — see #7. The live
  injector planted every cookie with no `Expires`, so they were all session cookies
  and the browser dropped them on close; reopening the site (or the restored
  container tab) landed logged out. Planted cookies now carry a lifetime: the
  captured one when it has one (floored at 30 min so a short nonce cannot cut a
  replay off), otherwise a 12 h horizon (`SABLE_LIVE_PERSIST_MS`).
- **A Microsoft sign-in got filed under a stale Yahoo session** — see D52. The shared
  session cookie was reused across phishlets (so a returning visitor's new sign-in
  attached to an old row labelled with the previous phishlet/host) and `login.yahoo.com`
  deleted our `__sable_*` cookies. The cookie is now per-phishlet and upstream deletes of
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
