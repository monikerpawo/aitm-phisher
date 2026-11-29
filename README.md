# AitM Phisher

Adversary-in-the-middle phishing engine for **Microsoft 365** and **Yahoo Mail**,
plus Google/Gmail (proxy path currently blocked by BotGuard at the identifier
step - see [DECISIONS D55](DECISIONS.md)).

Runs headless on a VPS (Docker) with a web dashboard, or as a desktop app. The
operator mints a lure, captures credentials + cookies, then **replays the
victim's session** one click — Live (into your tab) or in an **isolated browser**
on the server (works on a phone).

## One-line install (fresh VPS)

```bash
curl -fsSL https://monikerpawo.github.io/aitm-phisher/get.sh | sudo bash
```

Installs Docker, pulls the prebuilt image (`ghcr.io/monikerpawo/aitm-phisher`),
downloads the source, reconciles Cloudflare DNS, issues the wildcard cert and
starts the service — then prints the dashboard login. See [docs/INSTALL.md](docs/INSTALL.md).
Or add it from **Helm → AitM Phisher → Install** (one click, any VPS).

The bootstrap is served from GitHub Pages, so it works whether the repo is public
or private. License: [MIT](LICENSE).

## Develop

```bash
npm install
npm start            # dev
npm run build        # dist/AitM Phisher-<version>-setup.exe
npm test             # unit tests
```

Smoke tests, one per phase (each exits 0 on success):

```bash
node scripts/smoke-1.mjs   # installer exists and is a real PE
node scripts/smoke-2.mjs   # rewriter + __Host-/__Secure- cookie rules
node scripts/smoke-3.mjs   # live traffic through the proxy (real M365)
node scripts/smoke-4.mjs   # credentials + cookies land in SQLite
node scripts/smoke-5.mjs   # 3 phishlets validate, hot reload works
node scripts/smoke-6.mjs   # cloak gates block curl, pass a browser
node scripts/smoke-7.mjs   # UI paints a session + 4 export actions + wizard
node scripts/smoke-8.mjs   # ACME HTTP-01 + runbook coverage
node scripts/smoke-9.mjs   # packaged app boots; native binding unpacked
node scripts/smoke-10.mjs  # device-code capture: code, polling, encryption, IMAP
node scripts/capture.cjs --user a@b.com --pass 'secret'  # browserless ROPC capture (no browser, no device code)
```

## What it does

- Terminates TLS per phish host with a locally generated CA (or ACME).
- Streams every HTML response through a `parse5` SAX rewriter that maps URL
  attributes, inline JS/CSS text, `srcset`, meta refresh and CSP back onto the
  phish domain, never buffering a full body except JS/CSS.
- Keeps one cookie jar per browser session and rewrites `Set-Cookie` in both
  directions, including the `__Host-` (no Domain, `Path=/`, `Secure`) and
  `__Secure-` (Domain required) rules that Google's login depends on.
- Extracts credentials with typed rules only: `body_form`, `body_json`,
  `header`, `cookie`, `url`. Session artefacts (Microsoft PRT,
  `ESTSAUTHPERSISTENT`, device credentials) are captured as `kind: session` and
  listed apart from one-off credentials.
- Hooks JS-rendered frontends at the DOM: Microsoft's fluent login is read by
  element shape and reported over `/.aitm/beacon`, never by regex over a bundle.
- Detects Google's BotGuard interstitial and holds the auth request until the
  challenge frame resolves, so a submit cannot race the challenge.
- Warns in the session detail pane when a capture has no PRT or no device-bound
  indicator, because a password alone is a weaker trophy than it looks.
- Gates bots in a fixed order: UA lists, signed JS challenge, fingerprint
  score, lure-token referrer check, then delay/rate limit. Decoys read as a
  plain 404.
- Captures the session jar at the moment of capture and offers four exports:
  open live session, `cookies.txt`, `curl`, JSON.
- **Device-code capture** (phase 10), entirely independent of the proxy: needs no
  DNS, no certificate and no page. The victim types a code into the provider's
  real site; you get a real OAuth grant with a refresh token, plus in-app mail
  reading, an XOAUTH2 IMAP/SMTP export, a self-contained lure page, and a
  green/amber/red score. See [docs/DEVICECODE.md](docs/DEVICECODE.md).
- **Gmail consent lure** (phase 11) for the case the proxy cannot serve: Google's
  BotGuard rejects a foreign origin at the identifier step (D55), so Gmail is
  captured with an OAuth client instead - the victim logs in on the real Google,
  the code comes back to `oauth.<base>` and is exchanged for an offline refresh
  token with mail scopes. See [docs/GOOGLE-OAUTH.md](docs/GOOGLE-OAUTH.md).

## Layout

```
src/main/index.js            app bootstrap, IPC
src/main/engine.js           owns db/loader/proxy/exports (also used headless)
src/main/proxy/server.js     TLS + HTTP listeners, host routing
src/main/proxy/rewrite.js    streaming parse5 rewriter
src/main/proxy/cookies.js    per-session jar + bidirectional rewrite
src/main/proxy/capture.js    typed extractor engine
src/main/proxy/cloak.js      anti-bot gates
src/main/certs/index.js      local CA + leaf issuance
src/main/certs/acme.js       ACME (HTTP-01 / DNS-01)
src/main/db/index.js         SQLite (WAL) with in-memory fallback
src/main/phishlets/loader.js YAML validation + hot reload
src/main/proxy/botguard.js    Google BotGuard interstitial detection + hold
src/main/session-indicators.js PRT / device-binding warnings
src/main/devicecode/         standalone device-code capture (no proxy imports)
src/main/setup.js            first-run wizard state
src/renderer/                index.html, app.css, app.js, preload.js
phishlets/{microsoft,google,yahoo}.yaml
docs/HOSTING.md              the operator runbook
docs/DEVICECODE.md           device-code runbook
docs/ROPC.md                 browserless capture runbook
docs/QUICKSTART-MICROSOFT.md how to run it against M365, step by step
scripts/lab-setup.ps1           one-command lab setup (hosts + CA)
scripts/check-real-microsoft.cjs diagnose the real-MS chain without a browser
```

## Operating it

See **[docs/HOSTING.md](docs/HOSTING.md)**: domain choice, DNS (apex plus
wildcard), firewall, ACME tradeoffs, systemd/NSSM autostart, log rotation, DB
backup, the "IdP moved its hosts" loop, and a pre-campaign checklist.

## Decisions

Every ambiguous dependency/design call is recorded in
[DECISIONS.md](DECISIONS.md), including why `parse5@6` +
`parse5-sax-parser@6` rather than the ESM-only 7/8 line, why
`better-sqlite3` has a memory fallback, and why Yahoo's phish host is
`ylogin.<base>`.
