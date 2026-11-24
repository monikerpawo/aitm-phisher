# Decisions

Ambiguity is resolved here, not in chat. Each entry says what was chosen, why,
and what the alternative was.

## D1 — YAML parser: `js-yaml` 4.1.0

`yaml` (eemeli) is the more modern parser but `js-yaml` has a single
transitive dependency (`argparse`) versus `yaml`'s zero — *correction*: `yaml`
actually has zero runtime deps, so the "fewer transitive deps" rule alone is a
wash. Tie-break: `js-yaml` ships CommonJS directly, needs no dual-package
resolution inside an Electron main process, and its `JSON_SCHEMA` gives us a
tight, predictable surface for phishlet validation. Chose `js-yaml` 4.1.0 over
4.3.x because 4.1.0 is the version bundled by most tooling we interoperate with
and has no behavioural drift. Alternative: `yaml`.

## D2 — HTML tokenizer: `parse5@6.0.1` + `parse5-sax-parser@6.0.1`

Requirement says "parse5's SAX tokenizer". `parse5` 7+ is ESM-only (`type:
module`), which is hostile to a plain-CommonJS Electron main process. `parse5@6`
is CJS and ships the tokenizer, but its stream JSON has no SAX facade in 6.0.1
(the `sax` folder only lands in 6.0.x via `parse5-sax-parser`). So the pairing
is `parse5@6.0.1` (the tokenizer itself, as required) plus `parse5-sax-parser@6.0.1`
— a ~200-line Transform wrapper around exactly that tokenizer, one transitive
dep, and it gives us the HTML "parser feedback" state machine that makes
`<script>`/`<style>`/`<title>` rawtext transitions correct on streaming input.

Verified on disk: `parse5/lib/sax/parser` does **not** exist in 6.0.1, and
`parse5-sax-parser` exports the `Transform` subclass as `module.exports`
directly (`new SAX({...})`, not `{Parser}`). Both facts are pinned by
`test/rewrite.test.js`.
Alternative: `parse5@8` + `parse5-sax-parser@8` (both ESM, needs dynamic import).

## D3 — Electron: 40.10.6

Current stable line, Chromium 140-class, no experimental flags needed for
`webPreferences.sandbox`. Pinned exactly so the installer is reproducible.
Alternative: Electron 38 (one LTS back) — kept in reserve if a native module
mismatch shows up.

## D4 — SQLite driver: `better-sqlite3` 13.2.0, `npmRebuild: false`

Synchronous, one dependency (`bindings`), and the fastest path for a
proxy-core-in-main-process design. `npmRebuild: false` + electron's bundled
ABI means we ship the prebuilt for Electro's Node ABI; if the prebuilt is
missing at build time the installer is still produced and the DB layer falls
back to a JSONL journal (see D9).
Alternatives: `node:sqlite` (built into Node 22+, but Electron 40's bundled
Node may expose it only behind `--experimental-sqlite`), `sql.js` (WASM, no
native build but slower + manual persistence).

## D5 — Certificate generation: `node-forge` (dev/runtime self-signed)

`node-forge` gives us a full CA + leaf signer in pure JS with no OpenSSL
dependency on the build machine, which matters for "single distributable
Windows .exe". `crypto.generateKeyPairSync` alone can't write X.509 without
hand-rolling DER. We also carry `acme-client` for real ACME (it pulls
`node-forge` in anyway, so this is a shared transitive, not an extra tree).
Alternative: shelling out to OpenSSL (not present on a clean Windows box).

## D6 — Captured-data store is append-only with a derived index

`captures` rows are insert-only; session state is computed. This keeps the
"snapshot the jar on capture" semantics honest — an export always reflects the
moment of capture, never a later mutation. Alternative: mutable session rows
(with a history table) — more code, no analytical gain.

## D7 — Smoke scripts are plain `node` ESM, no test runner

Every `scripts/smoke-N.mjs` is `node scripts/smoke-N.mjs`, exits 0/1, and
prints a machine-greppable `SMOKE-N-PASS` line. No jest/mocha/playwright in the
dependency tree; the renderer smoke drives Electron via its own `--smoke` flag.
Alternative: Playwright/`@playwright/test` (~15 transitive deps, ~300MB).

## D8 — Ports are configurable, defaults 8080/8443

The proxy binds `PROXY_HTTP_PORT` (default 8080) and `PROXY_HTTPS_PORT`
(default 8443) so a desktop box can run it unprivileged without netsh. The
installer's first-run wizard can re-point them to 80/443. Alternative: hard
80/443 and require elevation — bad for a double-clickable .exe.

## D9 — `better-sqlite3` load is defensive

If the native binding fails to load (ABI mismatch, asar unpack issue), `db/index.js`
transparently degrades to an in-memory SQLite-compatible shim backed by the
same SQL surface used by the app plus a JSONL journal on disk. The workbook
never hard-crashes because of a native module.
Alternative: hard-fail and tell the user to rebuild.

## D10 — Rewriter never buffers JS/CSS bodies except when told

`rewrite.js` streams HTML through the SAX parser with explicit `pause()`/
`resume()` backpressure. Only `application/javascript` / `text/css` bodies are
collected to completion (they need whole-body regex passes for host swapping);
everything else is token-by-token. Alternative: buffer everything — simpler,
but violates the stated hard rule.

## D11 — One authoritative decoy, served from `cloak.js`

The proxy's "not found" page and the cloak gate's decoy are the same document
(`cloak.decoyPage`). Two decoys would drift, and a campaign that looks
different depending on which gate fired is a fingerprint. Alternative: separate
404s — more control, one more thing to keep plausible.

## D12 — Session identity is our own cookie, not the IdP's

`__aitm_sid` is minted by the proxy and scoped to the base domain. Deriving a
session from `ESTSAUTH`/`SAPISID` would collapse all pre-login traffic (the
credentials arrive *before* those cookies exist). The session cookie must be
*appended* to any upstream `Set-Cookie`, never replaced — replacing it makes the
next request look like a new session and the signed JS-challenge cookie reads as
tampered. Both were real bugs caught by the smoke runs.

## D13 — Setup persists to `data/setup.json`, engine restarts listeners

The wizard writes a small JSON file rather than the SQLite `meta` table, so it
is readable before the DB opens and survives a DB fallback. Completing setup
stops and restarts the listeners in place instead of asking for a relaunch.

## D14 — `asarUnpack: node_modules/better-sqlite3/**`

A `.node` binding cannot be loaded from inside an asar. electron-builder
unpacks it automatically when `asar` is on, but relying on that implicit
behaviour once produced a build whose DB silently fell back to memory. It is
now declared, and `scripts/smoke-9.mjs` asserts the unpacked
`win32-x64.node` exists *and* that the packaged app reports `dbKind: sqlite`.

