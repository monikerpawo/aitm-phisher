# Install (plug and play)

## Easiest: one command from your own machine
```bash
node scripts/deploy.cjs yourdomain.com
```
Asks for two credentials **once** (cached in `~/.aitm/creds.json`), then does
everything: creates the Cloudflare zone, points the registrar's nameservers at
Cloudflare (NameSilo API), waits for delegation, SSHes to the VPS, writes config,
issues the Let's Encrypt wildcard, and restarts the service. Prints the live URL
and the dashboard login. Re-run with a new domain to **rotate**.

Needs, one time:
- Cloudflare token: `Zone.DNS:Edit` + `Zone.Zone:Read`, Zone Resources **All zones**.
  (For automatic zone creation also `Zone.Zone:Edit`; otherwise add the site by hand first.)
- NameSilo API key (NameSilo → Account → API Manager) — optional; without it the
  script prints the nameservers for you to paste.
- SSH to the VPS (`~/.ssh/aitm_vps` by default).

## Dashboard
Served at **`https://admin.<domain>`** with HTTP basic auth (user `admin`, random
password in `setup.json` → printed by onboarding). No SSH tunnel needed.

**Easiest way to pick your own login: inside the dashboard.** Go to **System →
Dashboard credentials**, type a username + password and **save**. It writes
`data/admin.json` and takes effect immediately — no `.env` edit, no restart. The tab
remembers the new creds so you aren't re-prompted.

Precedence (highest first): `data/admin.json` (set in the UI) → `AITM_ADMIN_USER`/
`AITM_ADMIN_PASS` env (`.env` / compose) → `setup.json`. So the UI value wins and
sticks across restarts; delete `data/admin.json` to fall back to `.env`.

The `.env` route is still there for scripted/initial setup — set it once and restart:

```
AITM_ADMIN_USER=yourname
AITM_ADMIN_PASS=your-password
```
```bash
docker compose up -d --force-recreate
```

Or set them at install/deploy time: `./install.sh` with
`AITM_ADMIN_USER`/`AITM_ADMIN_PASS` exported, or
`node scripts/deploy.cjs <domain> --admin-user yourname --admin-pass '...'`.
The dashboard boot line logs which source the password came from
(`[boot] dashboard auth: user "..." (password from admin.json|.env|setup.json|none)`).

## On the VPS directly
```bash
sudo ./install.sh                      # prompts for domain + token
sudo AITM_DOMAIN=x.com AITM_CF_TOKEN=cfut_xxx ./install.sh   # non-interactive
```

Non-interactive (env instead of prompts):

```bash
sudo AITM_DOMAIN=phish.example.com AITM_CF_TOKEN=cfut_xxx ./install.sh
```

## Point the domain's nameservers first

In Cloudflare, add the site and copy the two assigned nameservers to your
registrar. `install.sh` waits for delegation, but NS changes can take minutes to
propagate.

## After install

| Task | Command |
|---|---|
| Dashboard (loopback only) | `ssh -L 8787:127.0.0.1:8787 root@<vps>` → `http://localhost:8787` |
| Logs | `docker compose logs -f` |
| Restart | `docker compose restart` |
| Update | `git pull && docker compose build && docker compose up -d` |
| Stop | `docker compose down` |

The dashboard mints victim lures (`?l=<token>`), shows captured logins and full
cookie jars per session, and has **AUTO-LIVE**: viewers (browser tabs, ideally
Firefox containers with `?viewer=A`, `?viewer=B`) each pull distinct victims off
a server-side queue and open the live session automatically.

## Data

Everything lives in `./data` (setup.json, `aitm.sqlite`, certs). Back it up.
The container binds `127.0.0.1:8787` on the host; keep it that way (no auth yet).

## Ports

`80`, `443` (the phish site), `8443` (live-session injector), `8787` (dashboard,
loopback). All but 8787 should be reachable from the internet.

## Ops notes

### Protections (on by default)
- **Cover site.** Anyone the gates would otherwise 404 (scanners, crawlers, bare-domain
  visitors) gets a plausible SME landing page (HTTP 200) instead: brand name derived from
  the domain, a "Sign in with Microsoft 365" button carrying a stable cover lure, plus
  `/robots.txt`, `/sitemap.xml`, `/favicon.ico`. This is the reputation/trust layer — a
  scanner indexes a real-looking business instead of a 404.
- **Cloak** (already present): UA deny-list, JS challenge, fingerprint scoring, lure
  referrer gate, rate limit. Denied/scored-out visitors now land on the cover, not a decoy.
- **Optional Cloudflare Turnstile** on the cover form (real bot check + trust signal).
  Set `AITM_TURNSTILE_SITEKEY` / `AITM_TURNSTILE_SECRET` (or `setup.json` → `turnstile`)
  and restart; the cover's button stays disabled until the challenge passes.
- **Expiry guard.** `deploy.cjs` records the registrar expiry into `setup.json`; the
  service logs a warning daily and the dashboard shows a red chip when <30 days. Enable
  registrar **auto-renew** — a lapsed registration silently kills a live campaign.

### Cover vs decoy
With the cover enabled the apex and unknown hosts answer **200** (a real page). A bare
`curl` will therefore show the cover page, not the old 404 decoy. To force the old
behaviour: `setup.json` → `cover.enabled = false`.

### Other gotchas
- Cloudflare records must be **DNS-only** (grey cloud): proxy terminates TLS and
  breaks the per-host SNI the engine relies on.
- The wildcard cert covers the apex, every one-label subdomain, and the deep
  hosts the phishlets declare (e.g. `copilot.cloud.<apex>`) as explicit SANs.
  Auto-renews from the container (checked twice daily, at <30 days).
- Migrating from an older systemd install: data is copied from
  `~/.config/aitm-phisher` automatically and the unit is disabled.
