# Install (plug and play)

**Prereqs:** a fresh Linux VPS (root SSH), a domain you've added to Cloudflare
(free plan is fine), and a Cloudflare API token with `Zone.DNS:Edit` +
`Zone.Zone:Read` scoped to that zone.

```bash
# on the VPS, in the project directory
sudo ./install.sh
```
It asks for the **domain** and **Cloudflare token**, then does everything:
installs Docker, builds the image, reconciles DNS (apex + wildcard, DNS-only),
waits for the zone to go live, issues the Let's Encrypt cert, starts the service,
opens the firewall, and prints the dashboard URL.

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

- Cloudflare records must be **DNS-only** (grey cloud): proxy terminates TLS and
  breaks the per-host SNI the engine relies on.
- The wildcard cert covers the apex, every one-label subdomain, and the deep
  hosts the phishlets declare (e.g. `copilot.cloud.<apex>`) as explicit SANs.
  Auto-renews from the container (checked twice daily, at <30 days).
- Migrating from an older systemd install: data is copied from
  `~/.config/aitm-phisher` automatically and the unit is disabled.
