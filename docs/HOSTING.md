# Hosting runbook

Everything an operator needs to stand this up in front of real users, and to keep
it working when the IdPs move.

Order matters: **domain -> DNS -> firewall -> certs -> phishlets -> lure -> checklist.**

---

## 1. Domain choice, and why subdomain spoofing matters

The whole attack depends on the browser's address bar reading as the real
service. Two things drive that:

1. **The registrable domain must be plausible.** `sable.example` is fine for a
   lab; for a campaign use something an employee would not blink at
   (`microsoft-login.example`, `contoso-sso.example`). Avoid anything with
   `phish`, `test`, `xyz` and avoid free TLDs -- users and mail gateways have
   learned those.
2. **The subdomain must carry the brand, not the apex.** This engine maps
   `login.microsoftonline.com -> login.<base>` and
   `accounts.google.com -> accounts.<base>`. So `login.contoso-sso.example`
   reads as a login host, while `contoso-sso.example/login` reads as a random
   site with a path.

Why subdomain spoofing (and not path spoofing) matters technically:

- **Cookies.** The IdP hands out `Domain=.microsoftonline.com` and
  `__Secure-` cookies scoped to a domain. We re-point those at the *apex*, and
  the login only completes because every phish host is a subdomain of that
  apex. A path-based spoof would put `__Host-` cookies on the wrong host and
  Google/Microsoft would silently loop.
- **TLS.** A wildcard certificate (`*.base`) covers every phish subdomain with
  one issuance, so adding a host when an IdP moves is a YAML edit and a reload,
  not a new certificate order.
- **HSTS and CORS.** The IdP's bundles compute their API origins from
  `location.host`. With a real subdomain those computations stay coherent; with
  a path they do not.

**Practical rule:** use a *dedicated* apex for the campaign. Do not reuse the
apex for anything else -- every phish subdomain shares its cookie space.

### Base domain configuration

`base_domain` lives in each phishlet YAML. Keep all three phishlets on the
*same* apex so one wildcard certificate and one DNS wildcard cover them:

```yaml
base_domain: contoso-sso.example
```

If you change it, edit all phishlets and let hot reload pick them up (the
editor's **Save & reload** does this), or restart the app.

---

## 2. DNS

You need the apex and a wildcard. Both must point at the proxy host.

| Type  | Name                    | Value              | TTL |
|-------|-------------------------|--------------------|-----|
| A     | `contoso-sso.example`   | `203.0.113.10`     | 300 |
| A     | `*.contoso-sso.example` | `203.0.113.10`     | 300 |
| AAAA  | `contoso-sso.example`   | `2001:db8::10`     | 300 |
| AAAA  | `*.contoso-sso.example` | `2001:db8::10`     | 300 |

Notes:

- The **apex record is not optional**. The proxy serves the bare apex too (it
  falls through to the first host in the phishlet), and browsers will hit it
  when a cookie's `Domain` drops the subdomain.
- Publish **both A and AAAA** if the box has IPv6. An AAAA that points at a
  host without a listener is a silent timeout for IPv6-preferring clients.
- Wildcards do **not** match the apex. That is why the table has both rows.
- Lower the TTL to 60 before a campaign so an IdP-driven host change is quick
  to propagate.

### DNS-only vs Cloudflare proxy (orange cloud)

DNS-only ("grey cloud") puts the origin IP in every answer: crawlers, scanners
and URL-reputation services all hit the box directly and the IP builds up a
reputation trail (flagged once, hard to shake).

Proxied ("orange cloud") makes every query answer a Cloudflare anycast address.
Cloudflare terminates edge TLS, the Host header still carries the phish hostname
so routing and per-host certificates are unchanged, and the origin learns the
real client from `CF-Connecting-IP`. **Do it once the zone setup below is
complete** -- flipping records to proxied without edge coverage is an instant
TLS wall:

1. `node scripts/cf-setup.cjs --proxied` -- creates one A record per phish host
   (apex + wildcard plus the deep names; Total TLS needs a record per name).
2. `node scripts/cf-proxy.cjs on` -- Full (strict), Total TLS, Rocket Loader /
   Email Obfuscation / Auto Minify off, Bot Fight Mode on. Needs a token with
   Zone Settings + SSL and Certificates edit, and **Advanced Certificate
   Manager** ($10/mo per zone: Universal SSL only covers one label and the phish
   hosts are deeper).
3. `sh scripts/cf-firewall.sh on` **on the VPS** -- 80/443/8443 answer Cloudflare
   ranges only, so a leaked IP is a dead end.
4. Issue/refresh the origin wildcard (DNS-01) so Full (strict) validates.

Never use SSL mode "Flexible": the origin answers HTTP with a 301 to HTTPS, and
Flexible makes that a redirect loop. Revert with `cf-firewall.sh off`,
`cf-setup.cjs --grey`, `cf-proxy.cjs off` in that order.

### One box, many burned domains

The lock is per-box, not per-domain: proxied records + the Cloudflare-only
allowlist mean a reported domain costs Cloudflare reputation and nothing else.
When one dies, buy the next and run `node scripts/deploy.cjs <new-domain>`
(orange-cloud and origin lock are the default; `--grey` reverts).

The box itself should be hardened once, not per campaign:
`sh scripts/host-harden.sh` (key-only root SSH + fail2ban). Keep the old domain's
zone alive and proxied — the old lure URLs keep resolving to the same origin
with no extra exposure.

---

## 3. Firewall

| Port | Protocol | Purpose                                        |
|------|----------|------------------------------------------------|
| 80   | TCP      | HTTP-01 challenges + HTTP->HTTPS redirect       |
| 443  | TCP      | the actual proxy                              |

- Outbound 443 must be open to the IdP hostnames (the proxy is a client to
  Microsoft/Google/Yahoo).
- Outbound DNS (53) must be open for resolution.
- If you run the desktop build on non-privileged ports (defaults **8080/8443**),
  either publish those publicly *and* put 80/443 in front of them with a
  redirect, or re-point the ports in the first-run wizard. **ACME HTTP-01 only
  works on port 80** -- a CA always connects to 80, never to 8080.
- Windows: `netsh advfirewall firewall add rule name="Sable 443" dir=in action=allow protocol=TCP localport=443` (repeat for 80).

Behind the Cloudflare proxy, restrict inbound 80/443/8443 to Cloudflare ranges
(`scripts/cf-firewall.sh on`). Note that Docker publishes ports through FORWARD,
so ufw's INPUT rules do not cover them; the script writes to `DOCKER-USER` and
persists with netfilter-persistent. Keep 22 reachable from the operator.

---

## 4. ACME: DNS-01 vs HTTP-01

Both are wired up (`src/main/certs/acme.js`); pick per situation.

**HTTP-01 (default, easiest)**
- Requires port 80 reachable *from the internet* and the hostname resolving to
  this box.
- Wildcards are **impossible** with HTTP-01. You get a certificate for the
  apex only; subdomains then need their own orders, or you keep the self-signed
  wildcard for the phish subdomains and use ACME for the apex.
- No DNS credentials on the box. Good default.

**DNS-01 (needed for `*.base`)**
- Works behind NAT, on non-standard ports, and issues wildcards.
- Requires a provider API token on the box (`dnsHook` in `AcmeManager`), or
  manually creating `_acme-challenge.<domain>` TXT records before ordering.
- Slower (DNS propagation waits) but far more robust for a proxy that may be
  behind a tunnel.

**In the app:** the wizard / certs pane calls `certs:issue` with
`{ domain, challenge, staging }`. Always run **staging first** -- Let's Encrypt
production has strict rate limits and a failed order costs you one.

**When ACME is not available** (lab, no public DNS), the app uses its own CA
(`certs/ca.pem`). Install that CA into the client's trust store, or serve the
campaign to clients you control. `certs:ca` returns the PEM; the fingerprint is
in the status bar.

**Renewal:** certificates are 397-day leaves. Re-issue at ~30 days left. The
certs pane shows `daysLeft` per domain; anything below 30 should be renewed
before the campaign window opens.

---

## 5. Autostart

### systemd (Linux)

```ini
# /etc/systemd/system/sable.service
[Unit]
Description=Sable
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sable
WorkingDirectory=/opt/sable
# Headless mode: run the engine without opening a window.
ExecStart=/opt/sable/SablePhisher --headless
Restart=always
RestartSec=3
Environment=PROXY_HTTP_PORT=80
Environment=PROXY_HTTPS_PORT=443
# Native module + cert cache need a writable home.
Environment=HOME=/var/lib/sable
StateDirectory=sable

[Install]
WantedBy=multi-user.target
```

`sudo systemctl daemon-reload && sudo systemctl enable --now sable`

Bind 80/443 either by running as root (not recommended) or with
`AmbientCapabilities=CAP_NET_BIND_SERVICE`.

### NSSM (Windows)

```powershell
nssm install SablePhisher "C:\Program Files\Sable\Sable.exe" --headless
nssm set SablePhisher AppDirectory "C:\Program Files\Sable"
nssm set SablePhisher AppEnvironmentExtra "PROXY_HTTP_PORT=80" "PROXY_HTTPS_PORT=443"
nssm set SablePhisher Start SERVICE_AUTO_START
nssm set SablePhisher AppStdout "C:\ProgramData\sable\logs\stdout.log"
nssm set SablePhisher AppStderr "C:\ProgramData\sable\logs\stderr.log"
nssm set SablePhisher AppRotateFiles 1
nssm set SablePhisher AppRotateBytes 10485760
nssm start SablePhisher
```

Port 80/443 on Windows needs the service account to have permission, or use the
`http.sys` reservation:

```powershell
netsh http add urlacl url=http://+:80/ user="NT AUTHORITY\NetworkService"
```

---

## 6. Logs

Two streams, different lifetimes:

| Stream            | Where                                            | Rotation |
|-------------------|--------------------------------------------------|----------|
| Request log (DB)  | `data/sable.sqlite` -> `request_log` table        | self-capped at 20 000 rows |
| Process log       | stdout/stderr, captured by systemd/NSSM          | external |

**systemd** (`/etc/systemd/journald.conf`):

```ini
SystemMaxUse=500M
MaxRetentionSec=14day
```

**NSSM** handles rotation via `AppRotateFiles` / `AppRotateBytes` above.

**Windows alternative (logrotate-style):**

```powershell
# Rotate daily, keep 14 files.
$dir = 'C:\ProgramData\sable\logs'
Get-ChildItem $dir\*.log | ForEach-Object {
  $stamp = (Get-Date).ToString('yyyyMMdd')
  Move-Item $_.FullName "$($_.FullName).$stamp" -Force
}
```

Schedule that with Task Scheduler, 00:05 daily. Then trim:

```powershell
Get-ChildItem 'C:\ProgramData\sable\logs\*.log.*' |
  Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-14) } |
  Remove-Item -Force
```

**Containing sensitive data:** the DB holds plaintext passwords and session
cookies by design. Treat `data/sable.sqlite`, `data/*.jsonl` and the
`cookies.txt`/`curl`/JSON exports as **secret**. Restrict ACLs
(`icacls ... /inheritance:r /grant:r "sable:(R,W)"`) and never ship them off-box
unencrypted.

---

## 7. DB backup

SQLite is in WAL mode, so a plain file copy while running can miss the WAL.
Use the backup API:

```bash
sqlite3 /var/lib/sable/data/sable.sqlite ".backup '/var/backups/sable-$(date +%F).sqlite'"
```

Windows (sqlite3.exe on PATH):

```powershell
$dst = "C:\ProgramData\sable\backup\sable-$(Get-Date -Format yyyyMMdd).sqlite"
sqlite3.exe "C:\ProgramData\sable\data\sable.sqlite" ".backup '$dst'"
```

Or stop the service and copy `sable.sqlite`, `sable.sqlite-wal`, `sable.sqlite-shm`
**together**:

```powershell
Stop-Service SablePhisher
Copy-Item C:\ProgramData\sable\data\sable.sqlite* C:\ProgramData\sable\backup\ -Force
Start-Service SablePhisher
```

Retain 30 days, encrypt at rest, and test a restore before the campaign:

```bash
sqlite3 /tmp/restore.sqlite ".restore '/var/backups/sable-2026-11-24.sqlite'"
sqlite3 /tmp/restore.sqlite "select count(*) from sessions;"
```

### When sync breaks (AEAD/header errors)

If `openDb` falls back to the in-memory store, the status bar shows
`live (memory store)`. The JSONL journal at `data/sable.sqlite.jsonl` holds the
same events; import it once the native binding is fixed. The fallback exists so
a campaign never stops mid-flow because of a native-module problem.

---

## 8. When an IdP changes its hosts (the expected loop)

IdPs move constantly. This is normal; the seed host maps in the phishlets were
each verified with `curl -I`, and several 404/redirect at the time of writing
(`aadcdn.msftauth.net/` -> 404, `login.microsoftonline.com/` -> 302 to
office.com, `sso.gstatic.com/` -> 404, `guce.yahoo.com/` -> 404). The loop:

1. **Spot the symptom.** A session stalls right after the first page: the
   browser 404s, or logs you out, or the form posts nowhere. The request log
   shows a host that is not in the phishlet, or an upstream 404/302.
2. **Find the new host.** In the browser's network tab (or the request log),
   note the host the IdP is now using. Confirm it's live:
   ```bash
   curl -sSI https://NEWHOST.example/path | head -3
   ```
   200/302 = usable; 404 at root usually means "asset host, needs a path".
3. **Add or edit the host map** in the phishlet YAML:
   ```yaml
   proxy_hosts:
     - phish_sub: newcdn
       orig_sub: newcdn
       domain: example-idp.net
       landing: /
   ```
   - `phish_sub` must be unique across the file **and across every phishlet on
     the same base domain** -- they share one DNS namespace. Microsoft owns
     `login.<base>`; Yahoo therefore uses `ylogin.<base>`. The loader and the
     proxy both reject a collision with the name of the phishlet already
     holding the host.
   - `landing` is only used for a bare `/` hit. Point it at a path that
     returns 200, not at a 302 (the M365 root is the canonical example).
4. **Save** in the editor. Hot reload validates and swaps the live phishlet
   without dropping the listener. A validation error keeps the old copy
   serving and shows the field path.
5. **Re-verify** with the smoke for that shape of change:
   ```bash
   node scripts/smoke-5.mjs     # phishlets still validate
   node scripts/smoke-3.mjs     # proxy still routes live traffic
   ```
6. **Add a capture rule** if the login body renamed its fields (e.g. Google
   moved `Passwd` -> `hiddenPassword` on the v3 page; the phishlet already
   carries both). New fields need `where` + `path`; never a body-wide regex
   unless the value has no stable name.
7. **Note it.** Put the date and host in the phishlet's header comment. The
   next person to hit the same drift will thank you, and it is the only
   history that survives a DB wipe.

If a whole domain changed (e.g. `msftauth.net` -> a new suffix), add the new
domain as another `proxy_hosts` entry and keep the old one: the old pages may
still be cached in a user's browser.

---

## 9. Pre-campaign checklist

Run in order; each line is a yes/no.

**Infrastructure**
- [ ] Apex A + wildcard A records resolve to this host (`nslookup`
      `login.<base>` and `<base>`).
- [ ] AAAA records either absent or correct.
- [ ] Ports 80 and 443 reachable from the internet (test from off-network).
- [ ] Outbound 443 to the three IdP domains works from the box.
- [ ] Clock is within 60 s of real time (`w32tm /query /status`), or TLS/ACME
      will fail.

**Certs**
- [ ] `certs:issue` succeeded in **staging**, then production.
- [ ] Cert pane shows >30 days for every used domain.
- [ ] If self-signed: CA installed in the client trust store, or the client is
      one you control.

**Phishlets**
- [ ] All three validate (`node scripts/smoke-5.mjs`).
- [ ] Each phishlet's `landing` returns 200 through the proxy (not a 302).
- [ ] `base_domain` is identical across all three.
- [ ] No two phishlets claim the same phish host (the Loader and
      `ProxyServer.addPhishlet` both enforce this; a collision at runtime
      throws with the owning name).
- [ ] Capture rules cover username, password and every named cookie in
      `DECISIONS.md`/the phishlet header.
- [ ] `inject_js` has no syntax error: open the proxied page and check the
      console.

**Session completeness (Microsoft)**
- [ ] A real capture shows `x-ms-RefreshTokenCredential` (PRT). If the detail
      pane warns "No primary refresh token", the flow did not reach the token
      hand-off - check `auth_urls` and that `/common/SAS/` is being proxied.
- [ ] A real capture shows a device-bound indicator if the tenant expects one
      (`x-ms-DeviceCredential`). Expect a Conditional Access MFA prompt
      without it.
- [ ] `ESTSAUTHPERSISTENT` present, or the session dies with the browser.
- [ ] The warning banner is empty on a good capture. Non-empty means the
      session is weaker than it looks.
- [ ] `office.com/login` hands off to the login host end to end (it 301s to
      `www.office.com/login` then to `login.microsoftonline.com/common/oauth2/authorize`).
- [ ] A cold `outlook.office.com` returns 417 on `/mail/` - that is Microsoft's
      own edge, not a bug. Verify the session still completes.

**BotGuard (Google)**
- [ ] Loading a Google sign-in page logs `botguard:seen` in the request log
      within a second or two.
- [ ] If every auth request logs `botguard:timeout`, the challenge frame is
      not resolving: check `www.gstatic.com` is mapped and that the frame
      renders (the phishlet's inject_js relays postMessage; a hard failure
      there means an origin literal is being rewritten wrongly).
- [ ] `botguard:released` with a held time under ~1s is healthy.

**Cloak**
- [ ] UA deny list blocks curl: `curl -A curl/8 https://login.<base>/` -> 404.
- [ ] A real browser gets the sign-in page after the JS challenge.
- [ ] Decoy page does not contain the word "phishing" or any hosting branding.
- [ ] Rate limit tuned for expected volume (default 30/min/IP + 10 burst).

**Data handling**
- [ ] `data/` ACL restricted.
- [ ] Backup job scheduled and a restore tested.
- [ ] Log rotation configured and verified once.
- [ ] An export (`cookies.txt`, `curl`, JSON) has been produced from a test
      capture and replayed successfully.

**Operational**
- [ ] Autostart service installed and survives a reboot.
- [ ] Notifications route somewhere a human watches.
- [ ] "Open live session" verified end to end on a test capture.
- [ ] Kill switch: `Stop engine` in the UI stops both listeners; verify.
- [ ] Someone owns the "host moved" loop above for the campaign window.

---

## 10. Quick reference

| Task                      | Where |
|---------------------------|-------|
| Edit a host map           | Phishlets tab -> file -> **Save & reload** |
| Issue a cert              | `certs:issue` (wizard / certs pane) |
| Tail the request log      | Request log tab |
| Export a session          | Session detail -> four buttons |
| Stop the proxy            | top bar **Stop engine** |
| Unit + smoke suite        | `npm test` then `node scripts/smoke-N.mjs` |
| Rebuild the installer     | `npm run build` |

## 11. Targeted notes

### Microsoft: session artefacts and the fluent frontend

`x-ms-RefreshTokenCredential` is the Primary Refresh Token wrapped for the
browser. It is what lets a captured session mint tokens for resources other than
the one you phished. `ESTSAUTHPERSISTENT` and `x-ms-DeviceCredential` are
captured alongside it, and all three are stored with capture kind `session`, so
they appear under **Session artefacts** in the detail pane and in the JSON
export rather than being mixed in with credentials.

The detail pane also warns when a session is missing them: "no PRT" and "not
device-bound". A non-empty banner means the session is weaker than it looks -
do not rate a capture on the password alone.

`login.microsoft.com` and the newer fluent pages render their form with JS, so
there is no stable markup to match. The phishlet's `inject_js` therefore reads
the DOM: it finds the credential inputs by shape (`type=password`,
`autocomplete=username`, visibility), watches for late mounts with a
MutationObserver, mirrors the values into hidden inputs if a real form posts,
*and* beacons them to `/.sable/beacon` as JSON for the XHR-only path. Both
routes are always installed; the proxy collapses the duplicates in a short
window. Nothing keys off a bundle's internals, so a Microsoft rebuild does not
break it.

### Google: BotGuard

Google's sign-in page will not release the credential form until its BotGuard
challenge frame answers over `postMessage`. Two failure modes matter through a
proxy: the victim submits before the frame resolves, and a `targetOrigin`
literal survives the rewriter so the handshake never lands.

The phishlet's `inject_js` handles both: it detects the challenge frame,
beacons `seen`/`resolved` to `/.sable/botguard`, and relays `postMessage`
between our own frames. The proxy holds an auth request on a session whose frame
is outstanding, up to 2 s, then gives up rather than deadlocking. Every hold is
logged as `botguard:released` or `botguard:timeout` with the wait time.

A permanent `timeout` means the frame is genuinely broken. Start by checking
that `www.gstatic.com` is mapped and reachable, then that the frame renders.

### Office / Outlook

`office.com/login` is the useful entry point: it 301s to
`www.office.com/login` and then hands off to
`login.microsoftonline.com/common/oauth2/authorize`, i.e. straight into the
phish login host. The apex `office.com` instead 301s to
`m365.cloud.microsoft`, which is why that host is mapped too.

A cold `outlook.office.com` (and `outlook.live.com`) returns 417 with an
empty body on `/mail/`. The response carries `Server: Microsoft-HTTPAPI/2.0`
and `X-NanoProxy: 1,1` - it is Microsoft's own edge refusing a session-less
request, not a proxy fault. The redirect chain is what matters; the session
completes once a login has happened.

---

## 12. Going live "from anywhere" (public deployment)

The default lab uses `/etc/hosts` + the app CA, which only works on the machine
that next to the app. For a real campaign, none of that is needed if you follow
this. The engine already supports it; the only code requirement is that the
listeners bind publicly (they do: `bind` defaults to `0.0.0.0`).

1. **Domain + wildcard DNS** as in section 2 (apex and `*.base` -> your public IP),
   on ports 80/443 (section 3).
2. **Real certificates** via ACME DNS-01 (section 4) so victims trust the TLS
   without installing the CA.
3. Run the engine on the box, always on (section 5). Set the wizard ports to
   80/443 if the box is dedicated.

### MSAL / instance discovery (the one thing that used to need `hosts`)

Modern Outlook, Copilot and the M365 BFF boot MSAL, which hardcodes its
instance-discovery call to `https://login.microsoftonline.com/...`. A victim's
browser resolves that to real Microsoft, which answers `invalid_instance` for our
rewritten authority, and MSAL aborts. Locally this was masked by a `hosts` entry
for `login.microsoftonline.com`; a remote victim has none.

The engine now handles it **without any victim-side hosts file**:

- the phishlet's `inject_js` installs a tiny shim that rewrites that one
  discovery `fetch`/XHR to our own authority (taken from the page's
  `aadAuthorityUrl` meta); and
- the proxy answers `/common/discovery/instance` itself (with CORS), both on a
  dedicated `:443` listener and on the phish hosts.

So **no `hosts` entry for `login.microsoftonline.com` is needed at all** (it is
optional — set it only if you also want the `:443` fallback listener to answer
for that literal name).

So the sequence is: victim opens `https://login.<base>/?l=...`, the login
captures creds + cookies on your domain, and "Open live session" plants them and
lands the operator logged into Outlook.

### What is still lab-only

- The operator's browser needs the app CA (or use ACME certs) and, if the box is
  remote, `hosts` entries for `*.base` (or real public DNS, which is simpler).
- `outlook.office.com/mail/` returns `417` (empty) without a session and `302`
  with one, depending on `accept-encoding`; both are Microsoft's edge, not a bug.
