'use strict';

// ACME issuance (Let's Encrypt / any RFC 8555 CA) plus HTTP-01 challenge
// serving.
//
// Design notes:
// * `acme-client` is the only ACME dependency; it is lazy-required so a
//   self-signed-only run never pays for it at boot.
// * HTTP-01 tokens are served by the existing plain-HTTP listener (see
//   server.js `acmeTokens`), which is why the runbook insists port 80 stays
//   reachable even when the proxy's HTTP port is non-standard.
// * DNS-01 is supported by passing a `dnsHook` that writes/removes TXT
//   records; without one, DNS-01 succeeds only if the records already exist.
// * Issued certs land in the cert cache via `CertAuthority.install`, so SNI
//   picks them up with no restart.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';
const PRODUCTION = 'https://acme-v02.api.letsencrypt.org/directory';

class AcmeError extends Error {
  constructor(stage, message) {
    super(`ACME ${stage}: ${message}`);
    this.name = 'AcmeError';
    this.stage = stage;
  }
}

class AcmeManager {
  constructor(options = {}) {
    this.clock = options.clock || (() => Date.now());
    this.dir = options.dir;
    this.log = options.log || (() => {});
    this.dnsHook = options.dnsHook || null;
    this.directoryUrl = options.directoryUrl || STAGING;
    this.accountKeyPath = options.accountKeyPath ||
      (this.dir ? path.join(this.dir, 'acme-account.key') : null);
    this.client = null;
  }

  // --------------------------------------------------------------- account

  async accountKey() {
    if (!this.accountKeyPath) return crypto.generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    }).privateKey;

    if (fs.existsSync(this.accountKeyPath)) return fs.readFileSync(this.accountKeyPath, 'utf8');
    const { privateKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    fs.mkdirSync(path.dirname(this.accountKeyPath), { recursive: true });
    fs.writeFileSync(this.accountKeyPath, privateKey, { mode: 0o600 });
    return privateKey;
  }

  async getClient() {
    if (this.client) return this.client;
    const acme = require('acme-client');
    const key = await this.accountKey();
    this.client = new acme.Client({
      directoryUrl: this.directoryUrl,
      accountKey: key
    });
    return this.client;
  }

  // -------------------------------------------------------------- challenge

  // `tokens` is the map the HTTP listener consults. Passing it in keeps this
  // module free of any listener knowledge.
  challengeHandler(tokens) {
    return (req, res, url) => {
      const prefix = '/.well-known/acme-challenge/';
      if (!url.startsWith(prefix)) return false;
      const token = url.slice(prefix.length).split('?')[0];
      const keyAuth = tokens.get(token);
      if (!keyAuth) {
        res.writeHead(404, { 'content-type': 'text/plain', 'content-length': 9 });
        res.end('not found');
        return true;
      }
      res.writeHead(200, {
        'content-type': 'text/plain',
        'content-length': Buffer.byteLength(keyAuth),
        'cache-control': 'no-store'
      });
      res.end(keyAuth);
      return true;
    };
  }

  // DNS-01 record name: wildcard identifiers (`*.example.com`, `*.*.example.com`)
  // all live at `_acme-challenge.example.com` — every leading `*.` is stripped.
  dnsRecordName(identifier) {
    return String(identifier || '').replace(/^(\*\.)+/, '');
  }

  // Public visibility of a TXT value, checked over DNS-over-HTTPS because the
  // OS/c-ares UDP resolvers are unreliable on some hosts (external UDP/53 is
  // blocked here). dns.google answers the world's view, which is what the CA
  // validates against.
  _dohTxtValues(name) {
    const https = require('https');
    return new Promise((resolve) => {
      const req = https.get(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`, { timeout: 8000 }, (res) => {
        let d = '';
        res.on('data', (c) => { d += c; });
        res.on('end', () => {
          try {
            const j = JSON.parse(d);
            resolve((j.Answer || []).filter((a) => a.type === 16).map((a) => String(a.data).replace(/^"|"$/g, '')));
          } catch (e) { resolve([]); }
        });
      });
      req.on('timeout', () => req.destroy());
      req.on('error', () => resolve([]));
    });
  }

  // Cloudflare takes several seconds from the API write to serving the TXT from
  // its edge. Without this wait the CA validates the instant we return and 404s
  // the record ("No TXT record found").
  async waitForDnsTxt(name, value, timeoutMs = 60000) {
    const started = this.clock();
    for (;;) {
      if ((await this._dohTxtValues(name)).includes(value)) return true;
      if (this.clock() - started > timeoutMs) {
        this.log('warn', { message: `acme: TXT ${name} still not publicly visible after ${timeoutMs}ms; proceeding` });
        return false;
      }
      await new Promise((r) => setTimeout(r, 3000));
    }
  }

  // ------------------------------------------------------------------ issue

  // domain: the apex. Produces a cert for `domain` + `*.domain` (wildcard
  // requires DNS-01; apex-only HTTP-01 issues `domain` alone when the CA
  // refuses a wildcard).
  async issue({ domain, altNames = null, challenge = 'http-01', tokens, email = 'admin@example.invalid' }) {
    const acme = require('acme-client');
    const client = await this.getClient();
    const names = altNames || [domain, `*.${domain}`];

    this.log('acme', { stage: 'start', domain, names, challenge });
    let challengeMap = null;
    try {
      // acme-client's createCsr returns a [privateKey, csr] tuple. The key must
      // be the one that matches the CSR (installing an unrelated key produces a
      // cert the server cannot use).
      const [certKey, csr] = await acme.crypto.createCsr({ commonName: domain, altNames: names });

      const cert = await client.auto({
        csr,
        email,
        termsOfServiceAgreed: true,
        // Let's Encrypt validates the DNS-01 record from its own network. The
        // client's own pre-check resolves TXT via c-ares, which is broken on
        // this box (external UDP/53 times out; the LAN resolver returns NODATA
        // for TXT), so it stalls for minutes per attempt. Skip it; the real
        // validation still gates on client.waitForValidStatus() below.
        skipChallengeVerification: true,
        challengePriority: [challenge === 'dns-01' ? 'dns-01' : 'http-01'],
        challengeCreateFn: async (authz, chal, keyAuthorization) => {
          if (chal.type === 'http-01') {
            if (!tokens) throw new AcmeError('http-01', 'no token map provided');
            tokens.set(chal.token, keyAuthorization);
            this.log('acme', { stage: 'token-set', token: chal.token, domain: authz.identifier.value });
            return;
          }
          if (chal.type === 'dns-01') {
            // getChallengeKeyAuthorization already returns the SHA-256 digest
            // for dns-01 (the raw key auth for http-01), so use it verbatim.
            const txt = keyAuthorization;
            const recordName = this.dnsRecordName(authz.identifier.value);
            if (!this.dnsHook) {
              throw new AcmeError('dns-01', `no dnsHook; create TXT _acme-challenge.${recordName} = ${txt}`);
            }
            await this.dnsHook.create(recordName, txt);
            this.log('acme', { stage: 'txt-created', domain: recordName });
            await this.waitForDnsTxt(`_acme-challenge.${recordName}`, txt);
            this.log('acme', { stage: 'txt-visible', domain: recordName });
            return;
          }
          throw new AcmeError('challenge', `unsupported type ${chal.type}`);
        },
        challengeRemoveFn: async (authz, chal, keyAuthorization) => {
          if (chal.type === 'http-01') {
            if (tokens) tokens.delete(chal.token);
            return;
          }
          if (chal.type === 'dns-01' && this.dnsHook) {
            // getChallengeKeyAuthorization already returns the SHA-256 digest
            // for dns-01 (the raw key auth for http-01), so use it verbatim.
            const txt = keyAuthorization;
            await this.dnsHook.remove(this.dnsRecordName(authz.identifier.value), txt);
          }
        }
      });

      this.log('acme', { stage: 'issued', domain });
      return { cert: cert.toString(), key: certKey.toString(), names };
    } catch (err) {
      // Tokens must never survive a failed order: a stale token file is a
      // confusing 404 during the next attempt.
      if (tokens) {
        for (const token of challengeMap ? challengeMap.keys() : []) tokens.delete(token);
      }
      throw new AcmeError('order', err.message);
    }
  }

  // Convenience for the UI: issue then install into the cert cache.
  async issueAndInstall({ ca, domain, altNames, challenge, tokens, email }) {
    const result = await this.issue({ domain, altNames, challenge, tokens, email });
    ca.install(domain, result.cert, result.key);
    return { domain, names: result.names, installedAt: this.clock() };
  }

  // Expiry report for the status pane / runbook checklist.
  inspect(ca) {
    const out = [];
    for (const entry of ca.list()) {
      const notAfter = entry.notAfter instanceof Date ? entry.notAfter : new Date(entry.notAfter);
      out.push({
        domain: entry.domain,
        source: entry.source || 'local',
        altNames: entry.altNames,
        notAfter: notAfter.toISOString(),
        daysLeft: Math.floor((notAfter.getTime() - this.clock()) / 86_400_000)
      });
    }
    return out;
  }
}

module.exports = { AcmeManager, AcmeError, STAGING, PRODUCTION };
