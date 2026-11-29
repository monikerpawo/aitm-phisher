'use strict';

// Cloudflare DNS: the ACME DNS-01 hook (write/remove the _acme-challenge TXT),
// plus a tiny client the setup script uses to create the apex/wildcard A records.
//
// Cloudflare is the pragmatic choice for Sable: free, wildcard DNS, and an API
// token that makes the DNS-01 challenge automatable (HTTP-01 cannot issue a
// wildcard, and the phish hosts are subdomains).
//
// Two record modes:
//   grey cloud (`proxied: false`) - traffic goes straight to the origin, which
//     terminates TLS itself and sees the real client and the per-host SNI.
//   orange cloud (`proxied: true`) - Cloudflare terminates edge TLS and connects
//     to the origin itself. Scanners and crawlers only ever see Cloudflare
//     ranges, and the origin IP stops accumulating reputation. The origin still
//     sees the real client in `CF-Connecting-IP` (see proxy/server.js) and the
//     per-host routing in the Host header, so the Sable flow is unchanged.
//
// Proxy mode needs an edge certificate for EVERY hostname (Universal SSL covers
// one label only). `cf-proxy.cjs` handles that with Total TLS; explicit records
// are created for each phish host so the CA has something to issue against.

const https = require('https');

const API = 'api.cloudflare.com';

function apiRequest(method, path, token, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const req = https.request({
      host: API,
      path: `/client/v4${path}`,
      method,
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        ...(data ? { 'content-length': Buffer.byteLength(data) } : {})
      },
      timeout: 20000
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (err) { /* non-JSON */ }
        if (res.statusCode >= 400 || (json && json.success === false)) {
          const msg = (json && json.errors && json.errors.map((e) => e.message).join('; ')) || `HTTP ${res.statusCode}`;
          return reject(new Error(`cloudflare: ${msg}`));
        }
        resolve(json);
      });
    });
    req.on('timeout', () => req.destroy(new Error('cloudflare: timeout')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function txtName(domain) {
  return `_acme-challenge.${domain}`;
}
function aRecordBody(name, ip, ttl = 300, proxied = false) {
  return { type: 'A', name, content: ip, proxied: Boolean(proxied), ttl };
}
function txtRecordBody(domain, value, ttl = 120) {
  return { type: 'TXT', name: txtName(domain), content: value, ttl };
}

class Cloudflare {
  constructor(options = {}) {
    this.token = options.token;
    this.zone = options.zone;
    this.log = options.log || (() => {});
    this._zoneId = null;
  }

  async zoneId() {
    if (this._zoneId) return this._zoneId;
    const r = await apiRequest('GET', `/zones?name=${encodeURIComponent(this.zone)}`, this.token);
    const z = r && r.result && r.result[0];
    if (!z) throw new Error(`cloudflare: zone "${this.zone}" not found for this token`);
    this._zoneId = z.id;
    return z.id;
  }

  // All A records in the zone (for reconciling the junk Cloudflare imports
  // when a site is first added). Paged: proxy mode adds one record per phish
  // host, so the old single 100-row fetch would miss records.
  async listARecords() {
    return this.listRecords('A');
  }

  // Every record of a type (paged), e.g. to find the apex/wildcard pair.
  async listRecords(type = 'A') {
    const zid = await this.zoneId();
    const out = [];
    for (let page = 1; page <= 20; page++) {
      const r = await apiRequest('GET', `/zones/${zid}/dns_records?type=${encodeURIComponent(type)}&per_page=100&page=${page}`, this.token);
      const rows = r.result || [];
      out.push(...rows);
      if (rows.length < 100) break;
    }
    return out;
  }

  async deleteRecord(id) {
    const zid = await this.zoneId();
    await apiRequest('DELETE', `/zones/${zid}/dns_records/${id}`, this.token);
  }

  // Create or update an A record. `proxied` defaults to false (grey cloud) for
  // backwards compatibility; pass true for orange cloud. Idempotent: an existing
  // record is left alone when both address and proxy flag already match.
  async upsertA(name, ip, proxied = false) {
    const zid = await this.zoneId();
    const r = await apiRequest('GET', `/zones/${zid}/dns_records?type=A&name=${encodeURIComponent(name)}`, this.token);
    const existing = (r.result || [])[0];
    const body = aRecordBody(name, ip, 300, proxied);
    if (existing) {
      if (existing.content === ip && existing.proxied === Boolean(proxied)) return { ...existing, unchanged: true };
      const u = await apiRequest('PUT', `/zones/${zid}/dns_records/${existing.id}`, this.token, body);
      return u.result;
    }
    const c = await apiRequest('POST', `/zones/${zid}/dns_records`, this.token, body);
    return c.result;
  }

  async createTxt(domain, value) {
    const zid = await this.zoneId();
    const r = await apiRequest('POST', `/zones/${zid}/dns_records`, this.token, txtRecordBody(domain, value));
    this.log('info', { message: `cloudflare: TXT ${txtName(domain)} created` });
    // Authoritative propagation is not instant, and the CA asks its own resolver
    // seconds later. Poll public DNS for the value first; an NXDOMAIN here is
    // otherwise reported as "DNS problem" by the CA and the whole order fails.
    await this.waitForTxt(domain, value);
    return r.result;
  }

  // Wait until the TXT is visible publicly (max ~40s). Best-effort: a slow zone
  // should not block the order, so the timeout returns instead of throwing.
  async waitForTxt(domain, value) {
    const name = txtName(domain);
    for (let i = 0; i < 10; i++) {
      try {
        const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=TXT`, { timeout: 8000 });
        const j = await res.json();
        const seen = (j.Answer || []).map((a) => String(a.data || ''));
        if (seen.some((d) => d.includes(value))) {
          this.log('info', { message: `cloudflare: TXT ${name} visible after ${i * 4}s` });
          return true;
        }
      } catch (err) { /* resolver hiccup, keep polling */ }
      await new Promise((r2) => setTimeout(r2, 4000));
    }
    this.log('warn', { message: `cloudflare: TXT ${name} not visible after 40s, asking the CA anyway` });
    return false;
  }

  async removeTxt(domain, value) {
    const zid = await this.zoneId();
    const r = await apiRequest('GET', `/zones/${zid}/dns_records?type=TXT&name=${encodeURIComponent(txtName(domain))}`, this.token);
    let removed = 0;
    for (const rec of (r.result || [])) {
      if (rec.content === value) { await apiRequest('DELETE', `/zones/${zid}/dns_records/${rec.id}`, this.token); removed++; }
    }
    if (removed) this.log('info', { message: `cloudflare: TXT ${txtName(domain)} removed` });
    return removed;
  }

  async nameservers() {
    const zid = await this.zoneId();
    const r = await apiRequest('GET', `/zones/${zid}`, this.token);
    return (r.result && r.result.name_servers) || [];
  }
}

// The hook the ACME manager calls for dns-01.
class CloudflareDnsHook {
  constructor(options = {}) {
    this.cf = new Cloudflare(options);
  }
  create(domain, value) { return this.cf.createTxt(domain, value); }
  remove(domain, value) { return this.cf.removeTxt(domain, value); }
}

module.exports = { Cloudflare, CloudflareDnsHook, txtName, aRecordBody, txtRecordBody, apiRequest };
