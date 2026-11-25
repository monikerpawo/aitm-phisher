'use strict';

// Cloudflare DNS: the ACME DNS-01 hook (write/remove the _acme-challenge TXT),
// plus a tiny client the setup script uses to create the apex/wildcard A records.
//
// Cloudflare is the pragmatic choice for AitM: free, wildcard DNS, and an API
// token that makes the DNS-01 challenge automatable (HTTP-01 cannot issue a
// wildcard, and the phish hosts are subdomains). Use DNS-only records ("grey
// cloud"): if Cloudflare proxies, it terminates TLS and the proxy never sees the
// per-host SNI it depends on.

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
function aRecordBody(name, ip, ttl = 300) {
  return { type: 'A', name, content: ip, proxied: false, ttl };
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
  // when a site is first added).
  async listARecords() {
    const zid = await this.zoneId();
    const r = await apiRequest('GET', `/zones/${zid}/dns_records?type=A&per_page=100`, this.token);
    return r.result || [];
  }

  async deleteRecord(id) {
    const zid = await this.zoneId();
    await apiRequest('DELETE', `/zones/${zid}/dns_records/${id}`, this.token);
  }

  // Create or update an A record (DNS-only). Idempotent.
  async upsertA(name, ip) {
    const zid = await this.zoneId();
    const r = await apiRequest('GET', `/zones/${zid}/dns_records?type=A&name=${encodeURIComponent(name)}`, this.token);
    const existing = (r.result || [])[0];
    const body = aRecordBody(name, ip);
    if (existing) {
      if (existing.content === ip && existing.proxied === false) return { ...existing, unchanged: true };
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
    return r.result;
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
