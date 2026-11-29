'use strict';

// First-run setup wizard.
//
// Four steps, each independently re-runnable from the Phishlets tab:
//   1. Domain        — validate a base domain and check it resolves here
//   2. Ports         — pick HTTP/HTTPS ports (80/443 needs privilege)
//   3. Certificates  — self-signed CA or ACME (HTTP-01 / DNS-01)
//   4. Phishlets     — confirm the bundled targets load
//
// The wizard writes `data/setup.json`; the engine reads it on boot. Nothing
// here touches the network except the DNS resolve check and an explicit ACME
// order, so opening the wizard is safe offline.

const dns = require('dns').promises;
const fs = require('fs');
const path = require('path');

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

function validateDomain(domain) {
  const d = String(domain || '').trim().toLowerCase();
  if (!d) return { ok: false, reason: 'domain is required' };
  if (d.includes('*')) return { ok: false, reason: 'use the apex; the wildcard is added automatically' };
  if (d.startsWith('-') || d.endsWith('-')) return { ok: false, reason: 'label cannot start or end with "-"' };
  if (!DOMAIN_RE.test(d)) return { ok: false, reason: 'not a valid registrable domain' };
  if (/\.(local|localhost|test|invalid|example)$/.test(d) && !/\.example$/.test(d)) {
    return { ok: true, warning: `${d} is a reserved TLD; fine for a lab, not for a campaign` };
  }
  if (/^[^.]+$/.test(d)) return { ok: false, reason: 'needs at least one dot' };
  return { ok: true };
}

function validatePorts(httpPort, httpsPort) {
  const h = Number(httpPort);
  const s = Number(httpsPort);
  if (!Number.isInteger(h) || h < 1 || h > 65535) return { ok: false, reason: 'HTTP port must be 1-65535' };
  if (!Number.isInteger(s) || s < 1 || s > 65535) return { ok: false, reason: 'HTTPS port must be 1-65535' };
  if (h === s) return { ok: false, reason: 'HTTP and HTTPS must differ' };
  const notes = [];
  if (h < 1024 || s < 1024) notes.push('ports below 1024 need elevation (or a port-forward)');
  if (h !== 80) notes.push('ACME HTTP-01 requires port 80; add a forward if HTTP is not 80');
  return { ok: true, warning: notes.length ? notes.join('; ') : null };
}

// Resolve the apex and a sample subdomain to this machine's public address.
async function checkDns(domain, expectedIp) {
  const names = [domain, `login.${domain}`];
  const results = [];
  for (const name of names) {
    const row = { name, addresses: [], ok: false, error: null };
    try {
      const [a, aaaa] = await Promise.allSettled([dns.resolve4(name), dns.resolve6(name)]);
      if (a.status === 'fulfilled') row.addresses.push(...a.value);
      if (aaaa.status === 'fulfilled') row.addresses.push(...aaaa.value);
      row.ok = row.addresses.length > 0;
      if (!row.ok) row.error = 'no A/AAAA records';
    } catch (err) {
      row.error = err.code || err.message;
    }
    if (row.ok && expectedIp) row.matches = row.addresses.includes(expectedIp);
    results.push(row);
  }
  const ok = results.every((r) => r.ok);
  return {
    ok,
    results,
    reason: ok ? null : results.filter((r) => !r.ok).map((r) => `${r.name}: ${r.error}`).join('; ')
  };
}

class Setup {
  constructor(options = {}) {
    this.file = options.file || null;
    this.data = Object.assign({
      completed: false,
      baseDomain: 'sable.test',
      httpPort: 8080,
      httpsPort: 8443,
      certMode: 'self-signed',
      acmeStaging: true,
      acmeChallenge: 'http-01',
      acmeEmail: '',
      completedAt: null
    }, options.defaults || {});
    if (this.file && fs.existsSync(this.file)) {
      try {
        Object.assign(this.data, JSON.parse(fs.readFileSync(this.file, 'utf8')));
      } catch (err) {
        // A corrupt setup file must not brick boot; defaults win.
      }
    }
  }

  get() {
    return { ...this.data };
  }

  save(patch = {}) {
    Object.assign(this.data, patch);
    if (this.file) {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2));
      fs.renameSync(tmp, this.file);
    }
    return this.get();
  }

  complete(patch = {}) {
    return this.save({ ...patch, completed: true, completedAt: new Date().toISOString() });
  }

  // One call the renderer can use to populate every field at once.
  async status() {
    const domainCheck = validateDomain(this.data.baseDomain);
    const portCheck = validatePorts(this.data.httpPort, this.data.httpsPort);
    return {
      ...this.get(),
      domainCheck,
      portCheck,
      needsSetup: !this.data.completed
    };
  }
}

module.exports = { Setup, validateDomain, validatePorts, checkDns, DOMAIN_RE };
