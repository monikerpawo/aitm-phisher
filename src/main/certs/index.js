'use strict';

// Certificate authority + leaf issuance.
//
// One local root CA per install, generated once and persisted under
// <certs>/ca.pem (+ ca-key.pem). Leaf certificates are issued per base domain
// with a wildcard SAN (`aitm.test` + `*.aitm.test`), so a new phish subdomain
// needs no re-issuance and SNI lookups stay O(1).
//
// Pure-JS (node-forge) because a distributable Windows .exe cannot assume
// OpenSSL on the machine (D5).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const forge = require('node-forge');

const CA_CERT = 'ca.pem';
const CA_KEY = 'ca-key.pem';
const META = 'ca.json';

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function readIfExists(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

function rsaKeyPair(bits = 2048) {
  return forge.pki.rsa.generateKeyPair(bits);
}

function serial() {
  // 16 random bytes, positive.
  const buf = crypto.randomBytes(16);
  buf[0] &= 0x7f;
  return buf.toString('hex');
}

function toPem(cert) {
  return forge.pki.certificateToPem(cert);
}

function keyToPem(key) {
  return forge.pki.privateKeyToPem(key);
}

class CertAuthority {
  constructor(options = {}) {
    this.dir = options.dir || path.join(process.cwd(), 'certs');
    this.commonName = options.commonName || 'AitM Phisher Local CA';
    this.clock = options.clock || (() => new Date());
    this.caCert = null;
    this.caKey = null;
    this.cache = new Map();
    this.leafIndex = new Map();
  }

  load() {
    ensureDir(this.dir);
    const certPem = readIfExists(path.join(this.dir, CA_CERT));
    const keyPem = readIfExists(path.join(this.dir, CA_KEY));
    if (certPem && keyPem) {
      this.caCert = forge.pki.certificateFromPem(certPem);
      this.caKey = forge.pki.privateKeyFromPem(keyPem);
      return this;
    }
    return this.create();
  }

  create() {
    ensureDir(this.dir);
    const keys = rsaKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = serial();
    const now = this.clock();
    cert.validity.notBefore = new Date(now.getTime() - 24 * 3600 * 1000);
    cert.validity.notAfter = new Date(now.getTime() + 10 * 365 * 24 * 3600 * 1000);

    const attrs = [
      { name: 'commonName', value: this.commonName },
      { name: 'organizationName', value: 'AitM Phisher' },
      { name: 'countryName', value: 'US' }
    ];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
      { name: 'basicConstraints', cA: true, critical: true, pathLenConstraint: 0 },
      { name: 'keyUsage', critical: true, keyCertSign: true, cRLSign: true, digitalSignature: true },
      { name: 'subjectKeyIdentifier' }
    ]);

    cert.sign(keys.privateKey, forge.md.sha256.create());

    this.caCert = cert;
    this.caKey = keys.privateKey;

    fs.writeFileSync(path.join(this.dir, CA_CERT), toPem(cert));
    fs.writeFileSync(path.join(this.dir, CA_KEY), keyToPem(keys.privateKey), { mode: 0o600 });
    fs.writeFileSync(path.join(this.dir, META), JSON.stringify({
      created: now.toISOString(),
      commonName: this.commonName,
      fingerprint: this.fingerprint()
    }, null, 2));

    return this;
  }

  fingerprint() {
    if (!this.caCert) return null;
    const der = forge.asn1.toDer(forge.pki.certificateToAsn1(this.caCert)).getBytes();
    return crypto.createHash('sha256').update(Buffer.from(der, 'binary')).digest('hex').match(/../g).join(':').toUpperCase();
  }

  caPem() {
    return this.caCert ? toPem(this.caCert) : null;
  }

  // ---------------------------------------------------------------- leaves

  leafFor(domain) {
    const base = String(domain || '').toLowerCase().replace(/^\*\./, '');
    if (!base) throw new Error('leafFor: domain required');
    if (this.cache.has(base)) return this.cache.get(base);

    const file = path.join(this.dir, `leaf-${base.replace(/[^a-z0-9.-]/g, '_')}.json`);
    const cached = readIfExists(file);
    if (cached) {
      try {
        const parsed = JSON.parse(cached);
        const notAfter = new Date(parsed.notAfter);
        if (notAfter.getTime() > this.clock().getTime() + 24 * 3600 * 1000) {
          const entry = {
            domain: base,
            certPem: parsed.certPem,
            keyPem: parsed.keyPem,
            notAfter,
            altNames: parsed.altNames
          };
          this.cache.set(base, entry);
          this.leafIndex.set(base, entry);
          return entry;
        }
      } catch (err) {
        // Corrupt cache entry: fall through and reissue.
      }
    }

    if (!this.caCert) this.load();

    const keys = rsaKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = serial();
    const now = this.clock();
    cert.validity.notBefore = new Date(now.getTime() - 24 * 3600 * 1000);
    // 397 days is the CA/Browser Forum ceiling for leaf certificates.
    cert.validity.notAfter = new Date(now.getTime() + 397 * 24 * 3600 * 1000);

    const altNames = [
      { type: 2, value: base },
      { type: 2, value: `*.${base}` }
    ];

    cert.setSubject([{ name: 'commonName', value: base }]);
    cert.setIssuer(this.caCert.subject.attributes);
    cert.setExtensions([
      { name: 'basicConstraints', cA: false, critical: true },
      { name: 'keyUsage', critical: true, digitalSignature: true, keyEncipherment: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames },
      { name: 'subjectKeyIdentifier' }
    ]);
    cert.sign(this.caKey, forge.md.sha256.create());

    const entry = {
      domain: base,
      certPem: toPem(cert),
      keyPem: keyToPem(keys.privateKey),
      notAfter: cert.validity.notAfter,
      altNames: altNames.map((a) => a.value)
    };

    fs.writeFileSync(file, JSON.stringify({
      domain: base,
      certPem: entry.certPem,
      keyPem: entry.keyPem,
      notAfter: entry.notAfter.toISOString(),
      altNames: entry.altNames
    }, null, 2));

    this.cache.set(base, entry);
    this.leafIndex.set(base, entry);
    return entry;
  }

  // Does any cached leaf cover this host? Wildcards match exactly one label, so
  // a deep drift name like browser.events.data.<base> is NOT covered by
  // *.<base> and needs its own SAN.
  coveringLeaf(host) {
    for (const leaf of this.cache.values()) {
      for (const name of leaf.altNames || []) {
        if (name === host) return leaf;
        if (name.startsWith('*.')) {
          const suffix = name.slice(1); // ".base"
          const labels = host.split('.').length;
          if (host.endsWith(suffix) && labels === name.split('.').length) return leaf;
        }
      }
    }
    return null;
  }

  // Issue (or reuse) a leaf that is valid for this exact host. Deep drift names
  // reach here; issuing the exact SAN keeps every host name-valid without
  // pretending a one-label wildcard covers a three-label name.
  leafForHost(host, baseDomain) {
    const h = String(host || '').toLowerCase();
    const base = String(baseDomain || h).toLowerCase().replace(/^\*\./, '');
    const cached = this.coveringLeaf(h);
    if (cached) return cached;

    const key = `${base}|${h}`;
    if (this.hostCache && this.hostCache.has(key)) return this.hostCache.get(key);
    if (!this.hostCache) this.hostCache = new Map();

    const file = path.join(this.dir, `host-${h.replace(/[^a-z0-9.-]/g, '_')}.json`);
    const onDisk = readIfExists(file);
    if (onDisk) {
      try {
        const parsed = JSON.parse(onDisk);
        if (new Date(parsed.notAfter).getTime() > this.clock().getTime() + 24 * 3600 * 1000) {
          const entry = { ...parsed, notAfter: new Date(parsed.notAfter) };
          this.hostCache.set(key, entry);
          this.cache.set(`host:${h}`, entry);
          return entry;
        }
      } catch (err) { /* reissue */ }
    }

    if (!this.caCert) this.load();

    const keys = rsaKeyPair(2048);
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = serial();
    const now = this.clock();
    cert.validity.notBefore = new Date(now.getTime() - 24 * 3600 * 1000);
    cert.validity.notAfter = new Date(now.getTime() + 397 * 24 * 3600 * 1000);

    const altNames = [{ type: 2, value: h }];
    if (base && base !== h) {
      altNames.push({ type: 2, value: base }, { type: 2, value: `*.${base}` });
    }

    cert.setSubject([{ name: 'commonName', value: h }]);
    cert.setIssuer(this.caCert.subject.attributes);
    cert.setExtensions([
      { name: 'basicConstraints', cA: false, critical: true },
      { name: 'keyUsage', critical: true, digitalSignature: true, keyEncipherment: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames },
      { name: 'subjectKeyIdentifier' }
    ]);
    cert.sign(this.caKey, forge.md.sha256.create());

    const entry = {
      domain: h,
      certPem: toPem(cert),
      keyPem: keyToPem(keys.privateKey),
      notAfter: cert.validity.notAfter,
      altNames: altNames.map((a) => a.value)
    };
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      fs.writeFileSync(file, JSON.stringify({
        domain: h, certPem: entry.certPem, keyPem: entry.keyPem,
        notAfter: entry.notAfter.toISOString(), altNames: entry.altNames
      }, null, 2));
    } catch (err) { /* cache write is best-effort */ }

    this.hostCache.set(key, entry);
    this.cache.set(`host:${h}`, entry);
    return entry;
  }

  // SNI callback: `host` is the requested server name. Falls back to the first
  // issued leaf so a bare-IP TLS probe still completes a handshake (and then
  // fails the Host check, which is the visible behaviour we want).
  secureContextFor(host, tls) {
    const h = String(host || '').toLowerCase();
    let entry = this.coveringLeaf(h);
    if (!entry) {
      // Deep drift name: give it an exact-SAN leaf rather than serving a cert
      // that does not match (ERR_CERT_COMMON_NAME_INVALID in the browser).
      const base = [...this.cache.keys()].find((k) => !k.startsWith('host:') && (h === k || h.endsWith(`.${k}`)));
      entry = this.leafForHost(h, base || h);
    }
    if (!entry) {
      const first = this.cache.values().next();
      if (first.done) return null;
      entry = first.value;
    }
    const key = `ctx:${entry.domain}`;
    if (this.keyCache && this.keyCache.has(key)) return this.keyCache.get(key);
    const ctx = tls.createSecureContext({ cert: entry.certPem, key: entry.keyPem });
    if (!this.keyCache) this.keyCache = new Map();
    this.keyCache.set(key, ctx);
    return ctx;
  }

  // Accept an externally obtained certificate (ACME in phase 8) and serve it
  // for `domain`.
  install(domain, certPem, keyPem) {
    const base = String(domain).toLowerCase();
    const cert = forge.pki.certificateFromPem(certPem);
    const entry = {
      domain: base,
      certPem,
      keyPem,
      notAfter: cert.validity.notAfter,
      altNames: (cert.getExtension('subjectAltName') || { altNames: [] }).altNames.map((a) => a.value),
      source: 'acme'
    };
    const file = path.join(this.dir, `leaf-${base.replace(/[^a-z0-9.-]/g, '_')}.json`);
    ensureDir(this.dir);
    fs.writeFileSync(file, JSON.stringify({
      domain: base,
      certPem,
      keyPem,
      notAfter: entry.notAfter.toISOString(),
      altNames: entry.altNames,
      source: 'acme'
    }, null, 2));
    this.cache.set(base, entry);
    this.leafIndex.set(base, entry);
    if (this.keyCache) this.keyCache.delete(`ctx:${base}`);
    return entry;
  }

  list() {
    return [...this.leafIndex.values()].map((e) => ({
      domain: e.domain,
      notAfter: e.notAfter,
      altNames: e.altNames,
      source: e.source || 'local'
    }));
  }
}

// Process-wide singleton; the app and the smoke scripts share it.
let singleton = null;

function getCA(options = {}) {
  if (!singleton) {
    singleton = new CertAuthority(options).load();
  }
  return singleton;
}

module.exports = { CertAuthority, getCA };
