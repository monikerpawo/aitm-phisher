'use strict';

// Minimal form-POST / bearer-GET helpers.
//
// Uses core `https` rather than global fetch so the raw body is always
// available for verbatim error logging, and so nothing here depends on the
// proxy's HTTP stack.

const https = require('https');
const tls = require('tls');
const { URL } = require('url');
const querystring = require('querystring');

const DEFAULT_TIMEOUT = 20000;

// The app's CA, set by the engine. lab-setup maps login.microsoftonline.com to
// loopback (see proxy/aad.js), so this module's requests hit the app's own :443
// listener, whose leaf is app-CA-signed - untrusted by core `https` otherwise.
let extraCa = null;
function setCa(pem) {
  extraCa = pem || null;
}

function request(url, options = {}) {
  return new Promise((resolve, reject) => {
    let target;
    try {
      target = new URL(url);
    } catch (err) {
      return reject(new Error(`bad url: ${url}`));
    }
    const method = options.method || 'GET';
    const body = options.form
      ? querystring.stringify(options.form)
      : (options.body || null);

    const headers = {
      accept: 'application/json',
      'accept-encoding': 'identity',
      'user-agent': options.userAgent || 'aitm-phisher-devicecode/1.0',
      ...(options.headers || {})
    };
    if (options.form) headers['content-type'] = 'application/x-www-form-urlencoded';
    if (body) headers['content-length'] = Buffer.byteLength(body);

    const req = https.request({
      method,
      hostname: target.hostname,
      port: target.port || 443,
      path: `${target.pathname}${target.search}`,
      headers,
      timeout: options.timeout || DEFAULT_TIMEOUT,
      // Providing `ca` REPLACES Node's default roots, so include both the app CA
      // (for requests that land on our own listener) and the bundled roots (for
      // requests that go straight to the real provider).
      ...(extraCa ? { ca: [extraCa, ...tls.rootCertificates] } : {})
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let json = null;
        let parseError = null;
        if (raw) {
          try {
            json = JSON.parse(raw);
          } catch (err) {
            parseError = err.message;
          }
        }
        resolve({ status: res.statusCode, headers: res.headers, raw, json, parseError });
      });
    });

    req.on('timeout', () => req.destroy(new Error(`timeout after ${options.timeout || DEFAULT_TIMEOUT}ms`)));
    req.on('error', (err) => reject(err));
    if (body) req.write(body);
    req.end();
  });
}

function postForm(url, form, options = {}) {
  return request(url, { ...options, method: 'POST', form });
}

function getJson(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  return request(url, { ...options, method: options.method || 'GET', headers });
}

module.exports = { request, postForm, getJson, setCa, DEFAULT_TIMEOUT };
