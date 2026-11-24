'use strict';

// Token encryption at rest.
//
// Two layers, deliberately:
//   1. A random 32-byte data key, wrapped by Electron `safeStorage` (DPAPI on
//      Windows, Keychain on macOS, libsecret on Linux) and stored in
//      `data/devicekey`. The key itself therefore lives in the OS keychain.
//   2. AES-256-GCM over the token bytes with that key, a fresh 12-byte IV per
//      value, and the auth tag stored alongside.
//
// If safeStorage is unavailable (headless smoke run, no keychain daemon) the
// key is stored unwrapped with 0600 and the same AES-256-GCM layer still
// applies. The ciphertext format is identical either way, so a later move to a
// keychain does not need a re-encrypt of anything except the key.
//
// Ciphertext format:  gcm1:<ivB64>:<tagB64>:<ctB64>

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PREFIX = 'gcm1';
const KEY_BYTES = 32;
const IV_BYTES = 12;

function b64(buf) {
  return Buffer.from(buf).toString('base64');
}

function fromB64(str) {
  return Buffer.from(str, 'base64');
}

class TokenCrypto {
  constructor(options = {}) {
    this.keyPath = options.keyPath || null;
    // Injected rather than required so this module never imports electron
    // itself and stays testable under plain node.
    this.safeStorage = options.safeStorage || null;
    this.key = null;
    this.wrapped = false;
  }

  get available() {
    return Boolean(this.key);
  }

  // --- key material -------------------------------------------------------

  generateKey() {
    if (this.key) return this.key;
    if (this.keyPath && fs.existsSync(this.keyPath)) {
      this.key = this.loadKey();
      return this.key;
    }
    const raw = crypto.randomBytes(KEY_BYTES);
    this.persistKey(raw);
    this.key = raw;
    return this.key;
  }

  loadKey() {
    const text = fs.readFileSync(this.keyPath, 'utf8').trim();
    if (text.startsWith('wrapped:')) {
      const wrapped = fromB64(text.slice('wrapped:'.length));
      if (!this.safeStorage) {
        throw new Error('devicekey is keychain-wrapped but safeStorage is unavailable');
      }
      this.wrapped = true;
      return this.safeStorage.decryptString(wrapped);
    }
    if (text.startsWith('raw:')) {
      this.wrapped = false;
      return Buffer.from(text.slice('raw:'.length), 'hex');
    }
    throw new Error('devicekey has an unrecognised format');
  }

  persistKey(raw) {
    if (!this.keyPath) return;
    fs.mkdirSync(path.dirname(this.keyPath), { recursive: true });
    let text;
    if (this.safeStorage && this.safeStorage.isEncryptionAvailable()) {
      try {
        text = `wrapped:${b64(this.safeStorage.encryptString(raw))}`;
        this.wrapped = true;
      } catch (err) {
        text = `raw:${raw.toString('hex')}`;
        this.wrapped = false;
      }
    } else {
      text = `raw:${raw.toString('hex')}`;
      this.wrapped = false;
    }
    const tmp = `${this.keyPath}.tmp`;
    fs.writeFileSync(tmp, `${text}\n`, { mode: 0o600 });
    fs.renameSync(tmp, this.keyPath);
  }

  // --- values -------------------------------------------------------------

  encrypt(plaintext) {
    if (plaintext === undefined || plaintext === null) return null;
    this.generateKey();
    const iv = crypto.randomBytes(IV_BYTES);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv);
    const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
    return `${PREFIX}:${b64(iv)}:${b64(cipher.getAuthTag())}:${b64(ct)}`;
  }

  decrypt(value) {
    if (value === undefined || value === null || value === '') return null;
    const text = String(value);
    if (!text.startsWith(`${PREFIX}:`)) return text; // plaintext row
    const [, ivB64, tagB64, ctB64] = text.split(':');
    this.generateKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, fromB64(ivB64));
    decipher.setAuthTag(fromB64(tagB64));
    return Buffer.concat([decipher.update(fromB64(ctB64)), decipher.final()]).toString('utf8');
  }

  isEncrypted(value) {
    return typeof value === 'string' && value.startsWith(`${PREFIX}:`);
  }

  // For the status pane.
  describe() {
    return {
      available: this.available,
      wrapped: this.wrapped,
      mode: this.wrapped ? 'os-keychain' : (this.safeStorage && this.safeStorage.isEncryptionAvailable() ? 'os-keychain' : 'file'),
      cipher: 'aes-256-gcm'
    };
  }
}

module.exports = { TokenCrypto, PREFIX };
