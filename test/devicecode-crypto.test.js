'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { TokenCrypto } = require('../src/main/devicecode/crypto');

function tmpKeyPath() {
  return path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sable-dc-key-')), 'devicekey');
}

// A stand-in for Electron safeStorage: XOR-free passthrough with a marker, so a
// test can tell the wrapped path was taken.
function fakeSafeStorage() {
  return {
    isEncryptionAvailable: () => true,
    encryptString: (buf) => Buffer.concat([Buffer.from('W:'), Buffer.from(buf)]),
    decryptString: (buf) => Buffer.from(buf).subarray(2)
  };
}

test('round-trips a value through AES-256-GCM', () => {
  const c = new TokenCrypto({ keyPath: tmpKeyPath() });
  const enc = c.encrypt('refresh-token-value');
  assert.match(enc, /^gcm1:/);
  assert.notStrictEqual(enc, 'refresh-token-value');
  assert.strictEqual(c.decrypt(enc), 'refresh-token-value');
});

test('ciphertext is not the plaintext and uses a fresh IV each time', () => {
  const c = new TokenCrypto({ keyPath: tmpKeyPath() });
  const a = c.encrypt('same');
  const b = c.encrypt('same');
  assert.notStrictEqual(a, b, 'IV must differ per value');
  assert.strictEqual(c.decrypt(a), c.decrypt(b));
});

test('a fresh instance can decrypt what another wrote (key persists)', () => {
  const keyPath = tmpKeyPath();
  const enc = new TokenCrypto({ keyPath }).encrypt('persisted');
  const other = new TokenCrypto({ keyPath });
  assert.strictEqual(other.decrypt(enc), 'persisted');
});

test('a wrapped key is used when safeStorage is available', () => {
  const keyPath = tmpKeyPath();
  const c = new TokenCrypto({ keyPath, safeStorage: fakeSafeStorage() });
  const enc = c.encrypt('v');
  assert.match(fs.readFileSync(keyPath, 'utf8'), /^wrapped:/);
  assert.strictEqual(c.describe().mode, 'os-keychain');
  assert.strictEqual(c.describe().wrapped, true);
  assert.strictEqual(c.decrypt(enc), 'v');
});

test('falls back to a file key when safeStorage is absent', () => {
  const keyPath = tmpKeyPath();
  const c = new TokenCrypto({ keyPath });
  c.encrypt('v');
  assert.match(fs.readFileSync(keyPath, 'utf8'), /^raw:/);
  assert.strictEqual(c.describe().mode, 'file');
  assert.strictEqual(c.describe().cipher, 'aes-256-gcm');
});

test('tampering with the ciphertext is detected', () => {
  const c = new TokenCrypto({ keyPath: tmpKeyPath() });
  const enc = c.encrypt('secret-value');
  const parts = enc.split(':');
  // Flip a byte of the ciphertext (last b64 chunk).
  const flipped = Buffer.from(parts[3], 'base64');
  flipped[0] ^= 0xff;
  parts[3] = flipped.toString('base64');
  assert.throws(() => c.decrypt(parts.join(':')), /unable to authenticate|auth/i);
});

test('a tampered auth tag is detected', () => {
  const c = new TokenCrypto({ keyPath: tmpKeyPath() });
  const parts = c.encrypt('x').split(':');
  parts[2] = Buffer.alloc(16).toString('base64');
  assert.throws(() => c.decrypt(parts.join(':')));
});

test('a different key cannot decrypt', () => {
  const enc = new TokenCrypto({ keyPath: tmpKeyPath() }).encrypt('x');
  assert.throws(() => new TokenCrypto({ keyPath: tmpKeyPath() }).decrypt(enc));
});

test('null and plaintext values pass through', () => {
  const c = new TokenCrypto({ keyPath: tmpKeyPath() });
  assert.strictEqual(c.encrypt(null), null);
  assert.strictEqual(c.encrypt(undefined), null);
  assert.strictEqual(c.decrypt(null), null);
  assert.strictEqual(c.decrypt('not-encrypted'), 'not-encrypted');
});

test('isEncrypted recognises the prefix only', () => {
  const c = new TokenCrypto({ keyPath: tmpKeyPath() });
  assert.strictEqual(c.isEncrypted('gcm1:a:b:c'), true);
  assert.strictEqual(c.isEncrypted('plain'), false);
  assert.strictEqual(c.isEncrypted(null), false);
});

test('an unrecognised key file fails loudly', () => {
  const keyPath = tmpKeyPath();
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });
  fs.writeFileSync(keyPath, 'wat:123\n');
  assert.throws(() => new TokenCrypto({ keyPath }).encrypt('v'), /unrecognised/);
});

test('works with no key path at all (in-memory)', () => {
  const c = new TokenCrypto({});
  const enc = c.encrypt('mem');
  assert.strictEqual(c.decrypt(enc), 'mem');
  assert.strictEqual(c.available, true);
});
