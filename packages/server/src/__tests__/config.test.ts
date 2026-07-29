/**
 * Configuration Validation & Key Validation Tests
 *
 * Tests that SecureAuth rejects invalid configurations at construction time
 * and that Ed25519 key type assertions work correctly.
 */

import { describe, it, expect } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';
import { SecureAuth } from '../SecureAuth.js';
import { loadPrivateKey, loadPublicKey } from '../paseto/engine.js';
import { ConfigurationError, KeyLoadingError } from 'secure-auth-core';

process.env['USE_REDIS_MOCK'] ??= 'true';

/** Generate valid Ed25519 keys for tests that need them. */
function validKeys() {
  return SecureAuth.generateKeys();
}

/** Build a valid base config that tests can override. */
function baseConfig() {
  const keys = validKeys();
  return {
    redis: { url: process.env['REDIS_URL'] ?? 'redis://localhost:6379' },
    keys: { private: keys.privateKey, public: keys.publicKey },
  };
}

describe('SecureAuth configuration validation', () => {
  // ── TTL Validation ──────────────────────────────────────────────────

  it('rejects tokenTTL = 0', () => {
    expect(() => new SecureAuth({ ...baseConfig(), tokenTTL: 0 }))
      .toThrow(ConfigurationError);
  });

  it('rejects negative tokenTTL', () => {
    expect(() => new SecureAuth({ ...baseConfig(), tokenTTL: -100 }))
      .toThrow(ConfigurationError);
  });

  it('rejects tokenTTL = NaN', () => {
    expect(() => new SecureAuth({ ...baseConfig(), tokenTTL: NaN }))
      .toThrow(ConfigurationError);
  });

  it('rejects tokenTTL = Infinity', () => {
    expect(() => new SecureAuth({ ...baseConfig(), tokenTTL: Infinity }))
      .toThrow(ConfigurationError);
  });

  it('rejects refreshTTL = 0', () => {
    expect(() => new SecureAuth({ ...baseConfig(), refreshTTL: 0 }))
      .toThrow(ConfigurationError);
  });

  it('rejects negative refreshTTL', () => {
    expect(() => new SecureAuth({ ...baseConfig(), refreshTTL: -1 }))
      .toThrow(ConfigurationError);
  });

  it('rejects refreshTTL <= tokenTTL', () => {
    expect(() => new SecureAuth({
      ...baseConfig(),
      tokenTTL: 900,
      refreshTTL: 900,
    })).toThrow(ConfigurationError);
  });

  it('rejects refreshTTL < tokenTTL', () => {
    expect(() => new SecureAuth({
      ...baseConfig(),
      tokenTTL: 900,
      refreshTTL: 100,
    })).toThrow(ConfigurationError);
  });

  // ── Grace Period Validation ─────────────────────────────────────────

  it('rejects negative refreshGracePeriod', () => {
    expect(() => new SecureAuth({ ...baseConfig(), refreshGracePeriod: -1 }))
      .toThrow(ConfigurationError);
  });

  it('accepts refreshGracePeriod = 0 (disables grace window)', () => {
    const auth = new SecureAuth({ ...baseConfig(), refreshGracePeriod: 0 });
    expect(auth).toBeInstanceOf(SecureAuth);
  });

  // ── Binding Mode Validation ─────────────────────────────────────────

  it('rejects invalid bindingMode', () => {
    expect(() => new SecureAuth({
      ...baseConfig(),
      bindingMode: 'invalid' as never,
    })).toThrow(ConfigurationError);
  });

  it('accepts valid bindingMode "strict"', () => {
    const auth = new SecureAuth({ ...baseConfig(), bindingMode: 'strict' });
    expect(auth).toBeInstanceOf(SecureAuth);
  });

  it('accepts valid bindingMode "none"', () => {
    const auth = new SecureAuth({ ...baseConfig(), bindingMode: 'none' });
    expect(auth).toBeInstanceOf(SecureAuth);
  });

  // ── Redis Failure Strategy Validation ───────────────────────────────

  it('rejects invalid onRedisError', () => {
    expect(() => new SecureAuth({
      ...baseConfig(),
      onRedisError: 'maybe' as never,
    })).toThrow(ConfigurationError);
  });

  it('accepts valid onRedisError "fail-closed"', () => {
    const auth = new SecureAuth({ ...baseConfig(), onRedisError: 'fail-closed' });
    expect(auth).toBeInstanceOf(SecureAuth);
  });

  // ── Cookie Configuration Validation ─────────────────────────────────

  it('rejects SameSite=None with Secure=false', () => {
    expect(() => new SecureAuth({
      ...baseConfig(),
      cookieOptions: { sameSite: 'none', secure: false },
    })).toThrow(ConfigurationError);
  });

  it('accepts SameSite=None with Secure=true', () => {
    const auth = new SecureAuth({
      ...baseConfig(),
      cookieOptions: { sameSite: 'none', secure: true },
    });
    expect(auth).toBeInstanceOf(SecureAuth);
  });

  it('rejects invalid sameSite value', () => {
    expect(() => new SecureAuth({
      ...baseConfig(),
      cookieOptions: { sameSite: 'invalid' as never },
    })).toThrow(ConfigurationError);
  });

  // ── Missing Required Fields ─────────────────────────────────────────

  it('rejects empty private key', () => {
    const keys = validKeys();
    expect(() => new SecureAuth({
      redis: { url: process.env['REDIS_URL'] ?? 'redis://localhost:6379' },
      keys: { private: '', public: keys.publicKey },
    })).toThrow(ConfigurationError);
  });

  it('rejects empty public key', () => {
    const keys = validKeys();
    expect(() => new SecureAuth({
      redis: { url: process.env['REDIS_URL'] ?? 'redis://localhost:6379' },
      keys: { private: keys.privateKey, public: '' },
    })).toThrow(ConfigurationError);
  });

  it('rejects empty redis url', () => {
    const keys = validKeys();
    expect(() => new SecureAuth({
      redis: { url: '' },
      keys: { private: keys.privateKey, public: keys.publicKey },
    })).toThrow(ConfigurationError);
  });

  // ── Valid Configurations ────────────────────────────────────────────

  it('accepts default config with only required fields', () => {
    const auth = new SecureAuth(baseConfig());
    expect(auth).toBeInstanceOf(SecureAuth);
  });

  it('accepts fully-specified valid config', () => {
    const auth = new SecureAuth({
      ...baseConfig(),
      tokenTTL: 300,
      refreshTTL: 86400,
      bindingMode: 'strict',
      onRedisError: 'fail-closed',
      refreshGracePeriod: 15,
      cookieOptions: {
        sameSite: 'lax',
        secure: true,
        domain: '.example.com',
        path: '/auth',
      },
    });
    expect(auth).toBeInstanceOf(SecureAuth);
  });
});

describe('Ed25519 key type validation', () => {
  it('rejects RSA private key with descriptive error', () => {
    const rsaPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPrivHex = rsaPair.privateKey
      .export({ format: 'der', type: 'pkcs8' })
      .toString('hex');

    expect(() => loadPrivateKey(rsaPrivHex)).toThrow(KeyLoadingError);
    expect(() => loadPrivateKey(rsaPrivHex)).toThrow(/Expected Ed25519/);
  });

  it('rejects RSA public key with descriptive error', () => {
    const rsaPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubHex = rsaPair.publicKey
      .export({ format: 'der', type: 'spki' })
      .toString('hex');

    expect(() => loadPublicKey(rsaPubHex)).toThrow(KeyLoadingError);
    expect(() => loadPublicKey(rsaPubHex)).toThrow(/Expected Ed25519/);
  });

  it('rejects P-256 (EC) private key', () => {
    const ecPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPrivHex = ecPair.privateKey
      .export({ format: 'der', type: 'pkcs8' })
      .toString('hex');

    expect(() => loadPrivateKey(ecPrivHex)).toThrow(KeyLoadingError);
    expect(() => loadPrivateKey(ecPrivHex)).toThrow(/Expected Ed25519/);
  });

  it('accepts valid Ed25519 private key', () => {
    const keys = SecureAuth.generateKeys();
    const key = loadPrivateKey(keys.privateKey);
    expect(key.asymmetricKeyType).toBe('ed25519');
  });

  it('accepts valid Ed25519 public key', () => {
    const keys = SecureAuth.generateKeys();
    const key = loadPublicKey(keys.publicKey);
    expect(key.asymmetricKeyType).toBe('ed25519');
  });
});
