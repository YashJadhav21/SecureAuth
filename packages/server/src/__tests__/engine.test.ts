/**
 * PASETO Engine Unit Tests
 *
 * Tests for signToken, verifyToken, decodeTokenUnsafe, loadPrivateKey, loadPublicKey.
 * These tests are pure cryptographic tests — no Redis required.
 */

import { describe, it, expect } from 'vitest';
import {
  signToken,
  verifyToken,
  decodeTokenUnsafe,
  loadPrivateKey,
  loadPublicKey,
} from '../paseto/engine.js';
import { buildPayload } from '../paseto/payload.js';
import { generateEd25519KeyPair } from '../paseto/keygen.js';
import {
  TokenExpiredError,
  TokenInvalidError,
  KeyLoadingError,
  type TokenPayload,
} from 'secure-auth-core';
import { nowPlusSeconds, nowIso } from 'secure-auth-core';

// Generate a test key pair once for all tests
const testKeys = generateEd25519KeyPair();
const privateKey = loadPrivateKey(testKeys.privateKey);
const publicKey = loadPublicKey(testKeys.publicKey);

describe('PASETO Engine', () => {
  describe('signToken', () => {
    it('produces a string starting with v4.public.', async () => {
      const payload = buildPayload('user_01', 'abc123def456', ['user'], 900);
      const token = await signToken(payload, privateKey);

      expect(token).toBeDefined();
      expect(typeof token).toBe('string');
      expect(token.startsWith('v4.public.')).toBe(true);
    });
  });

  describe('verifyToken', () => {
    it('successfully verifies a freshly signed token', async () => {
      const payload = buildPayload('user_02', 'abc123def456', ['user', 'admin'], 900);
      const token = await signToken(payload, privateKey);

      const decoded = await verifyToken(token, publicKey);

      expect(decoded.sub).toBe('user_02');
      expect(decoded.jti).toBe(payload.jti);
      expect(decoded.roles).toEqual(['user', 'admin']);
      expect(decoded.fp).toBe('abc123def456');
      expect(decoded.iat).toBeDefined();
      expect(decoded.exp).toBeDefined();
      expect(decoded.nbf).toBeDefined();
    });

    it('throws TokenExpiredError for a token with exp in the past', async () => {
      // Build a payload with exp already in the past
      const payload = buildPayload('user_03', 'abc123def456', ['user'], 900);
      // Override exp to 1 second ago
      payload.exp = new Date(Date.now() - 1000).toISOString();

      const token = await signToken(payload, privateKey);

      await expect(verifyToken(token, publicKey)).rejects.toThrow(TokenExpiredError);
    });

    it('throws TokenInvalidError for a tampered token (flip one char)', async () => {
      const payload = buildPayload('user_04', 'abc123def456', ['user'], 900);
      const token = await signToken(payload, privateKey);

      // Tamper with the token by flipping a character in the payload section
      const parts = token.split('.');
      const payloadPart = parts[2]!;
      // Flip a character near the middle of the payload
      const midIndex = Math.floor(payloadPart.length / 2);
      const tamperedChar = payloadPart[midIndex] === 'a' ? 'b' : 'a';
      const tamperedPayload =
        payloadPart.substring(0, midIndex) +
        tamperedChar +
        payloadPart.substring(midIndex + 1);
      const tamperedToken = `${parts[0]}.${parts[1]}.${tamperedPayload}`;

      await expect(verifyToken(tamperedToken, publicKey)).rejects.toThrow(TokenInvalidError);
    });

    it('throws TokenInvalidError for a completely invalid string', async () => {
      await expect(verifyToken('totally-not-a-token', publicKey)).rejects.toThrow(TokenInvalidError);
    });

    it('throws TokenInvalidError for an empty string', async () => {
      await expect(verifyToken('', publicKey)).rejects.toThrow(TokenInvalidError);
    });

    it('throws TokenInvalidError for a token with nbf in the future', async () => {
      // Build a payload where nbf is 60 seconds in the future
      const payload = buildPayload('user_nbf', 'abc123def456', ['user'], 900);
      payload.nbf = nowPlusSeconds(60); // Not valid for another 60 seconds

      const token = await signToken(payload, privateKey);

      await expect(verifyToken(token, publicKey)).rejects.toThrow(TokenInvalidError);
    });
  });

  describe('decodeTokenUnsafe', () => {
    it('extracts the jti without throwing', async () => {
      const payload = buildPayload('user_05', 'abc123def456', ['user'], 900);
      const token = await signToken(payload, privateKey);

      const decoded = decodeTokenUnsafe(token);

      expect(decoded.jti).toBe(payload.jti);
      expect(decoded.sub).toBe('user_05');
    });

    it('returns empty object for an invalid token', () => {
      const decoded = decodeTokenUnsafe('garbage');
      expect(decoded).toEqual({});
    });

    it('returns empty object for a completely bogus v4.public token', () => {
      const decoded = decodeTokenUnsafe('v4.public.short');
      expect(decoded).toEqual({});
    });
  });

  describe('loadPrivateKey / loadPublicKey', () => {
    it('round-trip: hex → KeyObject → re-generate produces working keys', async () => {
      // Generate fresh keys
      const keys = generateEd25519KeyPair();

      // Load them
      const priv = loadPrivateKey(keys.privateKey);
      const pub = loadPublicKey(keys.publicKey);

      // Sign and verify with the round-tripped keys
      const payload = buildPayload('user_roundtrip', 'abc123def456', ['user'], 900);
      const token = await signToken(payload, priv);
      const decoded = await verifyToken(token, pub);

      expect(decoded.sub).toBe('user_roundtrip');
    });

    it('throws KeyLoadingError for an invalid hex string (private)', () => {
      expect(() => loadPrivateKey('not-hex')).toThrow(KeyLoadingError);
    });

    it('throws KeyLoadingError for an invalid hex string (public)', () => {
      expect(() => loadPublicKey('not-hex')).toThrow(KeyLoadingError);
    });
  });
});
