/**
 * Shared utility functions used across the SecureAuth SDK.
 *
 * All cryptographic operations delegate to Node.js `node:crypto` built-ins.
 * We never implement crypto primitives from scratch.
 */

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { customAlphabet } from 'nanoid';

// ─── ID Generation ──────────────────────────────────────────────────────────

/**
 * URL-safe alphabet for nanoid. 62 characters (a-z, A-Z, 0-9).
 * 26 chars long → ~148 bits of entropy, collision probability ~1 in 2^74.
 * Used for jti (token IDs) and user IDs.
 */
const nanoid = customAlphabet(
  '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
  26,
);

/** Generates a 26-character URL-safe unique ID. */
export const generateId = (): string => nanoid();

// ─── Hashing ────────────────────────────────────────────────────────────────

/**
 * SHA-256 hex digest of the input string.
 * Used for:
 *   - Device fingerprints (sha256 of ip + user-agent)
 *   - Refresh token hashing (we never store the raw token in Redis)
 */
export const sha256 = (input: string): string =>
  createHash('sha256').update(input).digest('hex');

// ─── Random Generation ──────────────────────────────────────────────────────

/**
 * Generates a cryptographically random hex string.
 * Default: 32 bytes = 256 bits = 64 hex characters.
 * Used for refresh token generation.
 *
 * @param bytes - Number of random bytes. Default 32 (256 bits).
 */
export const randomHex = (bytes = 32): string =>
  randomBytes(bytes).toString('hex');

// ─── Timing-Safe Comparison ─────────────────────────────────────────────────

/**
 * Timing-safe string comparison.
 *
 * SECURITY: Regular `===` comparison can leak information about which
 * character position differs through timing side-channels. An attacker
 * can use this to guess a token character-by-character. `timingSafeEqual`
 * always takes the same amount of time regardless of where the mismatch is.
 *
 * Returns false (rather than throwing) if lengths differ.
 */
export const safeEqual = (a: string, b: string): boolean => {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
};

// ─── Time Utilities ─────────────────────────────────────────────────────────

/** Convert an ISO 8601 string to Unix timestamp in seconds. */
export const isoToUnix = (iso: string): number =>
  Math.floor(new Date(iso).getTime() / 1000);

/** Returns an ISO 8601 timestamp that is `seconds` from now. */
export const nowPlusSeconds = (seconds: number): string =>
  new Date(Date.now() + seconds * 1000).toISOString();

/** Returns the current time as an ISO 8601 string. */
export const nowIso = (): string => new Date().toISOString();
