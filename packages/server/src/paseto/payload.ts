/**
 * Token Payload Builder and Validator
 *
 * Provides functions to construct a valid TokenPayload for signing
 * and to validate that a decoded payload has the correct structure.
 */

import type { TokenPayload } from 'secure-auth-core';
import { generateId, nowIso, nowPlusSeconds } from 'secure-auth-core';
import { TokenInvalidError } from 'secure-auth-core';

/**
 * Builds a complete, ready-to-sign TokenPayload.
 *
 * Automatically generates:
 *   - `jti`: unique 26-char nanoid
 *   - `iat`: current timestamp
 *   - `nbf`: current timestamp (token valid immediately)
 *   - `exp`: current timestamp + ttlSeconds
 *
 * @param sub - User ID (becomes the `sub` claim).
 * @param fp - Device fingerprint (from DeviceFingerprint.compute()).
 * @param roles - User roles array. Default: ["user"].
 * @param ttlSeconds - Token lifetime in seconds. Default: 900 (15 min).
 * @returns A fully populated TokenPayload ready for signToken().
 */
export function buildPayload(
  sub: string,
  fp: string,
  roles: string[] = ['user'],
  ttlSeconds = 900,
): TokenPayload {
  const now = nowIso();

  return {
    jti: generateId(),
    sub,
    iat: now,
    exp: nowPlusSeconds(ttlSeconds),
    nbf: now,
    fp,
    roles,
  };
}

/**
 * Validates that a decoded PASETO payload has all required fields and correct types.
 *
 * This is called after `verify()` from the paseto library returns the decoded
 * payload object. While the library ensures the signature and time claims are valid,
 * it does not guarantee our application-specific claims (jti, sub, fp, roles) exist.
 *
 * @param raw - The decoded payload from the paseto library (unknown shape).
 * @throws {TokenInvalidError} With a specific message if any field is missing or wrong type.
 */
export function validatePayload(raw: unknown): asserts raw is TokenPayload {
  if (raw === null || typeof raw !== 'object') {
    throw new TokenInvalidError('Payload is not an object');
  }

  const obj = raw as Record<string, unknown>;

  // Required string fields
  const requiredStrings: Array<keyof TokenPayload> = [
    'jti',
    'sub',
    'iat',
    'exp',
    'nbf',
    'fp',
  ];

  for (const field of requiredStrings) {
    if (typeof obj[field] !== 'string' || (obj[field] as string).length === 0) {
      throw new TokenInvalidError(
        `Missing or invalid payload field: ${field}`,
      );
    }
  }

  // roles must be a non-empty array of strings
  if (!Array.isArray(obj['roles'])) {
    throw new TokenInvalidError('Missing or invalid payload field: roles');
  }

  const roles = obj['roles'] as unknown[];
  if (roles.length === 0) {
    throw new TokenInvalidError('roles array must not be empty');
  }

  for (const role of roles) {
    if (typeof role !== 'string') {
      throw new TokenInvalidError('Each role must be a string');
    }
  }
}
