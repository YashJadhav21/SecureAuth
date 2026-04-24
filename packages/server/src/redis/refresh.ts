/**
 * Refresh Token Service
 *
 * Manages opaque refresh tokens stored in Redis. Key design decisions:
 *
 * 1. The raw refresh token is a 256-bit (32-byte) cryptographically random hex string.
 * 2. We NEVER store the raw token in Redis. We store sha256(rawToken) as the key.
 *    This way, even if an attacker gains read access to Redis, they cannot replay
 *    refresh tokens. The raw token only exists in the client's httpOnly cookie
 *    and transiently in server memory during verification.
 * 3. On every refresh, the old token is deleted and a new one is issued (rotation).
 *    This limits the damage window of a stolen refresh token.
 * 4. Refresh tokens are tied to a device via the deviceId field (sha256 of user-agent + ip).
 */

import {
  sha256,
  randomHex,
  nowIso,
  nowPlusSeconds,
  RefreshTokenInvalidError,
} from '@secureauth/core';
import type { RefreshTokenRecord } from '@secureauth/core';
import type { RedisStore } from './store.js';
import { KEYS } from './store.js';

export class RefreshTokenService {
  constructor(
    private readonly store: RedisStore,
    private readonly ttlSeconds: number,
  ) {}

  /**
   * Issues a new refresh token.
   *
   * Generates a 256-bit random opaque string. Stores sha256(token) as the
   * Redis key so the raw token is never in Redis.
   *
   * Also tracks this refresh token in the user's sessions set for "logout all".
   *
   * @param userId - The user this refresh token belongs to.
   * @param deviceId - SHA-256 of user-agent + ip (ties refresh token to device).
   * @returns The raw refresh token string (send to client's httpOnly cookie, do not log).
   */
  async issue(userId: string, deviceId: string): Promise<string> {
    // Generate a cryptographically random 256-bit (32-byte) token
    const rawToken = randomHex(32);

    // Hash the token — this is what we store in Redis
    // SECURITY: Even if Redis is compromised, the attacker gets hashes, not usable tokens
    const tokenHash = sha256(rawToken);

    const record: RefreshTokenRecord = {
      userId,
      deviceId,
      issuedAt: nowIso(),
      expiresAt: nowPlusSeconds(this.ttlSeconds),
    };

    // Store the hashed token with metadata and TTL
    await this.store.setJSON(
      KEYS.refreshToken(tokenHash),
      record,
      this.ttlSeconds,
    );

    // Track this refresh token hash in the user's session set
    // Used by revokeAll() to find and delete all tokens for a user
    await this.store.sadd(KEYS.userSessions(userId), tokenHash);

    return rawToken;
  }

  /**
   * Verifies a refresh token.
   *
   * Looks up sha256(rawToken) in Redis. Returns the stored record if valid.
   *
   * @param rawToken - The raw token value from the httpOnly cookie.
   * @returns RefreshTokenRecord with userId, deviceId, issuedAt, expiresAt.
   * @throws {RefreshTokenInvalidError} If not found, expired, or malformed.
   */
  async verify(rawToken: string): Promise<RefreshTokenRecord> {
    if (!rawToken || rawToken.length === 0) {
      throw new RefreshTokenInvalidError();
    }

    const tokenHash = sha256(rawToken);
    const record = await this.store.getJSON<RefreshTokenRecord>(
      KEYS.refreshToken(tokenHash),
    );

    if (record === null) {
      throw new RefreshTokenInvalidError();
    }

    // Check expiration (belt-and-suspenders — Redis TTL should handle this,
    // but we check explicitly in case of clock skew)
    const now = Date.now();
    const expiresAt = new Date(record.expiresAt).getTime();
    if (now > expiresAt) {
      // Clean up the expired entry
      await this.store.delete(KEYS.refreshToken(tokenHash));
      throw new RefreshTokenInvalidError();
    }

    return record;
  }

  /**
   * Rotates a refresh token: verifies and deletes the old one, issues a new one.
   *
   * Called on every /auth/refresh request. If the old token is invalid,
   * throws RefreshTokenInvalidError (do NOT issue a new token — this could
   * be a replay attack with a stolen old token).
   *
   * @param oldRawToken - The current refresh token from the cookie.
   * @param userId - Must match the record stored in Redis.
   * @param deviceId - Must match the record stored in Redis.
   * @returns New raw refresh token to replace the old cookie.
   * @throws {RefreshTokenInvalidError} If old token is invalid or userId/deviceId mismatch.
   */
  async rotate(
    oldRawToken: string,
    userId: string,
    deviceId: string,
  ): Promise<string> {
    // Verify the old token first
    const record = await this.verify(oldRawToken);

    // Ensure the user and device match
    if (record.userId !== userId || record.deviceId !== deviceId) {
      throw new RefreshTokenInvalidError();
    }

    // Delete the old token
    const oldHash = sha256(oldRawToken);
    await this.store.delete(KEYS.refreshToken(oldHash));
    await this.store.srem(KEYS.userSessions(userId), oldHash);

    // Issue a new token
    return this.issue(userId, deviceId);
  }

  /**
   * Revokes a specific refresh token. Called on single-device logout.
   *
   * @param rawToken - The raw token from the cookie.
   */
  async revoke(rawToken: string): Promise<void> {
    if (!rawToken || rawToken.length === 0) return;

    const tokenHash = sha256(rawToken);
    const record = await this.store.getJSON<RefreshTokenRecord>(
      KEYS.refreshToken(tokenHash),
    );

    await this.store.delete(KEYS.refreshToken(tokenHash));

    // Remove from user's session set if we found the record
    if (record !== null) {
      await this.store.srem(KEYS.userSessions(record.userId), tokenHash);
    }
  }

  /**
   * Revokes ALL refresh tokens for a user. Called on "logout all devices".
   *
   * Reads all refresh token hashes from the user's sessions set,
   * deletes each one, then clears the sessions set itself.
   *
   * @param userId - The user ID whose tokens should all be revoked.
   */
  async revokeAll(userId: string): Promise<void> {
    const tokenHashes = await this.store.smembers(
      KEYS.userSessions(userId),
    );

    // Delete each refresh token record
    const deletePromises = tokenHashes.map((hash) =>
      this.store.delete(KEYS.refreshToken(hash)),
    );
    await Promise.all(deletePromises);

    // Clear the sessions set — prevents stale entries in GET /auth/sessions
    await this.store.delete(KEYS.userSessions(userId));
  }
}
