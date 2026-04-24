/**
 * Token Revocation Service
 *
 * Manages the Redis-backed revocation list for PASETO access tokens.
 *
 * Design:
 *   - When a user logs out, the token's `jti` is written to Redis with a TTL
 *     matching the token's remaining lifetime.
 *   - On every authenticated request, the middleware checks if the `jti` exists
 *     in the revocation list. If it does → 401.
 *   - When the token naturally expires, its Redis revocation entry also expires
 *     (TTL-matched). No background cleanup jobs needed.
 *   - The check is O(1) — a single Redis EXISTS call.
 */

import { isoToUnix } from '@secureauth/core';
import type { RedisStore } from './store.js';
import { KEYS } from './store.js';

export class RevocationService {
  constructor(private readonly store: RedisStore) {}

  /**
   * Marks a token as revoked. Called on logout.
   *
   * Sets key "revoked:{jti}" with TTL = remaining lifetime of the token.
   * After the token naturally expires, the Redis key also expires automatically.
   *
   * @param jti - The token's unique ID (from payload.jti).
   * @param tokenExpiry - The token's exp claim as ISO 8601 string.
   */
  async revoke(jti: string, tokenExpiry: string): Promise<void> {
    const expiryUnix = isoToUnix(tokenExpiry);
    const nowUnix = Math.floor(Date.now() / 1000);
    const remainingTTL = expiryUnix - nowUnix;

    // Only add to revocation list if the token hasn't already expired.
    // If it has expired, there's nothing to revoke — it's already invalid.
    if (remainingTTL > 0) {
      await this.store.set(KEYS.revokedToken(jti), '1', remainingTTL);
    }
  }

  /**
   * Checks if a token has been revoked.
   * O(1) — single Redis EXISTS call.
   *
   * @param jti - The token's unique ID.
   * @returns true if revoked (reject the request), false if not revoked (allow).
   */
  async isRevoked(jti: string): Promise<boolean> {
    return this.store.exists(KEYS.revokedToken(jti));
  }

  /**
   * Revokes ALL active tokens for a user.
   *
   * Used for "logout from all devices" or account compromise response.
   * Reads the user's active session data from the sessions set, then
   * revokes each jti individually.
   *
   * @param userId - The user's ID (sub claim).
   * @param sessions - Array of { jti, expiresAt } for this user's active tokens.
   */
  async revokeAll(
    userId: string,
    sessions: Array<{ jti: string; expiresAt: string }>,
  ): Promise<void> {
    // Revoke each token individually with its own TTL
    const revocationPromises = sessions.map((session) =>
      this.revoke(session.jti, session.expiresAt),
    );
    await Promise.all(revocationPromises);

    // Clear the sessions set for this user so GET /auth/sessions
    // no longer returns stale entries after a full logout.
    // Note: we use userId parameter here even though individual session
    // cleanup is done above — this is the defensive cleanup step.
    await this.store.delete(KEYS.userSessions(userId));
  }
}
