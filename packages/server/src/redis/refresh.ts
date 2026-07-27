/**
 * Refresh Token Service
 *
 * Manages opaque refresh tokens stored in Redis. Key design decisions:
 *
 * 1. The raw refresh token is a 256-bit (32-byte) cryptographically random hex string.
 * 2. We store sha256(rawToken) as the Redis key for the token record.
 *    This way, even if an attacker gains read access to Redis, they cannot
 *    replay refresh tokens from the stored records. The raw token only exists
 *    in the client's httpOnly cookie and transiently in server memory during
 *    verification.
 * 3. On every refresh, the old token is deleted and a new one is issued (rotation).
 *    This limits the damage window of a stolen refresh token.
 * 4. Refresh tokens are tied to a device via the deviceId field (sha256 of user-agent + ip).
 * 5. Grace Window: When a token is rotated, the old token is not immediately deleted.
 *    A `superseded:{oldHash}` key maps to the new raw token for a short configurable
 *    TTL (default 30 seconds). If a parallel browser tab presents the old token
 *    during this window, it receives the already-issued replacement token instead
 *    of a 401 error. This prevents legitimate multi-tab usage from causing
 *    accidental logouts while preserving full replay attack protection after
 *    the grace window expires.
 *
 *    SECURITY NOTE: The superseded key stores the raw replacement token (not its
 *    hash) because the receiving tab needs the raw value to set its cookie. This
 *    is a deliberate trade-off: the raw token is exposed in Redis for at most
 *    `gracePeriodSeconds` (default 30s), after which the key auto-expires.
 *    The primary refresh token records always store only hashes.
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

/** Default grace period for superseded tokens: 30 seconds */
const DEFAULT_GRACE_PERIOD_SECONDS = 30;

export class RefreshTokenService {
  private readonly gracePeriodSeconds: number;

  constructor(
    private readonly store: RedisStore,
    private readonly ttlSeconds: number,
    gracePeriodSeconds?: number,
  ) {
    this.gracePeriodSeconds = gracePeriodSeconds ?? DEFAULT_GRACE_PERIOD_SECONDS;
  }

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
  async issue(userId: string, deviceId: string, roles: string[]): Promise<string> {
    // Generate a cryptographically random 256-bit (32-byte) token
    const rawToken = randomHex(32);

    // Hash the token — this is what we store in Redis
    // SECURITY: Even if Redis is compromised, the attacker gets hashes, not usable tokens
    const tokenHash = sha256(rawToken);

    const expiresAt = nowPlusSeconds(this.ttlSeconds);
    const expiresAtDate = new Date(expiresAt).getTime();

    const record: RefreshTokenRecord = {
      userId,
      deviceId,
      roles,
      issuedAt: nowIso(),
      expiresAt,
    };

    // Store the hashed token with metadata and TTL
    await this.store.setJSON(
      KEYS.refreshToken(tokenHash),
      record,
      this.ttlSeconds,
    );

    // Track this refresh token hash in the user's session set
    // using a Sorted Set (ZADD) with the expiration timestamp as the score.
    // Used by revokeAll() to find and delete all tokens for a user,
    // and easily pruned of expired entries.
    await this.store.zadd(KEYS.refreshSessions(userId), expiresAtDate, tokenHash);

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
   * Rotates a refresh token with a grace window for parallel tab safety.
   *
   * On every /auth/refresh request:
   *   1. Verify the old token is valid.
   *   2. If the old token was already superseded (within grace period),
   *      return the already-issued replacement token — never issue another.
   *   3. Otherwise, delete the old token, issue a new one, and record
   *      a `superseded:{oldHash}` → newRawToken mapping with a short TTL.
   *
   * SECURITY: Outside the grace window, the superseded key expires via Redis TTL.
   * Replay attacks with old tokens after the grace window will fail with 401.
   *
   * @param oldRawToken - The current refresh token from the cookie.
   * @param verifiedRecord - The already-verified RefreshTokenRecord from verify().
   * @param deviceId - Must match the record stored in Redis.
   * @returns New raw refresh token to replace the old cookie.
   * @throws {RefreshTokenInvalidError} If old token is invalid or deviceId mismatch.
   */
  async rotate(
    oldRawToken: string,
    verifiedRecord: RefreshTokenRecord,
    deviceId: string,
  ): Promise<string> {
    const oldHash = sha256(oldRawToken);

    // Ensure the device matches
    if (verifiedRecord.deviceId !== deviceId) {
      throw new RefreshTokenInvalidError();
    }

    // Generate the replacement token ahead of time
    const newRawToken = randomHex(32);
    const newHash = sha256(newRawToken);
    
    const expiresAtStr = nowPlusSeconds(this.ttlSeconds);
    const expiresAtMs = new Date(expiresAtStr).getTime();

    const newRecord: RefreshTokenRecord = {
      userId: verifiedRecord.userId,
      deviceId,
      roles: verifiedRecord.roles,
      issuedAt: nowIso(),
      expiresAt: expiresAtStr,
    };

    const newRecordJson = JSON.stringify(newRecord);

    const ROTATE_LUA = `
local supersededKey = KEYS[1]
local oldTokenKey = KEYS[2]
local refreshSessionsKey = KEYS[3]
local newTokenKey = KEYS[4]

local oldHash = ARGV[1]
local newRawToken = ARGV[2]
local gracePeriod = tonumber(ARGV[3])
local newHash = ARGV[4]
local newRecordJson = ARGV[5]
local ttlSeconds = tonumber(ARGV[6])
local expiresAtMs = tonumber(ARGV[7])

-- Check if it's already superseded
local existingSuperseded = redis.call('GET', supersededKey)
if existingSuperseded then
  return existingSuperseded
end

-- It's not superseded, so perform rotation atomically
redis.call('DEL', oldTokenKey)
redis.call('ZREM', refreshSessionsKey, oldHash)
redis.call('SET', supersededKey, newRawToken, 'EX', gracePeriod)

-- Issue new token
redis.call('SET', newTokenKey, newRecordJson, 'EX', ttlSeconds)
redis.call('ZADD', refreshSessionsKey, expiresAtMs, newHash)

return newRawToken
`;

    // Execute atomic check-and-set using Lua
    const result = await this.store.eval(
      ROTATE_LUA,
      [
        KEYS.superseded(oldHash),
        KEYS.refreshToken(oldHash),
        KEYS.refreshSessions(verifiedRecord.userId),
        KEYS.refreshToken(newHash)
      ],
      [
        oldHash,
        newRawToken,
        this.gracePeriodSeconds,
        newHash,
        newRecordJson,
        this.ttlSeconds,
        expiresAtMs
      ]
    );

    return result as string;
  }

  /**
   * Attempts to resolve a superseded token.
   *
   * When verify() throws because the old token record is gone (already rotated),
   * the caller should check if a superseded mapping exists. If so, the token
   * was recently rotated by another tab and the replacement can be returned.
   *
   * @param rawToken - The old raw token that failed verification.
   * @returns The replacement raw token, or null if not in grace period.
   */
  async resolveSuperseded(rawToken: string): Promise<string | null> {
    if (!rawToken || rawToken.length === 0) {
      return null;
    }

    const oldHash = sha256(rawToken);
    return this.store.get(KEYS.superseded(oldHash));
  }

  /**
   * Revokes a specific refresh token. Called on single-device logout.
   *
   * Also cleans up any superseded mapping for this token.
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

    // Clean up any superseded mapping that points from this hash
    await this.store.delete(KEYS.superseded(tokenHash));

    // Remove from user's session set if we found the record
    if (record !== null) {
      await this.store.zrem(KEYS.refreshSessions(record.userId), tokenHash);
    }
  }

  /**
   * Revokes ALL refresh tokens for a user. Called on "logout all devices".
   *
   * Reads all refresh token hashes from the user's sessions set,
   * deletes each one along with any superseded mappings,
   * then clears the sessions set itself.
   *
   * @param userId - The user ID whose tokens should all be revoked.
   */
  async revokeAll(userId: string): Promise<void> {
    const sessionKey = KEYS.refreshSessions(userId);

    // Prune expired sessions first
    await this.store.zremrangebyscore(sessionKey, 0, Date.now());

    // Get remaining active sessions
    const tokenHashes = await this.store.zrange(sessionKey, 0, -1);

    // Delete each refresh token record and its superseded mapping
    const deletePromises = tokenHashes.flatMap((hash) => [
      this.store.delete(KEYS.refreshToken(hash)),
      this.store.delete(KEYS.superseded(hash)),
    ]);
    await Promise.all(deletePromises);

    // Clear the refresh sessions set
    await this.store.delete(sessionKey);
  }
}
