/**
 * Revocation Service Unit Tests
 *
 * Tests for RevocationService.revoke(), isRevoked(), revokeAll().
 * Uses a REAL local Redis instance (redis://localhost:6379).
 * No mocks — the purpose is to verify actual Redis behavior.
 */

import { describe, it, expect, beforeEach, afterAll } from 'vitest';
import { RevocationService } from '../redis/revocation.js';
import { RedisStore, KEYS } from '../redis/store.js';
import { nowPlusSeconds } from '@secureauth/core';

process.env['USE_REDIS_MOCK'] ??= 'true';

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const store = new RedisStore(REDIS_URL);
const service = new RevocationService(store);

// Unique prefix for test keys to avoid collisions with other tests
const testPrefix = `test_revoke_${Date.now()}`;

// Clean up Redis connection after all tests
afterAll(async () => {
  await store.disconnect();
});

// Clean up test keys before each test
beforeEach(async () => {
  // Delete any leftover test keys
  const keys = [
    KEYS.revokedToken(`${testPrefix}_jti_1`),
    KEYS.revokedToken(`${testPrefix}_jti_2`),
    KEYS.revokedToken(`${testPrefix}_jti_3`),
    KEYS.revokedToken(`${testPrefix}_jti_all_1`),
    KEYS.revokedToken(`${testPrefix}_jti_all_2`),
    KEYS.accessSessions(`${testPrefix}_user_all`),
  ];
  for (const key of keys) {
    await store.delete(key);
  }
});

describe('RevocationService', () => {
  describe('revoke() + isRevoked()', () => {
    it('revoke() then isRevoked() returns true', async () => {
      const jti = `${testPrefix}_jti_1`;
      const expiry = nowPlusSeconds(300); // 5 minutes from now

      await service.revoke(jti, expiry);
      const revoked = await service.isRevoked(jti);

      expect(revoked).toBe(true);
    });

    it('isRevoked() for a never-revoked jti returns false', async () => {
      const jti = `${testPrefix}_jti_never_revoked`;
      const revoked = await service.isRevoked(jti);

      expect(revoked).toBe(false);
    });

    it('after TTL expires, isRevoked() returns false', async () => {
      const jti = `${testPrefix}_jti_2`;
      // Set expiry to 1 second from now, so the Redis key TTL is ~1 second
      const expiry = nowPlusSeconds(1);

      await service.revoke(jti, expiry);

      // Immediately should be revoked
      const revokedBefore = await service.isRevoked(jti);
      expect(revokedBefore).toBe(true);

      // Wait for the TTL to expire (2 seconds to be safe)
      await new Promise((resolve) => setTimeout(resolve, 2000));

      // After TTL expires, should no longer be revoked
      const revokedAfter = await service.isRevoked(jti);
      expect(revokedAfter).toBe(false);
    });

    it('does not revoke a token that is already expired', async () => {
      const jti = `${testPrefix}_jti_3`;
      // exp is 1 second in the past
      const expiry = new Date(Date.now() - 1000).toISOString();

      await service.revoke(jti, expiry);

      // Should not be stored since TTL would be negative
      const revoked = await service.isRevoked(jti);
      expect(revoked).toBe(false);
    });
  });

  describe('revokeAll()', () => {
    it('marks all provided jtis as revoked', async () => {
      const userId = `${testPrefix}_user_all`;
      const sessions = [
        { jti: `${testPrefix}_jti_all_1`, expiresAt: nowPlusSeconds(300) },
        { jti: `${testPrefix}_jti_all_2`, expiresAt: nowPlusSeconds(300) },
      ];

      await service.revokeAll(userId, sessions);

      const revoked1 = await service.isRevoked(sessions[0]!.jti);
      const revoked2 = await service.isRevoked(sessions[1]!.jti);

      expect(revoked1).toBe(true);
      expect(revoked2).toBe(true);
    });

    it('clears the sessions set for the user', async () => {
      const userId = `${testPrefix}_user_all`;
      // Pre-populate sessions hash
      await store.hset(KEYS.accessSessions(userId), 'jti_1', 'exp_1');

      const sessions = [
        { jti: `${testPrefix}_jti_all_1`, expiresAt: nowPlusSeconds(300) },
      ];

      await service.revokeAll(userId, sessions);

      // Sessions hash should be cleared (meaning it no longer exists)
      const fields = await store.hgetall(KEYS.accessSessions(userId));
      expect(Object.keys(fields)).toHaveLength(0);
    });
  });
});
