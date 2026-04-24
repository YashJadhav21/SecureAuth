/**
 * Refresh Token Service Unit Tests
 *
 * Tests for RefreshTokenService.issue(), verify(), rotate(), revoke(), revokeAll().
 * Uses a REAL local Redis instance (redis://localhost:6379).
 */

import { describe, it, expect, afterAll } from 'vitest';
import { RefreshTokenService } from '../redis/refresh.js';
import { RedisStore } from '../redis/store.js';
import { RefreshTokenInvalidError } from '@secureauth/core';

const REDIS_URL = 'redis://localhost:6379';
const store = new RedisStore(REDIS_URL);
const service = new RefreshTokenService(store, 3600); // 1 hour TTL for tests

const testPrefix = `test_refresh_${Date.now()}`;

afterAll(async () => {
  // Clean up: revoke all tokens for test users
  try {
    await service.revokeAll(`${testPrefix}_user_1`);
    await service.revokeAll(`${testPrefix}_user_2`);
    await service.revokeAll(`${testPrefix}_user_rotate`);
    await service.revokeAll(`${testPrefix}_user_revoke`);
    await service.revokeAll(`${testPrefix}_user_revoke_all`);
  } catch {
    // Ignore cleanup errors
  }
  await store.disconnect();
});

describe('RefreshTokenService', () => {
  describe('issue()', () => {
    it('returns a non-empty hex string', async () => {
      const rawToken = await service.issue(
        `${testPrefix}_user_1`,
        'device_abc',
      );

      expect(rawToken).toBeDefined();
      expect(typeof rawToken).toBe('string');
      expect(rawToken.length).toBe(64); // 32 bytes = 64 hex chars
      // Verify it's a valid hex string
      expect(/^[0-9a-f]+$/.test(rawToken)).toBe(true);
    });
  });

  describe('verify()', () => {
    it('verifies a freshly issued token and returns correct record', async () => {
      const userId = `${testPrefix}_user_2`;
      const deviceId = 'device_xyz';

      const rawToken = await service.issue(userId, deviceId);
      const record = await service.verify(rawToken);

      expect(record.userId).toBe(userId);
      expect(record.deviceId).toBe(deviceId);
      expect(record.issuedAt).toBeDefined();
      expect(record.expiresAt).toBeDefined();
    });

    it('throws RefreshTokenInvalidError for a garbage string', async () => {
      await expect(
        service.verify('totally_not_a_real_token_garbage_1234567890'),
      ).rejects.toThrow(RefreshTokenInvalidError);
    });

    it('throws RefreshTokenInvalidError for an empty string', async () => {
      await expect(service.verify('')).rejects.toThrow(RefreshTokenInvalidError);
    });
  });

  describe('rotate()', () => {
    it('invalidates old token and returns a new one', async () => {
      const userId = `${testPrefix}_user_rotate`;
      const deviceId = 'device_rotate';

      const oldToken = await service.issue(userId, deviceId);

      // Rotate: old deleted, new issued
      const newToken = await service.rotate(oldToken, userId, deviceId);

      // New token should be different from old
      expect(newToken).not.toBe(oldToken);
      expect(newToken.length).toBe(64);

      // New token should be valid
      const record = await service.verify(newToken);
      expect(record.userId).toBe(userId);
    });

    it('old token is rejected after rotate()', async () => {
      const userId = `${testPrefix}_user_rotate`;
      const deviceId = 'device_rotate_2';

      const oldToken = await service.issue(userId, deviceId);
      await service.rotate(oldToken, userId, deviceId);

      // Old token should now be invalid
      await expect(service.verify(oldToken)).rejects.toThrow(
        RefreshTokenInvalidError,
      );
    });

    it('throws if userId does not match', async () => {
      const userId = `${testPrefix}_user_rotate`;
      const deviceId = 'device_rotate_3';

      const token = await service.issue(userId, deviceId);

      await expect(
        service.rotate(token, 'wrong_user', deviceId),
      ).rejects.toThrow(RefreshTokenInvalidError);
    });
  });

  describe('revoke()', () => {
    it('revoke() then verify() throws RefreshTokenInvalidError', async () => {
      const userId = `${testPrefix}_user_revoke`;
      const deviceId = 'device_revoke';

      const rawToken = await service.issue(userId, deviceId);

      // Token should be valid before revocation
      const record = await service.verify(rawToken);
      expect(record.userId).toBe(userId);

      // Revoke
      await service.revoke(rawToken);

      // Now verify should fail
      await expect(service.verify(rawToken)).rejects.toThrow(
        RefreshTokenInvalidError,
      );
    });
  });

  describe('revokeAll()', () => {
    it('revokes all tokens for a user', async () => {
      const userId = `${testPrefix}_user_revoke_all`;

      // Issue multiple tokens
      const token1 = await service.issue(userId, 'device_a');
      const token2 = await service.issue(userId, 'device_b');

      // Both should be valid
      await service.verify(token1);
      await service.verify(token2);

      // Revoke all
      await service.revokeAll(userId);

      // Both should now be invalid
      await expect(service.verify(token1)).rejects.toThrow(
        RefreshTokenInvalidError,
      );
      await expect(service.verify(token2)).rejects.toThrow(
        RefreshTokenInvalidError,
      );
    });
  });
});
