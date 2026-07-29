/**
 * Refresh Token Service Unit Tests
 *
 * Tests for RefreshTokenService.issue(), verify(), rotate(), revoke(), revokeAll(),
 * and the grace window (superseded token handling).
 *
 * Uses a REAL local Redis instance (redis://localhost:6379).
 */

import { describe, it, expect, afterAll } from 'vitest';
import { RefreshTokenService } from '../redis/refresh.js';
import { RedisStore } from '../redis/store.js';
import { RefreshTokenInvalidError } from '@secureauth/core';

process.env['USE_REDIS_MOCK'] ??= 'true';

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const store = new RedisStore(REDIS_URL);
// Use a short grace period (2 seconds) for faster tests
const service = new RefreshTokenService(store, 3600, 2);

const testPrefix = `test_refresh_${Date.now()}`;

afterAll(async () => {
  // Clean up: revoke all tokens for test users
  try {
    await service.revokeAll(`${testPrefix}_user_1`);
    await service.revokeAll(`${testPrefix}_user_2`);
    await service.revokeAll(`${testPrefix}_user_rotate`);
    await service.revokeAll(`${testPrefix}_user_revoke`);
    await service.revokeAll(`${testPrefix}_user_revoke_all`);
    await service.revokeAll(`${testPrefix}_user_grace`);
    await service.revokeAll(`${testPrefix}_user_grace_expire`);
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
        ['user'],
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

      const rawToken = await service.issue(userId, deviceId, ['user']);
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

      const oldToken = await service.issue(userId, deviceId, ['user']);
      const record = await service.verify(oldToken);

      // Rotate: old deleted, new issued
      const newToken = await service.rotate(oldToken, record, deviceId);

      // New token should be different from old
      expect(newToken).not.toBe(oldToken);
      expect(newToken.length).toBe(64);

      // New token should be valid
      const newRecord = await service.verify(newToken);
      expect(newRecord.userId).toBe(userId);
    });

    it('old token record is deleted after rotate()', async () => {
      const userId = `${testPrefix}_user_rotate`;
      const deviceId = 'device_rotate_2';

      const oldToken = await service.issue(userId, deviceId, ['user']);
      const record = await service.verify(oldToken);
      await service.rotate(oldToken, record, deviceId);

      // Old token should now be invalid (record deleted)
      await expect(service.verify(oldToken)).rejects.toThrow(
        RefreshTokenInvalidError,
      );
    });

    it('throws if deviceId does not match', async () => {
      const userId = `${testPrefix}_user_rotate`;
      const deviceId = 'device_rotate_3';

      const token = await service.issue(userId, deviceId, ['user']);
      const record = await service.verify(token);

      await expect(
        service.rotate(token, record, 'wrong_device'),
      ).rejects.toThrow(RefreshTokenInvalidError);
    });
  });

  describe('atomic grace window (superseded tokens)', () => {
    it('parallel tabs receive the exact same replacement token', async () => {
      const userId = `${testPrefix}_user_grace`;
      const deviceId = 'device_grace';
      const roles = ['user', 'admin'];

      const oldToken = await service.issue(userId, deviceId, roles);
      const record = await service.verify(oldToken);

      // Simulate 10 parallel tab refresh requests
      const parallelRequests = 10;
      const promises = Array.from({ length: parallelRequests }).map(() =>
        service.rotate(oldToken, record, deviceId)
      );

      // They should all resolve successfully
      const newTokens = await Promise.all(promises);

      // And they should ALL be the exact same token
      const firstToken = newTokens[0];
      expect(firstToken).toBeDefined();
      expect(typeof firstToken).toBe('string');
      
      for (const token of newTokens) {
        expect(token).toBe(firstToken);
      }
      
      // Verify roles were preserved
      const newRecord = await service.verify(firstToken!);
      expect(newRecord.roles).toEqual(roles);
    });

    it('superseded mapping expires after grace period', async () => {
      const userId = `${testPrefix}_user_grace_expire`;
      const deviceId = 'device_grace_expire';

      const oldToken = await service.issue(userId, deviceId, ['user']);
      const record = await service.verify(oldToken);

      // Rotate
      await service.rotate(oldToken, record, deviceId);

      // Wait for grace period to expire (2 seconds + 1 second buffer)
      await new Promise((resolve) => setTimeout(resolve, 3000));

      // Superseded mapping should be gone
      const superseded = await service.resolveSuperseded(oldToken);
      expect(superseded).toBeNull();
    });

    it('resolveSuperseded returns null for never-rotated token', async () => {
      const result = await service.resolveSuperseded('some_never_rotated_token');
      expect(result).toBeNull();
    });

    it('resolveSuperseded returns null for empty string', async () => {
      const result = await service.resolveSuperseded('');
      expect(result).toBeNull();
    });
  });

  describe('revoke()', () => {
    it('revoke() then verify() throws RefreshTokenInvalidError', async () => {
      const userId = `${testPrefix}_user_revoke`;
      const deviceId = 'device_revoke';

      const rawToken = await service.issue(userId, deviceId, ['user']);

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
      const token1 = await service.issue(userId, 'dev1', ['user']);
      const token2 = await service.issue(userId, 'dev2', ['user']);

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
