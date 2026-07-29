/**
 * auth.verify() Middleware Unit Tests
 *
 * Uses supertest to exercise the Express middleware with real HTTP requests.
 * Uses a REAL local Redis instance for revocation checks.
 *
 * Test matrix:
 *   - Valid token → 200 with req.auth set
 *   - Missing Authorization header → 401 MISSING_TOKEN
 *   - Expired token → 401 TOKEN_EXPIRED
 *   - Revoked token → 401 TOKEN_REVOKED
 *   - Tampered token → 401 TOKEN_INVALID
 *   - Fingerprint mismatch → 401 FINGERPRINT_MISMATCH
 */

import { describe, it, expect, afterAll, beforeEach, afterEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import { createVerifyMiddleware } from '../middleware/verify.js';
import { signToken, loadPrivateKey, loadPublicKey } from '../paseto/engine.js';
import { buildPayload } from '../paseto/payload.js';
import { generateEd25519KeyPair } from '../paseto/keygen.js';
import { RedisStore } from '../redis/store.js';
import { RevocationService } from '../redis/revocation.js';
import { createRateLimiter } from '../middleware/rateLimit.js';
import { DeviceFingerprint } from '../fingerprint/device.js';
import { nowPlusSeconds, sha256 } from '@secureauth/core';
import type { AuthContext } from '@secureauth/core';

process.env['USE_REDIS_MOCK'] ??= 'true';

// ── Setup ────────────────────────────────────────────────────────────────────

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const store = new RedisStore(REDIS_URL);
const revocationService = new RevocationService(store);

const testKeys = generateEd25519KeyPair();
const privateKey = loadPrivateKey(testKeys.privateKey);
const publicKey = loadPublicKey(testKeys.publicKey);

// Create an Express app with the verify middleware for testing
function createTestApp() {
  const app = express();

  const middleware = createVerifyMiddleware(
    publicKey,
    revocationService,
    'ua-only',
  );

  app.get('/protected', middleware, (req, res) => {
    const auth = req.auth as AuthContext;
    res.json({
      sub: auth.sub,
      jti: auth.jti,
      exp: auth.exp,
      roles: auth.roles,
    });
  });

  // Add a route with rate limiting to test rate limit headers.
  // Uses a file-scoped action (same shape as authLimiter: 5 req / 15 min)
  // so parallel test files never share this bucket when running against
  // a real, persistent Redis.
  const limiter = createRateLimiter(store, {
    windowMs: 15 * 60 * 1000,
    max: 5,
    action: 'auth_mw',
  });
  app.get('/rate-limited', limiter, (req, res) => {
    res.json({ ok: true });
  });

  return app;
}

const app = createTestApp();

async function clearRateLimitBucket(): Promise<void> {
  // Pattern-based cleanup works regardless of the client IP representation
  // and regardless of leftover state from previous runs against real Redis.
  const keys = await store.keys('ratelimit:auth_mw:*');
  for (const key of keys) {
    await store.delete(key);
  }
}

beforeEach(async () => {
  // Clear the rate limit bucket before each test so rate limit tests are isolated
  await clearRateLimitBucket();
});

afterAll(async () => {
  await clearRateLimitBucket();
  await store.disconnect();
});

// Supertest does NOT send a User-Agent header by default.
// Our DeviceFingerprint.compute() falls back to 'unknown' when no UA is present.
const TEST_UA = 'test-agent';
const defaultFP = sha256(TEST_UA).substring(0, 12);

/** Helper: creates a valid, fresh token with the correct fingerprint. */
async function createValidToken(sub = 'user_mw_test'): Promise<{
  token: string;
  payload: ReturnType<typeof buildPayload>;
}> {
  const payload = buildPayload(sub, defaultFP, ['user'], 900);
  const token = await signToken(payload, privateKey);
  return { token, payload };
}

describe('Verify Middleware', () => {
  it('valid token → 200 with auth context', async () => {
    const { token, payload } = await createValidToken('user_valid');

    const res = await request(app)
      .get('/protected')
      .set('Authorization', `Bearer ${token}`)
      .set('User-Agent', TEST_UA)
      .expect(200);

    expect(res.body.sub).toBe('user_valid');
    expect(res.body.jti).toBe(payload.jti);
    expect(res.body.exp).toBe(payload.exp);
    expect(res.body.roles).toEqual(['user']);
  });

  it('missing Authorization header → 401 MISSING_TOKEN', async () => {
    const res = await request(app)
      .get('/protected')
      .expect(401);

    expect(res.body.error.code).toBe('MISSING_TOKEN');
  });

  it('empty Bearer token → 401 MISSING_TOKEN', async () => {
    const res = await request(app)
      .get('/protected')
      .set('Authorization', 'Bearer ')
      .expect(401);

    expect(res.body.error.code).toBe('MISSING_TOKEN');
  });

  it('expired token → 401 TOKEN_EXPIRED', async () => {
    // Build a payload with exp in the past
    const payload = buildPayload('user_expired', defaultFP, ['user'], 900);
    payload.exp = new Date(Date.now() - 1000).toISOString();
    const token = await signToken(payload, privateKey);

    const res = await request(app)
      .get('/protected')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);

    expect(res.body.error.code).toBe('TOKEN_EXPIRED');
  });

  it('revoked token → 401 TOKEN_REVOKED', async () => {
    const { token, payload } = await createValidToken('user_revoked');

    // Revoke the token
    await revocationService.revoke(payload.jti, payload.exp);

    const res = await request(app)
      .get('/protected')
      .set('Authorization', `Bearer ${token}`)
      .set('User-Agent', TEST_UA)
      .expect(401);

    expect(res.body.error.code).toBe('TOKEN_REVOKED');
  });

  it('tampered token → 401 TOKEN_INVALID', async () => {
    const { token } = await createValidToken('user_tampered');

    // Tamper with the token
    const parts = token.split('.');
    const payloadPart = parts[2]!;
    const midIndex = Math.floor(payloadPart.length / 2);
    const tamperedChar = payloadPart[midIndex] === 'a' ? 'b' : 'a';
    const tamperedPayload =
      payloadPart.substring(0, midIndex) +
      tamperedChar +
      payloadPart.substring(midIndex + 1);
    const tamperedToken = `${parts[0]}.${parts[1]}.${tamperedPayload}`;

    const res = await request(app)
      .get('/protected')
      .set('Authorization', `Bearer ${tamperedToken}`)
      .expect(401);

    expect(res.body.error.code).toBe('TOKEN_INVALID');
  });

  it('fingerprint mismatch → 401 FINGERPRINT_MISMATCH', async () => {
    // Create a token with a DIFFERENT fingerprint than what supertest sends
    const wrongFP = 'wrongfp12345';
    const payload = buildPayload('user_fp_mismatch', wrongFP, ['user'], 900);
    const token = await signToken(payload, privateKey);

    const res = await request(app)
      .get('/protected')
      .set('Authorization', `Bearer ${token}`)
      .expect(401);

    expect(res.body.error.code).toBe('FINGERPRINT_MISMATCH');
  });

  it('non-Bearer auth scheme → 401 MISSING_TOKEN', async () => {
    const res = await request(app)
      .get('/protected')
      .set('Authorization', 'Basic dXNlcjpwYXNz')
      .expect(401);

    expect(res.body.error.code).toBe('MISSING_TOKEN');
  });

  it('Verify X-RateLimit-* headers are present on non-limited requests', async () => {
    const res = await request(app)
      .get('/rate-limited')
      .expect(200);

    expect(res.headers['x-ratelimit-limit']).toBeDefined();
    expect(res.headers['x-ratelimit-remaining']).toBeDefined();
    expect(res.headers['x-ratelimit-reset']).toBeDefined();
  });

  it('Verify 429 is returned after exceeding auth limit', async () => {
    // max is 5 for authLimiter
    for (let i = 0; i < 5; i++) {
      await request(app).get('/rate-limited').expect(200);
    }
    const res = await request(app)
      .get('/rate-limited')
      .expect(429);

    expect(res.body.error.code).toBe('RATE_LIMIT_EXCEEDED');
  });

  describe('Redis Failure Strategies', () => {
    let originalIsRevoked: typeof revocationService.isRevoked;

    beforeEach(() => {
      // Mock isRevoked to simulate a Redis failure
      originalIsRevoked = revocationService.isRevoked.bind(revocationService);
      revocationService.isRevoked = async () => {
        throw new Error('Redis connection lost');
      };
    });

    afterEach(() => {
      // Restore the original method
      revocationService.isRevoked = originalIsRevoked;
    });

    it('fail-open (default) → allows request through when Redis is down', async () => {
      // We need an app configured with fail-open
      const failOpenApp = express();
      failOpenApp.get('/protected', createVerifyMiddleware(publicKey, revocationService, 'ua-only', 'fail-open'), (req, res) => {
        res.json({ sub: (req as any).auth.sub });
      });

      const { token } = await createValidToken('user_fail_open');

      const res = await request(failOpenApp)
        .get('/protected')
        .set('Authorization', `Bearer ${token}`)
        .set('User-Agent', TEST_UA)
        .expect(200);

      expect(res.body.sub).toBe('user_fail_open');
    });

    it('fail-closed → returns 503 SERVICE_UNAVAILABLE when Redis is down', async () => {
      // We need an app configured with fail-closed
      const failClosedApp = express();
      failClosedApp.get('/protected', createVerifyMiddleware(publicKey, revocationService, 'ua-only', 'fail-closed'), (req, res) => {
        res.json({ sub: (req as any).auth.sub });
      });

      const { token } = await createValidToken('user_fail_closed');

      const res = await request(failClosedApp)
        .get('/protected')
        .set('Authorization', `Bearer ${token}`)
        .set('User-Agent', TEST_UA)
        .expect(503);

      expect(res.body.error.code).toBe('SERVICE_UNAVAILABLE');
    });
  });
});
