/**
 * Rate Limiter Unit Tests
 *
 * Tests the Redis sliding-window rate limiter middleware.
 * Uses real Redis — requires redis://localhost:6379.
 *
 * Test matrix:
 *   1. First N requests pass
 *   2. (N+1)th request returns 429
 *   3. Response headers present on non-limited requests
 *   4. Retry-After header present on 429
 *   5. 429 body has code: RATE_LIMIT_EXCEEDED
 *   6. After window expires, requests pass again
 *   7. Different IPs have independent limits
 *   8. Rate limit keys auto-expire from Redis
 */

import { describe, it, expect, beforeEach, afterAll } from 'vitest';
import express from 'express';
import request from 'supertest';
import { RedisStore } from '../redis/store.js';
import { createRateLimiter } from '../middleware/rateLimit.js';

process.env['USE_REDIS_MOCK'] ??= 'true';

// ── Test Setup ────────────────────────────────────────────────────────────────

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const store = new RedisStore(REDIS_URL);

/** Action prefix for test isolation — prevents collisions with other test files */
const TEST_ACTION = 'test_ratelimit';

/** The IP supertest uses */
const TEST_IP = '::ffff:127.0.0.1';
const TEST_IP_2 = '::ffff:10.0.0.1';

/** Clean up all rate limit keys for a given action+IP */
async function clearRateLimitKey(action: string, ip: string): Promise<void> {
  await store.delete(`ratelimit:${action}:${ip}`);
}

/** Creates a test app with a rate limiter applied to GET / */
function createTestApp(max: number, windowMs: number, action = TEST_ACTION) {
  const app = express();
  const limiter = createRateLimiter(store, { max, windowMs, action });

  app.get('/', limiter, (_req, res) => {
    res.json({ ok: true });
  });

  return app;
}

// ── Cleanup ───────────────────────────────────────────────────────────────────

beforeEach(async () => {
  // Delete all rate limit keys for this action before each test
  await clearRateLimitKey(TEST_ACTION, TEST_IP);
  await clearRateLimitKey(TEST_ACTION, TEST_IP_2);
  await clearRateLimitKey(`${TEST_ACTION}_window`, TEST_IP);
  await clearRateLimitKey(`${TEST_ACTION}_iso`, TEST_IP);
});

afterAll(async () => {
  await clearRateLimitKey(TEST_ACTION, TEST_IP);
  await clearRateLimitKey(TEST_ACTION, TEST_IP_2);
  await store.disconnect();
});

// ── Tests ─────────────────────────────────────────────────────────────────────

describe('Rate Limiter', () => {
  it('Test 1: first max requests pass (200)', async () => {
    const app = createTestApp(3, 15_000);

    for (let i = 0; i < 3; i++) {
      const res = await request(app).get('/');
      expect(res.status).toBe(200);
      expect(res.body.ok).toBe(true);
    }
  });

  it('Test 2: (max+1)th request returns 429', async () => {
    const app = createTestApp(3, 15_000);

    for (let i = 0; i < 3; i++) {
      await request(app).get('/');
    }

    const res = await request(app).get('/');
    expect(res.status).toBe(429);
  });

  it('Test 3: X-RateLimit headers are present on non-limited requests', async () => {
    const app = createTestApp(5, 15_000);
    const res = await request(app).get('/');

    expect(res.status).toBe(200);
    expect(res.headers['x-ratelimit-limit']).toBeDefined();
    expect(res.headers['x-ratelimit-remaining']).toBeDefined();
    expect(res.headers['x-ratelimit-reset']).toBeDefined();
    // Remaining should be max - 1 after first request
    expect(Number(res.headers['x-ratelimit-remaining'])).toBe(4);
  });

  it('Test 4: 429 response includes Retry-After header', async () => {
    const app = createTestApp(2, 15_000);

    await request(app).get('/');
    await request(app).get('/');
    const res = await request(app).get('/');

    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBeDefined();
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
  });

  it('Test 5: 429 response body has code RATE_LIMIT_EXCEEDED', async () => {
    const app = createTestApp(1, 15_000);

    await request(app).get('/');
    const res = await request(app).get('/');

    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(res.body.error.message).toBeDefined();
    expect(res.body.error.retryAfter).toBeGreaterThan(0);
  });

  it('Test 6: after window expires, requests pass again', async () => {
    const WINDOW_MS = 2000; // 2-second window for fast testing
    const action = `${TEST_ACTION}_window`;
    const app = createTestApp(2, WINDOW_MS, action);

    // Exhaust the limit
    await request(app).get('/');
    await request(app).get('/');

    // Should be blocked
    const blocked = await request(app).get('/');
    expect(blocked.status).toBe(429);

    // Wait for the window to expire
    await new Promise((resolve) => setTimeout(resolve, WINDOW_MS + 200));

    // Now it should be allowed again
    const allowed = await request(app).get('/');
    expect(allowed.status).toBe(200);
  }, 10_000); // Extended timeout for this test

  it('Test 7: different IPs have independent limits', async () => {
    const app = createTestApp(2, 15_000);

    // Exhaust IP 1 (supertest default)
    await request(app).get('/');
    await request(app).get('/');
    const blocked = await request(app).get('/');
    expect(blocked.status).toBe(429);

    // IP 2 should still have its own fresh limit
    // Note: We can't easily change IP in supertest, so we test via a custom keyGenerator
    const app2 = express();
    const limiter = createRateLimiter(store, {
      max: 2,
      windowMs: 15_000,
      action: TEST_ACTION,
      keyGenerator: () => TEST_IP_2, // Different IP bucket
    });
    app2.get('/', limiter, (_req, res) => {
      res.json({ ok: true });
    });

    const res = await request(app2).get('/');
    expect(res.status).toBe(200);
  });

  it('Test 8: rate limit keys auto-expire from Redis', async () => {
    const WINDOW_MS = 2000;
    const action = `${TEST_ACTION}_iso`;
    const app = createTestApp(5, WINDOW_MS, action);

    // Make a request to create the key
    await request(app).get('/');

    // Key should exist immediately
    const keysBefore = await store.keys(`ratelimit:${action}:*`);
    expect(keysBefore.length).toBeGreaterThan(0);

    // Wait for the TTL to expire (window + buffer)
    await new Promise((resolve) => setTimeout(resolve, WINDOW_MS + 500));

    // Key should be gone now (Redis auto-deleted it)
    const keysAfter = await store.keys(`ratelimit:${action}:*`);
    expect(keysAfter.length).toBe(0);
  }, 10_000);
});
