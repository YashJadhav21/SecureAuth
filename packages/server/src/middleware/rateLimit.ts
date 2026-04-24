/**
 * Redis-Backed Sliding Window Rate Limiter
 *
 * Uses Redis Sorted Sets to implement a precise sliding window algorithm.
 * This is NOT express-rate-limit — it does not use in-memory storage.
 * All state lives in Redis, so it works correctly across multiple server instances.
 *
 * Algorithm (per request):
 *   Key:    ratelimit:{action}:{ip}
 *   Type:   Redis Sorted Set
 *   Score:  Unix timestamp in milliseconds (Date.now())
 *   Member: unique request ID (nanoid)
 *
 *   1. ZREMRANGEBYSCORE key 0 (now - windowMs)   → evict old entries
 *   2. ZCARD key                                  → count current window
 *   3. If count >= limit: reject with 429
 *   4. ZADD key now requestId                     → record this request
 *   5. EXPIRE key windowSeconds                   → auto-cleanup the key
 *
 * Why sorted sets over INCR+TTL (fixed window)?
 *   A fixed window allows a burst of 2× the limit at the boundary of two windows.
 *   The sliding window prevents this by tracking the exact timestamp of every request.
 */

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { generateId } from '@secureauth/core';
import type { RedisStore } from '../redis/store.js';
import { KEYS } from '../redis/store.js';
import { logSecurityEvent } from '../logger.js';

export interface RateLimitConfig {
  /** Window size in milliseconds */
  windowMs: number;
  /** Maximum requests allowed within the window */
  max: number;
  /** Key prefix to namespace rate limit buckets, e.g. 'login', 'refresh' */
  action: string;
  /** Custom error message. Defaults to a generic "Too many requests" message. */
  message?: string;
  /** Custom IP extractor. Defaults to req.ip. */
  keyGenerator?: (req: Request) => string;
}

/**
 * Creates a rate limiting middleware using Redis sorted sets.
 *
 * On limit exceeded returns HTTP 429:
 * {
 *   "error": {
 *     "code": "RATE_LIMIT_EXCEEDED",
 *     "message": "Too many attempts. Try again in X seconds.",
 *     "retryAfter": 847
 *   }
 * }
 *
 * Response headers set on every request:
 *   X-RateLimit-Limit:     <max>
 *   X-RateLimit-Remaining: <remaining requests in window>
 *   X-RateLimit-Reset:     <unix timestamp when window resets>
 *   Retry-After:           <seconds> (only on 429)
 */
export function createRateLimiter(
  store: RedisStore,
  config: RateLimitConfig,
): RequestHandler {
  const windowSeconds = Math.ceil(config.windowMs / 1000);

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const ip = config.keyGenerator
      ? config.keyGenerator(req)
      : (req.ip ?? '127.0.0.1');

    const key = KEYS.rateLimit(config.action, ip);
    const now = Date.now();
    const windowStart = now - config.windowMs;

    try {
      // Step 1: Remove entries outside the current window
      await store.zremrangebyscore(key, 0, windowStart);

      // Step 2: Count remaining entries in window
      const count = await store.zcard(key);
      const remaining = Math.max(0, config.max - count - 1);
      const resetAt = Math.ceil((now + config.windowMs) / 1000); // Unix seconds

      // Set rate limit headers on every response (not just 429)
      res.setHeader('X-RateLimit-Limit', config.max);
      res.setHeader('X-RateLimit-Remaining', remaining);
      res.setHeader('X-RateLimit-Reset', resetAt);

      // Step 3: Reject if over limit
      if (count >= config.max) {
        const retryAfter = Math.ceil(config.windowMs / 1000);

        // Log the rate limit hit as a security event
        logSecurityEvent({
          type: 'rate_limit_hit',
          ip,
          detail: `action=${config.action} count=${count} limit=${config.max}`,
          timestamp: new Date().toISOString(),
        });

        res.setHeader('Retry-After', retryAfter);
        res.status(429).json({
          error: {
            code: 'RATE_LIMIT_EXCEEDED',
            message:
              config.message ??
              `Too many requests. Try again in ${retryAfter} seconds.`,
            retryAfter,
          },
        });
        return;
      }

      // Step 4: Record this request in the sorted set
      const requestId = generateId();
      await store.zadd(key, now, requestId);

      // Step 5: Reset TTL on the key so it auto-cleans up
      await store.expire(key, windowSeconds);

      next();
    } catch (error: unknown) {
      // If Redis is unavailable, FAIL OPEN — let the request through.
      // Rate limiting is a defense-in-depth measure; its outage should not
      // bring down the authentication system entirely.
      logSecurityEvent({
        type: 'redis_unavailable',
        detail: `Rate limiter Redis error for action=${config.action}: ${error instanceof Error ? error.message : String(error)}`,
        timestamp: new Date().toISOString(),
      });
      next();
    }
  };
}

// ── Predefined Limiters ──────────────────────────────────────────────────────

/**
 * Auth limiter — for /auth/login and /auth/register.
 * 5 attempts per 15 minutes per IP.
 *
 * Conservative limit: brute-forcing credentials is the primary threat here.
 * Legitimate users log in once per session; they will never hit 5 attempts.
 */
export const authLimiter = (store: RedisStore): RequestHandler =>
  createRateLimiter(store, {
    windowMs: 15 * 60 * 1000,
    max: 5,
    action: 'auth',
    message: 'Too many authentication attempts. Try again in 15 minutes.',
  });

/**
 * Refresh limiter — for /auth/refresh.
 * 30 attempts per 15 minutes per IP.
 *
 * Refresh happens frequently in legitimate multi-tab usage.
 * 30/15min = 2 refreshes per minute, which is still generous.
 */
export const refreshLimiter = (store: RedisStore): RequestHandler =>
  createRateLimiter(store, {
    windowMs: 15 * 60 * 1000,
    max: 30,
    action: 'refresh',
  });

/**
 * General API limiter — for developers to apply to their own routes.
 * 100 requests per 15 minutes per IP.
 */
export const apiLimiter = (store: RedisStore): RequestHandler =>
  createRateLimiter(store, {
    windowMs: 15 * 60 * 1000,
    max: 100,
    action: 'api',
  });
