/**
 * Redis-Backed Sliding Window Rate Limiter (Atomic Lua Script)
 *
 * Uses a Redis Lua script to implement a precise sliding window algorithm
 * in a single atomic operation. This is NOT express-rate-limit — it does
 * not use in-memory storage. All state lives in Redis, so it works correctly
 * across multiple server instances.
 *
 * Atomic Algorithm (executed as a single Redis Lua script per request):
 *   Key:    ratelimit:{action}:{ip}
 *   Type:   Redis Sorted Set
 *   Score:  Unix timestamp in milliseconds (Date.now())
 *   Member: unique request ID (nanoid)
 *
 *   1. ZREMRANGEBYSCORE key 0 (now - windowMs)   → evict old entries
 *   2. current = ZCARD key                        → count current window
 *   3. If current >= limit:  return -1 (rejected)
 *   4. ZADD key now requestId                     → record this request
 *   5. EXPIRE key windowSeconds                   → auto-cleanup the key
 *   6. return current + 1                         → new count (accepted)
 *
 * Why a Lua script instead of separate commands?
 *   Without atomicity, concurrent requests can all read count=0 before any
 *   ZADD executes, allowing a burst of N requests to bypass a limit of 5.
 *   The Lua script guarantees that ZCARD and ZADD execute as an uninterruptible
 *   atomic unit — no other command can interleave between them.
 *
 * Why sorted sets over INCR+TTL (fixed window)?
 *   A fixed window allows a burst of 2× the limit at the boundary of two windows.
 *   The sliding window prevents this by tracking the exact timestamp of every request.
 */

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { generateId } from 'secure-auth-core';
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
 * Lua script for atomic sliding window rate limiting.
 *
 * KEYS[1] = the rate limit sorted set key
 * ARGV[1] = windowStart (now - windowMs) — entries older than this are evicted
 * ARGV[2] = max allowed requests
 * ARGV[3] = now (current timestamp in ms) — used as the sorted set score
 * ARGV[4] = requestId (unique member for this request)
 * ARGV[5] = windowSeconds (TTL for the sorted set key)
 *
 * Returns:
 *   -1 if the request is rejected (over limit)
 *   current count (>= 1) if the request is accepted
 */
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local windowStart = tonumber(ARGV[1])
local maxRequests = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local requestId = ARGV[4]
local windowSeconds = tonumber(ARGV[5])

-- Step 1: Remove entries outside the current window
redis.call('ZREMRANGEBYSCORE', key, 0, windowStart)

-- Step 2: Count remaining entries in window
local current = redis.call('ZCARD', key)

-- Step 3: Reject if over limit
if current >= maxRequests then
  return -1
end

-- Step 4: Record this request
redis.call('ZADD', key, now, requestId)

-- Step 5: Reset TTL on the key
redis.call('EXPIRE', key, windowSeconds)

-- Return the new count (1-indexed: first request returns 1)
return current + 1
`;

/**
 * Creates a rate limiting middleware using an atomic Redis Lua script.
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
    const requestId = generateId();
    const resetAt = Math.ceil((now + config.windowMs) / 1000); // Unix seconds

    try {
      // Execute the entire sliding window check + record as a single atomic operation.
      // No other Redis command can interleave between the ZCARD and ZADD.
      const result = await store.eval(
        SLIDING_WINDOW_LUA,
        [key],
        [windowStart, config.max, now, requestId, windowSeconds],
      );

      const count = result as number;

      if (count === -1) {
        // Request rejected — over limit
        const retryAfter = Math.ceil(config.windowMs / 1000);

        logSecurityEvent({
          type: 'rate_limit_hit',
          ip,
          detail: `action=${config.action} limit=${config.max}`,
          timestamp: new Date().toISOString(),
        });

        res.setHeader('X-RateLimit-Limit', config.max);
        res.setHeader('X-RateLimit-Remaining', 0);
        res.setHeader('X-RateLimit-Reset', resetAt);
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

      // Request accepted — count is the new total (1-indexed)
      const remaining = Math.max(0, config.max - count);

      res.setHeader('X-RateLimit-Limit', config.max);
      res.setHeader('X-RateLimit-Remaining', remaining);
      res.setHeader('X-RateLimit-Reset', resetAt);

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
 * Logout limiter — separate from login/register to avoid self-DoS.
 * Logout endpoints are protected by auth.verify(), so this is only a broad
 * abuse guard and must not share the strict auth bucket.
 */
export const logoutLimiter = (store: RedisStore): RequestHandler =>
  createRateLimiter(store, {
    windowMs: 15 * 60 * 1000,
    max: 60,
    action: 'logout',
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
