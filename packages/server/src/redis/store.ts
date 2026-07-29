/**
 * RedisStore — Typed wrapper around ioredis.
 *
 * All Redis operations in the SecureAuth SDK go through this class.
 * This provides:
 *   - Type-safe JSON serialization/deserialization
 *   - Centralized key naming conventions
 *   - Single point of control for connection management
 *
 * Never use raw Redis string commands directly in the codebase.
 */

import { Redis } from 'ioredis';
import type { RedisOptions } from 'ioredis';
// @ts-ignore
import RedisMock from 'ioredis-mock';

// ─── Key Naming Conventions ─────────────────────────────────────────────────
// All Redis keys follow a namespaced pattern to avoid collisions.
// Keys that store per-user or per-token data include the relevant ID.

export const KEYS = {
  /** Revoked access token marker. TTL = remaining token lifetime. */
  revokedToken: (jti: string): string => `revoked:${jti}`,
  /** Refresh token record. Key = sha256(rawToken). TTL = refresh token lifetime. */
  refreshToken: (tokenHash: string): string => `refresh:${tokenHash}`,
  /**
   * Set of active access token JTIs for a user.
   * Members are JSON strings: { jti, expiresAt }.
   * Used for "logout all devices" and session listing.
   */
  accessSessions: (userId: string): string => `sessions:${userId}:access`,
  /**
   * Set of active refresh token hashes for a user.
   * Members are SHA-256 hex strings of raw refresh tokens.
   * Used for "logout all devices" to revoke all refresh tokens.
   */
  refreshSessions: (userId: string): string => `sessions:${userId}:refresh`,
  /**
   * Superseded refresh token grace mapping.
   * Key = sha256(oldRawToken), Value = newRawToken.
   * TTL = grace period (default 30s).
   *
   * When a refresh token is rotated, the old hash is not deleted immediately.
   * Instead, it maps to the replacement token for a short grace period. If
   * a parallel tab presents the old token during this window, it receives
   * the already-issued replacement instead of a 401 error.
   *
   * After the TTL expires, the old token is fully dead. This preserves
   * replay attack protection while preventing multi-tab logout.
   */
  superseded: (oldHash: string): string => `superseded:${oldHash}`,
  /** WebAuthn challenge (future use — Layer 2). TTL = 5 minutes. */
  challenge: (userId: string): string => `challenge:${userId}`,
  /** Rate limiting sorted set per IP + action. TTL = window size. */
  rateLimit: (action: string, ip: string): string =>
    `ratelimit:${action}:${ip}`,
} as const;

/**
 * Typed Redis store that wraps ioredis with application-specific methods.
 *
 * @example
 * ```typescript
 * const store = new RedisStore('redis://localhost:6379');
 * await store.set('key', 'value', 300); // 5-minute TTL
 * const val = await store.get('key');   // 'value'
 * await store.disconnect();
 * ```
 */
export class RedisStore {
  private readonly client: Redis;
  /**
   * Resolves once the INITIAL connection is established; rejects if the
   * initial connection fails after all retry attempts ('end' event).
   *
   * Commands issued before the first 'ready' event wait on this promise
   * instead of failing with "stream isn't writeable". Once resolved it stays
   * resolved, so later connection drops still fail fast per command
   * (enableOfflineQueue: false).
   */
  private readonly initialReady: Promise<void>;

  /**
   * @param redisUrl - Redis connection URL (e.g. redis://localhost:6379).
   * @param onError - Optional handler for ioredis 'error' events (failed
   *   (re)connection attempts). Defaults to a no-op that prevents Node's
   *   EventEmitter from throwing on unhandled 'error' events. Individual
   *   command promises still reject regardless of this handler.
   */
  constructor(redisUrl: string, onError?: (err: Error) => void) {
    if (process.env['USE_REDIS_MOCK'] === 'true') {
      this.client = new RedisMock();
      this.initialReady = Promise.resolve();
    } else {
      const options: RedisOptions = {
        maxRetriesPerRequest: 3,
        enableOfflineQueue: false, // Fail fast if Redis is down
        retryStrategy(times) {
          if (times > 3) return null; // Stop retrying after 3 attempts
          return Math.min(times * 100, 3000);
        },
      };
      this.client = new Redis(redisUrl, options);
      this.client.on('error', onError ?? (() => {}));
      this.initialReady = new Promise<void>((resolve, reject) => {
        if (this.client.status === 'ready') {
          resolve();
          return;
        }
        const onReady = (): void => {
          cleanup();
          resolve();
        };
        // 'end' fires when the client gives up reconnecting (retryStrategy
        // returned null) — the initial connection has definitively failed.
        const onEnd = (): void => {
          cleanup();
          reject(
            new Error(
              'SecureAuth: initial Redis connection failed — Redis is unreachable',
            ),
          );
        };
        const cleanup = (): void => {
          this.client.off('ready', onReady);
          this.client.off('end', onEnd);
        };
        this.client.once('ready', onReady);
        this.client.once('end', onEnd);
      });
      // Attach a no-op rejection handler immediately so a failed initial
      // connection never surfaces as an unhandled rejection when no command
      // is in flight. Awaiting callers still receive the rejection.
      this.initialReady.catch(() => {});
    }
  }

  /**
   * Waits for the INITIAL connection only. After the first successful
   * connect this resolves immediately, preserving fail-fast behavior for
   * later outages.
   */
  private async whenReady(): Promise<void> {
    await this.initialReady;
  }

  // ─── Core String Operations ─────────────────────────────────────────────

  /**
   * Sets a string value in Redis.
   * @param key - Redis key.
   * @param value - String value to store.
   * @param ttlSeconds - Optional TTL in seconds. If omitted, key does not expire.
   */
  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    await this.whenReady();
    if (ttlSeconds !== undefined && ttlSeconds > 0) {
      await this.client.set(key, value, 'EX', ttlSeconds);
    } else {
      await this.client.set(key, value);
    }
  }

  /**
   * Gets a string value from Redis.
   * @returns The value, or null if the key does not exist.
   */
  async get(key: string): Promise<string | null> {
    await this.whenReady();
    return this.client.get(key);
  }

  /**
   * Checks if a key exists in Redis.
   * O(1) operation.
   */
  async exists(key: string): Promise<boolean> {
    await this.whenReady();
    const result = await this.client.exists(key);
    return result === 1;
  }

  /** Deletes a key from Redis. */
  async delete(key: string): Promise<void> {
    await this.whenReady();
    await this.client.del(key);
  }

  // ─── JSON Operations ────────────────────────────────────────────────────

  /**
   * Stores a JSON-serializable value in Redis.
   * Internally serializes with JSON.stringify before storing.
   */
  async setJSON<T>(key: string, value: T, ttlSeconds?: number): Promise<void> {
    const serialized = JSON.stringify(value);
    await this.set(key, serialized, ttlSeconds);
  }

  /**
   * Retrieves and deserializes a JSON value from Redis.
   * @returns The deserialized value, or null if the key does not exist.
   */
  async getJSON<T>(key: string): Promise<T | null> {
    const raw = await this.get(key);
    if (raw === null) return null;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  // ─── Set Operations ─────────────────────────────────────────────────────

  /** Adds one or more members to a set. */
  async sadd(key: string, ...members: string[]): Promise<void> {
    await this.whenReady();
    if (members.length === 0) return;
    await this.client.sadd(key, ...members);
  }

  /** Removes one or more members from a set. */
  async srem(key: string, ...members: string[]): Promise<void> {
    await this.whenReady();
    if (members.length === 0) return;
    await this.client.srem(key, ...members);
  }

  /** Returns all members of a set. */
  async smembers(key: string): Promise<string[]> {
    await this.whenReady();
    return this.client.smembers(key);
  }

  // ─── Sorted Set Operations ───────────────────────────────────────────────
  // Used by the sliding-window rate limiter.

  /**
   * Adds a member with a numeric score to a sorted set.
   * Scores are typically Unix timestamps in milliseconds.
   */
  async zadd(key: string, score: number, member: string): Promise<void> {
    await this.whenReady();
    await this.client.zadd(key, score, member);
  }

  /** Removes one or more members from a sorted set. */
  async zrem(key: string, ...members: string[]): Promise<void> {
    await this.whenReady();
    if (members.length === 0) return;
    await this.client.zrem(key, ...members);
  }

  /** Returns members from a sorted set by index range. */
  async zrange(key: string, start: number, stop: number): Promise<string[]> {
    await this.whenReady();
    return this.client.zrange(key, start, stop);
  }

  /**
   * Returns the number of members in a sorted set.
   * O(1) operation.
   */
  async zcard(key: string): Promise<number> {
    await this.whenReady();
    return this.client.zcard(key);
  }

  /**
   * Removes members from a sorted set whose scores fall within [min, max].
   * Used to evict expired entries from the sliding window.
   */
  async zremrangebyscore(
    key: string,
    min: number | '-inf',
    max: number | '+inf',
  ): Promise<void> {
    await this.whenReady();
    await this.client.zremrangebyscore(key, min, max);
  }

  /**
   * Sets a TTL (in seconds) on a key.
   * Returns true if the TTL was set, false if the key does not exist.
   */
  async expire(key: string, ttlSeconds: number): Promise<boolean> {
    await this.whenReady();
    const result = await this.client.expire(key, ttlSeconds);
    return result === 1;
  }

  /**
   * Returns the TTL for a key in seconds.
   * Mirrors Redis TTL semantics: -2 for missing keys, -1 for keys without expiry.
   */
  async ttl(key: string): Promise<number> {
    await this.whenReady();
    return this.client.ttl(key);
  }

  /**
   * Returns all keys matching the given glob pattern.
   *
   * ⚠️ ONLY use in tests or admin tooling. NEVER use KEYS in production
   * code on large databases — it blocks the Redis event loop.
   */
  async keys(pattern: string): Promise<string[]> {
    await this.whenReady();
    return this.client.keys(pattern);
  }

  // ─── Lua Script Execution ───────────────────────────────────────────────
  // Used for atomic operations that require multiple Redis commands to execute
  // as a single uninterruptible unit (e.g., sliding window rate limiting).

  /**
   * Executes a Redis Lua script atomically.
   *
   * All commands in the script execute as a single atomic operation —
   * no other Redis command can interleave between them. This eliminates
   * race conditions that arise from multi-command sequences.
   *
   * @param script - The Lua script source code.
   * @param keys - The KEYS array (Redis keys the script accesses).
   * @param args - The ARGV array (additional arguments).
   * @returns The script's return value.
   */
  async eval(
    script: string,
    keys: string[],
    args: (string | number)[],
  ): Promise<unknown> {
    await this.whenReady();
    return this.client.eval(
      script,
      keys.length,
      ...keys,
      ...args.map(String),
    );
  }

  // ─── Connection Management ──────────────────────────────────────────────

  /** Gracefully disconnects from Redis. */
  async disconnect(): Promise<void> {
    this.client.disconnect();
  }

  /**
   * Health check — sends a PING and expects PONG.
   * @returns true if Redis is responsive, false otherwise.
   */
  async ping(): Promise<boolean> {
    try {
      await this.whenReady();
      const result = await this.client.ping();
      return result === 'PONG';
    } catch {
      return false;
    }
  }

  // ─── Hash Operations ────────────────────────────────────────────────────

  /** Sets a field in a hash to a value. */
  async hset(key: string, field: string, value: string): Promise<void> {
    await this.whenReady();
    await this.client.hset(key, field, value);
  }

  /** Gets all fields and values of a hash. */
  async hgetall(key: string): Promise<Record<string, string>> {
    await this.whenReady();
    return this.client.hgetall(key);
  }

  /** Removes one or more fields from a hash. */
  async hdel(key: string, ...fields: string[]): Promise<void> {
    await this.whenReady();
    if (fields.length === 0) return;
    await this.client.hdel(key, ...fields);
  }
}
