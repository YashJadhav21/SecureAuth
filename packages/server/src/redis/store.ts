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

// ─── Key Naming Conventions ─────────────────────────────────────────────────
// All Redis keys follow a namespaced pattern to avoid collisions.
// Keys that store per-user or per-token data include the relevant ID.

export const KEYS = {
  /** Revoked access token marker. TTL = remaining token lifetime. */
  revokedToken: (jti: string): string => `revoked:${jti}`,
  /** Refresh token record. Key = sha256(rawToken). TTL = refresh token lifetime. */
  refreshToken: (tokenHash: string): string => `refresh:${tokenHash}`,
  /** Set of active session JTIs for a user. Used for "logout all devices". */
  userSessions: (userId: string): string => `sessions:${userId}`,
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

  constructor(url: string) {
    this.client = new Redis(url, {
      // Don't throw on connection error — let the caller handle it
      maxRetriesPerRequest: 3,
      retryStrategy(times: number): number | null {
        // Exponential backoff up to 3 seconds, then stop retrying
        if (times > 10) return null;
        return Math.min(times * 200, 3000);
      },
    });
  }

  // ─── Core String Operations ─────────────────────────────────────────────

  /**
   * Sets a string value in Redis.
   * @param key - Redis key.
   * @param value - String value to store.
   * @param ttlSeconds - Optional TTL in seconds. If omitted, key does not expire.
   */
  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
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
    return this.client.get(key);
  }

  /**
   * Checks if a key exists in Redis.
   * O(1) operation.
   */
  async exists(key: string): Promise<boolean> {
    const result = await this.client.exists(key);
    return result === 1;
  }

  /** Deletes a key from Redis. */
  async delete(key: string): Promise<void> {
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
  // Used for tracking "sessions per user" (which JTIs belong to which user).

  /** Adds a member to a Redis set. */
  async sadd(key: string, member: string): Promise<void> {
    await this.client.sadd(key, member);
  }

  /** Returns all members of a Redis set. */
  async smembers(key: string): Promise<string[]> {
    return this.client.smembers(key);
  }

  /** Removes a member from a Redis set. */
  async srem(key: string, member: string): Promise<void> {
    await this.client.srem(key, member);
  }

  // ─── Sorted Set Operations ───────────────────────────────────────────────
  // Used by the sliding-window rate limiter.

  /**
   * Adds a member with a numeric score to a sorted set.
   * Scores are typically Unix timestamps in milliseconds.
   */
  async zadd(key: string, score: number, member: string): Promise<void> {
    await this.client.zadd(key, score, member);
  }

  /**
   * Returns the number of members in a sorted set.
   * O(1) operation.
   */
  async zcard(key: string): Promise<number> {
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
    await this.client.zremrangebyscore(key, min, max);
  }

  /**
   * Sets a TTL (in seconds) on a key.
   * Returns true if the TTL was set, false if the key does not exist.
   */
  async expire(key: string, ttlSeconds: number): Promise<boolean> {
    const result = await this.client.expire(key, ttlSeconds);
    return result === 1;
  }

  /**
   * Returns all keys matching the given glob pattern.
   *
   * ⚠️ ONLY use in tests or admin tooling. NEVER use KEYS in production
   * code on large databases — it blocks the Redis event loop.
   */
  async keys(pattern: string): Promise<string[]> {
    return this.client.keys(pattern);
  }

  // ─── Connection Management ──────────────────────────────────────────────

  /** Gracefully disconnects from Redis. */
  async disconnect(): Promise<void> {
    await this.client.quit();
  }

  /**
   * Health check — sends a PING and expects PONG.
   * @returns true if Redis is responsive, false otherwise.
   */
  async ping(): Promise<boolean> {
    try {
      const result = await this.client.ping();
      return result === 'PONG';
    } catch {
      return false;
    }
  }
}
