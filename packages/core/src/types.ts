// ─── Token Payload ──────────────────────────────────────────────────────────
// What is signed inside a PASETO v4.public token.
// The payload is signed but NOT encrypted — anyone with the token can decode it.
// NEVER include sensitive data (emails, passwords, personal info) here.

/** Claims embedded in every PASETO v4.public access token. */
export interface TokenPayload {
  /** Unique token ID (nanoid, 26 chars). Used for revocation lookup in Redis. */
  jti: string;
  /** User ID — the subject of the token. */
  sub: string;
  /** Issued at — ISO 8601 timestamp. */
  iat: string;
  /** Expires at — ISO 8601 timestamp. Default 15 minutes after issuance. */
  exp: string;
  /** Not before — ISO 8601 timestamp. Token invalid before this time. */
  nbf: string;
  /** Device fingerprint — sha256 hex prefix (first 12 chars). */
  fp: string;
  /** User roles — e.g. ["user"] or ["user", "admin"]. */
  roles: string[];
}

// ─── Refresh Token ──────────────────────────────────────────────────────────
// Opaque 256-bit random string, stored in Redis as sha256(token).
// The raw token is ONLY in the client's httpOnly cookie and transiently in memory.

/** Metadata stored in Redis alongside the hashed refresh token. */
export interface RefreshTokenRecord {
  /** The user this refresh token belongs to. */
  userId: string;
  /** SHA-256 of user-agent (+ ip in strict mode). Ties token to device. */
  deviceId: string;
  /** User roles (e.g. ["user", "admin"]). Preserved across refreshes. */
  roles: string[];
  /** When the refresh token was issued — ISO 8601. */
  issuedAt: string;
  /** When the refresh token expires — ISO 8601. */
  expiresAt: string;
}

// ─── Token Pair ─────────────────────────────────────────────────────────────
// Returned after successful login / token refresh.

/** The pair of tokens returned to the client after authentication. */
export interface TokenPair {
  /** PASETO v4.public token string — store in memory only, NOT localStorage. */
  accessToken: string;
  /** Opaque 256-bit hex string — delivered as an httpOnly cookie. */
  refreshToken: string;
  /** When the access token expires — ISO 8601. */
  accessTokenExpiresAt: string;
  /** When the refresh token expires — ISO 8601. */
  refreshTokenExpiresAt: string;
}

// ─── Auth Context ───────────────────────────────────────────────────────────
// Available on req.auth after auth.verify() middleware runs.

/** Decoded identity available on `req.auth` after middleware validation. */
export interface AuthContext {
  /** User ID (from the `sub` claim). */
  sub: string;
  /** Unique token ID (from the `jti` claim). */
  jti: string;
  /** Expiration timestamp (from the `exp` claim). */
  exp: string;
  /** User roles (from the `roles` claim). */
  roles: string[];
  /** Device fingerprint (from the `fp` claim). */
  fp: string;
}

// ─── SDK Configuration ─────────────────────────────────────────────────────
// Passed to `new SecureAuth({ ... })`.

/** Configuration object for the SecureAuth SDK. */
export interface SecureAuthConfig {
  /** Redis connection options. */
  redis: {
    /** Redis connection URL, e.g. "redis://localhost:6379". */
    url: string;
  };
  /** Ed25519 key pair for PASETO v4.public signing and verification. */
  keys: {
    /** Ed25519 private key — PKCS#8 DER-encoded, hex string. */
    private: string;
    /** Ed25519 public key — SPKI DER-encoded, hex string. */
    public: string;
  };
  /** Access token TTL in seconds. Default: 900 (15 minutes). */
  tokenTTL?: number;
  /** Refresh token TTL in seconds. Default: 604800 (7 days). */
  refreshTTL?: number;
  /**
   * Device fingerprint binding mode:
   *   - "strict":  sha256(ip + userAgent) — rejects if either changes
   *   - "ua-only": sha256(userAgent) — allows IP changes (mobile networks)
   *   - "none":    disables fingerprinting entirely
   * Default: "ua-only"
   */
  bindingMode?: 'strict' | 'ua-only' | 'none';
  /**
   * Behavior when Redis is unreachable during token revocation checks.
   *
   *   - "fail-open":   (Default) If Redis is down, allow the request through.
   *                    The PASETO signature and expiry are still verified
   *                    cryptographically. Only the Redis revocation check is skipped.
   *                    Best for availability-critical applications.
   *
   *   - "fail-closed": If Redis is down, reject the request with HTTP 503.
   *                    Ensures revoked tokens cannot be used even during a Redis outage.
   *                    Best for high-security/financial applications.
   *
   * Default: "fail-open"
   */
  onRedisError?: 'fail-open' | 'fail-closed';
  /**
   * Refresh token grace period in seconds.
   *
   * When a refresh token is rotated, the old token remains valid for this
   * many seconds. This prevents legitimate multi-tab usage from causing
   * accidental logouts when multiple tabs try to refresh simultaneously.
   *
   * Default: 30 seconds.
   */
  refreshGracePeriod?: number;
  /**
   * Cookie configuration overrides for the refresh token cookie.
   *
   * Defaults:
   *   - sameSite: 'strict'
   *   - secure: true in production, false otherwise
   *   - path: '/'
   *   - domain: undefined (browser defaults to current domain)
   */
  cookieOptions?: {
    /** SameSite attribute. Default: 'strict'. Use 'lax' for cross-subdomain SPAs. */
    sameSite?: 'strict' | 'lax' | 'none';
    /** Secure flag. Default: true in production. */
    secure?: boolean;
    /** Cookie domain. Default: undefined (browser uses current domain). */
    domain?: string;
    /** Cookie path. Default: '/'. */
    path?: string;
  };
}

// ─── Express Module Augmentation ────────────────────────────────────────────
// Extends Express Request to include the decoded auth context.
// This allows `req.auth` to be typed correctly in route handlers.

declare module 'express-serve-static-core' {
  interface Request {
    auth?: AuthContext;
  }
}
