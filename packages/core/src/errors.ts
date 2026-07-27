/**
 * Custom error classes for the SecureAuth SDK.
 *
 * All errors extend SecureAuthError which carries a machine-readable `code`
 * string. The middleware uses this code to build structured JSON error responses.
 *
 * Error hierarchy:
 *   SecureAuthError
 *     ├── TokenExpiredError      (TOKEN_EXPIRED)
 *     ├── TokenRevokedError      (TOKEN_REVOKED)
 *     ├── TokenInvalidError      (TOKEN_INVALID)
 *     ├── FingerprintMismatchError (FINGERPRINT_MISMATCH)
 *     ├── RefreshTokenInvalidError (REFRESH_TOKEN_INVALID)
 *     ├── KeyLoadingError         (KEY_LOADING_ERROR)
 *     └── ConfigurationError      (CONFIGURATION_ERROR)
 */

/** Base error class for all SecureAuth errors. */
export class SecureAuthError extends Error {
  constructor(
    message: string,
    public readonly code: string,
  ) {
    super(message);
    this.name = 'SecureAuthError';
  }
}

/** Thrown when a PASETO token's `exp` claim is in the past. */
export class TokenExpiredError extends SecureAuthError {
  constructor() {
    super('Token has expired', 'TOKEN_EXPIRED');
    this.name = 'TokenExpiredError';
  }
}

/** Thrown when a token's `jti` is found in the Redis revocation list. */
export class TokenRevokedError extends SecureAuthError {
  constructor() {
    super('Token has been revoked', 'TOKEN_REVOKED');
    this.name = 'TokenRevokedError';
  }
}

/**
 * Thrown when a PASETO token is structurally invalid or has a bad signature.
 * The optional `detail` parameter provides a safe, non-leaking description.
 */
export class TokenInvalidError extends SecureAuthError {
  constructor(detail?: string) {
    super(detail ?? 'Token is invalid', 'TOKEN_INVALID');
    this.name = 'TokenInvalidError';
  }
}

/**
 * Thrown when the device fingerprint in the token does not match the
 * fingerprint computed from the current request. Indicates possible
 * token replay from a different device.
 */
export class FingerprintMismatchError extends SecureAuthError {
  constructor() {
    super(
      'Device fingerprint mismatch — possible token replay',
      'FINGERPRINT_MISMATCH',
    );
    this.name = 'FingerprintMismatchError';
  }
}

/** Thrown when a refresh token is missing, expired, or not found in Redis. */
export class RefreshTokenInvalidError extends SecureAuthError {
  constructor() {
    super('Refresh token is invalid or expired', 'REFRESH_TOKEN_INVALID');
    this.name = 'RefreshTokenInvalidError';
  }
}

/**
 * Thrown when Redis is unavailable and the SDK is configured with
 * `onRedisError: 'fail-closed'`. In fail-open mode (default),
 * this error is never thrown — the request proceeds without the
 * Redis revocation check.
 */
export class RedisUnavailableError extends SecureAuthError {
  constructor() {
    super(
      'Service temporarily unavailable — authentication state cannot be verified',
      'SERVICE_UNAVAILABLE',
    );
    this.name = 'RedisUnavailableError';
  }
}

/**
 * Thrown synchronously at server startup when Ed25519 keys fail to load.
 * Represents a developer misconfiguration, not a client authentication failure.
 */
export class KeyLoadingError extends SecureAuthError {
  constructor(message: string) {
    super(message, 'KEY_LOADING_ERROR');
    this.name = 'KeyLoadingError';
  }
}

/**
 * Thrown synchronously during SecureAuth construction when the provided
 * configuration contains invalid values (negative TTLs, invalid enums,
 * insecure cookie combinations, etc.).
 *
 * Indicates a developer misconfiguration that must be fixed before the
 * server can start. Never thrown during normal request processing.
 */
export class ConfigurationError extends SecureAuthError {
  constructor(message: string) {
    super(message, 'CONFIGURATION_ERROR');
    this.name = 'ConfigurationError';
  }
}
