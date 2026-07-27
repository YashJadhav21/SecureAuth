/**
 * secure-auth-core — Shared types, error classes, and utilities.
 *
 * This package contains everything that is shared between the server SDK
 * and (in the future) the client SDK. It has no server-specific or
 * browser-specific dependencies.
 */

// Types
export type {
  TokenPayload,
  RefreshTokenRecord,
  TokenPair,
  AuthContext,
  SecureAuthConfig,
} from './types.js';

// Error classes
export {
  SecureAuthError,
  TokenExpiredError,
  TokenRevokedError,
  TokenInvalidError,
  FingerprintMismatchError,
  RefreshTokenInvalidError,
  RedisUnavailableError,
  KeyLoadingError,
  ConfigurationError,
} from './errors.js';

// Utilities
export {
  generateId,
  sha256,
  randomHex,
  safeEqual,
  isoToUnix,
  nowPlusSeconds,
  nowIso,
} from './utils.js';
