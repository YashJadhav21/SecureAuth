/**
 * secure-auth-server — Server-side SDK for PASETO v4 authentication.
 *
 * This is the main entry point for the server package.
 * It re-exports the SecureAuth class, PASETO engine, Redis services,
 * middleware, and fingerprinting modules.
 *
 * Layer 2 (WebAuthn PRF encryption) will be added as a separate
 * `@secureauth/client` package in the future. Do not add browser-specific
 * code to this package.
 */

// ── Main Class ───────────────────────────────────────────────────────────────
export { SecureAuth } from './SecureAuth.js';

// ── PASETO Engine ────────────────────────────────────────────────────────────
export {
  signToken,
  verifyToken,
  decodeTokenUnsafe,
  loadPrivateKey,
  loadPublicKey,
  buildPayload,
  validatePayload,
  generateEd25519KeyPair,
} from './paseto/index.js';

// ── Redis Services ───────────────────────────────────────────────────────────
export { RedisStore, KEYS } from './redis/index.js';
export { RevocationService } from './redis/index.js';
export { RefreshTokenService } from './redis/index.js';

// ── Device Fingerprinting ────────────────────────────────────────────────────
export { DeviceFingerprint } from './fingerprint/index.js';
export type { BindingMode } from './fingerprint/index.js';

// ── Middleware ────────────────────────────────────────────────────────────────
export { createVerifyMiddleware } from './middleware/index.js';
export {
  createRateLimiter,
  authLimiter,
  refreshLimiter,
  logoutLimiter,
  apiLimiter,
} from './middleware/index.js';
export type { RateLimitConfig } from './middleware/index.js';

// ── Validation ────────────────────────────────────────────────────────────────
export { validateBody, validateParams } from './validation/middleware.js';
export {
  RegisterBodySchema,
  LoginBodySchema,
  UsernameSchema,
  PasswordSchema,
  EmailSchema,
  IdParamSchema,
} from './validation/schemas.js';
export type { RegisterBody, LoginBody } from './validation/schemas.js';

// ── Logger ────────────────────────────────────────────────────────────────────
export { logSecurityEvent, logInfo, logError } from './logger.js';
export type { SecurityEvent, SecurityEventType } from './logger.js';


// ── Re-export Core Types & Errors ────────────────────────────────────────────
// Consumers of secure-auth-server should not need to install secure-auth-core
// separately. Re-export everything they need.
export type {
  TokenPayload,
  RefreshTokenRecord,
  TokenPair,
  AuthContext,
  SecureAuthConfig,
} from '@secureauth/core';

export {
  SecureAuthError,
  TokenExpiredError,
  TokenRevokedError,
  TokenInvalidError,
  FingerprintMismatchError,
  RefreshTokenInvalidError,
  RedisUnavailableError,
  ConfigurationError,
  generateId,
  sha256,
  randomHex,
  safeEqual,
  isoToUnix,
  nowPlusSeconds,
  nowIso,
} from '@secureauth/core';
