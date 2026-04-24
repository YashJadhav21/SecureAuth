/**
 * @secureauth/server — Server-side SDK for PASETO v4 authentication.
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

// ── Re-export Core Types & Errors ────────────────────────────────────────────
// Consumers of @secureauth/server should not need to install @secureauth/core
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
  generateId,
  sha256,
  randomHex,
  safeEqual,
  isoToUnix,
  nowPlusSeconds,
  nowIso,
} from '@secureauth/core';
