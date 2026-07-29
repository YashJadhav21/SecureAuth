/**
 * SecureAuth ΓÇö Main SDK Class
 *
 * This is the primary class developers import and instantiate.
 * It wires together the PASETO engine, Redis services, device fingerprinting,
 * and Express middleware into a single cohesive object.
 *
 * Usage:
 * ```typescript
 * import { SecureAuth } from 'secure-auth-server';
 *
 * const auth = new SecureAuth({
 *   redis: { url: 'redis://localhost:6379' },
 *   keys: {
 *     private: process.env.PASETO_PRIVATE_KEY,
 *     public: process.env.PASETO_PUBLIC_KEY,
 *   },
 * });
 *
 * // Protect routes
 * app.get('/api/data', auth.verify(), handler);
 *
 * // Issue tokens after identity verification
 * const tokens = await auth.issueTokens(userId, ['user'], req);
 * ```
 *
 * NOTE: This class does NOT handle identity verification (passwords, WebAuthn, etc.).
 * It only handles what happens AFTER you know who the user is.
 * Identity verification is app-specific ΓÇö see apps/example-express for a reference.
 */

import type { KeyObject } from 'node:crypto';
import { Router, type Request, type Response, type RequestHandler, type CookieOptions } from 'express';
import type {
  SecureAuthConfig,
  TokenPair,
  AuthContext,
} from 'secure-auth-core';
import {
  nowPlusSeconds,
  RefreshTokenInvalidError,
  ConfigurationError,
  sha256,
} from 'secure-auth-core';

import { signToken, verifyToken, loadPrivateKey, loadPublicKey } from './paseto/engine.js';
import { buildPayload } from './paseto/payload.js';
import { generateEd25519KeyPair } from './paseto/keygen.js';
import { RedisStore, KEYS } from './redis/store.js';
import { RevocationService } from './redis/revocation.js';
import { RefreshTokenService } from './redis/refresh.js';
import { createVerifyMiddleware } from './middleware/verify.js';
import {
  createRateLimiter,
  authLimiter,
  refreshLimiter,
  logoutLimiter,
  apiLimiter,
  type RateLimitConfig,
} from './middleware/rateLimit.js';
import { DeviceFingerprint } from './fingerprint/device.js';
import type { BindingMode } from './fingerprint/device.js';
import { logSecurityEvent, logError } from './logger.js';

/** Default access token TTL: 15 minutes */
const DEFAULT_TOKEN_TTL = 900;
/** Default refresh token TTL: 7 days */
const DEFAULT_REFRESH_TTL = 604800;
/** Default binding mode: user-agent only (tolerates IP changes) */
const DEFAULT_BINDING_MODE: BindingMode = 'ua-only';
/** Cookie name for the refresh token */
const REFRESH_COOKIE_NAME = 'secureauth_refresh';
/** Buffer added to access-session hash TTL so Redis expires shortly after the last token. */
const ACCESS_SESSION_TTL_BUFFER_SECONDS = 60;

export class SecureAuth {
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly store: RedisStore;
  private readonly revocationService: RevocationService;
  private readonly refreshTokenService: RefreshTokenService;
  private readonly bindingMode: BindingMode;
  private readonly tokenTTL: number;
  private readonly refreshTTL: number;
  private readonly onRedisError: 'fail-open' | 'fail-closed';
  private readonly cookieConfig: {
    sameSite: 'strict' | 'lax' | 'none';
    secure?: boolean;
    domain?: string;
    path: string;
  };

  /**
   * Pre-configured rate limiters bound to this SDK instance's Redis store.
   *
   * Usage:
   * ```typescript
   * router.post('/login', auth.limiters.auth(), loginHandler);
   * router.post('/refresh', auth.limiters.refresh(), refreshHandler);
   * router.post('/logout', auth.limiters.logout(), logoutHandler);
   * router.get('/api/data', auth.limiters.api(), dataHandler);
   * router.post('/custom', auth.limiters.custom({ windowMs: 60_000, max: 10, action: 'custom' }), handler);
   * ```
   */
  readonly limiters: {
    auth: () => RequestHandler;
    refresh: () => RequestHandler;
    logout: () => RequestHandler;
    api: () => RequestHandler;
    custom: (config: RateLimitConfig) => RequestHandler;
  };

  constructor(config: SecureAuthConfig) {
    // ΓöÇΓöÇ Validate configuration before anything else ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    // Fail fast with descriptive errors if the config is invalid.
    // This prevents silent misconfigurations that could weaken security.
    SecureAuth.validateConfig(config);

    // Load Ed25519 keys from hex-encoded DER strings
    this.privateKey = loadPrivateKey(config.keys.private);
    this.publicKey = loadPublicKey(config.keys.public);

    // Initialize Redis store and dependent services
    this.store = new RedisStore(config.redis.url);
    this.revocationService = new RevocationService(this.store);

    this.tokenTTL = config.tokenTTL ?? DEFAULT_TOKEN_TTL;
    this.refreshTTL = config.refreshTTL ?? DEFAULT_REFRESH_TTL;
    this.bindingMode = config.bindingMode ?? DEFAULT_BINDING_MODE;
    this.onRedisError = config.onRedisError ?? 'fail-open';

    // Cookie configuration with secure defaults
    this.cookieConfig = {
      sameSite: config.cookieOptions?.sameSite ?? 'strict',
      secure: config.cookieOptions?.secure,
      domain: config.cookieOptions?.domain,
      path: config.cookieOptions?.path ?? '/',
    };

    this.refreshTokenService = new RefreshTokenService(
      this.store,
      this.refreshTTL,
      config.refreshGracePeriod,
    );

    // Wire up pre-configured rate limiters bound to this store instance
    this.limiters = {
      auth: () => authLimiter(this.store),
      refresh: () => refreshLimiter(this.store),
      logout: () => logoutLimiter(this.store),
      api: () => apiLimiter(this.store),
      custom: (cfg: RateLimitConfig) => createRateLimiter(this.store, cfg),
    };
  }

  /**
   * Issues a new access token + refresh token pair for a user.
   *
   * Call this after you have verified the user's identity (password check,
   * WebAuthn verification, etc.). The SDK does not handle identity verification ΓÇö
   * it only handles what happens AFTER you know who the user is.
   *
   * If `res` is provided, the refresh token is automatically set as an httpOnly
   * cookie using the SDK's canonical cookie configuration. This eliminates the
   * need for callers to manually call `res.cookie()` with the correct options.
   *
   * @param userId - The user's ID (will become the 'sub' claim).
   * @param roles - User's roles, default ["user"].
   * @param req - Express request (used to compute device fingerprint).
   * @param res - Optional Express response. If provided, sets the refresh token cookie.
   * @returns TokenPair with accessToken, refreshToken, and expiry times.
   */
  async issueTokens(
    userId: string,
    roles: string[],
    req: Request,
    res?: Response,
  ): Promise<TokenPair> {
    try {
      // Compute device fingerprint from the current request
      const fp = DeviceFingerprint.compute(req, this.bindingMode);

      // Build the PASETO payload with auto-generated jti, iat, nbf, exp
      const payload = buildPayload(userId, fp, roles, this.tokenTTL);

      // Sign the payload to produce a PASETO v4.public token
      const accessToken = await signToken(payload, this.privateKey);

      // Compute device ID for refresh token binding
      const deviceId = this.computeDeviceId(req);

      // Issue an opaque refresh token (stored hashed in Redis)
      const refreshToken = await this.refreshTokenService.issue(
        userId,
        deviceId,
        roles,
      );

      // Track new session in the access sessions hash (jti -> expiresAt)
      await this.trackAccessSession(userId, payload.jti, payload.exp);

      logSecurityEvent({
        type: 'token_issued',
        userId,
        jti: payload.jti,
        timestamp: new Date().toISOString(),
      });

      const tokenPair: TokenPair = {
        accessToken,
        refreshToken,
        accessTokenExpiresAt: payload.exp,
        refreshTokenExpiresAt: nowPlusSeconds(this.refreshTTL),
      };

      // If Response is provided, automatically set the refresh token cookie
      // using the SDK's canonical configuration. This prevents callers from
      // needing to duplicate the cookie config.
      if (res) {
        this.setRefreshCookie(res, refreshToken);
      }

      return tokenPair;
    } catch (error: unknown) {
      logError('[SecureAuth] Failed to issue tokens', error, { userId });
      throw error;
    }
  }

  /**
   * Returns Express middleware that validates the Authorization Bearer token.
   *
   * On success: sets req.auth = { sub, jti, roles, fp }
   * On failure: returns 401 JSON response with error code
   *
   * The middleware checks (in order):
   *   1. Authorization header present and is "Bearer <token>"
   *   2. PASETO signature valid
   *   3. Token not expired
   *   4. Token not before (nbf) check
   *   5. Token not in revocation list (Redis)
   *   6. Device fingerprint matches
   *
   * Usage: app.get('/api/protected', auth.verify(), (req, res) => { ... })
   */
  verify(ignoreExpiration: boolean = false): RequestHandler {
    return createVerifyMiddleware(
      this.publicKey,
      this.revocationService,
      this.bindingMode,
      this.onRedisError,
      ignoreExpiration,
    );
  }

  /**
   * Rotates the refresh token and issues a new access token.
   *
   * Reads the refresh token from req.cookies['secureauth_refresh'].
   * Sets the new refresh token cookie on the response.
   * Returns the new access token.
   *
   * Grace Window Behavior:
   *   If the old token was already rotated by another browser tab (within the
   *   grace period), this method detects the superseded mapping and returns
   *   the already-issued replacement token. This prevents legitimate multi-tab
   *   usage from causing accidental logouts.
   *
   * @param req - Express request (must have cookie-parser middleware).
   * @param res - Express response (for setting the new refresh token cookie).
   * @returns New access token and its expiry time.
   * @throws {RefreshTokenInvalidError} If the cookie is missing or the token is invalid.
   */
  async refresh(
    req: Request,
    res: Response,
  ): Promise<{ accessToken: string; accessTokenExpiresAt: string }> {
    try {
      // Extract refresh token from httpOnly cookie
      const cookies = req.cookies as Record<string, string> | undefined;
      const oldRawToken = cookies?.[REFRESH_COOKIE_NAME];

      if (!oldRawToken) {
        throw new RefreshTokenInvalidError();
      }

      // Compute current device ID for verification
      const deviceId = this.computeDeviceId(req);

      let record: import('secure-auth-core').RefreshTokenRecord;
      let newRefreshToken: string;

      try {
        // Verify and look up the old refresh token
        record = await this.refreshTokenService.verify(oldRawToken);

        // Rotate: delete old token, issue new one, record superseded mapping.
        // Pass the already-verified record to avoid a second Redis lookup.
        newRefreshToken = await this.refreshTokenService.rotate(
          oldRawToken,
          record,
          deviceId,
        );
      } catch (verifyError: unknown) {
        // If the old token is not found, it may have been rotated by another tab.
        // Check the superseded grace window mapping.
        if (verifyError instanceof RefreshTokenInvalidError) {
          const supersededToken = await this.refreshTokenService.resolveSuperseded(oldRawToken);

          if (supersededToken !== null) {
            // The old token was recently rotated. Verify the replacement token
            // to get the user's record (needed for access token issuance).
            record = await this.refreshTokenService.verify(supersededToken);
            newRefreshToken = supersededToken;
          } else {
            // No superseded mapping ΓÇö this is a genuine invalid/expired/replayed token
            throw verifyError;
          }
        } else {
          throw verifyError;
        }
      }

      // Issue a new access token
      const fp = DeviceFingerprint.compute(req, this.bindingMode);
      const payload = buildPayload(
        record.userId,
        fp,
        record.roles, // Preserve existing roles from the refresh token record
        this.tokenTTL,
      );
      const accessToken = await signToken(payload, this.privateKey);

      // Track new session in the access sessions hash (jti -> expiresAt)
      await this.trackAccessSession(record.userId, payload.jti, payload.exp);

      // Set the new refresh token as an httpOnly cookie
      this.setRefreshCookie(res, newRefreshToken);

      return {
        accessToken,
        accessTokenExpiresAt: payload.exp,
      };
    } catch (error: unknown) {
      logError('[SecureAuth] Token refresh failed', error);
      throw error;
    }
  }

  /**
   * Logs out a user ΓÇö revokes the current access token and refresh token.
   *
   * Requires a valid access token in the Authorization header
   * (verified by verify() middleware first).
   * Clears the refresh token cookie.
   *
   * Call this AFTER auth.verify() middleware has already validated the token.
   *
   * @param req - Express request (must have req.auth set by verify() middleware).
   * @param res - Express response (for clearing the refresh token cookie).
   */
  async logout(req: Request, res: Response): Promise<void> {
    try {
      const authContext = req.auth as AuthContext | undefined;
      if (!authContext) {
        throw new Error('req.auth not set ΓÇö verify() middleware must run first');
      }

      // Revoke the access token by adding its jti to the revocation list.
      await this.revokeCurrentSession(authContext.sub, authContext.jti, authContext.exp);

      // Revoke the refresh token from the cookie
      const cookies = req.cookies as Record<string, string> | undefined;
      const refreshToken = cookies?.[REFRESH_COOKIE_NAME];

      if (refreshToken) {
        await this.refreshTokenService.revoke(refreshToken);
      }

      logSecurityEvent({
        type: 'token_revoked',
        userId: authContext.sub,
        jti: authContext.jti,
        timestamp: new Date().toISOString(),
      });

      // Clear the refresh token cookie
      this.clearRefreshCookie(res);
    } catch (error: unknown) {
      logError('[SecureAuth] Logout failed', error);
      throw error;
    }
  }

  /**
   * Logs out from all devices ΓÇö revokes all tokens for the user.
   *
   * Requires req.auth to be set (call auth.verify() first).
   * Revokes all access tokens, all refresh tokens, and clears the sessions set.
   *
   * @param req - Express request (must have req.auth set by verify() middleware).
   * @param res - Express response (for clearing the refresh token cookie).
   */
  async logoutAll(req: Request, res: Response): Promise<void> {
    try {
      const authContext = req.auth as AuthContext | undefined;
      if (!authContext) {
        throw new Error('req.auth not set ΓÇö verify() middleware must run first');
      }

      const userId = authContext.sub;

      // 1. Revoke all access tokens (also clears the access sessions set)
      await this.revokeAccessSessions(userId);

      // 2. Revoke all refresh tokens (also clears the refresh sessions set)
      await this.refreshTokenService.revokeAll(userId);

      logSecurityEvent({
        type: 'token_revoked_all',
        userId,
        timestamp: new Date().toISOString(),
      });

      // 3. Clear the current device's refresh token cookie
      this.clearRefreshCookie(res);
    } catch (error: unknown) {
      logError('[SecureAuth] Logout all failed', error);
      throw error;
    }
  }

  /**
   * Revokes all sessions for a user. Used for account compromise response.
   *
   * This is the "emergency kill switch" that security-conscious developers
   * will look for. It can be called without an active request context
   * (e.g., from an admin panel or automated security system).
   *
   * @param userId - The user ID whose sessions should all be revoked.
   */
  async revokeUser(userId: string): Promise<void> {
    try {
      // Revoke all access tokens (also clears the access sessions set)
      await this.revokeAccessSessions(userId);

      // Revoke all refresh tokens (also clears the refresh sessions set)
      await this.refreshTokenService.revokeAll(userId);
    } catch (error: unknown) {
      logError('[SecureAuth] User revocation failed', error, { userId });
      throw error;
    }
  }

  /**
   * Generates a fresh Ed25519 keypair.
   *
   * Static method ΓÇö can be called without instantiating SecureAuth.
   * Returns both keys as DER-encoded hex strings ready for env vars.
   *
   * @returns Object with privateKey and publicKey as hex strings.
   */
  static generateKeys(): { privateKey: string; publicKey: string } {
    return generateEd25519KeyPair();
  }

  /**
   * Validates the SecureAuthConfig at construction time.
   *
   * Rejects invalid enum values, negative/zero TTLs, insecure cookie
   * combinations, and other impossible configurations.
   *
   * Called once during construction. Never called during request processing.
   *
   * @throws {ConfigurationError} If any config value is invalid.
   */
  private static validateConfig(config: SecureAuthConfig): void {
    // ΓöÇΓöÇ Keys ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    if (!config.keys?.private || typeof config.keys.private !== 'string' || config.keys.private.length === 0) {
      throw new ConfigurationError('keys.private is required and must be a non-empty hex string');
    }
    if (!config.keys?.public || typeof config.keys.public !== 'string' || config.keys.public.length === 0) {
      throw new ConfigurationError('keys.public is required and must be a non-empty hex string');
    }

    // ΓöÇΓöÇ Redis ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    if (!config.redis?.url || typeof config.redis.url !== 'string' || config.redis.url.length === 0) {
      throw new ConfigurationError('redis.url is required and must be a non-empty string');
    }

    // ΓöÇΓöÇ TTLs ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    if (config.tokenTTL !== undefined) {
      if (typeof config.tokenTTL !== 'number' || !Number.isFinite(config.tokenTTL) || config.tokenTTL <= 0) {
        throw new ConfigurationError('tokenTTL must be a positive number (seconds)');
      }
    }
    if (config.refreshTTL !== undefined) {
      if (typeof config.refreshTTL !== 'number' || !Number.isFinite(config.refreshTTL) || config.refreshTTL <= 0) {
        throw new ConfigurationError('refreshTTL must be a positive number (seconds)');
      }
    }

    // Refresh TTL must be greater than token TTL (otherwise refreshing is pointless)
    const tokenTTL = config.tokenTTL ?? DEFAULT_TOKEN_TTL;
    const refreshTTL = config.refreshTTL ?? DEFAULT_REFRESH_TTL;
    if (refreshTTL <= tokenTTL) {
      throw new ConfigurationError(
        `refreshTTL (${refreshTTL}s) must be greater than tokenTTL (${tokenTTL}s)`,
      );
    }

    // ΓöÇΓöÇ Grace Period ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    if (config.refreshGracePeriod !== undefined) {
      if (typeof config.refreshGracePeriod !== 'number' || !Number.isFinite(config.refreshGracePeriod) || config.refreshGracePeriod < 0) {
        throw new ConfigurationError('refreshGracePeriod must be a non-negative number (seconds)');
      }
    }

    // ΓöÇΓöÇ Binding Mode ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    const validBindingModes = ['strict', 'ua-only', 'none'] as const;
    if (config.bindingMode !== undefined) {
      if (!validBindingModes.includes(config.bindingMode as typeof validBindingModes[number])) {
        throw new ConfigurationError(
          `bindingMode must be one of: ${validBindingModes.join(', ')}. Got: '${String(config.bindingMode)}'`,
        );
      }
    }

    // ΓöÇΓöÇ Redis Failure Strategy ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    const validRedisStrategies = ['fail-open', 'fail-closed'] as const;
    if (config.onRedisError !== undefined) {
      if (!validRedisStrategies.includes(config.onRedisError as typeof validRedisStrategies[number])) {
        throw new ConfigurationError(
          `onRedisError must be one of: ${validRedisStrategies.join(', ')}. Got: '${String(config.onRedisError)}'`,
        );
      }
    }

    // ΓöÇΓöÇ Cookie Configuration ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    if (config.cookieOptions) {
      const validSameSite = ['strict', 'lax', 'none'] as const;
      if (config.cookieOptions.sameSite !== undefined) {
        if (!validSameSite.includes(config.cookieOptions.sameSite as typeof validSameSite[number])) {
          throw new ConfigurationError(
            `cookieOptions.sameSite must be one of: ${validSameSite.join(', ')}. Got: '${String(config.cookieOptions.sameSite)}'`,
          );
        }
      }

      // SameSite=None requires Secure=true (browser requirement)
      // https://web.dev/samesite-cookies-explained/
      if (config.cookieOptions.sameSite === 'none' && config.cookieOptions.secure === false) {
        throw new ConfigurationError(
          'cookieOptions.sameSite "none" requires cookieOptions.secure to be true. ' +
          'Browsers reject SameSite=None cookies without the Secure flag.',
        );
      }
    }
  }

  /**
   * Returns a pre-configured Express Router with auth endpoints mounted.
   *
   * Endpoints:
   *   POST /refresh   ΓÇö refreshes access token using refresh cookie
   *   POST /logout    ΓÇö revokes current session (protected by verify())
   *   POST /logout/all ΓÇö revokes all sessions (protected by verify())
   *   GET  /sessions  ΓÇö lists active sessions for the current user (protected)
   *
   * NOTE: /register and /login are NOT included because identity verification
   * is app-specific. See apps/example-express for how to wire them up.
   */
  router(): Router {
    const router = Router();
    const verifyMiddleware = this.verify();
    
    // Logout needs to permit expired access tokens so users aren't deadlocked
    const logoutVerifyMiddleware = this.verify(true);

    // POST /refresh ΓÇö rotate refresh token and get new access token
    router.post('/refresh', refreshLimiter(this.store), async (req: Request, res: Response): Promise<void> => {
      try {
        const result = await this.refresh(req, res);
        res.json(result);
      } catch (error: unknown) {
        if (error instanceof RefreshTokenInvalidError) {
          res.status(401).json({
            error: { code: error.code, message: error.message },
          });
          return;
        }
        logError('[SecureAuth] /refresh error', error);
        res.status(500).json({
          error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
        });
      }
    });

    // POST /logout ΓÇö revoke current session
    router.post(
      '/logout',
      logoutLimiter(this.store),
      logoutVerifyMiddleware,
      async (req: Request, res: Response): Promise<void> => {
        try {
          await this.logout(req, res);
          res.json({ success: true });
        } catch (error: unknown) {
          logError('[SecureAuth] /logout error', error);
          res.status(500).json({
            error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
          });
        }
      },
    );

    // POST /logout/all ΓÇö revoke all sessions for the user
    router.post(
      '/logout/all',
      logoutLimiter(this.store),
      logoutVerifyMiddleware,
      async (req: Request, res: Response): Promise<void> => {
        try {
          await this.logoutAll(req, res);
          res.json({ success: true });
        } catch (error: unknown) {
          logError('[SecureAuth] /logout/all error', error);
          res.status(500).json({
            error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
          });
        }
      },
    );

    // GET /sessions ΓÇö list active sessions for the current user
    router.get('/sessions', verifyMiddleware, async (req: Request, res: Response): Promise<void> => {
      try {
        const authContext = req.auth as AuthContext;

        // Prune expired entries before returning results
        await this.pruneExpiredSessions(authContext.sub);

        // Read only active access sessions (refresh tokens are never exposed)
        const sessions = await this.getAccessSessions(authContext.sub);

        res.json({ sessions });
      } catch (error: unknown) {
        logError('[SecureAuth] /sessions error', error);
        res.status(500).json({
          error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
        });
      }
    });

    return router;
  }

  /**
   * Checks Redis connectivity. Returns true if Redis responds to PING.
   * Useful for health check endpoints.
   */
  async healthCheck(): Promise<boolean> {
    return this.store.ping();
  }

  // ΓöÇΓöÇΓöÇ Public Helpers ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ

  /**
   * Sets the refresh token as an httpOnly cookie on the response.
   *
   * Use this method instead of manually calling `res.cookie()` to ensure
   * the cookie configuration is consistent across your app. Manually
   * duplicating cookie options is a common source of security bugs
   * (e.g., forgetting `httpOnly` or `sameSite`).
   *
   * SECURITY RATIONALE:
   *   - httpOnly: JavaScript cannot read the cookie (prevents XSS token theft)
   *   - sameSite 'strict': Cookie not sent on cross-origin requests (prevents CSRF)
   *   - secure: Cookie only sent over HTTPS (prevents eavesdropping)
   *     Set to false in development to allow localhost testing over HTTP.
   *   - path '/': Cookie sent on all routes (needed for /auth/refresh)
   *
   * @param res - Express response to set the cookie on.
   * @param rawToken - The raw refresh token string (from `issueTokens().refreshToken`).
   */
  setRefreshCookie(res: Response, rawToken: string): void {
    res.cookie(REFRESH_COOKIE_NAME, rawToken, this.getRefreshCookieOptions());
  }

  /**
   * Clears the refresh token cookie from the response.
   *
   * @param res - Express response to clear the cookie from.
   */
  clearRefreshCookie(res: Response): void {
    const { maxAge: _maxAge, expires: _expires, ...clearOptions } =
      this.getRefreshCookieOptions();
    res.clearCookie(REFRESH_COOKIE_NAME, clearOptions);
  }

  // ΓöÇΓöÇΓöÇ Private Helpers ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ

  /**
   * Computes a device ID for refresh token binding.
   * Uses the same fingerprinting logic as the access token's fp claim.
   */
  private computeDeviceId(req: Request): string {
    return DeviceFingerprint.compute(req, this.bindingMode);
  }

  /**
   * Returns the canonical cookie options for the refresh token.
   * Centralized here so `setRefreshCookie()` and internal cookie-setting
   * paths use the exact same configuration.
   */
  private getRefreshCookieOptions(): CookieOptions {
    return {
      httpOnly: true,
      sameSite: this.cookieConfig.sameSite,
      secure: this.cookieConfig.secure ?? process.env['NODE_ENV'] === 'production',
      domain: this.cookieConfig.domain,
      path: this.cookieConfig.path,
      maxAge: this.refreshTTL * 1000, // Express expects milliseconds
    };
  }

  /**
   * Retrieves all access session JTIs and their expiration times for a user.
   */
  private async getAccessSessions(
    userId: string,
  ): Promise<Array<{ jti: string; expiresAt: string }>> {
    const fields = await this.store.hgetall(KEYS.accessSessions(userId));
    return Object.entries(fields).map(([jti, expiresAt]) => ({
      jti,
      expiresAt,
    }));
  }

  /**
   * Revokes all active access tokens for a given user.
   */
  private async revokeAccessSessions(userId: string): Promise<void> {
    const sessions = await this.getAccessSessions(userId);

    const revokePromises = sessions.map(({ jti, expiresAt }) =>
      this.revocationService.revoke(jti, expiresAt),
    );

    await Promise.all(revokePromises);
    await this.store.delete(KEYS.accessSessions(userId));
  }

  /**
   * Tracks an access token session and bounds the Redis hash lifetime.
   */
  private async trackAccessSession(
    userId: string,
    jti: string,
    expiresAt: string,
  ): Promise<void> {
    await this.pruneExpiredSessions(userId);

    const accessSessionsKey = KEYS.accessSessions(userId);
    await this.store.hset(accessSessionsKey, jti, expiresAt);
    await this.store.expire(
      accessSessionsKey,
      this.tokenTTL + ACCESS_SESSION_TTL_BUFFER_SECONDS,
    );
  }

  /**
   * Revokes the current access token and cleans up its session tracking.
   */
  private async revokeCurrentSession(
    userId: string,
    jti: string,
    expiresAt: string,
  ): Promise<void> {
    await this.revocationService.revoke(jti, expiresAt);
    await this.store.hdel(KEYS.accessSessions(userId), jti);
  }

  /**
   * Periodic maintenance: scans sessions for a user and removes expired entries.
   */
  private async pruneExpiredSessions(userId: string): Promise<void> {
    try {
      await this.store.zremrangebyscore(KEYS.refreshSessions(userId), 0, Date.now());

      const sessions = await this.getAccessSessions(userId);
      const now = Date.now();
      const expiredJtis: string[] = [];

      for (const { jti, expiresAt } of sessions) {
        if (now > new Date(expiresAt).getTime()) {
          expiredJtis.push(jti);
        }
      }

      if (expiredJtis.length > 0) {
        await this.store.hdel(KEYS.accessSessions(userId), ...expiredJtis);
      }
    } catch (error) {
      logError('[SecureAuth] Error pruning expired sessions', error);
    }
  }
}
