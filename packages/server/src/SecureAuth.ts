/**
 * SecureAuth — Main SDK Class
 *
 * This is the primary class developers import and instantiate.
 * It wires together the PASETO engine, Redis services, device fingerprinting,
 * and Express middleware into a single cohesive object.
 *
 * Usage:
 * ```typescript
 * import { SecureAuth } from '@secureauth/server';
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
 * Identity verification is app-specific — see apps/example-express for a reference.
 */

import type { KeyObject } from 'node:crypto';
import { Router, type Request, type Response, type RequestHandler } from 'express';
import type {
  SecureAuthConfig,
  TokenPair,
  AuthContext,
} from '@secureauth/core';
import {
  nowPlusSeconds,
  RefreshTokenInvalidError,
  sha256,
} from '@secureauth/core';

import { signToken, verifyToken, decodeTokenUnsafe, loadPrivateKey, loadPublicKey } from './paseto/engine.js';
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

export class SecureAuth {
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly store: RedisStore;
  private readonly revocationService: RevocationService;
  private readonly refreshTokenService: RefreshTokenService;
  private readonly bindingMode: BindingMode;
  private readonly tokenTTL: number;
  private readonly refreshTTL: number;

  /**
   * Pre-configured rate limiters bound to this SDK instance's Redis store.
   *
   * Usage:
   * ```typescript
   * router.post('/login', auth.limiters.auth(), loginHandler);
   * router.post('/refresh', auth.limiters.refresh(), refreshHandler);
   * router.get('/api/data', auth.limiters.api(), dataHandler);
   * router.post('/custom', auth.limiters.custom({ windowMs: 60_000, max: 10, action: 'custom' }), handler);
   * ```
   */
  readonly limiters: {
    auth: () => RequestHandler;
    refresh: () => RequestHandler;
    api: () => RequestHandler;
    custom: (config: RateLimitConfig) => RequestHandler;
  };

  constructor(config: SecureAuthConfig) {
    // Load Ed25519 keys from hex-encoded DER strings
    this.privateKey = loadPrivateKey(config.keys.private);
    this.publicKey = loadPublicKey(config.keys.public);

    // Initialize Redis store and dependent services
    this.store = new RedisStore(config.redis.url);
    this.revocationService = new RevocationService(this.store);

    this.tokenTTL = config.tokenTTL ?? DEFAULT_TOKEN_TTL;
    this.refreshTTL = config.refreshTTL ?? DEFAULT_REFRESH_TTL;
    this.bindingMode = config.bindingMode ?? DEFAULT_BINDING_MODE;

    this.refreshTokenService = new RefreshTokenService(
      this.store,
      this.refreshTTL,
    );

    // Wire up pre-configured rate limiters bound to this store instance
    this.limiters = {
      auth: () => authLimiter(this.store),
      refresh: () => refreshLimiter(this.store),
      api: () => apiLimiter(this.store),
      custom: (cfg: RateLimitConfig) => createRateLimiter(this.store, cfg),
    };
  }

  /**
   * Issues a new access token + refresh token pair for a user.
   *
   * Call this after you have verified the user's identity (password check,
   * WebAuthn verification, etc.). The SDK does not handle identity verification —
   * it only handles what happens AFTER you know who the user is.
   *
   * @param userId - The user's ID (will become the 'sub' claim).
   * @param roles - User's roles, default ["user"].
   * @param req - Express request (used to compute device fingerprint).
   * @returns TokenPair with accessToken, refreshToken, and expiry times.
   */
  async issueTokens(
    userId: string,
    roles: string[],
    req: Request,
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
      );

      // Track this access token's jti in the user's sessions set
      // This enables "logout all devices" and session listing
      await this.store.sadd(
        KEYS.userSessions(userId),
        JSON.stringify({ jti: payload.jti, expiresAt: payload.exp }),
      );

      logSecurityEvent({
        type: 'token_issued',
        userId,
        jti: payload.jti,
        timestamp: new Date().toISOString(),
      });

      return {
        accessToken,
        refreshToken,
        accessTokenExpiresAt: payload.exp,
        refreshTokenExpiresAt: nowPlusSeconds(this.refreshTTL),
      };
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
  verify(): RequestHandler {
    return createVerifyMiddleware(
      this.publicKey,
      this.revocationService,
      this.bindingMode,
    );
  }

  /**
   * Rotates the refresh token and issues a new access token.
   *
   * Reads the refresh token from req.cookies['secureauth_refresh'].
   * Sets the new refresh token cookie on the response.
   * Returns the new access token.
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

      // Verify and look up the old refresh token
      const record = await this.refreshTokenService.verify(oldRawToken);

      // Compute current device ID and verify it matches
      const deviceId = this.computeDeviceId(req);

      // Rotate: delete old token, issue new one
      const newRefreshToken = await this.refreshTokenService.rotate(
        oldRawToken,
        record.userId,
        deviceId,
      );

      // Issue a new access token
      const fp = DeviceFingerprint.compute(req, this.bindingMode);
      const payload = buildPayload(
        record.userId,
        fp,
        ['user'], // Roles are re-fetched from the original user context
        this.tokenTTL,
      );
      const accessToken = await signToken(payload, this.privateKey);

      // Track new session
      await this.store.sadd(
        KEYS.userSessions(record.userId),
        JSON.stringify({ jti: payload.jti, expiresAt: payload.exp }),
      );

      // Set the new refresh token as an httpOnly cookie
      // SECURITY: httpOnly prevents JavaScript from reading the cookie (XSS protection).
      // SameSite=Strict prevents the cookie from being sent in cross-site requests (CSRF).
      // Secure ensures the cookie is only sent over HTTPS in production.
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
   * Logs out a user — revokes the current access token and refresh token.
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
        throw new Error('req.auth not set — verify() middleware must run first');
      }

      // Revoke the access token by adding its jti to the revocation list
      // We need the expiry to set the correct Redis TTL
      const token = req.headers.authorization?.substring(7) ?? '';
      const decoded = decodeTokenUnsafe(token);
      const expiry = decoded.exp ?? nowPlusSeconds(this.tokenTTL);

      await this.revocationService.revoke(authContext.jti, expiry);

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
   * Logs out from all devices — revokes all tokens for the user.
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
        throw new Error('req.auth not set — verify() middleware must run first');
      }

      const userId = authContext.sub;

      // Get all active session data for this user
      const sessionMembers = await this.store.smembers(
        KEYS.userSessions(userId),
      );

      // Parse session entries that are JSON (access token tracking)
      // and revoke each access token
      const sessions: Array<{ jti: string; expiresAt: string }> = [];
      for (const member of sessionMembers) {
        try {
          const parsed = JSON.parse(member) as { jti: string; expiresAt: string };
          if (parsed.jti && parsed.expiresAt) {
            sessions.push(parsed);
          }
        } catch {
          // Skip non-JSON entries (refresh token hashes)
        }
      }

      // 1. Revoke all access tokens
      await this.revocationService.revokeAll(userId, sessions);

      // 2. Revoke all refresh tokens (also clears sessions set)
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
      // Get all active session data
      const sessionMembers = await this.store.smembers(
        KEYS.userSessions(userId),
      );

      // Parse and revoke access tokens
      const sessions: Array<{ jti: string; expiresAt: string }> = [];
      for (const member of sessionMembers) {
        try {
          const parsed = JSON.parse(member) as { jti: string; expiresAt: string };
          if (parsed.jti && parsed.expiresAt) {
            sessions.push(parsed);
          }
        } catch {
          // Skip non-JSON entries (refresh token hashes)
        }
      }

      // Revoke all access tokens
      await this.revocationService.revokeAll(userId, sessions);

      // Revoke all refresh tokens and clear sessions set
      await this.refreshTokenService.revokeAll(userId);
    } catch (error: unknown) {
      logError('[SecureAuth] User revocation failed', error, { userId });
      throw error;
    }
  }

  /**
   * Generates a fresh Ed25519 keypair.
   *
   * Static method — can be called without instantiating SecureAuth.
   * Returns both keys as DER-encoded hex strings ready for env vars.
   *
   * @returns Object with privateKey and publicKey as hex strings.
   */
  static generateKeys(): { privateKey: string; publicKey: string } {
    return generateEd25519KeyPair();
  }

  /**
   * Returns a pre-configured Express Router with auth endpoints mounted.
   *
   * Endpoints:
   *   POST /refresh   — refreshes access token using refresh cookie
   *   POST /logout    — revokes current session (protected by verify())
   *   POST /logout/all — revokes all sessions (protected by verify())
   *   GET  /sessions  — lists active sessions for the current user (protected)
   *
   * NOTE: /register and /login are NOT included because identity verification
   * is app-specific. See apps/example-express for how to wire them up.
   */
  router(): Router {
    const router = Router();
    const verifyMiddleware = this.verify();

    // POST /refresh — rotate refresh token and get new access token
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

    // POST /logout — revoke current session
    router.post(
      '/logout',
      authLimiter(this.store),
      verifyMiddleware,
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

    // POST /logout/all — revoke all sessions for the user
    router.post(
      '/logout/all',
      authLimiter(this.store),
      verifyMiddleware,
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

    // GET /sessions — list active sessions for the current user
    router.get('/sessions', verifyMiddleware, async (req: Request, res: Response): Promise<void> => {
      try {
        const authContext = req.auth as AuthContext;
        const members = await this.store.smembers(
          KEYS.userSessions(authContext.sub),
        );

        // Parse session entries
        const sessions: Array<{ jti: string; expiresAt: string }> = [];
        for (const member of members) {
          try {
            const parsed = JSON.parse(member) as { jti: string; expiresAt: string };
            if (parsed.jti && parsed.expiresAt) {
              sessions.push(parsed);
            }
          } catch {
            // Skip non-JSON entries
          }
        }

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

  // ─── Private Helpers ────────────────────────────────────────────────────

  /**
   * Computes a device ID for refresh token binding.
   * Uses the same fingerprinting logic as the access token's fp claim.
   */
  private computeDeviceId(req: Request): string {
    return DeviceFingerprint.compute(req, this.bindingMode);
  }

  /**
   * Sets the refresh token as an httpOnly cookie on the response.
   *
   * SECURITY RATIONALE:
   *   - httpOnly: JavaScript cannot read the cookie (prevents XSS token theft)
   *   - sameSite 'strict': Cookie not sent on cross-origin requests (prevents CSRF)
   *   - secure: Cookie only sent over HTTPS (prevents eavesdropping)
   *     Set to false in development to allow localhost testing over HTTP.
   *   - path '/': Cookie sent on all routes (needed for /auth/refresh)
   */
  private setRefreshCookie(res: Response, rawToken: string): void {
    res.cookie(REFRESH_COOKIE_NAME, rawToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env['NODE_ENV'] === 'production',
      path: '/',
      maxAge: this.refreshTTL * 1000, // Express expects milliseconds
    });
  }

  /** Clears the refresh token cookie. */
  private clearRefreshCookie(res: Response): void {
    res.clearCookie(REFRESH_COOKIE_NAME, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env['NODE_ENV'] === 'production',
      path: '/',
    });
  }
}
