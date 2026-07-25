/**
 * auth.verify() — Express Middleware
 *
 * Validates the Authorization Bearer token on every protected request.
 *
 * Check order:
 *   1. Authorization header present and is "Bearer <token>"
 *   2. PASETO v4.public signature valid
 *   3. Token not expired (exp claim)
 *   4. Token not before (nbf claim) — handled by paseto library
 *   5. Token not in revocation list (Redis)
 *   6. Device fingerprint matches (fp claim vs current request)
 *
 * On success: sets req.auth = { sub, jti, roles, fp } and calls next().
 * On failure: returns a JSON 401 response with a structured error object.
 *
 * ─── Redis Failure Strategy ─────────────────────────────────────────────
 * The behavior when Redis is unreachable is configurable via the
 * `onRedisError` option:
 *
 *   "fail-open" (default):
 *     If Redis is unreachable during the revocation check (step 5), the
 *     middleware logs the error and ALLOWS the request through.
 *     The PASETO signature and expiry checks (steps 2-4) are cryptographic
 *     and do not depend on Redis — they always execute.
 *
 *   "fail-closed":
 *     If Redis is unreachable, the middleware returns HTTP 503. This ensures
 *     revoked tokens cannot be used even during a Redis outage.
 *     Best for high-security/financial environments.
 * ───────────────────────────────────────────────────────────────────────
 */

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import type { KeyObject } from 'node:crypto';
import {
  TokenExpiredError,
  TokenInvalidError,
  TokenRevokedError,
  FingerprintMismatchError,
  RedisUnavailableError,
  SecureAuthError,
} from '@secureauth/core';
import type { RevocationService } from '../redis/revocation.js';
import { verifyToken } from '../paseto/engine.js';
import { DeviceFingerprint } from '../fingerprint/device.js';
import type { BindingMode } from '../fingerprint/device.js';
import { logSecurityEvent, logError } from '../logger.js';

/** Redis failure behavior strategy. */
export type RedisErrorStrategy = 'fail-open' | 'fail-closed';

/** Structured error response format for authentication failures. */
interface AuthErrorResponse {
  error: {
    code: string;
    message: string;
  };
}

/**
 * Creates an Express middleware that validates PASETO v4.public Bearer tokens.
 *
 * @param publicKey - Ed25519 public key for signature verification.
 * @param revocationService - Redis-backed revocation checker.
 * @param bindingMode - Device fingerprint binding mode.
 * @param onRedisError - Redis failure strategy. Default: 'fail-open'.
 * @param ignoreExpiration - If true, permits expired tokens (useful for logout). Default: false.
 * @returns Express RequestHandler middleware.
 *
 * @example
 * ```typescript
 * app.get('/api/protected', createVerifyMiddleware(pubKey, revocSvc, 'ua-only', 'fail-open'), (req, res) => {
 *   res.json({ userId: req.auth.sub });
 * });
 * ```
 */
export function createVerifyMiddleware(
  publicKey: KeyObject,
  revocationService: RevocationService,
  bindingMode: BindingMode,
  onRedisError: RedisErrorStrategy = 'fail-open',
  ignoreExpiration: boolean = false,
): RequestHandler {
  return async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      // ── Step 1: Extract Bearer token from Authorization header ──────
      const authHeader = req.headers.authorization;

      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        sendError(res, 401, 'MISSING_TOKEN', 'Missing or malformed Authorization header');
        return;
      }

      const token = authHeader.substring(7); // Remove "Bearer " prefix

      if (token.length === 0) {
        sendError(res, 401, 'MISSING_TOKEN', 'Missing or malformed Authorization header');
        return;
      }

      // ── Steps 2-4: Verify PASETO signature, expiry, nbf ────────────
      // The paseto library handles all of these automatically.
      // verifyToken() will throw TokenExpiredError or TokenInvalidError.
      let payload: import('@secureauth/core').TokenPayload;
      
      try {
        payload = await verifyToken(token, publicKey);
      } catch (error: unknown) {
        if (ignoreExpiration && error instanceof TokenExpiredError) {
          // If ignoring expiration, the signature is still guaranteed valid because
          // TokenExpiredError is only thrown AFTER signature validation succeeds.
          // We can safely extract the payload using the unsafe decoder.
          const { decodeTokenUnsafe } = await import('../paseto/engine.js');
          payload = decodeTokenUnsafe(token) as import('@secureauth/core').TokenPayload;
        } else {
          throw error;
        }
      }

      // ── Step 5: Check revocation list (Redis) ──────────────────────
      try {
        const revoked = await revocationService.isRevoked(payload.jti);
        if (revoked) {
          logSecurityEvent({
            type: 'token_replay_blocked',
            jti: payload.jti,
            userId: payload.sub,
            ip: req.ip,
            timestamp: new Date().toISOString(),
          });
          sendError(res, 401, 'TOKEN_REVOKED', 'Token has been revoked');
          return;
        }
      } catch (redisError: unknown) {
        if (redisError instanceof SecureAuthError) {
          // This is a known error (e.g., TokenRevokedError) — re-throw
          throw redisError;
        }

        // Redis is unavailable — apply the configured strategy
        logSecurityEvent({
          type: 'redis_unavailable',
          detail: `Revocation check ${onRedisError}: ${
            redisError instanceof Error ? redisError.message : String(redisError)
          }`,
          timestamp: new Date().toISOString(),
        });

        if (onRedisError === 'fail-closed') {
          // Reject the request — cannot verify revocation status
          throw new RedisUnavailableError();
        }
        // fail-open: continue to step 6 — do not reject the request
      }

      // ── Step 6: Verify device fingerprint ──────────────────────────
      DeviceFingerprint.verify(req, payload.fp, bindingMode);

      // ── All checks passed — attach auth context to request ─────────
      req.auth = {
        sub: payload.sub,
        jti: payload.jti,
        roles: payload.roles,
        fp: payload.fp,
      };

      next();
    } catch (error: unknown) {
      // Map errors to structured JSON responses
      if (error instanceof TokenExpiredError) {
        logSecurityEvent({
          type: 'token_rejected',
          ip: req.ip,
          detail: 'TOKEN_EXPIRED',
          timestamp: new Date().toISOString(),
        });
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof TokenRevokedError) {
        logSecurityEvent({
          type: 'token_rejected',
          ip: req.ip,
          detail: 'TOKEN_REVOKED',
          timestamp: new Date().toISOString(),
        });
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof TokenInvalidError) {
        logSecurityEvent({
          type: 'token_rejected',
          ip: req.ip,
          detail: 'TOKEN_INVALID',
          timestamp: new Date().toISOString(),
        });
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof FingerprintMismatchError) {
        logSecurityEvent({
          type: 'fingerprint_mismatch',
          ip: req.ip,
          timestamp: new Date().toISOString(),
        });
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof RedisUnavailableError) {
        sendError(res, 503, error.code, error.message);
        return;
      }

      // Unexpected error — log internally, return generic 401
      logError('[SecureAuth] Unexpected middleware error', error);
      sendError(res, 401, 'TOKEN_INVALID', 'Token is invalid');
    }
  };
}

/**
 * Sends a structured JSON error response.
 * All authentication failures use this format for consistency.
 */
function sendError(
  res: Response,
  status: number,
  code: string,
  message: string,
): void {
  const body: AuthErrorResponse = {
    error: { code, message },
  };
  res.status(status).json(body);
}
