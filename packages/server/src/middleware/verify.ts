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
 * ─── Fail-Open Policy on Redis Outage ──────────────────────────────────
 * If Redis is unreachable during the revocation check (step 5), the
 * middleware logs the error and ALLOWS the request through.
 *
 * TRADEOFF: This is a deliberate "fail open" design. The alternative
 * (fail closed) would cause ALL authenticated requests to fail during a
 * Redis outage, which is arguably worse than the small risk of a revoked
 * token being accepted for the remaining minutes of its TTL.
 *
 * The PASETO signature and expiry checks (steps 2-3) are cryptographic
 * and do not depend on Redis — they always execute. So even during a
 * Redis outage, expired tokens and forged tokens are still rejected.
 *
 * For high-security environments that prefer fail-closed behavior,
 * the middleware could be subclassed or a config option could be added
 * in a future version.
 * ───────────────────────────────────────────────────────────────────────
 */

import type { Request, Response, NextFunction, RequestHandler } from 'express';
import type { KeyObject } from 'node:crypto';
import {
  TokenExpiredError,
  TokenInvalidError,
  TokenRevokedError,
  FingerprintMismatchError,
} from '@secureauth/core';
import type { RevocationService } from '../redis/revocation.js';
import { verifyToken } from '../paseto/engine.js';
import { DeviceFingerprint } from '../fingerprint/device.js';
import type { BindingMode } from '../fingerprint/device.js';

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
 * @returns Express RequestHandler middleware.
 *
 * @example
 * ```typescript
 * app.get('/api/protected', createVerifyMiddleware(pubKey, revocSvc, 'ua-only'), (req, res) => {
 *   res.json({ userId: req.auth.sub });
 * });
 * ```
 */
export function createVerifyMiddleware(
  publicKey: KeyObject,
  revocationService: RevocationService,
  bindingMode: BindingMode,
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
      const payload = await verifyToken(token, publicKey);

      // ── Step 5: Check revocation list (Redis) ──────────────────────
      try {
        const revoked = await revocationService.isRevoked(payload.jti);
        if (revoked) {
          sendError(res, 401, 'TOKEN_REVOKED', 'Token has been revoked');
          return;
        }
      } catch (redisError: unknown) {
        // FAIL OPEN: Redis is down but the token is cryptographically valid.
        // Log the error and allow the request through.
        // See the module-level comment for the tradeoff explanation.
        console.error(
          '[SecureAuth] Redis revocation check failed — failing open:',
          redisError instanceof Error ? redisError.message : redisError,
        );
        // Continue to step 6 — do not reject the request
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
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof TokenRevokedError) {
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof TokenInvalidError) {
        sendError(res, 401, error.code, error.message);
        return;
      }
      if (error instanceof FingerprintMismatchError) {
        sendError(res, 401, error.code, error.message);
        return;
      }

      // Unexpected error — log and return a generic 401
      console.error('[SecureAuth] Unexpected middleware error:', error);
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
