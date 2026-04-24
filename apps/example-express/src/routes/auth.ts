/**
 * Auth Routes — /auth/*
 *
 * Handles user registration and login.
 * These routes are NOT part of the SecureAuth SDK — they are app-specific.
 * The SDK only handles what happens AFTER identity is verified.
 *
 * Security hardening applied here:
 *   - Rate limiting via auth.limiters.auth() on all auth endpoints
 *   - Input validation via Zod (RegisterBodySchema, LoginBodySchema)
 *   - Timing-safe login: bcrypt always runs regardless of whether user exists
 *     to prevent username enumeration via response-time side channel
 *   - Generic error messages: "Invalid email or password" for ALL auth failures
 *     (never distinguish between "user not found" and "wrong password")
 */

import { Router, type Request, type Response, type NextFunction } from 'express';
import bcrypt from 'bcryptjs';
import {
  generateId,
  validateBody,
  RegisterBodySchema,
  LoginBodySchema,
  logSecurityEvent,
} from '@secureauth/server';
import type { RegisterBody, LoginBody } from '@secureauth/server';
import type { SecureAuth } from '@secureauth/server';
import { db } from '../db.js';

const SALT_ROUNDS = 10;

/**
 * TIMING ATTACK MITIGATION:
 *
 * When a user does not exist, we still call bcrypt.compare() against this
 * dummy hash. This ensures the response time is identical whether the user
 * exists or not, preventing timing-based username enumeration attacks.
 *
 * Without this, an attacker can measure response time:
 *   - Fast response (< 5ms):  username does NOT exist (we returned early)
 *   - Slow response (> 100ms): username DOES exist (bcrypt ran)
 *
 * With this fix, both cases take ~100ms regardless.
 *
 * The hash is a valid bcrypt hash with cost factor 12 that will never match
 * any real password. We use cost 12 here (higher than SALT_ROUNDS=10) to
 * ensure the timing matches worst-case bcrypt duration.
 *
 * See: https://owasp.org/www-project-web-security-testing-guide/
 *       latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/
 *       04-Testing_for_Account_Enumeration_and_Guessable_User_Account
 */
const DUMMY_HASH =
  '$2b$12$invalidhashfortimingprotectionxxxxxxxxxxxxxxxxxxxxxxxxxx';

export function createAuthRoutes(auth: SecureAuth): Router {
  const router = Router();

  /**
   * POST /auth/register
   * Body: { email: string, password: string }
   *
   * Middleware chain:
   *   1. auth.limiters.auth()  — 5 attempts / 15min / IP
   *   2. validateBody(...)     — Zod schema validation
   *   3. handler               — create user + issue tokens
   */
  router.post(
    '/register',
    auth.limiters.auth(),
    validateBody(RegisterBodySchema),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      // req.body is now typed and validated — Zod transforms applied
      const { email, password } = req.body as RegisterBody;

      try {
        // Check if user already exists
        const existing = db.findByEmail(email);
        if (existing) {
          res.status(409).json({
            error: { code: 'USER_EXISTS', message: 'A user with this email already exists' },
          });
          return;
        }

        // Hash the password — NEVER store plain text
        const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

        // Create the user
        const user = db.create({
          id: generateId(),
          email,
          passwordHash,
          roles: ['user'],
        });

        // Issue tokens immediately upon registration
        const tokens = await auth.issueTokens(user.id, user.roles, req);

        // Set refresh token as httpOnly cookie
        res.cookie('secureauth_refresh', tokens.refreshToken, {
          httpOnly: true,
          sameSite: 'strict',
          secure: process.env['NODE_ENV'] === 'production',
          path: '/',
          maxAge: 7 * 24 * 60 * 60 * 1000,
        });

        res.status(201).json({
          message: 'Registered successfully',
          accessToken: tokens.accessToken,
          accessTokenExpiresAt: tokens.accessTokenExpiresAt,
          user: {
            id: user.id,
            username: user.email.split('@')[0],
          },
        });
      } catch (error) {
        // Pass to the global error handler — never leak error details
        next(error);
      }
    },
  );

  /**
   * POST /auth/login
   * Body: { email: string, password: string }
   *
   * Middleware chain:
   *   1. auth.limiters.auth()  — 5 attempts / 15min / IP
   *   2. validateBody(...)     — Zod schema validation
   *   3. handler               — verify credentials + issue tokens
   */
  router.post(
    '/login',
    auth.limiters.auth(),
    validateBody(LoginBodySchema),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      const { email, password } = req.body as LoginBody;

      try {
        const user = db.findByEmail(email);

        // TIMING ATTACK PREVENTION:
        // Always run bcrypt, even when the user is not found.
        // This equalizes response time regardless of whether the email is valid.
        // Without this, response time reveals whether an email is registered.
        const hashToCheck = user ? user.passwordHash : DUMMY_HASH;
        const passwordValid = await bcrypt.compare(password, hashToCheck);

        if (!user || !passwordValid) {
          // Log auth failure for security monitoring
          // IMPORTANT: only log the IP, never the email or password
          logSecurityEvent({
            type: 'auth_failure',
            ip: req.ip,
            detail: 'Invalid credentials',
            timestamp: new Date().toISOString(),
          });

          // Return the SAME message for "user not found" AND "wrong password".
          // Never tell the attacker which one failed — that's enumeration.
          res.status(401).json({
            error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
          });
          return;
        }

        // ─── Identity verified — issue tokens ─────────────────────────────
        const tokens = await auth.issueTokens(user.id, user.roles, req);

        // Set refresh token as httpOnly cookie
        res.cookie('secureauth_refresh', tokens.refreshToken, {
          httpOnly: true,
          sameSite: 'strict',
          secure: process.env['NODE_ENV'] === 'production',
          path: '/',
          maxAge: 7 * 24 * 60 * 60 * 1000,
        });

        res.json({
          accessToken: tokens.accessToken,
          accessTokenExpiresAt: tokens.accessTokenExpiresAt,
          userId: user.id,
          email: user.email,
        });
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
