/**
 * Auth Routes — /auth/*
 *
 * Handles user registration and login.
 * These routes are NOT part of the SecureAuth SDK — they are app-specific.
 * The SDK only handles what happens AFTER identity is verified.
 *
 * Endpoints:
 *   POST /auth/register — create a new user
 *   POST /auth/login    — verify credentials + issue tokens
 */

import { Router, type Request, type Response } from 'express';
import bcrypt from 'bcryptjs';
import { generateId } from '@secureauth/server';
import type { SecureAuth } from '@secureauth/server';
import { db } from '../db.js';

const SALT_ROUNDS = 10;

export function createAuthRoutes(auth: SecureAuth): Router {
  const router = Router();

  /**
   * POST /auth/register
   * Body: { email: string, password: string }
   * Returns: 201 with user ID on success
   */
  router.post('/register', async (req: Request, res: Response): Promise<void> => {
    try {
      const { email, password } = req.body as { email: string; password: string };

      // Validate input
      if (!email || !password) {
        res.status(400).json({
          error: { code: 'VALIDATION_ERROR', message: 'email and password are required' },
        });
        return;
      }

      if (password.length < 8) {
        res.status(400).json({
          error: { code: 'VALIDATION_ERROR', message: 'Password must be at least 8 characters' },
        });
        return;
      }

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
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
      });

      res.status(201).json({
        message: 'Registered successfully',
        accessToken: tokens.accessToken,
        accessTokenExpiresAt: tokens.accessTokenExpiresAt,
        user: {
          id: user.id,
          username: user.email.split('@')[0],
        }
      });
    } catch (error) {
      console.error('Registration error:', error);
      res.status(500).json({
        error: { code: 'INTERNAL_ERROR', message: 'Registration failed' },
      });
    }
  });

  /**
   * POST /auth/login
   * Body: { email: string, password: string }
   * Returns: 200 with accessToken + sets refresh token cookie
   */
  router.post('/login', async (req: Request, res: Response): Promise<void> => {
    try {
      const { email, password } = req.body as { email: string; password: string };

      if (!email || !password) {
        res.status(400).json({
          error: { code: 'VALIDATION_ERROR', message: 'email and password are required' },
        });
        return;
      }

      // Find the user
      const user = db.findByEmail(email);
      if (!user) {
        // SECURITY: Don't reveal whether the email exists
        res.status(401).json({
          error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
        });
        return;
      }

      // Verify the password
      const valid = await bcrypt.compare(password, user.passwordHash);
      if (!valid) {
        res.status(401).json({
          error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
        });
        return;
      }

      // ─── Identity verified! Now use SecureAuth to issue tokens ───
      const tokens = await auth.issueTokens(user.id, user.roles, req);

      // Set refresh token as httpOnly cookie
      res.cookie('secureauth_refresh', tokens.refreshToken, {
        httpOnly: true,
        sameSite: 'strict',
        secure: process.env['NODE_ENV'] === 'production',
        path: '/',
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
      });

      res.json({
        accessToken: tokens.accessToken,
        accessTokenExpiresAt: tokens.accessTokenExpiresAt,
        userId: user.id,
        email: user.email,
      });
    } catch (error) {
      console.error('Login error:', error);
      res.status(500).json({
        error: { code: 'INTERNAL_ERROR', message: 'Login failed' },
      });
    }
  });

  return router;
}
