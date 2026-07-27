/**
 * Protected Routes — /api/*
 *
 * Example routes that require a valid PASETO v4.public access token.
 * All routes behind auth.verify() middleware will have req.auth available.
 */

import { Router, type Request, type Response } from 'express';
import type { SecureAuth } from 'secure-auth-server';
import { db } from '../db.js';

export function createProtectedRoutes(auth: SecureAuth): Router {
  const router = Router();
  const verifyMiddleware = auth.verify();

  /**
   * GET /api/profile — Returns the current user's profile.
   * Requires a valid access token.
   */
  router.get('/profile', verifyMiddleware, (req: Request, res: Response) => {
    const { sub, jti, roles, fp } = req.auth!;

    // Look up user details from the database
    const user = db.findById(sub);

    res.json({
      userId: sub,
      email: user?.email ?? 'unknown',
      roles,
      tokenId: jti,
      fingerprint: fp,
    });
  });

  /**
   * GET /api/health — Public health check endpoint.
   * No authentication required.
   */
  router.get('/health', async (_req: Request, res: Response) => {
    const redisOk = await auth.healthCheck();

    res.json({
      status: redisOk ? 'healthy' : 'degraded',
      redis: redisOk ? 'connected' : 'disconnected',
      timestamp: new Date().toISOString(),
    });
  });

  /**
   * GET /api/secret — Example admin-only route.
   * Requires the 'admin' role in the token's roles claim.
   */
  router.get('/secret', verifyMiddleware, (req: Request, res: Response) => {
    const { roles } = req.auth!;

    if (!roles.includes('admin')) {
      res.status(403).json({
        error: { code: 'FORBIDDEN', message: 'Admin role required' },
      });
      return;
    }

    res.json({
      message: '🔐 Top secret data — admin eyes only',
      timestamp: new Date().toISOString(),
    });
  });

  return router;
}
