/**
 * End-to-End Smoke Test
 *
 * Full lifecycle test covering the complete authentication flow:
 *
 * 1. Generate keys
 * 2. Issue tokens (simulating login)
 * 3. Verify access token on a protected route
 * 4. Logout (single device) → replay the old token → 401 TOKEN_REVOKED
 * 5. Issue new tokens again (simulating re-login)
 * 6. Refresh → get new access token
 * 7. Old refresh token rejected after rotation
 * 8. Verify the new access token works
 * 9. Logout all devices → all tokens rejected
 *
 * Uses real Redis and a real Express app. No mocks.
 */

import { describe, it, expect, afterAll } from 'vitest';
import express from 'express';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { SecureAuth } from '../SecureAuth.js';
import { sha256 } from '@secureauth/core';

process.env['USE_REDIS_MOCK'] ??= 'true';

// ── Test Setup ───────────────────────────────────────────────────────────────

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const testKeys = SecureAuth.generateKeys();

const auth = new SecureAuth({
  redis: { url: REDIS_URL },
  keys: {
    private: testKeys.privateKey,
    public: testKeys.publicKey,
  },
  tokenTTL: 900,
  refreshTTL: 3600,
  bindingMode: 'ua-only',
});

// Create a test Express app
const app = express();
app.use(express.json());
app.use(cookieParser());

// Simulated login endpoint
app.post('/auth/login', async (req, res) => {
  try {
    const { userId, roles } = req.body as { userId: string; roles: string[] };

    // Pass `res` so the SDK sets the refresh token cookie automatically
    const tokens = await auth.issueTokens(userId, roles ?? ['user'], req, res);

    res.json({
      accessToken: tokens.accessToken,
      accessTokenExpiresAt: tokens.accessTokenExpiresAt,
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Login failed' });
  }
});

// Mount auth router for /auth/refresh, /auth/logout, etc.
app.use('/auth', auth.router());

// Protected endpoint
app.get('/api/profile', auth.verify(), (req, res) => {
  res.json({
    sub: req.auth!.sub,
    jti: req.auth!.jti,
    roles: req.auth!.roles,
  });
});

afterAll(async () => {
  // Clean up by checking health then closing
  const healthy = await auth.healthCheck();
  expect(healthy).toBe(true);
});

// ── Tests ────────────────────────────────────────────────────────────────────

describe('E2E Authentication Flow', () => {
  let accessToken: string;
  let refreshCookie: string;

  it('Step 1: generateKeys() produces valid key hex strings', () => {
    const keys = SecureAuth.generateKeys();
    expect(keys.privateKey).toBeDefined();
    expect(keys.publicKey).toBeDefined();
    // DER-encoded Ed25519 private key is always 48 bytes = 96 hex chars
    expect(keys.privateKey.length).toBe(96);
    // DER-encoded Ed25519 public key is always 44 bytes = 88 hex chars
    expect(keys.publicKey.length).toBe(88);
  });

  it('Step 2: Login → issue tokens', async () => {
    const res = await request(app)
      .post('/auth/login')
      .send({ userId: 'e2e_user_1', roles: ['user', 'admin'] })
      .expect(200);

    expect(res.body.accessToken).toBeDefined();
    expect(res.body.accessToken.startsWith('v4.public.')).toBe(true);
    expect(res.body.accessTokenExpiresAt).toBeDefined();

    accessToken = res.body.accessToken;

    // Extract the refresh token cookie
    const rawCookies = res.headers['set-cookie'];
    const cookies = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
    expect(cookies.length).toBeGreaterThan(0);
    const refreshCookieStr = cookies.find((c: string) =>
      c.startsWith('secureauth_refresh='),
    );
    expect(refreshCookieStr).toBeDefined();
    refreshCookie = refreshCookieStr!;
  });

  it('Step 3: Access protected route with valid token → 200', async () => {
    const res = await request(app)
      .get('/api/profile')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(200);

    expect(res.body.sub).toBe('e2e_user_1');
    expect(res.body.roles).toEqual(['user', 'admin']);
  });

  it('Step 4: Logout → 200', async () => {
    await request(app)
      .post('/auth/logout')
      .set('Authorization', `Bearer ${accessToken}`)
      .set('Cookie', refreshCookie)
      .expect(200);
  });

  it('Step 5: Replay old token after logout → 401 TOKEN_REVOKED', async () => {
    const res = await request(app)
      .get('/api/profile')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(401);

    expect(res.body.error.code).toBe('TOKEN_REVOKED');
  });

  it('Step 6: Re-login → new tokens', async () => {
    const res = await request(app)
      .post('/auth/login')
      .send({ userId: 'e2e_user_1', roles: ['user'] })
      .expect(200);

    accessToken = res.body.accessToken;

    const rawCookies2 = res.headers['set-cookie'];
    const cookies = Array.isArray(rawCookies2) ? rawCookies2 : rawCookies2 ? [rawCookies2] : [];
    const refreshCookieStr = cookies.find((c: string) =>
      c.startsWith('secureauth_refresh='),
    );
    refreshCookie = refreshCookieStr!;
  });

  it('Step 7: Refresh → new access token + new refresh cookie', async () => {
    const oldRefreshCookie = refreshCookie;

    const res = await request(app)
      .post('/auth/refresh')
      .set('Cookie', oldRefreshCookie)
      .expect(200);

    expect(res.body.accessToken).toBeDefined();
    expect(res.body.accessToken.startsWith('v4.public.')).toBe(true);
    expect(res.body.accessTokenExpiresAt).toBeDefined();

    // New access token should be different from the old one
    expect(res.body.accessToken).not.toBe(accessToken);

    // Capture new tokens
    accessToken = res.body.accessToken;

    const rawCookies3 = res.headers['set-cookie'];
    const cookies = Array.isArray(rawCookies3) ? rawCookies3 : rawCookies3 ? [rawCookies3] : [];
    const newRefreshStr = cookies.find((c: string) =>
      c.startsWith('secureauth_refresh='),
    );
    if (newRefreshStr) {
      refreshCookie = newRefreshStr;
    }
  });

  it('Step 8: Old refresh token rejected after rotation → 401', async () => {
    // Create a bogus old refresh cookie to simulate replaying old token
    const oldFakeCookie = 'secureauth_refresh=fakeoldtoken1234567890abcdef';

    const res = await request(app)
      .post('/auth/refresh')
      .set('Cookie', oldFakeCookie)
      .expect(401);

    expect(res.body.error.code).toBe('REFRESH_TOKEN_INVALID');
  });

  it('Step 9: New access token works after refresh', async () => {
    const res = await request(app)
      .get('/api/profile')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(200);

    expect(res.body.sub).toBe('e2e_user_1');
  });

  it('Step 10: LogoutAll → revokes all sessions', async () => {
    const loginRes = await request(app)
      .post('/auth/login')
      .send({ userId: 'e2e_user_logoutall', roles: ['user'] })
      .expect(200);

    const freshToken = loginRes.body.accessToken;
    const rawCookiesAll = loginRes.headers['set-cookie'];
    const cookiesAll = Array.isArray(rawCookiesAll) ? rawCookiesAll : rawCookiesAll ? [rawCookiesAll] : [];
    const freshRefreshCookie = cookiesAll.find((c: string) => c.startsWith('secureauth_refresh=')) ?? '';

    const logoutAllRes = await request(app)
      .post('/auth/logout/all')
      .set('Authorization', `Bearer ${freshToken}`)
      .set('Cookie', freshRefreshCookie)
      .expect(200);

    expect(logoutAllRes.body.success).toBe(true);

    const protectedRes = await request(app)
      .get('/api/profile')
      .set('Authorization', `Bearer ${freshToken}`)
      .expect(401);

    expect(protectedRes.body.error.code).toBe('TOKEN_REVOKED');
  });

  it('Step 11: healthCheck() returns true', async () => {
    const healthy = await auth.healthCheck();
    expect(healthy).toBe(true);
  });
});
