import { describe, it, expect, afterEach, beforeEach, afterAll } from 'vitest';
import type { CookieOptions, Request, Response } from 'express';
import express from 'express';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { SecureAuth } from '../SecureAuth.js';
import { KEYS, RedisStore } from '../redis/store.js';

process.env['USE_REDIS_MOCK'] ??= 'true';

interface SecureAuthInternals {
  store: RedisStore;
  pruneExpiredSessions(userId: string): Promise<void>;
}

const authInstances: SecureAuth[] = [];

// Dedicated store for cleaning up the rate-limit buckets written by the
// real SDK limiters under test. Required when running against a persistent
// (real) Redis, where buckets survive across test runs. Scoped to the
// 'auth' and 'logout' actions — this file is the only writer of the 'auth'
// bucket, so cleanup is race-free across parallel test files.
const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const cleanupStore = new RedisStore(REDIS_URL);

async function clearRateLimitBuckets(): Promise<void> {
  for (const pattern of ['ratelimit:auth:*', 'ratelimit:logout:*']) {
    const keys = await cleanupStore.keys(pattern);
    for (const key of keys) {
      await cleanupStore.delete(key);
    }
  }
}

beforeEach(clearRateLimitBuckets);

afterAll(async () => {
  await clearRateLimitBuckets();
  await cleanupStore.disconnect();
});

function createAuth(tokenTTL = 5): SecureAuth {
  const keys = SecureAuth.generateKeys();
  const auth = new SecureAuth({
    redis: { url: REDIS_URL },
    keys: {
      private: keys.privateKey,
      public: keys.publicKey,
    },
    tokenTTL,
    refreshTTL: 3600,
    bindingMode: 'ua-only',
    cookieOptions: {
      sameSite: 'lax',
      secure: true,
      domain: '.example.com',
      path: '/auth',
    },
  });
  authInstances.push(auth);
  return auth;
}

function getInternals(auth: SecureAuth): SecureAuthInternals {
  return auth as unknown as SecureAuthInternals;
}

function createRequest(): Request {
  return {
    headers: { 'user-agent': 'secureauth-test-agent' },
    ip: '127.0.0.1',
    socket: { remoteAddress: '127.0.0.1' },
    cookies: {},
  } as unknown as Request;
}

afterEach(async () => {
  await Promise.all(
    authInstances.splice(0).map((auth) => getInternals(auth).store.disconnect()),
  );
});

describe('SecureAuth security regressions', () => {
  it('should clear refresh cookies with the configured cookie options', () => {
    const auth = createAuth();
    let observedName = '';
    let observedOptions: CookieOptions | undefined;
    const res = {
      clearCookie(name: string, options?: CookieOptions): Response {
        observedName = name;
        observedOptions = options;
        return this as unknown as Response;
      },
    } as unknown as Response;

    auth.clearRefreshCookie(res);

    expect(observedName).toBe('secureauth_refresh');
    expect(observedOptions).toMatchObject({
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      domain: '.example.com',
      path: '/auth',
    });
    expect(observedOptions).not.toHaveProperty('maxAge');
  });

  it('should prune expired access sessions and set a TTL when issuing tokens', async () => {
    const auth = createAuth(5);
    const internals = getInternals(auth);
    const userId = 'user_issue_prune';
    const accessKey = KEYS.accessSessions(userId);

    await internals.store.hset(accessKey, 'expired_jti', new Date(Date.now() - 1000).toISOString());

    const tokens = await auth.issueTokens(userId, ['user'], createRequest());
    const sessions = await internals.store.hgetall(accessKey);
    const ttl = await internals.store.ttl(accessKey);

    expect(sessions['expired_jti']).toBeUndefined();
    expect(Object.values(sessions)).toContain(tokens.accessTokenExpiresAt);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(65);
  });

  it('should prune expired access sessions and preserve a bounded TTL during refresh', async () => {
    const auth = createAuth(5);
    const internals = getInternals(auth);
    const userId = 'user_refresh_prune';
    const accessKey = KEYS.accessSessions(userId);
    const initial = await auth.issueTokens(userId, ['user'], createRequest());

    await internals.store.hset(accessKey, 'expired_jti', new Date(Date.now() - 1000).toISOString());

    const refreshReq = {
      ...createRequest(),
      cookies: { secureauth_refresh: initial.refreshToken },
    } as unknown as Request;

    await auth.refresh(
      refreshReq,
      { cookie: () => undefined } as unknown as Response,
    );

    const sessions = await internals.store.hgetall(accessKey);
    const ttl = await internals.store.ttl(accessKey);

    expect(sessions['expired_jti']).toBeUndefined();
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(65);
  });

  it('should use a separate logout rate-limit bucket from login/auth attempts', async () => {
    const auth = createAuth();
    const app = express();
    app.use(express.json());
    app.use(cookieParser());
    app.post('/login', auth.limiters.auth(), async (req, res) => {
      const tokens = await auth.issueTokens('user_logout_limiter', ['user'], req, res);
      res.json({ accessToken: tokens.accessToken });
    });
    app.use('/auth', auth.router());

    let accessToken = '';
    let refreshCookie = '';
    for (let i = 0; i < 5; i += 1) {
      const login = await request(app)
        .post('/login')
        .set('User-Agent', 'secureauth-test-agent')
        .send({})
        .expect(200);
      accessToken = login.body.accessToken as string;
      const setCookie = login.headers['set-cookie'];
      const cookies = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
      refreshCookie = cookies.find((cookie) => cookie.startsWith('secureauth_refresh=')) ?? '';
    }

    await request(app)
      .post('/auth/logout')
      .set('Authorization', `Bearer ${accessToken}`)
      .set('User-Agent', 'secureauth-test-agent')
      .set('Cookie', refreshCookie)
      .expect(200);
  });

  it('should use req.auth.exp when revoking the current session on logout', async () => {
    const auth = createAuth(900);
    const internals = getInternals(auth);
    const expiresAt = new Date(Date.now() + 2000).toISOString();
    const res = {
      clearCookie(): Response {
        return this as unknown as Response;
      },
    } as unknown as Response;

    await internals.store.hset(KEYS.accessSessions('user_logout_exp'), 'jti_logout_exp', expiresAt);
    const logoutReq = {
      ...createRequest(),
      auth: {
        sub: 'user_logout_exp',
        jti: 'jti_logout_exp',
        exp: expiresAt,
        roles: ['user'],
        fp: 'fingerprint',
      },
      headers: { authorization: 'Bearer invalid-token' },
    } as unknown as Request;

    await auth.logout(logoutReq, res);

    const ttl = await internals.store.ttl(KEYS.revokedToken('jti_logout_exp'));
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(2);
  });

  it('should prune expired refresh sessions when pruning sessions', async () => {
    const auth = createAuth();
    const internals = getInternals(auth);
    const userId = 'user_refresh_session_prune';
    const refreshKey = KEYS.refreshSessions(userId);

    await internals.store.zadd(refreshKey, Date.now() - 1000, 'expired_hash');
    await internals.pruneExpiredSessions(userId);

    await expect(internals.store.zrange(refreshKey, 0, -1)).resolves.toEqual([]);
  });
});
