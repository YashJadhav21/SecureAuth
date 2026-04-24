/**
 * SecureAuth Example Express App
 *
 * A working reference implementation showing how to use the SecureAuth SDK.
 *
 * This app demonstrates:
 *   - User registration with bcryptjs password hashing
 *   - Login with PASETO v4.public token issuance
 *   - Protected routes using auth.verify() middleware
 *   - Token refresh with automatic refresh token rotation
 *   - Single-device and all-device logout
 *   - Session listing
 *   - Health check endpoint
 *   - Role-based access control
 *
 * To run:
 *   1. Start Redis: docker run -d -p 6379:6379 redis:7-alpine
 *   2. Generate keys: npm run keygen (from root)
 *   3. Copy keys to apps/example-express/.env
 *   4. npm run dev (from apps/example-express)
 */

import express from 'express';
import cookieParser from 'cookie-parser';
import { SecureAuth } from '@secureauth/server';
import { createAuthRoutes } from './routes/auth.js';
import { createProtectedRoutes } from './routes/protected.js';

// ── Configuration ────────────────────────────────────────────────────────────

const PORT = parseInt(process.env['PORT'] ?? '3000', 10);

// In a real app, these come from environment variables.
// For the example, we generate fresh keys on startup.
const keys = SecureAuth.generateKeys();

const PRIVATE_KEY = process.env['PASETO_PRIVATE_KEY'] ?? keys.privateKey;
const PUBLIC_KEY = process.env['PASETO_PUBLIC_KEY'] ?? keys.publicKey;
const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';

// ── Initialize SecureAuth SDK ────────────────────────────────────────────────

const auth = new SecureAuth({
  redis: { url: REDIS_URL },
  keys: {
    private: PRIVATE_KEY,
    public: PUBLIC_KEY,
  },
  tokenTTL: 900,        // 15 minutes
  refreshTTL: 604800,   // 7 days
  bindingMode: 'ua-only',
});

// ── Create Express App ───────────────────────────────────────────────────────

const app = express();

// Body parsing middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Cookie parsing middleware (required for refresh tokens)
app.use(cookieParser());

// ── Mount Routes ─────────────────────────────────────────────────────────────

// Auth routes: POST /auth/register, POST /auth/login
app.use('/auth', createAuthRoutes(auth));

// SDK-managed routes: POST /auth/refresh, POST /auth/logout,
//                     POST /auth/logout/all, GET /auth/sessions
app.use('/auth', auth.router());

// Protected API routes: GET /api/profile, GET /api/health, GET /api/secret
app.use('/api', createProtectedRoutes(auth));

// ── Root Endpoint ────────────────────────────────────────────────────────────

app.get('/', (_req, res) => {
  res.json({
    name: 'SecureAuth Example App',
    version: '0.1.0',
    endpoints: {
      'POST /auth/register':    'Create a new user (email + password)',
      'POST /auth/login':       'Login and receive tokens',
      'POST /auth/refresh':     'Refresh access token (uses cookie)',
      'POST /auth/logout':      'Logout current device',
      'POST /auth/logout/all':  'Logout all devices',
      'GET  /auth/sessions':    'List active sessions',
      'GET  /api/profile':      'Get current user profile (protected)',
      'GET  /api/health':       'Health check (public)',
      'GET  /api/secret':       'Admin-only content (protected)',
    },
  });
});

// ── Start Server ─────────────────────────────────────────────────────────────

app.listen(PORT, async () => {
  const redisOk = await auth.healthCheck();

  console.log(`\n🚀 SecureAuth Example App running on http://localhost:${PORT}`);
  console.log(`📦 Redis: ${redisOk ? '✅ Connected' : '❌ Disconnected'}`);
  console.log(`🔑 Keys: ${process.env['PASETO_PRIVATE_KEY'] ? 'from env' : 'auto-generated (dev mode)'}`);
  console.log(`\nEndpoints:`);
  console.log(`  POST /auth/register  — Create user`);
  console.log(`  POST /auth/login     — Login`);
  console.log(`  POST /auth/refresh   — Refresh token`);
  console.log(`  POST /auth/logout    — Logout`);
  console.log(`  GET  /api/profile    — Protected route`);
  console.log(`  GET  /api/health     — Health check\n`);
});
