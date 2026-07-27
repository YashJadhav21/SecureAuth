/**
 * SecureAuth Example Express App
 *
 * A working reference implementation showing how to use the SecureAuth SDK.
 *
 * Security hardening applied:
 *   - Helmet HTTP security headers (CSP, HSTS, X-Frame-Options, etc.)
 *   - Body size limit (10kb) — prevents bcrypt DoS via oversized password strings
 *   - Global error handler — never leaks stack traces or internal details to clients
 *   - Rate limiting on auth routes — via auth.limiters.auth()
 *   - Input validation via Zod schemas — via validateBody()
 *   - Timing-safe login — always runs bcrypt regardless of whether user exists
 *
 * To run:
 *   1. Start Redis: docker run -d -p 6379:6379 redis:7-alpine
 *   2. Generate keys: npm run keygen (from root)
 *   3. Copy keys to apps/example-express/.env
 *   4. npm run dev (from apps/example-express)
 */

import express, { type Request, type Response, type NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SecureAuth } from 'secure-auth-server';
import { createAuthRoutes } from './routes/auth.js';
import { createProtectedRoutes } from './routes/protected.js';

// ── Configuration ────────────────────────────────────────────────────────────

const PORT = parseInt(process.env['PORT'] ?? '3000', 10);
const IS_PRODUCTION = process.env['NODE_ENV'] === 'production';
const __dirname = path.dirname(fileURLToPath(import.meta.url));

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

// Belt-and-suspenders: disable X-Powered-By even before Helmet runs
app.disable('x-powered-by');

// ── Security Headers — MUST be first middleware ──────────────────────────────
// Helmet sets HTTP response headers that prevent common web attacks.
app.use(
  helmet({
    // Content Security Policy — prevents XSS if this ever serves HTML
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc:  ["'self'"],
        styleSrc:   ["'self'"],
        imgSrc:     ["'self'", 'data:'],
        connectSrc: ["'self'"],
        fontSrc:    ["'self'"],
        objectSrc:  ["'none'"],
        upgradeInsecureRequests: [],
      },
    },
    // Prevents MIME-type sniffing (e.g. treating a JPEG as executable JS)
    noSniff: true,
    // Clickjacking protection — this API should never be embedded in an iframe
    frameguard: { action: 'deny' },
    // HSTS — only enforce in production (localhost HTTP would break otherwise)
    // maxAge: 1 year, includeSubDomains: yes
    hsts: IS_PRODUCTION ? { maxAge: 31536000, includeSubDomains: true } : false,
    // Hide the "X-Powered-By: Express" header (stops fingerprinting)
    hidePoweredBy: true,
    // No-referrer keeps auth tokens out of Referer headers on redirects
    referrerPolicy: { policy: 'no-referrer' },
  }),
);

// ── Body Parsing — size-limited ───────────────────────────────────────────────
// WHY 10kb limit?
//   bcrypt only hashes the first 72 bytes of a password. An attacker who sends a
//   1MB password string will cause the body parser to allocate 1MB of memory per
//   request before bcrypt even runs — a trivial DoS vector. The 10kb limit
//   combined with the Zod PasswordSchema (max 128 chars) provides defense in depth.
app.use(express.json({
  limit: '10kb',
  strict: true, // Only accept arrays and objects at the top level (not primitives)
}));
app.use(express.urlencoded({
  extended: false,
  limit: '10kb',
}));

// Cookie parsing middleware (required for refresh tokens)
app.use(cookieParser());

// ── Mount Routes ─────────────────────────────────────────────────────────────

// Auth routes: POST /auth/register, POST /auth/login (+ rate limiting, validation)
app.use('/auth', createAuthRoutes(auth));

// SDK-managed routes: POST /auth/refresh, POST /auth/logout,
//                     POST /auth/logout/all, GET /auth/sessions
app.use('/auth', auth.router());

// Protected API routes: GET /api/profile, GET /api/health, GET /api/secret
app.use('/api', createProtectedRoutes(auth));

// ── Root Endpoint & Static Files ──────────────────────────────────────────────

// Serve static frontend files from 'public' directory
app.use(express.static(path.join(__dirname, '../public')));

app.get('/api-info', (_req, res) => {
  res.json({
    name: 'SecureAuth Example App',
    version: '0.1.0',
    endpoints: {
      'POST /auth/register':   'Create a new user (email + password)',
      'POST /auth/login':      'Login and receive tokens',
      'POST /auth/refresh':    'Refresh access token (uses cookie)',
      'POST /auth/logout':     'Logout current device',
      'POST /auth/logout/all': 'Logout all devices',
      'GET  /auth/sessions':   'List active sessions',
      'GET  /api/profile':     'Get current user profile (protected)',
      'GET  /api/health':      'Health check (public)',
      'GET  /api/secret':      'Admin-only content (protected)',
    },
  });
});

// ── Global Error Handler — MUST be last middleware ────────────────────────────
// Express identifies error handlers by their 4-parameter signature: (err, req, res, next)
// This catches any unhandled errors thrown by route handlers.
//
// SECURITY: Never send stack traces, error messages, or internal paths to clients.
// Log everything server-side, send nothing to the client except a generic message.
app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  // Always log full details server-side for debugging
  console.error('[SecureAuth App] Unhandled error', {
    message: err instanceof Error ? err.message : 'Unknown error',
    // Only include stack traces in non-production logs
    stack: IS_PRODUCTION
      ? '[hidden in production]'
      : (err instanceof Error ? err.stack : undefined),
    path: req.path,
    method: req.method,
    timestamp: new Date().toISOString(),
  });

  // Return a generic error — never leak internals
  if (!res.headersSent) {
    res.status(500).json({
      error: {
        code: 'INTERNAL_ERROR',
        message: 'An internal error occurred',
      },
    });
  }
});

// ── Start Server ─────────────────────────────────────────────────────────────

app.listen(PORT, async () => {
  const redisOk = await auth.healthCheck();

  console.log(`\n🚀 SecureAuth Example App running on http://localhost:${PORT}`);
  console.log(`📦 Redis: ${redisOk ? '✅ Connected' : '❌ Disconnected'}`);
  console.log(`🔑 Keys: ${process.env['PASETO_PRIVATE_KEY'] ? 'from env' : 'auto-generated (dev mode)'}`);
  console.log(`🛡️  Helmet: enabled`);
  console.log(`📏 Body limit: 10kb\n`);
});

export { app };
