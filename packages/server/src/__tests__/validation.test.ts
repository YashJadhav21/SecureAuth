/**
 * Input Validation Middleware Tests
 *
 * Tests Zod-based input validation middleware against
 * RegisterBodySchema and LoginBodySchema.
 *
 * Test matrix:
 *   1.  Valid email + password passes
 *   2.  Email too short → 400 VALIDATION_ERROR
 *   3.  Email invalid format → 400 VALIDATION_ERROR
 *   4.  Email too long → 400 VALIDATION_ERROR
 *   5.  Empty email → 400 VALIDATION_ERROR
 *   6.  Null email → 400 VALIDATION_ERROR
 *   7.  Missing email field → 400 VALIDATION_ERROR
 *   8.  Password too short → 400 VALIDATION_ERROR
 *   9.  Password too long (> 128 chars) → 400 VALIDATION_ERROR (bcrypt DoS prevention)
 *   10. Extra unknown fields → 400 VALIDATION_ERROR (.strict() schema)
 *   11. Multiple field errors reported at once
 *   12. Error response NEVER contains the submitted input value
 *   13. Zod transforms applied: email lowercased + trimmed
 */

import { describe, it, expect } from 'vitest';
import express, { type Request, type Response } from 'express';
import request from 'supertest';
import { validateBody } from '../validation/middleware.js';
import { RegisterBodySchema } from '../validation/schemas.js';

// ── Test App ──────────────────────────────────────────────────────────────────

function createTestApp() {
  const app = express();
  app.use(express.json({ limit: '10kb' }));

  app.post(
    '/register',
    validateBody(RegisterBodySchema),
    (req: Request, res: Response) => {
      // Echo back the parsed body so we can verify transforms applied
      res.json({ ok: true, body: req.body });
    },
  );

  return app;
}

const app = createTestApp();

const VALID_EMAIL = 'alice@example.com';
const VALID_PASSWORD = 'hunter2secure!';

// ── Helpers ───────────────────────────────────────────────────────────────────

async function post(body: unknown) {
  return request(app)
    .post('/register')
    .send(body as Record<string, unknown>);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

describe('Input Validation Middleware', () => {
  it('Test 1: valid email + password passes (200)', async () => {
    const res = await post({ email: VALID_EMAIL, password: VALID_PASSWORD });
    expect(res.status).toBe(200);
    expect(res.body.ok).toBe(true);
  });

  it('Test 2: email missing @ → 400 VALIDATION_ERROR', async () => {
    const res = await post({ email: 'notanemail', password: VALID_PASSWORD });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('email');
  });

  it('Test 3: empty email string → 400 VALIDATION_ERROR', async () => {
    const res = await post({ email: '', password: VALID_PASSWORD });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('email');
  });

  it('Test 4: email too long (> 254 chars) → 400 VALIDATION_ERROR', async () => {
    const longEmail = `${'a'.repeat(250)}@b.com`;
    const res = await post({ email: longEmail, password: VALID_PASSWORD });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('email');
  });

  it('Test 5: null email → 400 VALIDATION_ERROR', async () => {
    const res = await post({ email: null, password: VALID_PASSWORD });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('email');
  });

  it('Test 6: missing email field entirely → 400 VALIDATION_ERROR', async () => {
    const res = await post({ password: VALID_PASSWORD });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('email');
  });

  it('Test 7: password too short (< 8 chars) → 400 VALIDATION_ERROR', async () => {
    const res = await post({ email: VALID_EMAIL, password: 'short' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('password');
    expect(res.body.error.fields.password).toContain('8 characters');
  });

  it('Test 8: password too long (> 128 chars) → 400 VALIDATION_ERROR — bcrypt DoS prevention', async () => {
    // bcrypt only hashes the first 72 bytes — a very long password is a DoS vector
    // if not blocked at the validation layer
    const longPassword = 'a'.repeat(129);
    const res = await post({ email: VALID_EMAIL, password: longPassword });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.fields).toHaveProperty('password');
    expect(res.body.error.fields.password).toContain('128 characters');
  });

  it('Test 9: extra unknown fields → 400 VALIDATION_ERROR (.strict() schema)', async () => {
    // .strict() prevents mass-assignment: { email, password, role: "admin" }
    const res = await post({
      email: VALID_EMAIL,
      password: VALID_PASSWORD,
      role: 'admin', // Unknown field — should be rejected
    });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('Test 10: multiple field errors reported at once', async () => {
    const res = await post({ email: 'bad', password: 'short' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    // Both fields should have errors
    expect(Object.keys(res.body.error.fields).length).toBeGreaterThanOrEqual(2);
  });

  it('Test 11: error response NEVER contains the submitted input value', async () => {
    // If a malicious input appears in the response, it could enable XSS reflection
    const xssPayload = '<script>alert(1)</script>';
    const res = await post({ email: xssPayload, password: 'short' });

    expect(res.status).toBe(400);

    // The response body string must not contain the payload
    const body = JSON.stringify(res.body);
    expect(body).not.toContain(xssPayload);
    expect(body).not.toContain('<script>');
  });

  it('Test 12: email is lowercased by Zod transform', async () => {
    const res = await post({ email: 'ALICE@EXAMPLE.COM', password: VALID_PASSWORD });
    expect(res.status).toBe(200);
    // Zod's .toLowerCase() transform should have normalized the email
    expect(res.body.body.email).toBe('alice@example.com');
  });

  it('Test 13: email is trimmed of whitespace by Zod transform', async () => {
    const res = await post({ email: '  alice@example.com  ', password: VALID_PASSWORD });
    expect(res.status).toBe(200);
    expect(res.body.body.email).toBe('alice@example.com');
  });
});
