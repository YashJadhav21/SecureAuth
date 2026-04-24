/**
 * Input Validation Schemas (Zod)
 *
 * All schemas use explicit constraints — not just type checking.
 * This provides defense-in-depth on top of TypeScript's compile-time checks.
 *
 * Why Zod?
 *   - Runtime validation (TypeScript types vanish at runtime)
 *   - Precise error messages per field
 *   - .strict() rejects unknown fields (prevents mass-assignment attacks)
 *   - Transforms (trim, lowercase) normalize input before it reaches handlers
 */

import { z } from 'zod';

// ── Field Schemas ─────────────────────────────────────────────────────────────

/**
 * Email: standard email format, lowercased and trimmed.
 * Max 254 chars is the RFC 5321 limit for email addresses.
 */
export const EmailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1, 'Email is required')
  .max(254, 'Email must be at most 254 characters')
  .email('Invalid email address');

/**
 * Password: 8–128 characters.
 *
 * Upper bound of 128 is critical for security:
 * bcrypt only hashes the first 72 bytes of a password. An attacker can send
 * a 1MB password string and bcrypt will still take the same time, but the
 * body parser overhead creates a DoS vector. The 128-char limit (combined
 * with the 10kb body size limit) provides defense in depth against this attack.
 *
 * No character restrictions on passwords — users should be allowed to use
 * any UTF-8 character in their passwords.
 */
export const PasswordSchema = z
  .string()
  .min(8, 'Password must be at least 8 characters')
  .max(128, 'Password must be at most 128 characters');

/**
 * Username: 3–32 alphanumeric characters plus underscore and hyphen.
 *
 * Why restrict characters?
 *   - Prevents SQL/NoSQL injection in queries that use usernames directly
 *   - Prevents XSS payloads from being stored as usernames
 *   - Makes username validation simple and auditable
 *   - Enables username display in UI without HTML-escaping concerns
 *
 * Note: The example app uses email, not username. This schema is exported
 * for developers who prefer username-based auth.
 */
export const UsernameSchema = z
  .string()
  .min(3, 'Username must be at least 3 characters')
  .max(32, 'Username must be at most 32 characters')
  .regex(
    /^[a-zA-Z0-9_-]+$/,
    'Username may only contain letters, numbers, underscores, and hyphens',
  )
  .trim();

// ── Request Body Schemas ──────────────────────────────────────────────────────

/**
 * Registration body: email + password.
 * .strict() rejects any extra fields not defined in the schema.
 * This prevents mass-assignment attacks where an attacker injects extra fields
 * (e.g., { email: "...", password: "...", role: "admin" }).
 */
export const RegisterBodySchema = z
  .object({
    email: EmailSchema,
    password: PasswordSchema,
  })
  .strict();

/**
 * Login body: email + password.
 * Same constraints as registration to prevent enumeration via validation differences.
 */
export const LoginBodySchema = z
  .object({
    email: EmailSchema,
    password: PasswordSchema,
  })
  .strict();

/**
 * Generic ID parameter (for route params like :id, :userId).
 * Prevents path traversal and injection in URL parameters.
 */
export const IdParamSchema = z.object({
  id: z
    .string()
    .min(1, 'ID is required')
    .max(128, 'ID is too long')
    .regex(/^[a-zA-Z0-9_-]+$/, 'ID contains invalid characters'),
});

// Export inferred types for use in route handlers
export type RegisterBody = z.infer<typeof RegisterBodySchema>;
export type LoginBody = z.infer<typeof LoginBodySchema>;
