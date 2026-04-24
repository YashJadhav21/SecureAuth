/**
 * Structured Security Event Logger
 *
 * Outputs JSON to stdout for ingestion by log aggregators (Datadog, Loki, etc.)
 * in production environments.
 *
 * SECURITY RULES for this logger:
 *   - NEVER log raw tokens, passwords, or PII (email, phone, etc.)
 *   - userId is acceptable (opaque ID). Email is NOT.
 *   - IP is acceptable for security events (rate limiting, geo-anomaly detection).
 *   - Always use object destructuring to extract only the safe fields you need.
 *
 * Format: {"level":"security","type":"token_revoked","userId":"...","timestamp":"..."}
 */

export type SecurityEventType =
  | 'token_issued'
  | 'token_verified'
  | 'token_rejected'        // invalid/expired/tampered
  | 'token_revoked'         // logout (single device)
  | 'token_revoked_all'     // logout all devices
  | 'token_replay_blocked'  // jti already revoked — replay detected
  | 'refresh_rotated'
  | 'refresh_rejected'
  | 'rate_limit_hit'
  | 'fingerprint_mismatch'
  | 'auth_failure'          // wrong password / user not found
  | 'redis_unavailable';    // fail-open event — critical to log

export interface SecurityEvent {
  type: SecurityEventType;
  userId?: string;
  ip?: string;
  jti?: string;
  detail?: string;
  timestamp: string; // ISO 8601
}

/**
 * Logs a structured security event to stdout as JSON.
 *
 * NEVER pass req.body directly — always destructure safe fields only:
 * ```typescript
 * // CORRECT
 * const { username } = req.body;
 * logSecurityEvent({ type: 'auth_failure', detail: username, ip });
 *
 * // WRONG — leaks passwords
 * logSecurityEvent({ type: 'auth_failure', detail: JSON.stringify(req.body) });
 * ```
 */
export function logSecurityEvent(event: SecurityEvent): void {
  process.stdout.write(
    JSON.stringify({ level: 'security', ...event }) + '\n',
  );
}

/**
 * Logs a general informational message to stdout as JSON.
 */
export function logInfo(
  message: string,
  meta?: Record<string, unknown>,
): void {
  process.stdout.write(
    JSON.stringify({
      level: 'info',
      message,
      timestamp: new Date().toISOString(),
      ...meta,
    }) + '\n',
  );
}

/**
 * Logs an internal error to stderr as JSON.
 * NEVER expose this output to the client — it is for server-side diagnostics only.
 */
export function logError(
  message: string,
  error?: unknown,
  meta?: Record<string, unknown>,
): void {
  process.stderr.write(
    JSON.stringify({
      level: 'error',
      message,
      // Stack traces are safe to include in server-side logs (never sent to client)
      error:
        error instanceof Error
          ? { message: error.message, stack: error.stack }
          : String(error),
      timestamp: new Date().toISOString(),
      ...meta,
    }) + '\n',
  );
}
