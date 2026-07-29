/**
 * Device Fingerprinting
 *
 * Computes a device fingerprint from HTTP request properties and embeds
 * it in the PASETO token's `fp` claim. On subsequent requests, the
 * middleware recomputes the fingerprint and compares it with the token's
 * stored value. A mismatch indicates possible token replay from a
 * different device.
 *
 * ─── Layer 1 Simplification ────────────────────────────────────────────
 * The original spec (§5.5) includes a `clientProvidedSalt` in the
 * fingerprint computation:
 *
 *   sha256(userAgent + ip + clientProvidedSalt)
 *
 * For Layer 1, we deliberately omit the client salt for these reasons:
 *
 *   1. The `jti` claim already provides per-token uniqueness. Two users
 *      on the same device with the same IP will still have distinct tokens.
 *   2. The client salt adds complexity to the login flow (the client must
 *      generate and send a random value that must be stored in the token).
 *   3. Without the client SDK (Layer 2), there is no standardized way for
 *      the client to generate and transmit the salt.
 *
 * This is safe for Layer 1 because the fingerprint's purpose is replay
 * detection (same token from a different device), not user disambiguation.
 * The `jti` + `sub` claims handle identity uniqueness.
 *
 * If Layer 2 adds a client salt mechanism, it can be added to compute()
 * as an optional parameter without breaking existing tokens.
 * ───────────────────────────────────────────────────────────────────────
 */

import type { Request } from 'express';
import { sha256, safeEqual, FingerprintMismatchError } from '@secureauth/core';

export type BindingMode = 'strict' | 'ua-only' | 'none';

export class DeviceFingerprint {
  /**
   * Computes a device fingerprint from the request.
   *
   * Modes:
   *   strict:  sha256(ip + userAgent) — rejects if either changes
   *   ua-only: sha256(userAgent)       — allows IP changes (mobile networks)
   *   none:    constant string "unbound" — disables fingerprinting
   *
   * Returns only the first 12 hex chars (48 bits of the hash).
   * This is enough for session-level fingerprinting while keeping the
   * token payload compact.
   *
   * @param req - Express request object.
   * @param mode - Binding mode.
   * @returns 12-character hex fingerprint string, or "unbound" in none mode.
   */
  static compute(req: Request, mode: BindingMode): string {
    if (mode === 'none') {
      return 'unbound';
    }

    const userAgent = req.headers['user-agent'] ?? 'unknown';

    if (mode === 'strict') {
      // In strict mode, include the client IP. This prevents token replay
      // from a different network but will cause issues for users on mobile
      // networks where the IP changes frequently.
      const ip = req.ip ?? req.socket.remoteAddress ?? 'unknown';
      return sha256(`${ip}${userAgent}`).substring(0, 12);
    }

    // ua-only mode: only user-agent string
    // This is the recommended default — it detects replay from a different
    // browser/device but tolerates IP changes (WiFi → cellular, VPN, etc.)
    return sha256(userAgent).substring(0, 12);
  }

  /**
   * Verifies that a request's fingerprint matches the one stored in the token.
   *
   * In "none" mode, this is a no-op (fingerprinting disabled).
   * Otherwise, computes the current fingerprint and compares it with the
   * token's `fp` claim.
   *
   * @param req - Current Express request.
   * @param tokenFp - The `fp` claim from the verified PASETO payload.
   * @param mode - Binding mode.
   * @throws {FingerprintMismatchError} If fingerprints don't match.
   */
  static verify(req: Request, tokenFp: string, mode: BindingMode): void {
    if (mode === 'none') {
      return;
    }

    const currentFp = DeviceFingerprint.compute(req, mode);

    // Use timing-safe comparison to prevent theoretical timing side-channels.
    // While practical risk is low (a valid Ed25519 signature is required before
    // this check runs), defense-in-depth is the right posture for an auth library.
    if (!safeEqual(currentFp, tokenFp)) {
      throw new FingerprintMismatchError();
    }
  }
}
