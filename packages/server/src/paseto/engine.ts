/**
 * PASETO v4.public Token Engine
 *
 * This module provides sign, verify, and decode operations for PASETO v4.public tokens.
 * It uses Ed25519 asymmetric signing: the server holds the private key to sign tokens,
 * and any service can verify using just the public key.
 *
 * IMPORTANT: PASETO v4.public tokens are signed but NOT encrypted. The payload is
 * readable by anyone who has the token. Never put sensitive data (emails, passwords,
 * personal info) in the payload.
 *
 * Dependencies:
 *   - `paseto` npm package (v3.x, by panva) — only sign/verify functions used
 *   - `node:crypto` — for key loading from hex-encoded DER
 */

import { V4 } from 'paseto';
import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import type { TokenPayload } from '@secureauth/core';
import { TokenExpiredError, TokenInvalidError, KeyLoadingError } from '@secureauth/core';
import { validatePayload } from './payload.js';

/**
 * Signs a payload and returns a PASETO v4.public token string.
 *
 * @param payload - The claims to embed. Must include jti, sub, exp, iat, nbf, fp, roles.
 * @param privateKey - Ed25519 private key as a KeyObject (use `loadPrivateKey()` to create one).
 * @returns PASETO v4.public token string: "v4.public.BASE64URL..."
 *
 * @throws {TokenInvalidError} If signing fails due to an invalid key or payload.
 *
 * IMPORTANT: Do NOT include sensitive data in the payload. PASETO v4.public signs
 * but does NOT encrypt the payload. Anyone with the token can decode it.
 */
export async function signToken(
  payload: TokenPayload,
  privateKey: KeyObject,
): Promise<string> {
  try {
    // We pass iat: false because we've already set our own `iat` claim in the payload.
    // The paseto library would otherwise overwrite it with its own timestamp.
    const token = await V4.sign(payload as unknown as Record<string, unknown>, privateKey, {
      iat: false,
    });
    return token;
  } catch (error: unknown) {
    // Never let raw library error messages leak to callers
    const message =
      error instanceof Error ? error.message : 'Unknown signing error';
    console.error('[SecureAuth] Token signing failed:', message);
    throw new TokenInvalidError('Failed to sign token');
  }
}

/**
 * Verifies a PASETO v4.public token's signature and time claims (exp, iat, nbf).
 *
 * The `paseto` library automatically validates:
 *   - Signature integrity (Ed25519)
 *   - `exp` claim (rejects if expired)
 *   - `iat` claim (rejects if in the future)
 *   - `nbf` claim (rejects if not yet valid)
 *
 * This function does NOT check the revocation list — that is RevocationService's job.
 *
 * @param token - The raw PASETO token string from the Authorization header.
 * @param publicKey - Ed25519 public key as a KeyObject.
 * @returns The decoded, verified TokenPayload.
 *
 * @throws {TokenExpiredError} If the token's `exp` claim is in the past.
 * @throws {TokenInvalidError} If the signature is invalid, token is malformed,
 *         or any time claim check fails (including `nbf` in the future).
 */
export async function verifyToken(
  token: string,
  publicKey: KeyObject,
): Promise<TokenPayload> {
  try {
    const decoded = await V4.verify(token, publicKey);

    // The paseto library returns a plain object. We validate its structure
    // to ensure all required claims are present with correct types.
    validatePayload(decoded);

    return decoded;
  } catch (error: unknown) {
    // Map paseto library errors to our custom error classes.
    // The library throws generic errors with messages like:
    //   "token is expired" — map to TokenExpiredError
    //   "token verification failed" — map to TokenInvalidError
    //   "token is not yet valid" — map to TokenInvalidError (nbf check)
    if (error instanceof TokenExpiredError) throw error;
    if (error instanceof TokenInvalidError) throw error;

    const message =
      error instanceof Error ? error.message : 'Unknown verification error';

    // Check if the error message indicates expiration
    if (message.toLowerCase().includes('expired')) {
      throw new TokenExpiredError();
    }

    // All other errors (bad signature, malformed, nbf in future, etc.)
    throw new TokenInvalidError(
      `Token verification failed: ${message}`,
    );
  }
}

/**
 * Decodes a PASETO token WITHOUT verifying the signature.
 *
 * WARNING: Use only for debugging or extracting `jti` for revocation on a token
 * you have ALREADY verified through other means. Never use this for authentication
 * decisions — an attacker can craft arbitrary payloads without a valid signature.
 *
 * @param token - A PASETO v4.public token string.
 * @returns Partial<TokenPayload> — whatever claims are in the payload (unverified).
 */
export function decodeTokenUnsafe(token: string): Partial<TokenPayload> {
  try {
    // PASETO v4.public format: "v4.public.<base64url-payload>.<base64url-signature>"
    // The payload is the third part (index 2 when split by ".")
    const parts = token.split('.');
    if (parts.length < 3 || parts[0] !== 'v4' || parts[1] !== 'public') {
      return {};
    }

    // The payload is base64url-encoded JSON concatenated with the Ed25519 signature.
    // In PASETO, the signed message is: header || base64url(payload || signature)
    // We need to decode the base64url content and extract the JSON payload.
    // The last 64 bytes of the decoded content are the Ed25519 signature.
    const payloadAndSig = parts[2] ?? '';
    const decoded = Buffer.from(payloadAndSig, 'base64url');

    // Ed25519 signature is 64 bytes at the end
    const ED25519_SIG_LENGTH = 64;
    if (decoded.length <= ED25519_SIG_LENGTH) {
      return {};
    }

    const jsonBytes = decoded.subarray(0, decoded.length - ED25519_SIG_LENGTH);
    const payload = JSON.parse(jsonBytes.toString('utf-8')) as Partial<TokenPayload>;
    return payload;
  } catch {
    // If anything fails during decoding, return empty — this is a best-effort function
    return {};
  }
}

/**
 * Loads an Ed25519 private key from a hex-encoded DER string.
 *
 * The hex string should be a PKCS#8 DER encoding of the private key,
 * as produced by `generateEd25519KeyPair()` in `keygen.ts`.
 *
 * @param hexKey - PKCS#8 DER-encoded private key as a hex string.
 * @returns A Node.js KeyObject suitable for `signToken()`.
 *
 * @throws {KeyLoadingError} If the hex is invalid or the key is not Ed25519.
 */
export function loadPrivateKey(hexKey: string): KeyObject {
  try {
    const key = createPrivateKey({
      key: Buffer.from(hexKey, 'hex'),
      format: 'der',
      type: 'pkcs8',
    });

    // Verify this is actually an Ed25519 key, not RSA, P-256, etc.
    // PASETO v4.public requires Ed25519. A non-Ed25519 key would load
    // successfully here but fail with an opaque error during V4.sign().
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new KeyLoadingError(
        `Expected Ed25519 private key, got ${key.asymmetricKeyType ?? 'unknown'} key. ` +
        'PASETO v4.public requires Ed25519 keys.',
      );
    }

    return key;
  } catch (error: unknown) {
    if (error instanceof KeyLoadingError) throw error;
    const message =
      error instanceof Error ? error.message : 'Unknown key error';
    throw new KeyLoadingError(
      `Failed to load private key: ${message}`,
    );
  }
}

/**
 * Loads an Ed25519 public key from a hex-encoded DER string.
 *
 * The hex string should be an SPKI DER encoding of the public key,
 * as produced by `generateEd25519KeyPair()` in `keygen.ts`.
 *
 * @param hexKey - SPKI DER-encoded public key as a hex string.
 * @returns A Node.js KeyObject suitable for `verifyToken()`.
 *
 * @throws {KeyLoadingError} If the hex is invalid or the key is not Ed25519.
 */
export function loadPublicKey(hexKey: string): KeyObject {
  try {
    const key = createPublicKey({
      key: Buffer.from(hexKey, 'hex'),
      format: 'der',
      type: 'spki',
    });

    // Verify this is actually an Ed25519 key.
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new KeyLoadingError(
        `Expected Ed25519 public key, got ${key.asymmetricKeyType ?? 'unknown'} key. ` +
        'PASETO v4.public requires Ed25519 keys.',
      );
    }

    return key;
  } catch (error: unknown) {
    if (error instanceof KeyLoadingError) throw error;
    const message =
      error instanceof Error ? error.message : 'Unknown key error';
    throw new KeyLoadingError(
      `Failed to load public key: ${message}`,
    );
  }
}
