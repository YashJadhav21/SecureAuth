/**
 * Ed25519 Key Pair Generation
 *
 * Generates an Ed25519 keypair using Node.js native crypto.
 * Returns both keys as DER-encoded hex strings, ready to store in environment variables.
 *
 * Output format:
 *   privateKey: PKCS#8 DER hex — for crypto.createPrivateKey({ format: 'der', type: 'pkcs8' })
 *   publicKey:  SPKI DER hex   — for crypto.createPublicKey({ format: 'der', type: 'spki' })
 */

import { generateKeyPairSync } from 'node:crypto';

/**
 * Generates a fresh Ed25519 keypair.
 *
 * Ed25519 is the signing algorithm used by PASETO v4.public.
 * It provides fast, constant-time, deterministic signatures with
 * no malleability attacks — the standard choice for modern token signing.
 *
 * @returns Object with `privateKey` and `publicKey` as hex-encoded DER strings.
 *
 * @example
 * ```typescript
 * const { privateKey, publicKey } = generateEd25519KeyPair();
 * // Store in .env:
 * // PASETO_PRIVATE_KEY=302e020100300506032b657004220420...
 * // PASETO_PUBLIC_KEY=302a300506032b6570032100...
 * ```
 */
export function generateEd25519KeyPair(): {
  privateKey: string;
  publicKey: string;
} {
  const keyPair = generateKeyPairSync('ed25519', {
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'der',
    },
    publicKeyEncoding: {
      type: 'spki',
      format: 'der',
    },
  });

  return {
    privateKey: Buffer.from(keyPair.privateKey).toString('hex'),
    publicKey: Buffer.from(keyPair.publicKey).toString('hex'),
  };
}
