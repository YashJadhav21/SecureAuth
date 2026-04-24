#!/usr/bin/env tsx

/**
 * Key Generation CLI
 *
 * Generates an Ed25519 keypair for PASETO v4.public token signing.
 * Outputs env var lines to stdout, ready to paste into .env
 *
 * Usage:
 *   npm run keygen
 *   npx tsx scripts/keygen.ts
 */

import { generateEd25519KeyPair } from '../packages/server/src/paseto/keygen.js';

const { privateKey, publicKey } = generateEd25519KeyPair();

console.log(`# SecureAuth Ed25519 Key Pair`);
console.log(`# Generated at ${new Date().toISOString()}`);
console.log(`# Add these to your .env file. Never commit them.`);
console.log(``);
console.log(`PASETO_PRIVATE_KEY=${privateKey}`);
console.log(`PASETO_PUBLIC_KEY=${publicKey}`);
