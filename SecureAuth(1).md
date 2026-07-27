# SecureAuth SDK — Complete Project Documentation

> **Project Type:** Final Year BTech Project + Open Source Library  
> **Domain:** Application Security / Developer Tooling  
> **Stack:** Node.js (TypeScript), Redis, WebAuthn, PASETO v4  
> **Target:** Web developers who need secure auth + encrypted storage without a PhD in cryptography

---

## Table of Contents

1. [Project Summary](#1-project-summary)
2. [Problem Statement](#2-problem-statement)
3. [What Exists Today (Competitive Landscape)](#3-what-exists-today-competitive-landscape)
4. [Project Architecture Overview](#4-project-architecture-overview)
5. [Layer 1 — PASETO Token Engine](#5-layer-1--paseto-token-engine)
6. [Layer 2 — WebAuthn PRF Encryption](#6-layer-2--webauthn-prf-encryption)
7. [How the Two Layers Combine](#7-how-the-two-layers-combine)
8. [Complete User Flows](#8-complete-user-flows)
9. [Complete Workflow (Developer Integration Flow)](#9-complete-workflow-developer-integration-flow)
10. [API Design](#10-api-design)
11. [Database & Storage Schema](#11-database--storage-schema)
12. [Security Model](#12-security-model)
13. [Attack Demonstrations (Report Section)](#13-attack-demonstrations-report-section)
14. [Free Tools & Tech Stack (No Paid Services)](#14-free-tools--tech-stack-no-paid-services)
15. [Project Modules & Timeline](#15-project-modules--timeline)
16. [Demo Application — ZeroNote](#16-demo-application--zeronote)
17. [OSS Publishing Plan](#17-oss-publishing-plan)
18. [BTech Report Outline](#18-btech-report-outline)
19. [Risks & Mitigations](#19-risks--mitigations)
20. [Glossary](#20-glossary)

---

## 1. Project Summary

**SecureAuth SDK** is an open-source TypeScript library that gives web developers two things in a single `npm install`:

1. **Stateful PASETO v4 authentication** — a modern, secure alternative to JWT, with built-in token revocation, short-lived access tokens, opaque refresh tokens, and device binding. Solves the #1 JWT problem: you cannot log someone out of a stateless JWT system without a workaround.

2. **WebAuthn PRF-based end-to-end encryption** — a mechanism where a user's passkey (Face ID, Touch ID, Windows Hello, or a security key) is used to derive a unique AES-256-GCM encryption key, entirely on the client side. The server stores only ciphertext. The server cannot read user data even if the database is fully compromised.

These two layers activate together at login. A user authenticates with their passkey → receives a short-lived PASETO token → and simultaneously derives their personal encryption key from the same passkey gesture. No passwords. No plaintext secrets stored server-side.

**The one-line pitch:** *"Passwordless login + client-side encryption, in one library, for any Node.js app."*

---

## 2. Problem Statement

### 2.1 Problems with JWT (JSON Web Tokens)

JWT is the dominant authentication token format used in web applications today. It has fundamental, well-documented security flaws:

| Problem | What It Means | Real-World Impact |
|---|---|---|
| No revocation | Once issued, a JWT is valid until it expires. You cannot invalidate it. | A stolen token or a user who logs out is still "logged in" for the token's lifetime. |
| Algorithm confusion | The `alg` header can be manipulated by attackers to switch from RS256 to none or HS256. | Attackers bypass signature verification entirely. CVE-2022-21449 affected Java, for example. |
| Sensitive payload exposure | JWT payload is Base64-encoded, not encrypted. Anyone can decode it. | Developers accidentally put emails, roles, or internal IDs in the payload — all readable. |
| Long expiry = long risk window | Developers set 7-day or 30-day expiry for convenience. | A stolen token is a valid credential for weeks. |
| Secret key mismanagement | The signing secret lives in a `.env` file with no rotation. | Leaked `.env` = every issued token is compromised. |

### 2.2 Problems with Current Auth-Plus-Encryption Approaches

If a developer today wants to build an app where the server cannot read user data (zero-knowledge architecture), their options are:

- Build it from scratch (requires deep cryptographic knowledge, 3–6 months minimum)
- Use a paid service like Bitwarden Secrets Manager or 1Password
- Use age/gpg for file-level encryption (not suitable for web app data)
- Stitch together 5–6 separate libraries with no guide on how they connect

There is no OSS library that combines authentication + client-side encryption in a single coherent SDK designed for web developers.

### 2.3 The Gap This Project Fills

```
What exists:            paseto (low-level primitives only)
                        @simplewebauthn (WebAuthn ceremony, no encryption layer)
                        jose (JWT/JWE, not PASETO)

What doesn't exist:     A batteries-included SDK that:
                        → Issues + revokes PASETO tokens out of the box
                        → Handles the full refresh token flow
                        → Derives encryption keys from passkeys via PRF
                        → Works with a simple npm install + 20 lines of code
```

---

## 3. What Exists Today (Competitive Landscape)

| Tool | What it does | Why it's not enough |
|---|---|---|
| `jsonwebtoken` (npm) | Signs and verifies JWTs | All the problems in §2.1. No revocation. |
| `jose` (npm) | Full JOSE spec (JWS, JWE, JWT) | Complex, no PASETO, no session management. |
| `paseto` / `paseto-ts` (npm) | Low-level PASETO sign/verify | No session management, no revocation, archived/low maintenance. |
| `@simplewebauthn/server` | WebAuthn ceremony handling | Auth only — no encryption, no token management. |
| `better-auth` | Auth framework for Node.js | Uses JWT internally, no zero-knowledge encryption layer. |
| `lucia-auth` | Session-based auth | Session cookies, no PASETO, no encryption. |
| Bitwarden / 1Password SDK | Secret management | Paid/complex, not a web app auth library. |
| Hanko | Self-hostable passkey auth | Auth only, no data encryption layer, heavier deployment. |

**Conclusion:** Nothing in the ecosystem combines PASETO auth + WebAuthn PRF encryption in a single developer-friendly SDK. This is the gap.

---

## 4. Project Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        CLIENT (Browser)                         │
│                                                                 │
│  ┌──────────────────┐      ┌───────────────────────────────┐   │
│  │  WebAuthn layer  │      │     App UI layer              │   │
│  │  (passkey login) │      │  (reads/writes encrypted data)│   │
│  └────────┬─────────┘      └──────────────┬────────────────┘   │
│           │  PRF output                   │ AES-256-GCM         │
│           ▼                               ▼                     │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │              SecureAuth SDK — Browser Module             │   │
│  │   HKDF key derivation  │  Encrypt/Decrypt  │  Token mgmt│   │
│  └──────────────────────────────────────────────────────────┘   │
│                           │ HTTPS                               │
└───────────────────────────┼─────────────────────────────────────┘
                            │
┌───────────────────────────┼─────────────────────────────────────┐
│                    SERVER (Node.js)                              │
│                           │                                     │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │           SecureAuth SDK — Server Module                 │   │
│  │  PASETO v4 issue  │  Verify  │  Revoke  │  Refresh flow  │   │
│  └───────────────────┬──────────────────┬───────────────────┘   │
│                      │                  │                       │
│           ┌──────────▼──────┐  ┌────────▼──────────┐           │
│           │  PostgreSQL /   │  │     Redis          │           │
│           │  SQLite         │  │  (token store +    │           │
│           │  (users,        │  │   revocation list) │           │
│           │  ciphertext)    │  └───────────────────┘           │
│           └─────────────────┘                                   │
└─────────────────────────────────────────────────────────────────┘
```

### Key design principles

- **Zero-knowledge server:** The server never sees plaintext user data. It stores ciphertext that only the client can decrypt.
- **Stateful revocation:** PASETO tokens are stateless by design, but the SDK maintains a Redis-based revocation list keyed by token `jti` (unique token ID). This makes instant logout possible.
- **No passwords in the happy path:** When PRF is supported by the browser and authenticator, keys are derived from the passkey hardware — no password is ever typed or stored.
- **Graceful fallback:** When PRF is not supported (older browsers, some iOS versions), the SDK falls back to Argon2id password-based key derivation. Same API, different internal path.
- **Framework-agnostic:** The server module works with Express, Fastify, Hono, or any Node.js HTTP layer.

---

## 5. Layer 1 — PASETO Token Engine

### 5.1 What is PASETO?

PASETO (Platform-Agnostic Security Tokens) is a secure alternative to JWT, designed to fix JWT's algorithmic flexibility problem. Where JWT lets the token header specify *which* algorithm to use (enabling attacks), PASETO bakes the algorithm into the version:

| Version | Signing Algorithm | Use Case |
|---|---|---|
| v3.local | AES-256-CTR + HMAC-SHA384 | Symmetric (shared secret) |
| v4.local | XChaCha20-Poly1305 | Symmetric (shared secret) — **recommended for sessions** |
| v4.public | Ed25519 | Asymmetric (public/private key) — **used in this project** |

This project uses **PASETO v4.public**. The server holds an Ed25519 private key to sign tokens. Any service can verify tokens using just the public key. No algorithm confusion is possible because the algorithm is non-negotiable.

### 5.2 Token Structure

A PASETO v4.public token looks like:

```
v4.public.BASE64URL(payload).BASE64URL(footer)
```

The payload is a JSON object, signed (not encrypted, but tamper-proof):

```json
{
  "jti": "01J8X5K2P3Q4R5S6T7U8V9W0XY",
  "sub": "user_01J8X5K2",
  "iat": "2025-09-01T10:00:00Z",
  "exp": "2025-09-01T10:15:00Z",
  "nbf": "2025-09-01T10:00:00Z",
  "fp":  "a3b4c5d6e7f8",
  "roles": ["user"]
}
```

- `jti` — unique token ID, used for revocation lookup in Redis
- `sub` — user ID
- `fp` — device fingerprint (hashed user-agent + IP), used for binding
- `exp` — **15 minutes** from issuance (configurable, minimum 5 min)

### 5.3 Refresh Token Design

The refresh token is **not** a PASETO token. It is a cryptographically random 256-bit opaque string stored in Redis:

```
Key:   refresh:{token_hash}
Value: { userId, deviceId, issuedAt, expiresAt }
TTL:   7 days (configurable)
```

This means:
- If Redis is flushed, all users are logged out (safe default)
- Refresh tokens can be targeted for revocation (revoke one device without logging out all devices)
- The client never knows the user's identity from the refresh token alone

### 5.4 Token Revocation via Redis

When a user logs out, the access token's `jti` is written to Redis:

```
Key:   revoked:{jti}
Value: 1
TTL:   remaining lifetime of the token
```

On every request, after signature verification, the SDK checks if the `jti` exists in Redis. If it does, the request is rejected with `401 Unauthorized`. The check is O(1) — a single Redis `EXISTS` call — fast enough to add to every request.

When the token naturally expires, its Redis revocation entry also expires (TTL-matched). No background cleanup needed.

### 5.5 Device Binding

The token payload includes a device fingerprint:

```typescript
const fingerprint = sha256(
  request.headers['user-agent'] + 
  request.ip +
  clientProvidedSalt  // sent during login, stored in token
);
```

On every request, the fingerprint in the token is compared to the fingerprint computed from the current request. A mismatch (different device or IP) causes rejection. This prevents token replay attacks where an attacker extracts a token from one device and uses it from another.

> **Note:** IP-based binding can be disabled for users on mobile networks where IPs change frequently. The SDK exposes a `bindingMode: 'strict' | 'ua-only' | 'none'` option.

---

## 6. Layer 2 — WebAuthn PRF Encryption

### 6.1 What is WebAuthn PRF?

WebAuthn PRF (Pseudo-Random Function) is an extension to the WebAuthn specification (Level 3) that allows a relying party (your server) to request a pseudo-random output from the user's authenticator during authentication.

The critical property: **for a given authenticator + credential + salt combination, the PRF always outputs the same 32 bytes.** This output is:
- Deterministic (same input = same output, every time)
- Unique per credential (different passkeys produce different outputs)
- Hardware-bound (cannot be extracted from the authenticator)
- Never transmitted to the server (stays in browser memory)

This makes it a perfect source for deriving an encryption key.

### 6.2 Key Derivation Flow

```
Passkey gesture (Face ID / Touch ID / Windows Hello)
        │
        ▼
WebAuthn PRF extension → 32-byte PRF output
        │
        ▼
HKDF (SHA-256, salt=userId, info="secureauth-v1")
        │
        ▼
AES-256-GCM key (32 bytes, lives in browser memory only)
        │
        ▼
Used to encrypt/decrypt user data before it leaves the browser
```

HKDF (HMAC-based Key Derivation Function) is used to stretch and domain-separate the PRF output into a final key. This is implemented using the browser's built-in **Web Crypto API** — no external library needed.

### 6.3 What "Zero Knowledge" Means Here

- The user registers a passkey → the server stores the WebAuthn credential (public key, credential ID) — standard stuff
- When the user saves data (e.g., a note), the app calls `secureauth.encrypt(data)` on the client
- The SDK uses the in-memory AES key to encrypt the data
- Only the ciphertext (`iv + ciphertext + authTag`) reaches the server
- The server stores it in the database
- Even if an attacker gets full database access: they see random bytes they cannot decrypt
- The AES key never leaves the browser

### 6.4 Browser Support Reality

| Browser | Platform | PRF support |
|---|---|---|
| Chrome 116+ / 132+ | Windows / macOS | ✅ Full support |
| Safari 18+ | macOS / iOS 18.4+ | ✅ Full support (iCloud Keychain) |
| Firefox 139+ | Windows / macOS | ✅ Full support (Windows Hello / Keychain) |
| Edge 116+ | Windows | ✅ Full support |

### 6.5 Fallback Mode (Free, No Hardware Required)

While modern browsers fully support PRF, older versions or un-synced hardware keys might not. The SDK includes a password-based fallback:

```
User enters a "vault password" (separate from login password)
        │
        ▼
Argon2id (memory: 64MB, iterations: 3, parallelism: 1)
        │
        ▼
AES-256-GCM key (same interface as PRF path)
```

The developer API is identical whether PRF or fallback is used. The SDK detects browser capability and switches paths automatically. For the BTech project and demos, **this fallback means you can develop and demonstrate everything without a hardware security key or specific device**.

---

## 7. How the Two Layers Combine

The magic of this combined approach is that both layers activate from a single user action: the passkey authentication gesture.

```
User taps "Login with Passkey"
        │
        ├──────────────────────────────────────────────────────┐
        │                                                      │
        ▼ (Layer 1)                                            ▼ (Layer 2)
Server verifies WebAuthn                             Browser requests PRF
assertion, issues PASETO                             output from authenticator
access token + refresh token                                   │
        │                                             HKDF → AES key
        │                                             (stays in memory)
        ▼
PASETO token sent in                         AES key used for all
Authorization header                         client-side encryption
for all API calls                            going forward

        └──────────────────────────────────────────────────────┘
                           Single login, both layers ready
```

**One login ceremony, two capabilities unlocked simultaneously.** The developer doesn't need to think about coordinating them — the SDK handles it.

---

## 8. Complete User Flows

### 8.1 New User Registration Flow

```
1.  User visits the app and clicks "Create Account"

2.  App calls: secureauth.register({ username: "alice@example.com" })

3.  SDK calls server: POST /auth/register/begin
    ← Server returns WebAuthn registration options (challenge, rp info)

4.  SDK calls browser: navigator.credentials.create({
        publicKey: registrationOptions,
        extensions: { prf: { eval: { first: serverSalt } } }  // PRF request
    })

5.  Browser prompts user: "Save a passkey for example.com?"
    User uses Face ID / Touch ID / Windows Hello / PIN

6.  Browser returns:
    - WebAuthn credential (public key, credential ID)
    - PRF output (32 bytes) — IF the device supports PRF

7.  SDK sends to server: POST /auth/register/complete
    { credential, userId, prfSupported: true/false }

8.  Server stores:
    - User record in database
    - WebAuthn credential (credentialId, publicKey, counter)
    - prfSupported flag

9.  Server issues first PASETO access token + refresh token

10. If PRF supported:
    - SDK derives AES key from PRF output using HKDF
    - Stores encrypted key handle in localStorage (encrypted with PRF output)
    - User is fully enrolled: passwordless login + encryption ready

    If PRF NOT supported:
    - SDK prompts: "Create a vault password for encrypted storage"
    - User enters vault password
    - SDK derives AES key using Argon2id
    - User enrolled with password-based encryption fallback
```

### 8.2 Returning User Login Flow

```
1.  User visits the app and clicks "Login"

2.  App calls: secureauth.login()

3.  SDK calls server: POST /auth/login/begin
    ← Server returns WebAuthn authentication options (challenge, allowCredentials)

4.  SDK calls browser: navigator.credentials.get({
        publicKey: authOptions,
        extensions: { prf: { eval: { first: serverSalt } } }
    })

5.  Browser prompts user for passkey gesture
    (Face ID / Touch ID / Windows Hello)

6.  Browser returns:
    - WebAuthn assertion (signed challenge, counter)
    - PRF output (if supported)

7.  SDK sends to server: POST /auth/login/complete
    { assertion }

8.  Server verifies:
    a. Signature on the assertion (using stored public key)
    b. Counter increment (replay attack detection)
    c. Challenge matches (CSRF protection)

9.  On success, server:
    - Issues PASETO access token (15 min TTL)
    - Issues opaque refresh token (7 days TTL, stored in Redis)
    - Returns both to SDK

10. SDK on client:
    - Stores access token in memory (NOT localStorage)
    - Stores refresh token in httpOnly cookie (set by server)
    - Derives AES key from PRF output (or prompts for vault password)
    - Stores AES key in memory

11. User is now logged in:
    - API calls use PASETO token in Authorization header
    - Data writes are encrypted with AES key before leaving browser
    - Data reads are decrypted after arriving from server
```

### 8.3 Authenticated API Request Flow

```
1.  App makes a data request:
    secureauth.get("/api/notes/123")

2.  SDK attaches access token:
    GET /api/notes/123
    Authorization: Bearer v4.public.eyJ...

3.  Server middleware (secureauth.verify()):
    a. Parses and verifies PASETO token signature
    b. Checks token expiry (exp claim)
    c. Checks Redis: does revoked:{jti} exist?
       → If yes: 401 Unauthorized
       → If no: continue
    d. Verifies device fingerprint (fp claim vs current request)
    e. Attaches decoded payload to request context

4.  Route handler runs, returns encrypted note from DB:
    { id: 123, ciphertext: "abc123...", iv: "xyz..." }

5.  SDK on client decrypts with in-memory AES key:
    const plaintext = await secureauth.decrypt(response.ciphertext, response.iv)

6.  App receives plaintext note content
```

### 8.4 Token Refresh Flow

```
1.  Access token approaches expiry (or a 401 is received)

2.  SDK automatically (no user action needed):
    POST /auth/refresh
    Cookie: refresh_token=opaque_string  (httpOnly, sent automatically)

3.  Server:
    a. Looks up refresh token hash in Redis
    b. Verifies it exists and hasn't expired
    c. Checks it hasn't been revoked
    d. Issues new PASETO access token
    e. Rotates refresh token (old one deleted, new one issued)

4.  SDK updates in-memory access token
    User never experiences a logout
```

### 8.5 Logout Flow

```
1.  User clicks "Logout"

2.  App calls: secureauth.logout()

3.  SDK sends: POST /auth/logout
    Authorization: Bearer v4.public.eyJ...

4.  Server:
    a. Extracts jti from token
    b. Writes to Redis: SET revoked:{jti} 1 EX {remaining_ttl_seconds}
    c. Deletes refresh token from Redis
    d. Clears httpOnly cookie

5.  SDK on client:
    a. Clears access token from memory
    b. Clears AES encryption key from memory

6.  User is fully logged out. The PASETO token is now on the revocation
    list and will be rejected if replayed, even within its 15-min window.
```

### 8.6 Multi-Device Flow

```
Device A (logged in) + Device B (new device login):

1.  User logs in on Device B with their passkey
    (passkey syncs via iCloud Keychain / Google Password Manager)

2.  Server issues separate PASETO token for Device B
    with Device B's fingerprint

3.  Device A and Device B have independent tokens
    with independent revocation entries in Redis

4.  User logs out of Device B only:
    → Device B's refresh token revoked in Redis
    → Device A's session unaffected

5.  User logs out of ALL devices (e.g., "suspicious activity"):
    → All refresh tokens for userId deleted from Redis
    → All active access tokens for userId added to revocation list
       (requires storing active jtis per user — optional feature)
```

---

## 9. Complete Workflow (Developer Integration Flow)

This section shows how a developer *using* SecureAuth SDK would integrate it into their own app.

### 9.1 Installation

```bash
npm install secureauth-sdk ioredis
```

Redis is the only infrastructure dependency. It can be run free locally or via free-tier cloud providers (details in §14).

### 9.2 Server Setup

```typescript
import { SecureAuth } from 'secureauth-sdk/server';
import { createClient } from 'ioredis';
import express from 'express';

const redis = createClient({ url: process.env.REDIS_URL });

const auth = new SecureAuth({
  redis,
  rpId: 'example.com',                   // your domain
  rpName: 'My App',
  origin: 'https://example.com',
  tokenTTL: 15 * 60,                     // 15 minutes
  refreshTTL: 7 * 24 * 60 * 60,          // 7 days
  bindingMode: 'ua-only',                // 'strict' | 'ua-only' | 'none'
  keys: {
    private: process.env.PASETO_PRIVATE_KEY,  // Ed25519 private key (hex)
    public:  process.env.PASETO_PUBLIC_KEY,   // Ed25519 public key (hex)
  }
});

const app = express();

// Mount auth routes (register, login, logout, refresh)
app.use('/auth', auth.router());

// Protect any route
app.get('/api/notes', auth.verify(), async (req, res) => {
  const userId = req.auth.sub;           // decoded from PASETO token
  const notes = await db.query(
    'SELECT id, ciphertext, iv FROM notes WHERE user_id = $1', [userId]
  );
  res.json(notes);                       // send ciphertext — server never decrypts
});
```

### 9.3 Client Setup

```typescript
import { SecureAuthClient } from 'secureauth-sdk/client';

const auth = new SecureAuthClient({
  serverUrl: 'https://example.com',
  fallback: 'argon2',                    // 'argon2' | 'none'
});

// Register new user
const result = await auth.register({ username: 'alice@example.com' });
// result.prfSupported: true/false

// Login
await auth.login();
// After this call:
// - auth.token contains the PASETO access token (in memory)
// - auth.cryptoReady is true
// - auth.encryptionMode: 'prf' | 'argon2'

// Encrypt data before sending to server
const { ciphertext, iv } = await auth.encrypt(JSON.stringify(noteContent));

// Decrypt data received from server
const plaintext = await auth.decrypt(ciphertext, iv);

// Authenticated fetch (token auto-attached, auto-refreshed)
const response = await auth.fetch('/api/notes');

// Logout
await auth.logout();
// Clears token + AES key from memory
```

### 9.4 Key Generation (One-Time Setup)

```bash
npx secureauth keygen
# Output:
# PASETO_PRIVATE_KEY=302e020100300506032b657004220420...
# PASETO_PUBLIC_KEY=302a300506032b6570032100...
# Add these to your .env file
```

### 9.5 Database Schema for a Zero-Knowledge App

```sql
-- Users table
CREATE TABLE users (
  id          TEXT PRIMARY KEY,          -- nanoid
  username    TEXT UNIQUE NOT NULL,
  created_at  TIMESTAMP DEFAULT NOW()
);

-- WebAuthn credentials (can have multiple per user)
CREATE TABLE credentials (
  id              TEXT PRIMARY KEY,      -- base64url credential ID
  user_id         TEXT REFERENCES users(id),
  public_key      BYTEA NOT NULL,        -- COSE-encoded public key
  counter         INTEGER DEFAULT 0,
  device_type     TEXT,                  -- 'platform' | 'cross-platform'
  prf_supported   BOOLEAN DEFAULT FALSE,
  created_at      TIMESTAMP DEFAULT NOW()
);

-- Encrypted user data (zero-knowledge: server sees only ciphertext)
CREATE TABLE notes (
  id          TEXT PRIMARY KEY,
  user_id     TEXT REFERENCES users(id),
  ciphertext  TEXT NOT NULL,             -- AES-256-GCM encrypted JSON
  iv          TEXT NOT NULL,             -- 12-byte IV (base64url)
  auth_tag    TEXT NOT NULL,             -- GCM authentication tag
  updated_at  TIMESTAMP DEFAULT NOW()
);
```

---

## 10. API Design

### 10.1 Server-Side Auth Endpoints

| Method | Path | Description | Auth Required |
|---|---|---|---|
| POST | `/auth/register/begin` | Start passkey registration, get challenge | No |
| POST | `/auth/register/complete` | Complete registration, store credential | No |
| POST | `/auth/login/begin` | Start passkey login, get challenge | No |
| POST | `/auth/login/complete` | Verify assertion, issue tokens | No |
| POST | `/auth/refresh` | Refresh access token using refresh cookie | Refresh cookie |
| POST | `/auth/logout` | Revoke token + refresh token | PASETO token |
| POST | `/auth/logout/all` | Revoke all sessions for user | PASETO token |
| GET  | `/auth/sessions` | List active sessions | PASETO token |

### 10.2 Server SDK Methods

| Method | Signature | Description |
|---|---|---|
| `auth.verify()` | Express middleware | Validates PASETO token on every request |
| `auth.router()` | Returns Router | Mounts all auth endpoints |
| `auth.revokeUser(userId)` | `Promise<void>` | Revokes all sessions for a user |
| `auth.generateKeys()` | `Promise<KeyPair>` | Generates Ed25519 keypair |

### 10.3 Client SDK Methods

| Method | Signature | Description |
|---|---|---|
| `auth.register(opts)` | `Promise<RegisterResult>` | Full passkey registration |
| `auth.login()` | `Promise<LoginResult>` | Full passkey login + key derivation |
| `auth.logout()` | `Promise<void>` | Logout + clear keys from memory |
| `auth.encrypt(data)` | `Promise<EncryptResult>` | AES-256-GCM encrypt a string |
| `auth.decrypt(ct, iv)` | `Promise<string>` | AES-256-GCM decrypt |
| `auth.fetch(url, opts)` | `Promise<Response>` | Authenticated fetch with auto-refresh |
| `auth.isLoggedIn` | `boolean` | Whether user has valid session |
| `auth.cryptoReady` | `boolean` | Whether AES key is derived and ready |

---

## 11. Database & Storage Schema

### 11.1 Redis Key Schema

```
# Active refresh tokens
refresh:{sha256(token)}     →  { userId, deviceId, issuedAt, expiresAt }   TTL: 7 days

# Revoked access tokens (by jti)
revoked:{jti}               →  1                                            TTL: remaining token lifetime

# Active sessions per user (for "logout all")
sessions:{userId}           →  SET of { jti, deviceId, issuedAt }          No TTL (managed manually)

# WebAuthn challenges (short-lived)
challenge:{userId}          →  base64url(challenge)                         TTL: 5 minutes

# Rate limiting (brute force protection)
ratelimit:{ip}:{action}     →  attempt count                               TTL: 15 minutes
```

### 11.2 Storage Locations Summary

| Data | Where stored | Encrypted? | Who can read |
|---|---|---|---|
| User's plaintext data | Never stored | N/A | N/A |
| User's encrypted data | PostgreSQL/SQLite | Yes (AES-256-GCM) | Client only |
| WebAuthn public key | PostgreSQL/SQLite | No (public key, safe) | Server + client |
| PASETO private key | Server env var | No (protect with OS) | Server only |
| AES encryption key | Browser memory | N/A (ephemeral) | Client only |
| Refresh token | Redis + httpOnly cookie | No (random opaque) | Server only |
| Revocation list | Redis | No | Server only |

---

## 12. Security Model

### 12.1 Threat Model

| Threat | Mitigation |
|---|---|
| Database breach | Ciphertext only — AES-256-GCM. No useful data exposed. |
| Stolen PASETO token | Revocation via Redis jti check. Device binding rejects replay from different device. 15-min TTL limits window. |
| Algorithm confusion attack | PASETO v4 has no algorithm field. Ed25519 is hardcoded. Attack impossible by design. |
| Token replay (same device) | jti is unique per token. Revoked on logout. |
| Refresh token theft | Refresh token is httpOnly cookie (JS cannot read it). Rotated on every use. |
| Brute force login | Rate limiting via Redis. WebAuthn is phishing-resistant by design (no password to brute force). |
| Phishing | WebAuthn binds credentials to the exact origin (rpId). A phishing site cannot use your passkey. |
| MITM attack | WebAuthn challenge is signed by hardware. PASETO token is over HTTPS. |
| Server-side key extraction | AES key derived client-side, never sent to server. Server cannot extract it. |
| Weak passkey PIN | Authenticator rate-limiting handles this (device lockout after N failures). |

### 12.2 Cryptographic Choices Explained

| Algorithm | Why chosen |
|---|---|
| Ed25519 | Fast, secure, constant-time. No malleability attacks. PASETO v4 standard. |
| XChaCha20-Poly1305 | Used internally by PASETO v4.local. Stream cipher, fast, secure. |
| HKDF-SHA256 | Standard KDF for expanding PRF output. Domain-separable, well-analyzed. |
| AES-256-GCM | Industry standard for symmetric authenticated encryption. Native Web Crypto API support. |
| Argon2id | Best-in-class password KDF. Memory-hard (GPU-resistant). OWASP recommended. |

### 12.3 What This Project Does NOT Claim

- It does not protect against a compromised client device (if malware runs in the browser, it can read memory)
- It does not protect the PASETO private key if the server is fully compromised (key rotation procedure is documented but not automated in v1)
- It does not provide post-quantum security (Ed25519 and AES-256 are not PQC-safe, but this is an accepted limitation for 2025)

---

## 13. Attack Demonstrations (Report Section)

This section describes demonstrations you can build to include in your BTech report and viva. These are working attack demos that show real JWT vulnerabilities, followed by showing your system prevents them.

### Demo 1 — JWT Algorithm Confusion Attack

**Setup:** A simple Express server using `jsonwebtoken`, issuing RS256 tokens.

**Attack:**
```bash
# 1. Get a valid JWT
TOKEN=$(curl -s -X POST http://localhost:3000/login -d '{"user":"alice"}' | jq -r .token)

# 2. Decode the header
echo $TOKEN | cut -d. -f1 | base64 -d
# {"alg":"RS256","typ":"JWT"}

# 3. Craft a forged token with alg:none
FORGED_HEADER=$(echo '{"alg":"none","typ":"JWT"}' | base64 | tr '+/' '-_' | tr -d '=')
FORGED_PAYLOAD=$(echo '{"sub":"admin","role":"superadmin"}' | base64 | tr '+/' '-_' | tr -d '=')
FORGED_TOKEN="$FORGED_HEADER.$FORGED_PAYLOAD."

# 4. Use the forged token
curl -H "Authorization: Bearer $FORGED_TOKEN" http://localhost:3000/admin
# Result: 200 OK — attacker is now admin
```

**Mitigation:** With SecureAuth SDK using PASETO v4.public, the same forged token returns 401 because PASETO has no `alg` field — the algorithm is hardcoded.

---

### Demo 2 — JWT Cannot Be Revoked

**Setup:** Standard JWT app. User logs out. Token is still valid.

**Attack:**
```bash
# 1. Login and get token
TOKEN=$(curl -s -X POST http://localhost:3000/login | jq -r .token)

# 2. "Logout" (server deletes session record, but token still valid)
curl -X POST http://localhost:3000/logout -H "Authorization: Bearer $TOKEN"

# 3. Use the token AFTER logout
curl -H "Authorization: Bearer $TOKEN" http://localhost:3000/profile
# Result: 200 OK — user is "logged out" but token still works
```

**Mitigation:** SecureAuth writes the `jti` to Redis on logout. The same request returns 401 because `revoked:{jti}` exists in Redis.

---

### Demo 3 — JWT Sensitive Payload Exposure

**Setup:** A JWT containing user email and role.

**Attack:**
```bash
# 1. Any person who has the token (or steals it from localStorage)
TOKEN="eyJhbGciOiJIUzI1NiJ9.eyJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.sig"

# 2. Decode payload (no key needed)
echo $TOKEN | cut -d. -f2 | base64 -d
# {"email":"alice@example.com","role":"admin"}
```

**Mitigation:** PASETO v4.public tokens have the same property (payload is readable), but SecureAuth guidance and docs explicitly show what NOT to put in the payload, and offers v4.local (encrypted payload) for sensitive claims.

---

### Demo 4 — Zero-Knowledge Encryption Demo (Your Killer Demo)

**Setup:** ZeroNote demo app (see §16). Open the database viewer side-by-side.

**Script:**
1. Register a new user with a passkey (use Chrome on macOS/Windows — Touch ID / Windows Hello works free)
2. Write a note: "My secret project idea is..."
3. Open SQLite browser → show the `notes` table → show only `ciphertext` (random bytes)
4. Show that even with full database access, the note is unreadable
5. Log out
6. Log back in → note is instantly readable again
7. Switch to fallback mode: show the same with a vault password + Argon2id

This is a 3-minute live demo that security professionals will remember.

---

## 14. Free Tools & Tech Stack (No Paid Services)

Everything in this project can be built, tested, and demoed using 100% free tools.

### 14.1 Core Tech Stack

| Component | Technology | Cost | Where to get |
|---|---|---|---|
| Language | TypeScript 5.x | Free | nodejs.org |
| Runtime | Node.js 20 LTS | Free | nodejs.org |
| PASETO primitives | `paseto-ts` or `@panva/paseto` (fork) | Free | npm |
| WebAuthn server | `@simplewebauthn/server` | Free | npm |
| WebAuthn browser | `@simplewebauthn/browser` | Free | npm |
| Key derivation | Web Crypto API (built-in browser) | Free | Browser native |
| Password KDF | `argon2` npm package | Free | npm |
| Token storage | Redis 7 (local Docker) | Free | hub.docker.com |
| Database | SQLite (local, via `better-sqlite3`) | Free | npm |
| HTTP framework | Express or Hono | Free | npm |
| Testing | Vitest | Free | npm |
| Build | tsup or esbuild | Free | npm |
| Demo app frontend | React + Vite | Free | npm |

### 14.2 Development Environment

```bash
# All you need on your machine:
node --version   # 20+
docker --version # for Redis
git --version
```

```bash
# Start Redis locally (no account needed)
docker run -d -p 6379:6379 redis:7-alpine

# That's your full infrastructure
```

No cloud account needed during development. SQLite means no database server to set up either.

### 14.3 Testing Without Hardware Security Key

You do not need a YubiKey or any paid hardware. Options for free passkey testing:

| Method | Cost | How |
|---|---|---|
| Chrome + Windows Hello | Free | Test on any Windows 10/11 machine — uses fingerprint or PIN |
| Chrome + Touch ID | Free | Test on any Mac with Touch ID |
| Chrome + Android fingerprint | Free | Use any Android phone with USB debugging |
| Chrome + software authenticator | Free | Chrome DevTools has a built-in WebAuthn emulator (explained below) |

**Chrome DevTools WebAuthn Emulator** (most useful for development):
1. Open Chrome DevTools (F12)
2. Go to Application → WebAuthn tab (or ≡ → More tools → WebAuthn)
3. Enable virtual authenticator
4. Set: CTAP2, Internal transport, Supports resident keys, Supports PRF (enable this!)
5. This lets you test the full PRF flow without any hardware

This means you can develop and demo the entire project on any laptop for free.

### 14.4 Free Deployment Options (for demo day)

| Service | What for | Free tier |
|---|---|---|
| Railway.app | Node.js server + Redis | $5 free credit monthly |
| Render.com | Node.js server | 750 hrs/month free |
| Upstash Redis | Redis (serverless) | 10,000 commands/day free |
| Neon.tech | PostgreSQL (if needed) | 512MB free |
| Vercel | Demo app frontend | Unlimited on free tier |

Alternatively: run everything locally and demo via localhost. Perfectly fine for a BTech viva.

---

## 15. Project Modules & Timeline

### 15.1 Module Breakdown

```
SecureAuth SDK
├── packages/
│   ├── core/                    # Shared types, utils, crypto primitives
│   ├── server/                  # Node.js server SDK
│   │   ├── paseto/              # PASETO issue, verify, revoke
│   │   ├── webauthn/            # Registration + authentication ceremonies
│   │   ├── redis/               # Token store, revocation, rate limiting
│   │   └── middleware/          # Express/Hono middleware
│   ├── client/                  # Browser SDK
│   │   ├── webauthn/            # navigator.credentials wrappers
│   │   ├── prf/                 # PRF extension handling
│   │   ├── crypto/              # HKDF + AES-256-GCM (Web Crypto API)
│   │   └── token/               # In-memory token management + auto-refresh
│   └── cli/                     # Key generation + setup tool
├── apps/
│   └── zeronote/                # Demo app (see §16)
├── docs/                        # Documentation site
└── examples/
    ├── express-basic/
    ├── with-sqlite/
    └── attack-demos/
```

### 15.2 Timeline (4.5 months, team of 2)

| Phase | Tasks | Duration | Deliverable |
|---|---|---|---|
| **Phase 0** | Research, spec reading, prototype spikes | 3 weeks | Architecture doc, proof-of-concept |
| **Phase 1** | Core PASETO engine (sign, verify, revoke, refresh) | 4 weeks | Working auth SDK with Redis, unit tests |
| **Phase 2** | WebAuthn registration + login ceremony | 3 weeks | Passkey login working end-to-end |
| **Phase 3** | PRF extension + HKDF + AES encryption client module | 3 weeks | Encryption working in Chrome |
| **Phase 4** | Fallback mode (Argon2id) + legacy browser compat layer | 2 weeks | Works in older browsers |
| **Phase 5** | ZeroNote demo app | 3 weeks | Working demo showing all features |
| **Phase 6** | Attack demos + comparative report | 2 weeks | 3 working attack demos vs JWT |
| **Phase 7** | npm publish + docs site + OSS prep | 2 weeks | Published packages |
| **Buffer** | Bug fixes, viva prep | 2 weeks | — |
| **Total** | | **~4.5 months** | |

### 15.3 Team Split (for a team of 2)

| Person A | Person B |
|---|---|
| PASETO engine (Layer 1) | WebAuthn ceremony (Layer 2) |
| Redis integration | PRF + crypto module |
| Server middleware | Client SDK |
| Attack demos | ZeroNote demo app |
| npm package setup | Documentation site |

---

## 16. Demo Application — ZeroNote

ZeroNote is the demonstration app built using SecureAuth SDK. It is a zero-knowledge note-taking application — think a minimal Notion where the server is provably unable to read any notes.

### 16.1 Features

- Passkey registration and login (no username/password)
- Notes editor with auto-save
- All notes AES-256-GCM encrypted client-side before storage
- A live "database viewer" panel that shows only ciphertext — the killer demo
- Multi-device sync (same passkey, same AES key derived, same notes readable)
- Fallback mode toggle (for demo purposes, show password-based path)

### 16.2 Tech Stack

```
Frontend: React + Vite + TailwindCSS
Backend:  Node.js + Express + SecureAuth SDK
Database: SQLite (via better-sqlite3)
Redis:    Local Docker container
```

### 16.3 Demo Script (for Viva / Conference)

```
1. Open ZeroNote. Show empty state.

2. Click "Register". Browser prompts for passkey.
   Use Touch ID or Windows Hello (or DevTools emulator).

3. Type a note: "My secret research project involves..."

4. Switch to the "Database View" tab.
   Show the notes table. Only ciphertext visible.
   Challenge the audience: "You have the full database. Can you read this?"

5. Log out. Note disappears.

6. Log back in. Note reappears instantly.

7. Now switch to fallback mode. Enter a vault password.
   Show the same flow works — different cryptographic path, same result.

8. Final slide: show the JWT attack demos (algorithm confusion, no revocation)
   and show SecureAuth preventing each one.
```

---

## 17. OSS Publishing Plan

### 17.1 npm Packages to Publish

| Package | npm name | Description |
|---|---|---|
| Core | `secureauth-sdk` | Main package (re-exports server + client) |
| Server | `secureauth-sdk/server` | Server-side module |
| Client | `secureauth-sdk/client` | Browser module |
| CLI | `create-secureauth` | Project scaffolding tool |

### 17.2 What Makes an OSS Project Get Noticed

- **A great README with a security comparison table** (JWT vs PASETO vs SecureAuth)
- **The attack demo GIFs** — a short screen recording of the algorithm confusion attack being blocked is worth a thousand words
- **A one-command demo**: `npx create-secureauth demo` that scaffolds and runs ZeroNote locally
- **A Hacker News post** in "Show HN" explaining the problem + solution
- **An article on dev.to or hashnode**: "Why I stopped using JWT and what I built instead"
- **GitHub topics:** `security`, `webauthn`, `paseto`, `zero-knowledge`, `authentication`, `encryption`

### 17.3 Realistic Star Trajectory

| Milestone | When | How |
|---|---|---|
| 0 → 50 stars | Week 1 | Tell your college network, post on dev.to |
| 50 → 200 stars | Month 1 | Hacker News Show HN post |
| 200 → 500 stars | Month 2–3 | Security blogs pick it up, Twitter/X shares |
| 500+ stars | Month 4+ | Conference talk submission (OWASP local chapter, null community India) |

---

## 18. BTech Report Outline

```
Chapter 1: Introduction
  1.1 Background and Motivation
  1.2 Problem Statement
  1.3 Objectives
  1.4 Scope and Limitations
  1.5 Report Organization

Chapter 2: Literature Review
  2.1 JSON Web Tokens — History and Design
  2.2 Known JWT Vulnerabilities (CVEs, OWASP)
  2.3 PASETO — Design Philosophy and Specification
  2.4 WebAuthn and FIDO2 — Overview
  2.5 WebAuthn PRF Extension — Specification Review
  2.6 Zero-Knowledge Architecture in Practice
  2.7 Existing Tools and Their Limitations

Chapter 3: System Design
  3.1 Architecture Overview
  3.2 Layer 1 — PASETO Token Engine Design
  3.3 Layer 2 — WebAuthn PRF Encryption Design
  3.4 Combined Login Ceremony
  3.5 Database and Storage Design
  3.6 Security Threat Model
  3.7 Cryptographic Choices and Justification

Chapter 4: Implementation
  4.1 Development Environment Setup
  4.2 PASETO Token Engine Implementation
  4.3 Redis-based Revocation and Session Management
  4.4 WebAuthn Registration and Authentication
  4.5 PRF Extension and HKDF Key Derivation
  4.6 AES-256-GCM Client-side Encryption
  4.7 Argon2id Fallback Mode
  4.8 SDK API Design and Developer Experience
  4.9 ZeroNote Demo Application

Chapter 5: Security Analysis and Attack Demonstrations
  5.1 JWT Algorithm Confusion Attack — Demo and Mitigation
  5.2 JWT Irrevocability Attack — Demo and Mitigation
  5.3 Token Replay Attack — Demo and Mitigation
  5.4 Database Breach Simulation — Zero-Knowledge Proof
  5.5 Comparative Security Analysis (JWT vs PASETO vs SecureAuth)

Chapter 6: Testing
  6.1 Unit Tests — Token Engine
  6.2 Unit Tests — Crypto Module
  6.3 Integration Tests — Full Auth Flow
  6.4 Browser Compatibility Testing
  6.5 Performance Benchmarks (token verification latency, Redis overhead)

Chapter 7: Results and Discussion
  7.1 Feature Comparison with Existing Libraries
  7.2 Performance Results
  7.3 Security Evaluation
  7.4 Developer Experience Evaluation
  7.5 OSS Reception (stars, downloads, feedback)

Chapter 8: Conclusion and Future Work
  8.1 Summary of Contributions
  8.2 Limitations
  8.3 Future Work (Post-Quantum, Python port, VS Code extension)
  8.4 Final Remarks
```

---

## 19. Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| PRF not supported on test devices | High | Medium | Chrome DevTools WebAuthn emulator (free, covers all PRF scenarios) |
| WebAuthn ceremony complexity | Medium | High | Use `@simplewebauthn` — abstracts the hard parts |
| PASETO library maintenance concerns | Low | High | Fork the best existing library if needed; PASETO spec is stable |
| Redis dependency is too heavy | Low | Low | Provide in-memory Map fallback for development/testing |
| Scope creep | High | High | Strict phase gates — don't start Phase N+1 until Phase N tests pass |
| Cryptographic implementation bugs | Medium | Critical | **Never implement AES/HKDF/Ed25519 from scratch.** Only use Web Crypto API and audited libraries |
| Browser compatibility regressions | Medium | Medium | CI runs in Playwright (headless Chrome + Firefox) |
| Team split disagreement | Low | Medium | Clear module ownership from day 1 (see §15.3) |

---

## 20. Glossary

| Term | Definition |
|---|---|
| **PASETO** | Platform-Agnostic Security Token. A secure, opinionated alternative to JWT. |
| **JWT** | JSON Web Token. The current dominant token format. Has algorithm flexibility vulnerabilities. |
| **Ed25519** | An elliptic curve digital signature algorithm. Fast, secure, used by PASETO v4.public. |
| **WebAuthn** | Web Authentication API. Enables passwordless login using hardware authenticators (biometrics, security keys). |
| **Passkey** | A WebAuthn credential that syncs across devices via iCloud Keychain or Google Password Manager. |
| **PRF** | Pseudo-Random Function. A WebAuthn Level 3 extension that produces deterministic byte output from an authenticator. |
| **HKDF** | HMAC-based Key Derivation Function. Used to expand and domain-separate a PRF output into an AES key. |
| **AES-256-GCM** | Advanced Encryption Standard, 256-bit key, Galois/Counter Mode. Authenticated symmetric encryption. |
| **Argon2id** | A memory-hard password hashing algorithm. OWASP-recommended for key derivation from passwords. |
| **Redis** | An in-memory data store. Used here for token revocation lists and session storage. |
| **jti** | JWT/PASETO claim: a unique identifier for a specific token. Used for revocation. |
| **Relying Party (RP)** | In WebAuthn, the server/application that the user is authenticating to. |
| **Zero-knowledge** | In this context: the server stores only encrypted data and cannot decrypt it, even with full database access. |
| **Revocation** | The ability to invalidate an issued token before its natural expiry. JWT cannot do this without a blacklist. |
| **Device binding** | Tying a token to the device fingerprint (IP + user-agent) so it cannot be replayed from a different device. |
| **opaque token** | A token whose contents are meaningless to the holder — only the issuing server can look it up (contrast with JWT where anyone can decode the payload). |
| **httpOnly cookie** | A browser cookie that JavaScript cannot read. Used to store refresh tokens securely. |

---

*Document version: 1.0 — prepared for SecureAuth SDK BTech Final Year Project*  
*All tools and libraries referenced are free and open-source unless noted.*