# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Security issues in an authentication library can affect all downstream users.
We ask that you disclose responsibly to give us time to patch before public disclosure.

### How to Report

**Preferred:** Open a [private security advisory on GitHub](https://github.com/YashJadhav21/SecureAuth/security/advisories/new).

**Alternate:** Email `yashjadhav2102@gmail.com` with subject `[SecureAuth Security Report] <brief description>`.

Include in your report:
- Description of the vulnerability
- Steps to reproduce (proof-of-concept code is helpful)
- Potential impact assessment
- Any suggested fix (optional but appreciated)

### What to Expect

- **Acknowledgment** within 48 hours
- **Initial assessment** within 5 business days
- **Patch** within 7 days for confirmed vulnerabilities
- **Credit** in the changelog and/or `SECURITY.md` if you wish (or anonymous, your choice)

We follow a **90-day disclosure timeline**: if we have not patched within 90 days,
you are free to disclose publicly.

---

## Security Design Principles

This library was designed with these security properties from the start:

### No Algorithm Flexibility
PASETO v4.public uses **Ed25519 exclusively**. There is no `alg` header to manipulate.
JWT's algorithm confusion attacks (`alg: none`, HMAC-vs-RSA confusion) are
**structurally impossible** — the algorithm is fixed and bound to the version prefix.

### Stateful Revocation
Logout **actually works**. Access tokens are invalidated via a Redis JTI blocklist.
The blocklist TTL matches the token's remaining lifetime — when the token would have
expired anyway, the Redis key auto-deletes. No manual cleanup needed.

### No Sensitive Data in Tokens
PASETO v4.public tokens are **readable but tamper-proof** — anyone can decode the
payload, but cannot modify it without invalidating the Ed25519 signature.

We explicitly document and enforce what goes in the payload:
- ✅ `sub` — opaque user ID
- ✅ `jti` — token ID (for revocation)
- ✅ `roles` — authorization roles
- ✅ `fp` — device fingerprint (first 12 hex chars of sha256(ua))
- ❌ No email, name, or PII
- ❌ No passwords, secrets, or internal IDs

### Timing-Safe Operations
- All token hash comparisons use cryptographic equality (via the `paseto` library)
- Login always runs bcrypt regardless of whether the username/email exists,
  preventing timing-based username enumeration

### Defense in Depth
Multiple independent security layers:
1. **Short TTL access tokens** (15 minutes default) — limits blast radius of token theft
2. **Redis-backed revocation** — instant invalidation on logout
3. **Device fingerprinting** — stolen tokens can't be used from different devices
4. **Rate limiting** — sliding-window Redis rate limiter prevents brute force
5. **Input validation** — Zod schemas prevent injection and oversized inputs
6. **HTTP security headers** — Helmet prevents XSS, clickjacking, MIME sniffing
7. **Body size limits** — prevents bcrypt DoS via oversized password strings

---

## Scope

**In scope for vulnerability reports:**
- Token forgery or bypass (PASETO signature)
- Revocation bypass (Redis JTI blocklist)
- Timing attacks on authentication
- Cryptographic weaknesses
- Dependency vulnerabilities with a direct exploit path
- Rate limit bypass

**Out of scope:**
- Vulnerabilities requiring physical access to the Redis server
- Social engineering attacks
- Issues in the example app that don't reflect SDK behavior
- Vulnerabilities in dependencies without a direct exploit path
