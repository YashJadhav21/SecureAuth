# SecureAuth SDK

**A batteries-included, production-ready PASETO v4 authentication engine for Node.js.**

[![npm version](https://img.shields.io/npm/v/@secureauth/server.svg)](https://npmjs.com/package/@secureauth/server)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

## The Problem with JWT

JSON Web Tokens (JWT) are ubiquitous, but they are fundamentally flawed. They place the burden of cryptographic decision-making on developers, leading to massive security vulnerabilities like "algorithm confusion" attacks (`alg: none`). Furthermore, JWTs are completely stateless by default. This makes proper token revocation (e.g., logging out a compromised device or banning a user instantly) impossible without building complex infrastructure from scratch. 

**SecureAuth SDK solves this.** Built entirely on **PASETO v4** (Platform-Agnostic Security Tokens), it completely eliminates algorithm confusion by making cryptography structural rather than configurable. More importantly, SecureAuth provides a batteries-included **Redis-backed stateful layer**, offering instant token revocation, HTTP-only refresh token rotation, and strict device fingerprinting out of the box.

## Security Comparison

| Feature | Standard JWT | Raw PASETO | SecureAuth SDK |
| :--- | :---: | :---: | :---: |
| **Cryptography** | Configurable (Dangerous) | Fixed (Secure) | Fixed (Secure) |
| **Algorithm Confusion** | Vulnerable (`alg: none`) | Immune | Immune |
| **Revocation** | Impossible / DIY | Impossible / DIY | **Instant (Redis-backed)** |
| **Refresh Rotation** | DIY | DIY | **Automatic & Transparent** |
| **Token Replay Attacks** | Vulnerable if stolen | Vulnerable if stolen | **Blocked (Device Fingerprinting)** |

---

## Getting Started in 5 Minutes

### 1. Installation

Install the SecureAuth server package and peer dependencies:

```bash
npm install @secureauth/server ioredis express cookie-parser
```

*(Note: SecureAuth relies on Redis to manage real-time revocation and session state).*

### 2. Generate Keys

SecureAuth uses Ed25519 asymmetric cryptography. Generate your secure key pair:

```bash
npx tsx -e "import { SecureAuth } from '@secureauth/server'; console.log(SecureAuth.generateKeys());"
```

Copy the generated keys into your `.env` file:
```env
PASETO_PRIVATE_KEY=302e...
PASETO_PUBLIC_KEY=302a...
REDIS_URL=redis://localhost:6379
```

### 3. Basic Implementation

Here is a complete, working example using Express:

```typescript
import express from 'express';
import cookieParser from 'cookie-parser';
import { SecureAuth } from '@secureauth/server';

const app = express();
app.use(express.json());
app.use(cookieParser()); // Required for refresh token rotation

// 1. Initialize the Engine
const auth = new SecureAuth({
  redis: { url: process.env.REDIS_URL },
  keys: {
    private: process.env.PASETO_PRIVATE_KEY!,
    public: process.env.PASETO_PUBLIC_KEY!,
  },
  tokenTTL: 900,         // Access tokens expire in 15 mins
  refreshTTL: 604800,    // Refresh tokens expire in 7 days
  bindingMode: 'ua-only' // Binds tokens to the browser's User-Agent
});

// 2. Add Auto-Managed Routes
// Mounts POST /auth/refresh, POST /auth/logout, and POST /auth/logout/all
app.use('/auth', auth.router());

// 3. Login Endpoint (Your custom logic)
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  
  // Verify user credentials against your DB...
  if (username === 'alice' && password === 'secret') {
    const userId = 'user_123';
    const roles = ['user'];
    
    // Issue tokens: SecureAuth handles cookie setting and Redis storage
    const tokens = await auth.issueTokens(userId, roles, req);
    
    // SecureAuth automatically sets the 'secureauth_refresh' httpOnly cookie here
    res.json({
      accessToken: tokens.accessToken,
      expiresAt: tokens.accessTokenExpiresAt
    });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

// 4. Protected Route
// auth.verify() checks signature, expiration, Redis revocation, and fingerprint
app.get('/api/protected', auth.verify(), (req, res) => {
  // Access validated user details from req.auth
  res.json({
    message: 'Welcome to the protected zone!',
    userId: req.auth.sub,
    roles: req.auth.roles
  });
});

app.listen(3000, () => console.log('SecureAuth server running on port 3000'));
```

## Advanced Usage

### Emergency User Revocation
If a user account is compromised, you can instantly kill all their active sessions across all devices from your backend:

```typescript
await auth.revokeUser('user_123');
```

### Device Fingerprinting
SecureAuth prevents stolen tokens from being used on different devices. Configure the `bindingMode` during initialization:
- `'strict'`: Binds to IP address + User-Agent.
- `'ua-only'`: Binds to User-Agent only (Recommended for mobile networks).
- `'none'`: Disables anti-replay protections.

## License
MIT License
