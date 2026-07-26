# @secureauth/server

SecureAuth server SDK for Node.js. It provides Layer 1 authentication primitives:
PASETO v4.public access tokens, Redis-backed refresh rotation, token revocation,
Express middleware, rate limiting, and httpOnly refresh-token cookies.

## Install

```bash
npm install @secureauth/server @secureauth/core express cookie-parser ioredis
```

## Basic Usage

```typescript
import express from 'express';
import cookieParser from 'cookie-parser';
import { SecureAuth } from '@secureauth/server';

const app = express();
app.use(express.json());
app.use(cookieParser());

const auth = new SecureAuth({
  redis: { url: process.env.REDIS_URL ?? 'redis://localhost:6379' },
  keys: {
    private: process.env.PASETO_PRIVATE_KEY!,
    public: process.env.PASETO_PUBLIC_KEY!,
  },
});

app.post('/login', auth.limiters.auth(), async (req, res) => {
  const tokens = await auth.issueTokens('user_123', ['user'], req, res);
  res.json({ accessToken: tokens.accessToken });
});

app.use('/auth', auth.router());

app.get('/me', auth.verify(), (req, res) => {
  res.json({ userId: req.auth!.sub, roles: req.auth!.roles });
});
```

Generate Ed25519 keys with the root workspace keygen script:

```bash
npm run keygen
```

## Redis Test Modes

Unit tests opt in to `ioredis-mock` with `USE_REDIS_MOCK=true`. To exercise the
same code against a real Redis server, start Redis locally and run the server
tests without that variable:

```bash
redis-server
npm run test --workspace @secureauth/server
```

Repository: https://github.com/YashJadhav21/SecureAuth
