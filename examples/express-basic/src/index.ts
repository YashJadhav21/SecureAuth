import express, { type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import { SecureAuth } from 'secure-auth-server';

const app = express();
const PORT = Number(process.env.PORT ?? 3000);

app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

const keys = SecureAuth.generateKeys();

const auth = new SecureAuth({
  redis: { url: process.env.REDIS_URL ?? 'redis://localhost:6379' },
  keys: { private: keys.privateKey, public: keys.publicKey },
  tokenTTL: 900,
  refreshTTL: 604800,
  bindingMode: 'ua-only',
  onRedisError: 'fail-open',
});

type User = { id: string; username: string; password: string; roles: string[] };
const users = new Map<string, User>();

app.post('/register', auth.limiters.auth(), (req: Request, res: Response): void => {
  const { username, password } = req.body as { username?: string; password?: string };
  if (!username || !password) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'username and password required' } });
    return;
  }
  if (users.has(username)) {
    res.status(409).json({ error: { code: 'USER_EXISTS', message: 'Username already taken' } });
    return;
  }
  const id = `user_${Date.now()}`;
  users.set(username, { id, username, password, roles: ['user'] });
  res.json({ success: true, userId: id });
});

app.post('/login', auth.limiters.auth(), async (req: Request, res: Response): Promise<void> => {
  const { username, password } = req.body as { username?: string; password?: string };
  if (!username || !password) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: 'username and password required' } });
    return;
  }
  const user = users.get(username);
  if (!user || user.password !== password) {
    res.status(401).json({ error: { code: 'INVALID_CREDENTIALS', message: 'Invalid username or password' } });
    return;
  }
  const tokens = await auth.issueTokens(user.id, user.roles, req, res);
  res.json({ accessToken: tokens.accessToken, accessTokenExpiresAt: tokens.accessTokenExpiresAt });
});

app.use('/auth', auth.router());

app.get('/api/protected', auth.verify(), (req: Request, res: Response): void => {
  res.json({
    message: 'Protected data accessed successfully',
    userId: req.auth?.sub,
    roles: req.auth?.roles,
    tokenId: req.auth?.jti,
  });
});

app.get('/health', async (_req: Request, res: Response): Promise<void> => {
  const ok = await auth.healthCheck();
  res.json({ status: ok ? 'healthy' : 'degraded', redis: ok });
});

app.use((_req: Request, res: Response): void => {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Not found' } });
});

app.listen(PORT, () => {
  console.log(`SecureAuth example running on http://localhost:${PORT}`);
});
