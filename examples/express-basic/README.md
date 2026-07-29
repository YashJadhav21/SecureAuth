# SecureAuth Express Example

Minimal example of using `secure-auth-server` with Express.

## Setup

1. Start Redis: `docker run -d -p 6379:6379 redis:7-alpine`
2. Install dependencies: `npm install`
3. Run: `npm start`

## Endpoints

- `POST /register` — Create a user (mock, in-memory)
- `POST /login` — Authenticate and receive tokens
- `GET /api/protected` — Protected route (requires Bearer token)
- `POST /auth/refresh` — Refresh access token
- `POST /auth/logout` — Logout
- `GET /health` — Health check

## Usage

```bash
# Register
curl -X POST http://localhost:3000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret"}'

# Login (saves refresh cookie)
curl -X POST http://localhost:3000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret"}' \
  -c cookies.txt

# Access protected route
curl http://localhost:3000/api/protected \
  -H "Authorization: Bearer <accessToken>" \
  -b cookies.txt
```
