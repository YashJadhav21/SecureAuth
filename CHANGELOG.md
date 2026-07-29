# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-29

### Security
- Added `ConfigurationError` for invalid SDK configurations (fail-fast security)
- Added Ed25519 key type validation in `loadPrivateKey` and `loadPublicKey`
- Replaced string comparison with timing-safe `safeEqual` in device fingerprint verification
- Added independent logout rate limiter (not shared with auth bucket) to prevent self-DoS
- Token revocation uses timing-safe Redis EXISTS checks

### Added
- Initial release of SecureAuth SDK
- PASETO v4.public token engine with Ed25519 signing
- Redis-backed refresh token rotation with atomic Lua scripts (grace window pattern)
- Token revocation with TTL-matched Redis entries (auto-cleanup)
- Device fingerprint binding (`strict` / `ua-only` / `none`) — first 48 bits with timing-safe compare
- Express middleware (`verify()` with optional `ignoreExpiration`, `router()`)
- Rate limiting with sliding window (Redis ZSET + atomic Lua) + headers X-RateLimit-* / Retry-After
- httpOnly refresh token cookies with `sameSite: strict` default + SameSite=None→Secure enforcement
- Express example apps (`apps/example-express` with styled UI, `examples/express-basic` minimal)
- Configuration validation test suite (32 cases, 242 lines)
- End-to-end authentication flow tests (110 tests across 9 files, USE_REDIS_MOCK support)
- Security validation suite demonstrating resistance to 10 attack vectors
- GitHub Actions CI (real Redis 7 + typecheck + build + mock tests + real-Redis tests + npm audit)
- SECURITY.md, CHANGELOG.md, RFC 9116 security.txt, Dependabot config
- Comprehensive JSDoc coverage on all public API methods
- Monorepo (npm workspaces): `packages/core` + `packages/server` with dual ESM/CJS builds

### Fixed
- Cookie clearing now respects configured `cookieConfig` options (path/domain/sameSite/secure match)
- `accessSessions` Redis hash now pruned automatically with TTL buffer (no memory leak)
- `TokenRevokedError` now properly thrown through error mapping pipeline
- `AuthContext` now includes `exp` field for app-level session expiry display
