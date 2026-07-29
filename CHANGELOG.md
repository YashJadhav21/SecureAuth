# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-07-29

### Security
- Added `ConfigurationError` for invalid SDK configurations (fail-fast security)
- Added Ed25519 key type validation in `loadPrivateKey` and `loadPublicKey`
- Replaced string comparison with timing-safe `safeEqual` in device fingerprint verification

### Added
- Configuration validation test suite (242 lines)
- Benchmark suite for token operations
- Security validation suite demonstrating attack resistance

### Fixed
- Cookie clearing now respects configured `cookieConfig` options
- `accessSessions` Redis hash now pruned automatically and has TTL
- Logout endpoints use independent rate limiter (not shared with login)
- `TokenRevokedError` is now properly thrown (not dead code)
- `AuthContext` now includes `exp` field

## [1.0.0] - 2026-07-25

### Added
- Initial release of SecureAuth SDK
- PASETO v4.public token engine with Ed25519 signing
- Redis-backed refresh token rotation with atomic Lua scripts
- Token revocation with TTL-matched Redis entries
- Device fingerprint binding (`strict` / `ua-only` / `none`)
- Express middleware (`verify()`, `router()`)
- Rate limiting with sliding window (Redis ZSET + Lua)
- httpOnly refresh token cookies
- Example Express application (ZeroNote demo)
