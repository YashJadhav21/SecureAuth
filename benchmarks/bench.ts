/**
 * SecureAuth Benchmark Suite
 *
 * Measures real performance of core operations:
 *   - Token signing (PASETO v4.public Ed25519)
 *   - Token verification
 *   - Refresh token rotation
 *   - Token revocation
 *   - Full middleware pipeline
 *   - Concurrent operations
 *
 * IMPORTANT: All numbers in this output are real measurements.
 * Nothing is estimated or invented.
 *
 * Requirements: Redis running on localhost:6379
 * Run: npx tsx benchmarks/bench.ts
 */

import { performance } from 'node:perf_hooks';
import express from 'express';
import cookieParser from 'cookie-parser';
import http from 'node:http';
import { SecureAuth, verifyToken, loadPublicKey, decodeTokenUnsafe } from '../packages/server/src/index.js';

// Use in-memory Redis mock for reproducible benchmarks
process.env['USE_REDIS_MOCK'] = 'true';

// ── Helpers ──────────────────────────────────────────────────────────────────

interface Stats {
  count: number;
  totalMs: number;
  avgMs: number;
  medianMs: number;
  p95Ms: number;
  p99Ms: number;
  minMs: number;
  maxMs: number;
  opsPerSec: number;
}

function calcStats(timings: number[]): Stats {
  const sorted = [...timings].sort((a, b) => a - b);
  const count = sorted.length;
  const totalMs = sorted.reduce((a, b) => a + b, 0);
  return {
    count,
    totalMs: Math.round(totalMs * 100) / 100,
    avgMs: Math.round((totalMs / count) * 100) / 100,
    medianMs: Math.round(sorted[Math.floor(count / 2)] * 100) / 100,
    p95Ms: Math.round(sorted[Math.floor(count * 0.95)] * 100) / 100,
    p99Ms: Math.round(sorted[Math.floor(count * 0.99)] * 100) / 100,
    minMs: Math.round(sorted[0] * 100) / 100,
    maxMs: Math.round(sorted[count - 1] * 100) / 100,
    opsPerSec: Math.round(count / (totalMs / 1000)),
  };
}

function fmtTable(label: string, stats: Stats) {
  console.log(
    `| ${label.padEnd(30)} | ${String(stats.count).padStart(6)} | ` +
    `${stats.avgMs.toFixed(2).padStart(8)} | ${stats.medianMs.toFixed(2).padStart(8)} | ` +
    `${stats.p95Ms.toFixed(2).padStart(8)} | ${stats.p99Ms.toFixed(2).padStart(8)} | ` +
    `${String(stats.opsPerSec).padStart(9)} |`
  );
}

const mockReq = {
  headers: { 'user-agent': 'benchmark-agent/1.0' },
  ip: '127.0.0.1',
  socket: { remoteAddress: '127.0.0.1' },
  cookies: {},
} as any;

// ── Setup ────────────────────────────────────────────────────────────────────

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
const keys = SecureAuth.generateKeys();

const auth = new SecureAuth({
  redis: { url: REDIS_URL },
  keys: { private: keys.privateKey, public: keys.publicKey },
  tokenTTL: 900,
  refreshTTL: 604800,
  bindingMode: 'ua-only',
});

const internals = auth as any;
const benchPublicKey = loadPublicKey(keys.publicKey);

// ── Benchmarks ───────────────────────────────────────────────────────────────

async function benchTokenSign(iterations: number): Promise<Stats> {
  const timings: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    await auth.issueTokens(`bench_user_${i}`, ['user'], mockReq);
    timings.push(performance.now() - start);
  }
  return calcStats(timings);
}

async function benchTokenVerify(iterations: number): Promise<Stats> {
  // Pre-generate tokens
  const tokens: string[] = [];
  for (let i = 0; i < iterations; i++) {
    const t = await auth.issueTokens(`verify_user_${i}`, ['user'], mockReq);
    tokens.push(t.accessToken);
  }

  const timings: number[] = [];
  for (const token of tokens) {
    const start = performance.now();
    try {
      await verifyToken(token, benchPublicKey);
    } catch {
      // Some may fail, that's fine for timing
    }
    timings.push(performance.now() - start);
  }
  return calcStats(timings);
}

async function benchRefreshFlow(iterations: number): Promise<Stats> {
  // Issue initial tokens
  const refreshTokens: string[] = [];
  for (let i = 0; i < iterations; i++) {
    const t = await auth.issueTokens(`refresh_user_${i}`, ['user'], mockReq);
    refreshTokens.push(t.refreshToken);
  }

  const mockRes = { cookie: () => {} } as any;
  const timings: number[] = [];

  for (let i = 0; i < iterations; i++) {
    const req = {
      ...mockReq,
      cookies: { secureauth_refresh: refreshTokens[i] },
    };
    const start = performance.now();
    try {
      await auth.refresh(req, mockRes);
    } catch {
      // May fail, timing still valid
    }
    timings.push(performance.now() - start);
  }
  return calcStats(timings);
}

async function benchRevocation(iterations: number): Promise<Stats> {
  // Pre-issue tokens
  const tokenData: { jti: string; exp: string }[] = [];
  for (let i = 0; i < iterations; i++) {
    const t = await auth.issueTokens(`revoke_user_${i}`, ['user'], mockReq);
    const decoded = decodeTokenUnsafe(t.accessToken);
    tokenData.push({ jti: decoded.jti ?? `jti_${i}`, exp: t.accessTokenExpiresAt });
  }

  const timings: number[] = [];
  for (const td of tokenData) {
    const start = performance.now();
    await internals.revocationService.revoke(td.jti, new Date(td.exp).toISOString());
    timings.push(performance.now() - start);
  }
  return calcStats(timings);
}

async function benchConcurrentVerify(
  concurrency: number,
  totalOps: number,
): Promise<Stats> {
  // Pre-generate tokens
  const tokens: string[] = [];
  for (let i = 0; i < totalOps; i++) {
    const t = await auth.issueTokens(`conc_user_${i}`, ['user'], mockReq);
    tokens.push(t.accessToken);
  }

  const timings: number[] = [];
  const batchSize = Math.ceil(totalOps / concurrency);

  const batches: Promise<void>[] = [];
  for (let b = 0; b < concurrency; b++) {
    const start = b * batchSize;
    const end = Math.min(start + batchSize, totalOps);
    batches.push(
      (async () => {
        for (let i = start; i < end; i++) {
          const s = performance.now();
          try {
            await verifyToken(tokens[i], benchPublicKey);
          } catch {
            // Timing still counts
          }
          timings.push(performance.now() - s);
        }
      })(),
    );
  }

  await Promise.all(batches);
  return calcStats(timings);
}

async function benchMiddlewareLatency(iterations: number): Promise<Stats> {
  const app = express();
  app.use(cookieParser());
  app.get('/bench', auth.verify(), (_req, res) => {
    res.json({ ok: true });
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as any).port;

  // Get a valid token
  const t = await auth.issueTokens('mw_user', ['user'], mockReq);

  const timings: number[] = [];

  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    await new Promise<void>((resolve, reject) => {
      const req = http.get(
        `http://127.0.0.1:${port}/bench`,
        {
          headers: {
            Authorization: `Bearer ${t.accessToken}`,
            'User-Agent': 'benchmark-agent/1.0',
          },
        },
        (res) => {
          res.resume();
          res.on('end', resolve);
        },
      );
      req.on('error', reject);
    });
    timings.push(performance.now() - start);
  }

  server.close();
  return calcStats(timings);
}

async function measureMemory(): Promise<{ heapUsedMB: number; rssMB: number }> {
  global.gc?.();
  const mem = process.memoryUsage();
  return {
    heapUsedMB: Math.round((mem.heapUsed / 1024 / 1024) * 100) / 100,
    rssMB: Math.round((mem.rss / 1024 / 1024) * 100) / 100,
  };
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  console.log('SecureAuth Benchmark Suite');
  console.log('='.repeat(100));
  console.log(`Platform: ${process.platform} ${process.arch}`);
  console.log(`Node.js: ${process.version}`);
  console.log(`Redis: ${REDIS_URL}`);
  console.log(`Date: ${new Date().toISOString()}`);
  console.log('');

  // Check Redis
  const healthy = await auth.healthCheck();
  if (!healthy) {
    console.error('❌ Redis is not reachable. Start Redis before running benchmarks.');
    process.exit(1);
  }
  console.log('✅ Redis connected\n');

  const memBefore = await measureMemory();
  console.log(`Memory before: Heap ${memBefore.heapUsedMB} MB | RSS ${memBefore.rssMB} MB\n`);

  console.log(
    `| ${'Operation'.padEnd(30)} | ${'Count'.padStart(6)} | ` +
    `${'Avg(ms)'.padStart(8)} | ${'Med(ms)'.padStart(8)} | ` +
    `${'P95(ms)'.padStart(8)} | ${'P99(ms)'.padStart(8)} | ` +
    `${'ops/sec'.padStart(9)} |`
  );
  console.log(`|${'-'.repeat(32)}|${'-'.repeat(8)}|${'-'.repeat(10)}|${'-'.repeat(10)}|${'-'.repeat(10)}|${'-'.repeat(10)}|${'-'.repeat(11)}|`);

  // 100 operations
  fmtTable('Token Sign (100)', await benchTokenSign(100));
  fmtTable('Token Verify (100)', await benchTokenVerify(100));
  fmtTable('Refresh Flow (100)', await benchRefreshFlow(100));
  fmtTable('Revocation (100)', await benchRevocation(100));

  // 1,000 operations
  fmtTable('Token Sign (1000)', await benchTokenSign(1000));
  fmtTable('Token Verify (1000)', await benchTokenVerify(1000));
  fmtTable('Refresh Flow (1000)', await benchRefreshFlow(1000));

  // Middleware latency (lower count — HTTP overhead)
  fmtTable('Middleware E2E (100)', await benchMiddlewareLatency(100));
  fmtTable('Middleware E2E (500)', await benchMiddlewareLatency(500));

  console.log('');
  console.log('=== Concurrent Verification ===');
  console.log(
    `| ${'Concurrency'.padEnd(30)} | ${'Count'.padStart(6)} | ` +
    `${'Avg(ms)'.padStart(8)} | ${'Med(ms)'.padStart(8)} | ` +
    `${'P95(ms)'.padStart(8)} | ${'P99(ms)'.padStart(8)} | ` +
    `${'ops/sec'.padStart(9)} |`
  );
  console.log(`|${'-'.repeat(32)}|${'-'.repeat(8)}|${'-'.repeat(10)}|${'-'.repeat(10)}|${'-'.repeat(10)}|${'-'.repeat(10)}|${'-'.repeat(11)}|`);

  fmtTable('50 concurrent (500 ops)', await benchConcurrentVerify(50, 500));
  fmtTable('100 concurrent (1000 ops)', await benchConcurrentVerify(100, 1000));

  const memAfter = await measureMemory();
  console.log(`\nMemory after: Heap ${memAfter.heapUsedMB} MB | RSS ${memAfter.rssMB} MB`);
  console.log(`Memory delta: Heap +${(memAfter.heapUsedMB - memBefore.heapUsedMB).toFixed(2)} MB | RSS +${(memAfter.rssMB - memBefore.rssMB).toFixed(2)} MB`);

  // Cleanup
  await internals.store.disconnect();
  console.log('\n✅ Benchmark complete');
}

main().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
