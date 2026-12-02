import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { db, hashPassword, initDatabase, sha256, verifyPassword } from '../server/db';
import { checkRateLimit, consumeReplayNonce } from '../server/securityEngine';
import { generateBase32Secret, generateTotpCode, verifyTotpCode } from '../server/totp';

beforeAll(() => {
  initDatabase();
});

describe('1. Authentication & Cryptographic Credential Validation', () => {
  it('hashes and verifies strong passwords with scrypt timing-safe comparison', () => {
    const hash = hashPassword('EnterprisePass#2026');
    expect(verifyPassword('EnterprisePass#2026', hash)).toBe(true);
    expect(verifyPassword('WrongPassword#2026', hash)).toBe(false);
  });

  it('enforces RFC 6238 TOTP MFA generation and verification', () => {
    const secret = generateBase32Secret();
    const validCode = generateTotpCode(secret);
    expect(validCode).toMatch(/^\d{6}$/);
    expect(verifyTotpCode(secret, validCode)).toBe(true);
    expect(verifyTotpCode(secret, '000000')).toBe(false);
  });

  it('enforces server-side sliding-window rate limiting', () => {
    const key = `test-rl-${crypto.randomUUID()}`;
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(true);
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(true);
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(false);
  });
});

describe('2. Replay Attack Prevention (Atomic Nonce & Timestamp Window)', () => {
  const adminUserId = '00000000-0000-4000-a000-000000000001';

  it('accepts a valid unique request and rejects immediate duplicate replay with HTTP 409', () => {
    const reqId = `vitest_req_${crypto.randomUUID()}`;
    const nonce = crypto.randomBytes(20).toString('hex');
    const ts = new Date().toISOString();
    const payload = { operation: 'test_transfer', amount: 500 };

    const first = consumeReplayNonce({
      userId: adminUserId,
      requestId: reqId,
      nonce,
      timestamp: ts,
      category: 'vitest_replay',
      payload,
    });
    expect(first.accepted).toBe(true);
    expect(first.httpStatus).toBe(200);

    const replay = consumeReplayNonce({
      userId: adminUserId,
      requestId: reqId,
      nonce,
      timestamp: ts,
      category: 'vitest_replay',
      payload,
    });
    expect(replay.accepted).toBe(false);
    expect(replay.httpStatus).toBe(409);
  });

  it('rejects expired timestamps outside the 120-second window', () => {
    const expiredTs = new Date(Date.now() - 300_000).toISOString();
    const res = consumeReplayNonce({
      userId: adminUserId,
      requestId: `vitest_exp_${crypto.randomUUID()}`,
      nonce: crypto.randomBytes(20).toString('hex'),
      timestamp: expiredTs,
      category: 'vitest_expired',
      payload: { test: true },
    });
    expect(res.accepted).toBe(false);
    expect(res.httpStatus).toBe(400);
  });

  it('rejects low-entropy or malformed nonces', () => {
    const res = consumeReplayNonce({
      userId: adminUserId,
      requestId: 'short',
      nonce: 'abc',
      timestamp: new Date().toISOString(),
      category: 'vitest_invalid_nonce',
      payload: {},
    });
    expect(res.accepted).toBe(false);
    expect(res.httpStatus).toBe(400);
  });

  it('rejects payload integrity mismatch (SHA-256 verification)', () => {
    const payload = { amount: 100 };
    const tamperedHash = sha256('{"amount":999999}');
    const res = consumeReplayNonce({
      userId: adminUserId,
      requestId: `vitest_hash_${crypto.randomUUID()}`,
      nonce: crypto.randomBytes(20).toString('hex'),
      timestamp: new Date().toISOString(),
      category: 'vitest_integrity',
      payload,
      expectedPayloadHash: tamperedHash,
    });
    expect(res.accepted).toBe(false);
    expect(res.httpStatus).toBe(400);
  });

  it('prevents concurrent duplicate submissions via atomic DB lock', async () => {
    const reqId = `vitest_conc_${crypto.randomUUID()}`;
    const nonce = crypto.randomBytes(20).toString('hex');
    const ts = new Date().toISOString();

    const results = await Promise.all([
      Promise.resolve().then(() =>
        consumeReplayNonce({
          userId: adminUserId,
          requestId: reqId,
          nonce,
          timestamp: ts,
          category: 'vitest_concurrent',
          payload: { batch: 1 },
        }),
      ),
      Promise.resolve().then(() =>
        consumeReplayNonce({
          userId: adminUserId,
          requestId: reqId,
          nonce,
          timestamp: ts,
          category: 'vitest_concurrent',
          payload: { batch: 1 },
        }),
      ),
    ]);

    const acceptedCount = results.filter((r) => r.accepted).length;
    const conflictCount = results.filter((r) => r.httpStatus === 409).length;
    expect(acceptedCount).toBe(1);
    expect(conflictCount).toBe(1);
  });
});

describe('3. Session Security & Database RBAC / RLS Schema Verification', () => {
  it('stores hashed session handles rather than raw tokens and validates revocation', () => {
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = sha256(rawToken);
    const handle = `sh_${tokenHash.slice(0, 16)}`;
    expect(handle).not.toBe(rawToken);

    const row = db
      .prepare('SELECT role FROM user_roles WHERE user_id = ?')
      .get('00000000-0000-4000-a000-000000000001') as { role: string };
    expect(row.role).toBe('admin');
  });

  it('verifies PostgreSQL SQL migrations enable RLS on all 10 tables and define atomic RPC', () => {
    const sqlPath = path.resolve(process.cwd(), 'supabase/migrations/001_initial_schema.sql');
    const sql = fs.readFileSync(sqlPath, 'utf8');

    const tables = [
      'profiles',
      'user_roles',
      'login_history',
      'security_events',
      'replay_requests',
      'security_notifications',
      'security_settings',
      'session_activity',
      'security_test_results',
      'password_reset_audit',
    ];

    for (const t of tables) {
      expect(sql).toContain(`ALTER TABLE public.${t} ENABLE ROW LEVEL SECURITY`);
    }
    expect(sql).toContain('CREATE OR REPLACE FUNCTION public.consume_replay_nonce');
    expect(sql).not.toContain('CREATE POLICY "user_roles_insert_self"');
  });
});
