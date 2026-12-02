import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DATA_DIR = path.resolve(process.env.DB_DIR || path.join(process.cwd(), 'data'));
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'aegisgate.db');
export const db = new DatabaseSync(DB_PATH);

export function hashPassword(password: string, existingSalt?: string): string {
  const salt = existingSalt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const [salt, originalHex] = storedHash.split(':');
  if (!salt || !originalHex) return false;
  const candidateHex = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(originalHex, 'hex'), Buffer.from(candidateHex, 'hex'));
}

export function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function initDatabase(): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS auth_users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      email_verified INTEGER NOT NULL DEFAULT 1,
      totp_secret TEXT,
      totp_pending_secret TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      department TEXT NOT NULL DEFAULT 'Security Engineering',
      job_title TEXT NOT NULL DEFAULT 'Security Analyst',
      account_status TEXT NOT NULL DEFAULT 'active',
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      last_login_at TEXT,
      avatar_url TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_roles (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL UNIQUE REFERENCES auth_users(id) ON DELETE CASCADE,
      role TEXT NOT NULL DEFAULT 'employee' CHECK (role IN ('admin', 'employee')),
      assigned_by TEXT,
      assigned_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS login_history (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      email TEXT NOT NULL,
      success INTEGER NOT NULL,
      auth_method TEXT NOT NULL DEFAULT 'password',
      failure_reason TEXT,
      device_info TEXT NOT NULL,
      browser_info TEXT NOT NULL,
      ip_masked TEXT NOT NULL,
      user_agent TEXT,
      is_suspicious INTEGER NOT NULL DEFAULT 0,
      is_demo_seed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      event_type TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
      status TEXT NOT NULL DEFAULT 'detected',
      description TEXT NOT NULL,
      source_context TEXT,
      metadata TEXT NOT NULL DEFAULT '{}',
      is_demo_seed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      resolved_at TEXT,
      resolved_by TEXT
    );

    CREATE TABLE IF NOT EXISTS replay_requests (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      request_id TEXT NOT NULL UNIQUE,
      nonce TEXT NOT NULL UNIQUE,
      category TEXT NOT NULL,
      request_timestamp TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      validation_status TEXT NOT NULL,
      rejection_reason TEXT,
      attempt_count INTEGER NOT NULL DEFAULT 1,
      is_demo_seed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS security_notifications (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      notification_type TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'medium',
      is_read INTEGER NOT NULL DEFAULT 0,
      metadata TEXT NOT NULL DEFAULT '{}',
      is_demo_seed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS security_settings (
      id TEXT PRIMARY KEY,
      setting_key TEXT NOT NULL UNIQUE,
      setting_value TEXT NOT NULL,
      description TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS session_activity (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      session_handle TEXT NOT NULL UNIQUE,
      token_hash TEXT UNIQUE,
      device_info TEXT NOT NULL,
      browser_info TEXT NOT NULL,
      os_info TEXT NOT NULL,
      ip_masked TEXT NOT NULL,
      login_at TEXT NOT NULL,
      last_activity_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      is_suspicious INTEGER NOT NULL DEFAULT 0,
      revocation_reason TEXT,
      is_demo_seed INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS security_test_results (
      id TEXT PRIMARY KEY,
      executed_by TEXT,
      test_suite TEXT NOT NULL,
      test_name TEXT NOT NULL,
      attack_category TEXT NOT NULL,
      protection_mechanism TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pass', 'fail')),
      execution_time_ms INTEGER NOT NULL DEFAULT 0,
      is_simulation INTEGER NOT NULL DEFAULT 1,
      explanation TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS password_reset_audit (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      email TEXT NOT NULL,
      action TEXT NOT NULL,
      reset_token_hash TEXT,
      expires_at TEXT,
      ip_masked TEXT NOT NULL,
      user_agent TEXT,
      created_at TEXT NOT NULL
    );
  `);

  seedInitialData();
}

function seedInitialData(): void {
  const existingSettings = db.prepare('SELECT COUNT(*) as cnt FROM security_settings').get() as { cnt: number };
  const now = new Date().toISOString();

  if (existingSettings.cnt === 0) {
    const insertSetting = db.prepare(`
      INSERT INTO security_settings (id, setting_key, setting_value, description, updated_at)
      VALUES (?, ?, ?, ?, ?)
    `);

    insertSetting.run(
      crypto.randomUUID(),
      'mitm_policy',
      JSON.stringify({
        enforce_https: true,
        hsts_max_age: 31536000,
        hsts_include_subdomains: true,
        csp_enabled: true,
        x_frame_options: 'DENY',
        referrer_policy: 'strict-origin-when-cross-origin',
      }),
      'Transport Layer Security, HSTS, and HTTP response security header baseline',
      now,
    );
    insertSetting.run(
      crypto.randomUUID(),
      'session_policy',
      JSON.stringify({
        max_session_lifetime_minutes: 480,
        idle_timeout_minutes: 30,
        require_reauth_for_sensitive_actions: true,
        concurrent_session_limit: 3,
        cookie_http_only: true,
        cookie_same_site: 'Strict',
      }),
      'Session lifetime, idle timeout, and hijacking prevention controls',
      now,
    );
    insertSetting.run(
      crypto.randomUUID(),
      'replay_policy',
      JSON.stringify({
        timestamp_window_seconds: 120,
        max_future_skew_seconds: 30,
        min_nonce_length: 24,
        require_payload_sha256: true,
        atomic_db_deduplication: true,
      }),
      'Replay attack prevention time window, nonce entropy, and integrity policy',
      now,
    );
    insertSetting.run(
      crypto.randomUUID(),
      'rate_limit_policy',
      JSON.stringify({
        login_max_attempts: 5,
        login_window_minutes: 15,
        edge_requests_per_minute: 60,
        lockout_duration_minutes: 15,
      }),
      'Authentication and API rate-limiting thresholds',
      now,
    );
  }

  // Never expose the repository's documented demo credentials in a public production deployment.
  // A first production admin is created only from Render's private environment variables.
  if (process.env.NODE_ENV === 'production') {
    const userCount = db.prepare('SELECT COUNT(*) as cnt FROM auth_users').get() as { cnt: number };
    if (userCount.cnt === 0) {
      const email = process.env.ADMIN_BOOTSTRAP_EMAIL?.trim().toLowerCase();
      const password = process.env.ADMIN_BOOTSTRAP_PASSWORD ?? '';
      const fullName = process.env.ADMIN_BOOTSTRAP_NAME?.trim() || 'AegisGate Administrator';
      if (email && password) {
        if (password.length < 10 || !/[A-Z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
          throw new Error('ADMIN_BOOTSTRAP_PASSWORD must be at least 10 characters and include uppercase, number, and symbol.');
        }
        const adminId = crypto.randomUUID();
        db.prepare('INSERT INTO auth_users (id, email, password_hash, email_verified, created_at) VALUES (?, ?, ?, 1, ?)')
          .run(adminId, email, hashPassword(password), now);
        db.prepare('INSERT INTO profiles (id, email, full_name, department, job_title, account_status, mfa_enabled, last_login_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)')
          .run(adminId, email, fullName, 'Security Architecture & SOC', 'Security Administrator', 'active', now, now, now);
        db.prepare('INSERT INTO user_roles (id, user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?, ?)')
          .run(crypto.randomUUID(), adminId, 'admin', adminId, now);
        console.log('Production bootstrap administrator created.');
      } else {
        console.warn('No production administrator exists. Set ADMIN_BOOTSTRAP_EMAIL and ADMIN_BOOTSTRAP_PASSWORD in the hosting environment, then restart.');
      }
    }
    return;
  }

  const userCount = db.prepare('SELECT COUNT(*) as cnt FROM auth_users').get() as { cnt: number };
  if (userCount.cnt === 0) {
    const adminId = '00000000-0000-4000-a000-000000000001';
    const analystId = '00000000-0000-4000-a000-000000000002';
    const opsId = '00000000-0000-4000-a000-000000000003';

    const insertAuth = db.prepare(
      'INSERT INTO auth_users (id, email, password_hash, email_verified, created_at) VALUES (?, ?, ?, 1, ?)',
    );
    const insertProfile = db.prepare(
      'INSERT INTO profiles (id, email, full_name, department, job_title, account_status, mfa_enabled, last_login_at, avatar_url, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    );
    const insertRole = db.prepare(
      'INSERT INTO user_roles (id, user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?, ?)',
    );

    insertAuth.run(adminId, 'admin@aegisgate.sec', hashPassword('AegisAdmin#2026!'), now);
    insertProfile.run(
      adminId,
      'admin@aegisgate.sec',
      'Dr. Marcus Chen',
      'Security Architecture & SOC',
      'Principal Security Architect',
      'active',
      0,
      now,
      '/src/assets/images/avatar_admin_1794919964581.jpg',
      now,
      now,
    );
    insertRole.run(crypto.randomUUID(), adminId, 'admin', adminId, now);

    insertAuth.run(analystId, 'analyst@aegisgate.sec', hashPassword('AnalystSec#2026!'), now);
    insertProfile.run(
      analystId,
      'analyst@aegisgate.sec',
      'Elena Vance',
      'Enterprise Operations',
      'SOC Security Analyst',
      'active',
      0,
      now,
      null,
      now,
      now,
    );
    insertRole.run(crypto.randomUUID(), analystId, 'employee', adminId, now);

    insertAuth.run(opsId, 'devops@aegisgate.sec', hashPassword('DevOpsSec#2026!'), now);
    insertProfile.run(
      opsId,
      'devops@aegisgate.sec',
      'Kiran Patel',
      'Infrastructure Security',
      'Platform Reliability Engineer',
      'active',
      1,
      new Date(Date.now() - 3600_000 * 6).toISOString(),
      null,
      now,
      now,
    );
    insertRole.run(crypto.randomUUID(), opsId, 'employee', adminId, now);

    // Seed clearly labeled historical demonstration records (is_demo_seed = 1)
    const insertLogin = db.prepare(`
      INSERT INTO login_history (id, user_id, email, success, auth_method, failure_reason, device_info, browser_info, ip_masked, is_suspicious, is_demo_seed, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
    `);
    const insertEvent = db.prepare(`
      INSERT INTO security_events (id, user_id, event_type, category, severity, status, description, source_context, metadata, is_demo_seed, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
    `);
    const insertReplay = db.prepare(`
      INSERT INTO replay_requests (id, user_id, request_id, nonce, category, request_timestamp, expires_at, payload_hash, validation_status, rejection_reason, attempt_count, is_demo_seed, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
    `);
    const insertNotif = db.prepare(`
      INSERT INTO security_notifications (id, user_id, notification_type, title, message, severity, is_read, is_demo_seed, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
    `);

    const hoursAgo = (h: number) => new Date(Date.now() - h * 3600_000).toISOString();

    insertLogin.run(crypto.randomUUID(), adminId, 'admin@aegisgate.sec', 1, 'password', null, 'MacBook Pro Workstation', 'Chrome 131', '10.24.14.x', 0, hoursAgo(26));
    insertLogin.run(crypto.randomUUID(), analystId, 'analyst@aegisgate.sec', 1, 'password', null, 'ThinkPad X1 Carbon', 'Firefox 132', '10.24.18.x', 0, hoursAgo(18));
    insertLogin.run(crypto.randomUUID(), null, 'unknown@external-probe.invalid', 0, 'password', 'Invalid credentials', 'Automated Client', 'HeadlessAgent', '198.51.100.x', 1, hoursAgo(14));
    insertLogin.run(crypto.randomUUID(), null, 'analyst@aegisgate.sec', 0, 'password', 'Invalid password', 'Unrecognized Host', 'Curl/8.5', '203.0.113.x', 1, hoursAgo(9));
    insertLogin.run(crypto.randomUUID(), opsId, 'devops@aegisgate.sec', 1, 'mfa_totp', null, 'Linux Security Terminal', 'Chromium 131', '10.24.22.x', 0, hoursAgo(6));

    insertEvent.run(
      crypto.randomUUID(),
      analystId,
      'replay_attack_detected',
      'replay_protection',
      'critical',
      'blocked',
      'Demonstration Seed: Duplicate wire-transfer approval nonce intercepted and rejected with HTTP 409 Conflict',
      '203.0.113.x',
      JSON.stringify({ demo: true, httpStatus: 409 }),
      hoursAgo(15),
    );
    insertEvent.run(
      crypto.randomUUID(),
      null,
      'repeated_failed_login',
      'authentication',
      'high',
      'blocked',
      'Demonstration Seed: Brute-force threshold exceeded from external probe address',
      '198.51.100.x',
      JSON.stringify({ demo: true, attempts: 5 }),
      hoursAgo(14),
    );
    insertEvent.run(
      crypto.randomUUID(),
      opsId,
      'session_revoked',
      'session_security',
      'medium',
      'resolved',
      'Demonstration Seed: Idle workstation session automatically expired after 30-minute threshold',
      '10.24.22.x',
      JSON.stringify({ demo: true }),
      hoursAgo(8),
    );
    insertEvent.run(
      crypto.randomUUID(),
      adminId,
      'mitm_header_baseline_verified',
      'mitm_protection',
      'low',
      'resolved',
      'Demonstration Seed: HSTS preload and Content-Security-Policy response headers verified',
      '10.24.14.x',
      JSON.stringify({ demo: true }),
      hoursAgo(4),
    );

    const sampleReq1 = 'demo_req_9f41a2b0c811';
    const sampleReq2 = 'demo_req_4c88e712d934';
    insertReplay.run(
      crypto.randomUUID(),
      analystId,
      sampleReq1,
      'demo_nonce_a1b2c3d4e5f60718293a4b5c',
      'privilege_elevation_request',
      hoursAgo(15),
      hoursAgo(14.95),
      sha256('{"demo":"payload1"}'),
      'rejected_duplicate',
      'Duplicate request ID detected on replay attempt (HTTP 409)',
      2,
      hoursAgo(15),
    );
    insertReplay.run(
      crypto.randomUUID(),
      opsId,
      sampleReq2,
      'demo_nonce_f6e5d4c3b2a10987654321ab',
      'key_rotation_approval',
      hoursAgo(6),
      hoursAgo(5.95),
      sha256('{"demo":"payload2"}'),
      'valid',
      null,
      1,
      hoursAgo(6),
    );

    insertNotif.run(
      crypto.randomUUID(),
      adminId,
      'admin_alert',
      'Baseline Security Telemetry Active',
      'Demo seed records are labeled separately from live operational events in SOC reports.',
      'low',
      0,
      hoursAgo(2),
    );
    insertNotif.run(
      crypto.randomUUID(),
      analystId,
      'replay_attack_detected',
      'Replay Shield Baseline Ready',
      'All sensitive actions generate cryptographically random 128-bit nonces validated server-side.',
      'medium',
      0,
      hoursAgo(3),
    );
  }
}
