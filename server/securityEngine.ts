import crypto from 'node:crypto';
import { db, sha256 } from './db.ts';

const rateBuckets = new Map<string, number[]>();

export function checkRateLimit(key: string, maxRequests = 30, windowMs = 60_000): { allowed: boolean; remaining: number } {
  const now = Date.now();
  const timestamps = (rateBuckets.get(key) ?? []).filter((ts) => now - ts < windowMs);
  if (timestamps.length >= maxRequests) {
    rateBuckets.set(key, timestamps);
    return { allowed: false, remaining: 0 };
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return { allowed: true, remaining: maxRequests - timestamps.length };
}

export function maskIp(ipRaw: string | undefined): string {
  const ip = (ipRaw ?? '127.0.0.1').split(',')[0].trim().replace(/^::ffff:/, '');
  const parts = ip.split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.${parts[2]}.x`;
  }
  return ip === '::1' ? '127.0.0.x' : 'masked-ipv6';
}

export function parseUserAgent(ua: string | undefined): { device: string; browser: string; os: string } {
  const source = ua ?? '';
  let browser = 'Modern Browser';
  if (/Edg\//i.test(source)) browser = 'Microsoft Edge';
  else if (/Firefox\//i.test(source)) browser = 'Mozilla Firefox';
  else if (/Chrome\//i.test(source)) browser = 'Google Chrome';
  else if (/Safari\//i.test(source)) browser = 'Apple Safari';
  else if (/curl/i.test(source)) browser = 'CLI HTTP Client';

  let os = 'Unknown OS';
  if (/Windows/i.test(source)) os = 'Windows';
  else if (/Mac OS X/i.test(source)) os = 'macOS';
  else if (/Linux/i.test(source)) os = 'Linux';
  else if (/Android/i.test(source)) os = 'Android';
  else if (/iPhone|iPad/i.test(source)) os = 'iOS';

  const device = /Mobile|Android|iPhone/i.test(source) ? 'Mobile Device' : 'Desktop Workstation';
  return { device, browser, os };
}

export interface ReplayValidationInput {
  userId: string;
  requestId: string;
  nonce: string;
  timestamp: string;
  category: string;
  payload: unknown;
  expectedPayloadHash?: string;
  windowSeconds?: number;
}

export interface ReplayValidationResult {
  accepted: boolean;
  httpStatus: number;
  reason: string;
  recordId: string | null;
  payloadHash: string;
}

export function consumeReplayNonce(input: ReplayValidationInput): ReplayValidationResult {
  const windowSeconds = input.windowSeconds ?? 120;
  const reqId = input.requestId.trim();
  const nonce = input.nonce.trim();
  const parsedTime = new Date(input.timestamp);
  const canonicalPayload = JSON.stringify(input.payload ?? {});
  const computedHash = sha256(canonicalPayload);

  if (!reqId || reqId.length < 16 || !nonce || nonce.length < 24) {
    return {
      accepted: false,
      httpStatus: 400,
      reason: 'Invalid cryptographic nonce or request identifier format (min 24/16 chars)',
      recordId: null,
      payloadHash: computedHash,
    };
  }

  if (Number.isNaN(parsedTime.getTime())) {
    return {
      accepted: false,
      httpStatus: 400,
      reason: 'Invalid ISO-8601 request timestamp',
      recordId: null,
      payloadHash: computedHash,
    };
  }

  const nowMs = Date.now();
  const reqMs = parsedTime.getTime();
  if (reqMs < nowMs - windowSeconds * 1000) {
    db.prepare(`
      INSERT OR IGNORE INTO replay_requests
      (id, user_id, request_id, nonce, category, request_timestamp, expires_at, payload_hash, validation_status, rejection_reason, attempt_count, is_demo_seed, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'rejected_expired', ?, 1, 0, ?)
    `).run(
      crypto.randomUUID(),
      input.userId,
      `${reqId}_exp_${crypto.randomBytes(3).toString('hex')}`,
      `${nonce}_exp_${crypto.randomBytes(3).toString('hex')}`,
      input.category,
      parsedTime.toISOString(),
      new Date(reqMs + windowSeconds * 1000).toISOString(),
      computedHash,
      'Request timestamp outside allowed replay window (expired)',
      new Date().toISOString(),
    );

    return {
      accepted: false,
      httpStatus: 400,
      reason: 'Request timestamp outside allowed replay window (expired)',
      recordId: null,
      payloadHash: computedHash,
    };
  }

  if (reqMs > nowMs + 30_000) {
    return {
      accepted: false,
      httpStatus: 400,
      reason: 'Request timestamp exceeds allowed future clock skew (+30s)',
      recordId: null,
      payloadHash: computedHash,
    };
  }

  if (input.expectedPayloadHash && input.expectedPayloadHash !== computedHash) {
    return {
      accepted: false,
      httpStatus: 400,
      reason: 'Payload integrity mismatch (SHA-256 verification failed)',
      recordId: null,
      payloadHash: computedHash,
    };
  }

  const recordId = crypto.randomUUID();
  const expiresIso = new Date(reqMs + windowSeconds * 1000).toISOString();
  const nowIso = new Date().toISOString();

  // Atomic UNIQUE constraint check in SQLite transaction
  try {
    db.exec('BEGIN IMMEDIATE');
    const insertResult = db
      .prepare(`
        INSERT OR IGNORE INTO replay_requests
        (id, user_id, request_id, nonce, category, request_timestamp, expires_at, payload_hash, validation_status, rejection_reason, attempt_count, is_demo_seed, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'valid', NULL, 1, 0, ?)
      `)
      .run(
        recordId,
        input.userId,
        reqId,
        nonce,
        input.category,
        parsedTime.toISOString(),
        expiresIso,
        computedHash,
        nowIso,
      );

    if (insertResult.changes === 0) {
      db.prepare(`
        UPDATE replay_requests
           SET attempt_count = attempt_count + 1,
               validation_status = 'rejected_duplicate',
               rejection_reason = 'Duplicate request ID or cryptographic nonce detected (HTTP 409 Replay Blocked)'
         WHERE request_id = ? OR nonce = ?
      `).run(reqId, nonce);
      db.exec('COMMIT');

      return {
        accepted: false,
        httpStatus: 409,
        reason: 'Duplicate request ID or cryptographic nonce detected (Replay Blocked)',
        recordId: null,
        payloadHash: computedHash,
      };
    }

    db.exec('COMMIT');
    return {
      accepted: true,
      httpStatus: 200,
      reason: 'Request validated and cryptographic nonce atomically consumed',
      recordId,
      payloadHash: computedHash,
    };
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // ignore rollback errors
    }
    throw err;
  }
}

export function recordSecurityEvent(params: {
  userId?: string | null;
  eventType: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'detected' | 'blocked' | 'investigating' | 'resolved';
  description: string;
  sourceContext?: string;
  metadata?: Record<string, unknown>;
}): string {
  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO security_events
    (id, user_id, event_type, category, severity, status, description, source_context, metadata, is_demo_seed, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `).run(
    id,
    params.userId ?? null,
    params.eventType,
    params.category,
    params.severity,
    params.status,
    params.description,
    params.sourceContext ?? 'server',
    JSON.stringify(params.metadata ?? {}),
    new Date().toISOString(),
  );
  return id;
}

export function createNotification(params: {
  userId: string;
  type: string;
  title: string;
  message: string;
  severity?: 'critical' | 'high' | 'medium' | 'low';
}): void {
  db.prepare(`
    INSERT INTO security_notifications
    (id, user_id, notification_type, title, message, severity, is_read, metadata, is_demo_seed, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 0, '{}', 0, ?)
  `).run(
    crypto.randomUUID(),
    params.userId,
    params.type,
    params.title,
    params.message,
    params.severity ?? 'medium',
    new Date().toISOString(),
  );
}
