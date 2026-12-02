import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { HttpError, maskIpAddress, requireAuthenticatedUser } from '../_shared/auth.ts';
import { checkRateLimit } from '../_shared/rateLimit.ts';

async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  try {
    const ctx = await requireAuthenticatedUser(req);
    const ipMasked = maskIpAddress(req);

    const rl = checkRateLimit(`sensitive:${ctx.user.id}`, 40, 60_000);
    if (!rl.allowed) {
      await ctx.supabaseAdmin.from('security_events').insert({
        user_id: ctx.user.id,
        event_type: 'rate_limit_exceeded',
        category: 'rate_limit',
        severity: 'high',
        status: 'blocked',
        description: 'Sensitive request rate limit exceeded',
        source_context: ipMasked,
      });
      return jsonResponse({ error: 'Rate limit exceeded' }, 429);
    }

    const body = await req.json();
    const requestId = typeof body.requestId === 'string' ? body.requestId.trim() : '';
    const nonce = typeof body.nonce === 'string' ? body.nonce.trim() : '';
    const timestamp = typeof body.timestamp === 'string' ? body.timestamp.trim() : '';
    const category = typeof body.category === 'string' ? body.category.trim() : 'sensitive_action';
    const payload = body.payload ?? {};
    const expectedHash = typeof body.payloadHash === 'string' ? body.payloadHash.trim() : '';

    if (!requestId || !nonce || !timestamp) {
      return jsonResponse({ error: 'Missing required replay protection headers/fields (requestId, nonce, timestamp)' }, 400);
    }

    const parsedDate = new Date(timestamp);
    if (Number.isNaN(parsedDate.getTime())) {
      return jsonResponse({ error: 'Invalid ISO-8601 timestamp format' }, 400);
    }

    // Verify cryptographic payload integrity (SHA-256 digest of canonical payload)
    const computedHash = await sha256Hex(JSON.stringify(payload));
    if (expectedHash && expectedHash !== computedHash) {
      await ctx.supabaseAdmin.from('security_events').insert({
        user_id: ctx.user.id,
        event_type: 'payload_integrity_mismatch',
        category: 'replay_protection',
        severity: 'critical',
        status: 'blocked',
        description: `Payload integrity verification failed for request ${requestId}`,
        source_context: ipMasked,
      });
      return jsonResponse({ error: 'Payload integrity mismatch', code: 'INTEGRITY_FAILED' }, 400);
    }

    // Execute atomic PostgreSQL RPC consume_replay_nonce
    const { data, error } = await ctx.supabaseAdmin.rpc('consume_replay_nonce', {
      p_user_id: ctx.user.id,
      p_request_id: requestId,
      p_nonce: nonce,
      p_category: category,
      p_request_timestamp: parsedDate.toISOString(),
      p_payload_hash: computedHash,
      p_window_seconds: 120,
    });

    if (error) {
      return jsonResponse({ error: error.message }, 500);
    }

    const result = Array.isArray(data) ? data[0] : data;
    if (!result?.accepted) {
      const httpStatus = result?.http_status ?? 409;
      const isDuplicate = httpStatus === 409;

      await ctx.supabaseAdmin.from('security_events').insert({
        user_id: ctx.user.id,
        event_type: isDuplicate ? 'replay_attack_detected' : 'expired_request_rejected',
        category: 'replay_protection',
        severity: isDuplicate ? 'critical' : 'medium',
        status: 'blocked',
        description: result?.reason ?? 'Replay protection rejected request',
        source_context: ipMasked,
        metadata: { requestId, category, httpStatus },
      });

      if (isDuplicate) {
        await ctx.supabaseAdmin.from('security_notifications').insert({
          user_id: ctx.user.id,
          notification_type: 'replay_attack_detected',
          title: 'Duplicate Request Blocked (HTTP 409)',
          message: `Replay attempt intercepted for ${category} (Request ID: ${requestId.slice(0, 12)}...).`,
          severity: 'critical',
        });
      }

      return jsonResponse(
        {
          accepted: false,
          status: httpStatus,
          reason: result?.reason ?? 'Request rejected by replay shield',
          requestId,
        },
        httpStatus,
      );
    }

    await ctx.supabaseAdmin.from('security_events').insert({
      user_id: ctx.user.id,
      event_type: 'sensitive_request_validated',
      category: 'replay_protection',
      severity: 'low',
      status: 'resolved',
      description: `Sensitive operation '${category}' verified with atomic nonce consumption`,
      source_context: ipMasked,
      metadata: { requestId, recordId: result.record_id },
    });

    return jsonResponse(
      {
        accepted: true,
        status: 200,
        recordId: result.record_id,
        requestId,
        payloadHash: computedHash,
        message: result.reason,
      },
      200,
    );
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Validation failed' }, 500);
  }
});
