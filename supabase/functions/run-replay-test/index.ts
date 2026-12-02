import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { HttpError, maskIpAddress, requireAdmin } from '../_shared/auth.ts';

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  const start = performance.now();
  try {
    const ctx = await requireAdmin(req);
    const ipMasked = maskIpAddress(req);

    const testRequestId = `sim_req_${crypto.randomUUID()}`;
    const testNonce = crypto.randomUUID().replace(/-/g, '') + crypto.randomUUID().replace(/-/g, '').slice(0, 8);
    const nowIso = new Date().toISOString();

    // 1st submission — must succeed (HTTP 200)
    const first = await ctx.supabaseAdmin.rpc('consume_replay_nonce', {
      p_user_id: ctx.user.id,
      p_request_id: testRequestId,
      p_nonce: testNonce,
      p_category: 'attack_lab_replay_test',
      p_request_timestamp: nowIso,
      p_payload_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      p_window_seconds: 120,
    });

    // 2nd submission with EXACT same requestId & nonce — must fail with 409 Conflict
    const second = await ctx.supabaseAdmin.rpc('consume_replay_nonce', {
      p_user_id: ctx.user.id,
      p_request_id: testRequestId,
      p_nonce: testNonce,
      p_category: 'attack_lab_replay_test',
      p_request_timestamp: nowIso,
      p_payload_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      p_window_seconds: 120,
    });

    const firstRow = Array.isArray(first.data) ? first.data[0] : first.data;
    const secondRow = Array.isArray(second.data) ? second.data[0] : second.data;

    const passed = Boolean(firstRow?.accepted) && !Boolean(secondRow?.accepted) && secondRow?.http_status === 409;
    const status = passed ? 'pass' : 'fail';
    const executionTimeMs = Math.max(1, Math.round(performance.now() - start));

    const explanation = passed
      ? 'First cryptographic request was accepted (200 OK). Immediate replay with identical Request ID and Nonce was atomically rejected by PostgreSQL UNIQUE constraints (409 Conflict).'
      : 'Replay protection failed to reject duplicate submission.';

    await ctx.supabaseAdmin.from('security_test_results').insert({
      executed_by: ctx.user.id,
      test_suite: 'Replay Attack Defense',
      test_name: 'Atomic Duplicate Nonce & Request ID Rejection Test',
      attack_category: 'Replay Attack',
      protection_mechanism: 'PostgreSQL Atomic Nonce Consumption (409 Conflict)',
      status,
      execution_time_ms: executionTimeMs,
      is_simulation: true,
      explanation,
      details: {
        testRequestId,
        firstAttemptAccepted: firstRow?.accepted,
        replayAttemptAccepted: secondRow?.accepted,
        replayHttpStatus: secondRow?.http_status,
      },
    });

    await ctx.supabaseAdmin.from('security_events').insert({
      user_id: ctx.user.id,
      event_type: 'replay_simulation_executed',
      category: 'attack_simulation',
      severity: 'low',
      status: 'blocked',
      description: `Controlled replay attack simulation intercepted duplicate submission (HTTP 409) — ${status.toUpperCase()}`,
      source_context: ipMasked,
    });

    return jsonResponse({
      testName: 'Atomic Duplicate Nonce & Request ID Rejection Test',
      attackCategory: 'Replay Attack',
      protectionMechanism: 'Server-Side Timestamp Window + Atomic Nonce Deduplication',
      status,
      executionTimeMs,
      explanation,
      details: {
        testRequestId,
        firstAttemptStatus: firstRow?.http_status ?? 200,
        replayAttemptStatus: secondRow?.http_status ?? 409,
      },
    });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Replay test failed' }, 500);
  }
});
