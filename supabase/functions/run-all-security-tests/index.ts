import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { HttpError, maskIpAddress, requireAdmin } from '../_shared/auth.ts';

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  try {
    const ctx = await requireAdmin(req);
    const ipMasked = maskIpAddress(req);
    const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
    const authHeader = req.headers.get('Authorization') ?? '';
    const body = await req.json().catch(() => ({}));

    const callTest = async (fnName: string) => {
      const res = await fetch(`${supabaseUrl}/functions/v1/${fnName}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: authHeader,
        },
        body: JSON.stringify(body),
      });
      return res.json();
    };

    const [mitmResult, sessionResult, replayResult] = await Promise.all([
      callTest('run-mitm-test'),
      callTest('run-session-test'),
      callTest('run-replay-test'),
    ]);

    await ctx.supabaseAdmin.from('security_events').insert({
      user_id: ctx.user.id,
      event_type: 'full_security_suite_executed',
      category: 'attack_simulation',
      severity: 'low',
      status: 'resolved',
      description: 'Administrator ran complete MITM, Session Hijacking, and Replay Protection verification suite',
      source_context: ipMasked,
    });

    return jsonResponse({
      executedAt: new Date().toISOString(),
      results: [mitmResult, sessionResult, replayResult],
    });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Suite execution failed' }, 500);
  }
});
