import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { HttpError, maskIpAddress, requireAuthenticatedUser } from '../_shared/auth.ts';
import { checkRateLimit } from '../_shared/rateLimit.ts';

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
    const rl = checkRateLimit(`event:${ctx.user.id}`, 30, 60_000);
    if (!rl.allowed) {
      return jsonResponse({ error: 'Rate limit exceeded' }, 429);
    }

    const body = await req.json();
    const allowedCategories = [
      'authentication',
      'mitm_protection',
      'session_security',
      'replay_protection',
      'rate_limit',
      'admin_action',
      'attack_simulation',
      'configuration',
    ];
    const allowedSeverities = ['critical', 'high', 'medium', 'low'];

    const category = allowedCategories.includes(body.category) ? body.category : 'authentication';
    const severity = allowedSeverities.includes(body.severity) ? body.severity : 'low';
    const eventType = typeof body.eventType === 'string' ? body.eventType.slice(0, 80) : 'client_security_event';
    const description = typeof body.description === 'string' ? body.description.slice(0, 300) : 'Security audit event';

    const { data, error } = await ctx.supabaseAdmin
      .from('security_events')
      .insert({
        user_id: ctx.user.id,
        event_type: eventType,
        category,
        severity,
        status: body.status === 'blocked' ? 'blocked' : 'detected',
        description,
        source_context: ipMasked,
        metadata: typeof body.metadata === 'object' && body.metadata !== null ? body.metadata : {},
      })
      .select('id')
      .single();

    if (error) {
      return jsonResponse({ error: error.message }, 500);
    }

    return jsonResponse({ recorded: true, eventId: data.id }, 201);
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Failed to record event' }, 500);
  }
});
