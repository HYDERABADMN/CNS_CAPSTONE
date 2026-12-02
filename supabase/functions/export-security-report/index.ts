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
    const body = await req.json().catch(() => ({}));

    const startDate = typeof body.startDate === 'string' ? body.startDate : new Date(Date.now() - 30 * 86400_000).toISOString();
    const endDate = typeof body.endDate === 'string' ? body.endDate : new Date().toISOString();

    const [logins, sessions, replays, events, tests, settings] = await Promise.all([
      ctx.supabaseAdmin.from('login_history').select('id, email, success, auth_method, created_at').gte('created_at', startDate).lte('created_at', endDate),
      ctx.supabaseAdmin.from('session_activity').select('id, status, is_suspicious, login_at, expires_at'),
      ctx.supabaseAdmin.from('replay_requests').select('id, category, validation_status, attempt_count, created_at').gte('created_at', startDate).lte('created_at', endDate),
      ctx.supabaseAdmin.from('security_events').select('id, event_type, category, severity, status, description, created_at').gte('created_at', startDate).lte('created_at', endDate),
      ctx.supabaseAdmin.from('security_test_results').select('*').order('created_at', { ascending: false }).limit(50),
      ctx.supabaseAdmin.from('security_settings').select('setting_key, setting_value'),
    ]);

    await ctx.supabaseAdmin.from('security_events').insert({
      user_id: ctx.user.id,
      event_type: 'security_report_exported',
      category: 'admin_action',
      severity: 'low',
      status: 'resolved',
      description: `Administrator exported enterprise security compliance report (${startDate.slice(0, 10)} to ${endDate.slice(0, 10)})`,
      source_context: ipMasked,
    });

    return jsonResponse({
      generatedAt: new Date().toISOString(),
      generatedBy: ctx.user.email,
      range: { startDate, endDate },
      loginHistory: logins.data ?? [],
      sessions: sessions.data ?? [],
      replayRequests: replays.data ?? [],
      securityEvents: events.data ?? [],
      testResults: tests.data ?? [],
      settings: settings.data ?? [],
    });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Report export failed' }, 500);
  }
});
