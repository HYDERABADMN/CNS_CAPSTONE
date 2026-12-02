import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { HttpError, requireAdmin } from '../_shared/auth.ts';

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }

  try {
    const ctx = await requireAdmin(req);

    const [
      profilesRes,
      sessionsRes,
      loginsRes,
      eventsRes,
      replayRes,
      testResultsRes,
    ] = await Promise.all([
      ctx.supabaseAdmin.from('profiles').select('id, account_status, mfa_enabled, created_at'),
      ctx.supabaseAdmin.from('session_activity').select('id, status, is_suspicious'),
      ctx.supabaseAdmin.from('login_history').select('id, success, is_suspicious, created_at').order('created_at', { ascending: false }).limit(500),
      ctx.supabaseAdmin.from('security_events').select('id, category, severity, status, event_type, is_demo_seed, created_at').order('created_at', { ascending: false }).limit(500),
      ctx.supabaseAdmin.from('replay_requests').select('id, validation_status, attempt_count, created_at').order('created_at', { ascending: false }).limit(500),
      ctx.supabaseAdmin.from('security_test_results').select('*').order('created_at', { ascending: false }).limit(50),
    ]);

    const profiles = profilesRes.data ?? [];
    const sessions = sessionsRes.data ?? [];
    const logins = loginsRes.data ?? [];
    const events = eventsRes.data ?? [];
    const replays = replayRes.data ?? [];

    const stats = {
      totalUsers: profiles.length,
      activeUsers: profiles.filter((p) => p.account_status === 'active').length,
      mfaAdoptionCount: profiles.filter((p) => p.mfa_enabled).length,
      activeSessions: sessions.filter((s) => s.status === 'active').length,
      successfulLogins: logins.filter((l) => l.success).length,
      failedLogins: logins.filter((l) => !l.success).length,
      suspiciousActivities: events.filter((e) => e.severity === 'critical' || e.severity === 'high').length,
      detectedReplayAttempts: replays.filter((r) => r.validation_status === 'rejected_duplicate' || r.attempt_count > 1).length,
      blockedRequests: events.filter((e) => e.status === 'blocked').length,
      openSecurityAlerts: events.filter((e) => e.status === 'detected' || e.status === 'investigating').length,
    };

    return jsonResponse({
      stats,
      recentEvents: events.slice(0, 20),
      recentLogins: logins.slice(0, 30),
      recentReplays: replays.slice(0, 30),
      testResults: testResultsRes.data ?? [],
    });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Dashboard aggregation failed' }, 500);
  }
});
