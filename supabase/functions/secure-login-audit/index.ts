import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { getServiceClient, maskIpAddress, requireAuthenticatedUser, HttpError } from '../_shared/auth.ts';
import { checkRateLimit } from '../_shared/rateLimit.ts';

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  const ipMasked = maskIpAddress(req);
  const rl = checkRateLimit(`login-audit:${ipMasked}`, 25, 60_000);
  if (!rl.allowed) {
    return jsonResponse({ error: 'Rate limit exceeded' }, 429);
  }

  try {
    const body = await req.json();
    const success = Boolean(body.success);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : 'unknown';
    const deviceInfo = typeof body.deviceInfo === 'string' ? body.deviceInfo.slice(0, 100) : 'Desktop Workstation';
    const browserInfo = typeof body.browserInfo === 'string' ? body.browserInfo.slice(0, 100) : 'Modern Browser';
    const osInfo = typeof body.osInfo === 'string' ? body.osInfo.slice(0, 80) : 'Unknown OS';
    const failureReason = typeof body.failureReason === 'string' ? body.failureReason.slice(0, 160) : null;
    const sessionHandle = typeof body.sessionHandle === 'string' ? body.sessionHandle.slice(0, 64) : null;

    const supabaseAdmin = getServiceClient();
    let userId: string | null = null;

    if (success) {
      const ctx = await requireAuthenticatedUser(req);
      userId = ctx.user.id;

      await supabaseAdmin
        .from('profiles')
        .update({ last_login_at: new Date().toISOString() })
        .eq('id', userId);

      if (sessionHandle) {
        const expiresAt = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString();
        await supabaseAdmin.from('session_activity').upsert(
          {
            user_id: userId,
            session_handle: sessionHandle,
            device_info: deviceInfo,
            browser_info: browserInfo,
            os_info: osInfo,
            ip_masked: ipMasked,
            expires_at: expiresAt,
            status: 'active',
          },
          { onConflict: 'session_handle' },
        );
      }

      await supabaseAdmin.from('security_notifications').insert({
        user_id: userId,
        notification_type: 'new_login',
        title: 'Authenticated Session Started',
        message: `Successful sign-in detected from ${browserInfo} on ${deviceInfo} (${ipMasked}).`,
        severity: 'low',
      });
    } else {
      // Check repeated recent failures for threat escalation
      const fifteenMinsAgo = new Date(Date.now() - 15 * 60 * 1000).toISOString();
      const { count } = await supabaseAdmin
        .from('login_history')
        .select('id', { count: 'exact', head: true })
        .eq('email', email)
        .eq('success', false)
        .gte('created_at', fifteenMinsAgo);

      if ((count ?? 0) >= 3) {
        await supabaseAdmin.from('security_events').insert({
          event_type: 'repeated_failed_login',
          category: 'authentication',
          severity: 'high',
          status: 'blocked',
          description: `Multiple consecutive failed login attempts for ${email} (${(count ?? 0) + 1} in 15m)`,
          source_context: ipMasked,
          metadata: { email, attempt_window_minutes: 15 },
        });
      }
    }

    await supabaseAdmin.from('login_history').insert({
      user_id: userId,
      email,
      success,
      auth_method: body.authMethod === 'mfa_totp' ? 'mfa_totp' : 'password',
      failure_reason: failureReason,
      device_info: deviceInfo,
      browser_info: browserInfo,
      ip_masked: ipMasked,
      is_suspicious: false,
    });

    await supabaseAdmin.from('security_events').insert({
      user_id: userId,
      event_type: success ? 'login_success' : 'login_failed',
      category: 'authentication',
      severity: success ? 'low' : 'medium',
      status: success ? 'resolved' : 'detected',
      description: success
        ? `User ${email} authenticated via ${browserInfo}`
        : `Failed login attempt for ${email}: ${failureReason ?? 'Invalid credentials'}`,
      source_context: ipMasked,
    });

    return jsonResponse({ recorded: true });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Login audit error' }, 500);
  }
});
