import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { getServiceClient, maskIpAddress } from '../_shared/auth.ts';
import { checkRateLimit } from '../_shared/rateLimit.ts';

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, 405);
  }

  const ipMasked = maskIpAddress(req);
  const rl = checkRateLimit(`register:${ipMasked}`, 10, 60_000);
  if (!rl.allowed) {
    return jsonResponse({ error: 'Rate limit exceeded for registration' }, 429);
  }

  try {
    const body = await req.json();
    const userId = typeof body.userId === 'string' ? body.userId : '';
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const fullName = typeof body.fullName === 'string' ? body.fullName.trim().slice(0, 120) : '';
    const department = typeof body.department === 'string' ? body.department.trim().slice(0, 80) : 'Engineering';

    if (!userId || !email || !fullName) {
      return jsonResponse({ error: 'Missing required registration metadata' }, 400);
    }

    const supabaseAdmin = getServiceClient();

    // Verify user actually exists in auth.users
    const { data: authUser, error: authErr } = await supabaseAdmin.auth.admin.getUserById(userId);
    if (authErr || !authUser?.user) {
      return jsonResponse({ error: 'Invalid user reference' }, 400);
    }

    // Create profile and ALWAYS enforce 'employee' role (never allow self-assigned admin)
    await supabaseAdmin.from('profiles').upsert({
      id: userId,
      email,
      full_name: fullName,
      department,
      job_title: 'Security Analyst',
      account_status: 'active',
      mfa_enabled: false,
    });

    await supabaseAdmin.from('user_roles').upsert(
      { user_id: userId, role: 'employee' },
      { onConflict: 'user_id', ignoreDuplicates: true },
    );

    await supabaseAdmin.from('security_events').insert({
      user_id: userId,
      event_type: 'user_registration',
      category: 'authentication',
      severity: 'low',
      status: 'resolved',
      description: `New enterprise employee account registered (${email})`,
      source_context: ipMasked,
      metadata: { department, role_assigned: 'employee' },
    });

    await supabaseAdmin.from('security_notifications').insert({
      user_id: userId,
      notification_type: 'new_login',
      title: 'Welcome to AegisGate Security',
      message: 'Your enterprise profile has been provisioned. Enable TOTP MFA in Security Settings to harden your session.',
      severity: 'low',
    });

    return jsonResponse({ success: true, role: 'employee' }, 201);
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : 'Registration audit failed' }, 500);
  }
});
