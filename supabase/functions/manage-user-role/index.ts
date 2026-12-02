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
    const body = await req.json();

    const targetUserId = typeof body.targetUserId === 'string' ? body.targetUserId : '';
    const newRole = body.role === 'admin' ? 'admin' : body.role === 'employee' ? 'employee' : null;
    const accountStatus =
      body.accountStatus === 'active' || body.accountStatus === 'deactivated' || body.accountStatus === 'locked'
        ? body.accountStatus
        : null;

    if (!targetUserId) {
      return jsonResponse({ error: 'targetUserId is required' }, 400);
    }

    if (targetUserId === ctx.user.id && newRole === 'employee') {
      return jsonResponse({ error: 'Administrators cannot demote their own active role' }, 400);
    }

    if (newRole) {
      await ctx.supabaseAdmin.from('user_roles').upsert(
        {
          user_id: targetUserId,
          role: newRole,
          assigned_by: ctx.user.id,
          assigned_at: new Date().toISOString(),
        },
        { onConflict: 'user_id' },
      );
    }

    if (accountStatus) {
      await ctx.supabaseAdmin.from('profiles').update({ account_status: accountStatus }).eq('id', targetUserId);
    }

    await ctx.supabaseAdmin.from('security_events').insert({
      user_id: targetUserId,
      event_type: 'admin_user_privilege_update',
      category: 'admin_action',
      severity: 'high',
      status: 'resolved',
      description: `Admin ${ctx.user.email} updated user ${targetUserId} (${newRole ? `role=${newRole}` : ''} ${accountStatus ? `status=${accountStatus}` : ''})`.trim(),
      source_context: ipMasked,
    });

    await ctx.supabaseAdmin.from('security_notifications').insert({
      user_id: targetUserId,
      notification_type: 'admin_alert',
      title: 'Account Permissions Updated',
      message: `An administrator updated your account governance configuration.`,
      severity: 'medium',
    });

    return jsonResponse({ updated: true, targetUserId, role: newRole, accountStatus });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Role management failed' }, 500);
  }
});
