import { corsHeaders, jsonResponse } from '../_shared/cors.ts';
import { HttpError, maskIpAddress, requireAuthenticatedUser } from '../_shared/auth.ts';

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
    const body = await req.json();

    const sessionId = typeof body.sessionId === 'string' ? body.sessionId : null;
    const scope = body.scope === 'others' ? 'others' : body.scope === 'all_for_user' ? 'all_for_user' : 'single';
    const targetUserId = typeof body.targetUserId === 'string' ? body.targetUserId : ctx.user.id;
    const currentHandle = typeof body.currentSessionHandle === 'string' ? body.currentSessionHandle : '';

    if (targetUserId !== ctx.user.id && ctx.role !== 'admin') {
      return jsonResponse({ error: 'Forbidden: Only administrators can revoke another user session' }, 403);
    }

    if (scope === 'others') {
      await ctx.supabaseUser.auth.signOut({ scope: 'others' });
      const query = ctx.supabaseAdmin
        .from('session_activity')
        .update({ status: 'revoked', revocation_reason: 'User terminated other active sessions' })
        .eq('user_id', targetUserId)
        .eq('status', 'active');

      if (currentHandle) {
        await query.neq('session_handle', currentHandle);
      } else {
        await query;
      }
    } else if (scope === 'all_for_user' && ctx.role === 'admin') {
      await ctx.supabaseAdmin.auth.admin.signOut(targetUserId, 'global');
      await ctx.supabaseAdmin
        .from('session_activity')
        .update({ status: 'revoked', revocation_reason: `Administrator (${ctx.user.email}) revoked all sessions` })
        .eq('user_id', targetUserId)
        .eq('status', 'active');
    } else if (sessionId) {
      await ctx.supabaseAdmin
        .from('session_activity')
        .update({ status: 'revoked', revocation_reason: 'Explicitly revoked via Session Security Console' })
        .eq('id', sessionId)
        .eq('user_id', targetUserId);
    }

    await ctx.supabaseAdmin.from('security_events').insert({
      user_id: targetUserId,
      event_type: 'session_revoked',
      category: 'session_security',
      severity: 'medium',
      status: 'resolved',
      description: `Session revocation executed (scope: ${scope}) by ${ctx.user.email}`,
      source_context: ipMasked,
    });

    await ctx.supabaseAdmin.from('security_notifications').insert({
      user_id: targetUserId,
      notification_type: 'session_revocation',
      title: 'Session Revoked',
      message: `One or more active sessions were terminated (${scope}) for security compliance.`,
      severity: 'medium',
    });

    return jsonResponse({ revoked: true, scope });
  } catch (err) {
    if (err instanceof HttpError) {
      return jsonResponse({ error: err.message }, err.status);
    }
    return jsonResponse({ error: err instanceof Error ? err.message : 'Session revocation failed' }, 500);
  }
});
