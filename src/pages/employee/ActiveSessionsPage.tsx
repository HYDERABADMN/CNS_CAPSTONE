import { useCallback, useEffect, useState } from 'react';
import { LogOut, MonitorSmartphone, ShieldAlert } from 'lucide-react';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';
import type { SessionActivityRecord } from '../../types/security';

export default function ActiveSessionsPage() {
  const { showToast } = useToast();
  const [sessions, setSessions] = useState<SessionActivityRecord[]>([]);
  const [currentHandle, setCurrentHandle] = useState('');
  const [loading, setLoading] = useState(true);
  const [confirmTarget, setConfirmTarget] = useState<{ scope: 'single' | 'others'; sessionId?: string } | null>(null);
  const [revoking, setRevoking] = useState(false);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    try {
      const res = await securityApi.getUserOverview();
      setSessions(res.sessions);
      setCurrentHandle(res.currentSessionHandle);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  const executeRevoke = async () => {
    if (!confirmTarget) return;
    setRevoking(true);
    try {
      await securityApi.revokeSession({
        scope: confirmTarget.scope,
        sessionId: confirmTarget.sessionId,
      });
      showToast(
        'Sessions terminated',
        confirmTarget.scope === 'others'
          ? 'All other active sessions have been revoked.'
          : 'Selected session has been revoked.',
        'success',
      );
      await loadSessions();
    } catch (err) {
      showToast('Revocation failed', err instanceof Error ? err.message : 'Unable to revoke session.', 'error');
    } finally {
      setRevoking(false);
      setConfirmTarget(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">Active Sessions & Hijacking Shield</h1>
          <p className="text-sm text-slate-400 mt-1">
            Monitor device fingerprints and terminate unauthorized or stale sessions. Raw session tokens are never stored.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setConfirmTarget({ scope: 'others' })}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-red-200 bg-red-600/20 border border-red-500/30 hover:bg-red-600/30 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <LogOut className="w-4 h-4" />
          <span>Sign Out Other Sessions</span>
        </button>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">Device & Browser</th>
                <th className="py-3 px-4">Session Handle</th>
                <th className="py-3 px-4">Masked IP</th>
                <th className="py-3 px-4">Login Time</th>
                <th className="py-3 px-4">Last Activity</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    Loading session records...
                  </td>
                </tr>
              ) : sessions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No session history available.
                  </td>
                </tr>
              ) : (
                sessions.map((s) => {
                  const isCurrent = Boolean(currentHandle && s.session_handle === currentHandle);
                  return (
                    <tr key={s.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2.5">
                          <MonitorSmartphone className="w-4 h-4 text-blue-400 shrink-0" />
                          <div>
                            <p className="font-medium text-slate-200">
                              {s.device_info} {isCurrent && <span className="text-cyan-400">(Current Session)</span>}
                            </p>
                            <p className="text-[11px] text-slate-400">
                              {s.browser_info} · {s.os_info}
                            </p>
                          </div>
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-300">{s.session_handle}</td>
                      <td className="py-3 px-4 font-mono text-slate-400">{s.ip_masked}</td>
                      <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                        {new Date(s.login_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                        {new Date(s.last_activity_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4">
                        <StatusIndicator status={s.status} />
                      </td>
                      <td className="py-3 px-4 text-right">
                        {s.status === 'active' && !isCurrent ? (
                          <button
                            type="button"
                            onClick={() => setConfirmTarget({ scope: 'single', sessionId: s.id })}
                            className="px-2.5 py-1 text-xs font-medium text-red-400 hover:text-red-300 hover:bg-red-500/10 rounded transition-colors"
                          >
                            Revoke
                          </button>
                        ) : (
                          <span className="text-[11px] text-slate-500">
                            {isCurrent ? 'Active Tab' : s.revocation_reason ?? 'Closed'}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5 flex items-start gap-3">
        <ShieldAlert className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-400 leading-relaxed space-y-1">
          <p className="font-semibold text-slate-200">Session Boundary Architecture</p>
          <p>
            Session tokens are sealed in HttpOnly, SameSite=Strict cookies (or managed by Supabase Auth PKCE when
            connected). Only truncated SHA-256 session handles are persisted for audit visibility—never raw bearer
            tokens or session secrets.
          </p>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(confirmTarget)}
        destructive
        loading={revoking}
        title={confirmTarget?.scope === 'others' ? 'Revoke All Other Sessions?' : 'Revoke Selected Session?'}
        description="Terminated sessions are immediately blocked from accessing any authenticated API or Edge Function."
        confirmLabel="Revoke Session"
        onConfirm={executeRevoke}
        onCancel={() => setConfirmTarget(null)}
      />
    </div>
  );
}
