import { useCallback, useEffect, useState } from 'react';
import { MonitorSmartphone, RefreshCw } from 'lucide-react';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';
import type { SessionActivityRecord } from '../../types/security';

export default function SessionSecurityPage() {
  const { showToast } = useToast();
  const [sessions, setSessions] = useState<SessionActivityRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<'all' | 'active' | 'revoked' | 'expired'>('all');
  const [confirmUserId, setConfirmUserId] = useState<{ userId: string; email?: string } | null>(null);
  const [revoking, setRevoking] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await securityApi.getAdminDashboard();
      setSessions(res.sessions);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const filtered = filter === 'all' ? sessions : sessions.filter((s) => s.status === filter);

  const handleAdminRevoke = async () => {
    if (!confirmUserId) return;
    setRevoking(true);
    try {
      await securityApi.revokeSession({ scope: 'all_for_user', targetUserId: confirmUserId.userId });
      showToast('Sessions revoked', `Terminated active sessions for ${confirmUserId.email ?? confirmUserId.userId}.`, 'success');
      await load();
    } catch (err) {
      showToast('Error', err instanceof Error ? err.message : 'Revocation failed.', 'error');
    } finally {
      setRevoking(false);
      setConfirmUserId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">Session Security Monitoring</h1>
          <p className="text-sm text-slate-400 mt-1">
            Enterprise-wide session telemetry. Raw bearer tokens and session identifiers are never persisted or displayed.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0D1424] border border-slate-800 rounded-lg">
            {(['all', 'active', 'revoked', 'expired'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize ${
                  filter === tab ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={load}
            className="p-2 text-slate-300 bg-[#0D1424] border border-slate-800 hover:border-slate-600 rounded-lg"
            aria-label="Refresh sessions"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4">Device / Browser</th>
                <th className="py-3 px-4">Session Handle</th>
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
                    Loading sessions...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No sessions match the selected filter.
                  </td>
                </tr>
              ) : (
                filtered.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4">
                      <p className="font-medium text-slate-200">{s.full_name ?? 'Account'}</p>
                      <p className="text-[11px] font-mono text-slate-400">{s.email ?? s.user_id}</p>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <MonitorSmartphone className="w-4 h-4 text-blue-400 shrink-0" />
                        <span>
                          {s.device_info} · {s.browser_info}
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">{s.session_handle}</td>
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
                      {s.status === 'active' && s.user_id ? (
                        <button
                          type="button"
                          onClick={() => setConfirmUserId({ userId: s.user_id!, email: s.email })}
                          className="px-2.5 py-1 text-xs font-medium text-red-400 hover:bg-red-500/10 rounded"
                        >
                          Revoke All
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">{s.revocation_reason ?? 'Closed'}</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(confirmUserId)}
        destructive
        loading={revoking}
        title="Revoke All Active Sessions?"
        description={`Terminate all active sessions for ${confirmUserId?.email ?? 'selected user'} via backend authorization?`}
        confirmLabel="Revoke All Sessions"
        onConfirm={handleAdminRevoke}
        onCancel={() => setConfirmUserId(null)}
      />
    </div>
  );
}
