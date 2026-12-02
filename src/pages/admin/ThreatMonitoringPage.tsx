import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle, ShieldAlert } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';
import type { SecurityEventRecord } from '../../types/security';

export default function ThreatMonitoringPage() {
  const { showToast } = useToast();
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [dateFilter, setDateFilter] = useState('');

  const loadEvents = useCallback(async () => {
    setLoading(true);
    try {
      const res = await securityApi.getAdminDashboard();
      setEvents(res.events);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadEvents();
  }, [loadEvents]);

  const filtered = useMemo(() => {
    return events.filter((e) => {
      if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && e.category !== categoryFilter) return false;
      if (statusFilter !== 'all' && e.status !== statusFilter) return false;
      if (dateFilter && !e.created_at.startsWith(dateFilter)) return false;
      return true;
    });
  }, [events, severityFilter, categoryFilter, statusFilter, dateFilter]);

  const handleResolve = async (id: string, status: 'resolved' | 'investigating') => {
    try {
      await securityApi.resolveSecurityEvent(id, status);
      setEvents((prev) => prev.map((e) => (e.id === id ? { ...e, status } : e)));
      showToast('Incident updated', `Threat status set to ${status}.`, 'success');
    } catch {
      showToast('Update failed', 'Could not update threat status.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-display font-bold text-slate-100">Threat Monitoring & Incident Triage</h1>
        <p className="text-sm text-slate-400 mt-1">
          Monitors repeated failed logins, duplicate replay submissions, expired timestamps, rate-limit violations, and suspicious activity.
        </p>
      </div>

      {/* Filters Bar */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">Severity</label>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#060A13] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">Category</label>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#060A13] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="all">All Categories</option>
            <option value="replay_protection">Replay Protection</option>
            <option value="authentication">Authentication</option>
            <option value="session_security">Session Security</option>
            <option value="mitm_protection">MITM Protection</option>
            <option value="rate_limit">Rate Limit</option>
            <option value="attack_simulation">Attack Simulation</option>
            <option value="admin_action">Admin Action</option>
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">Status</label>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#060A13] border border-slate-800 rounded-lg text-slate-200"
          >
            <option value="all">All Statuses</option>
            <option value="detected">Detected</option>
            <option value="blocked">Blocked</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-medium text-slate-400 mb-1">Date</label>
          <input
            type="date"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
            className="w-full px-3 py-2 text-xs bg-[#060A13] border border-slate-800 rounded-lg text-slate-200"
          />
        </div>
      </div>

      {/* Threats Table */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Description</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4 text-right">Triage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    Loading threat stream...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-400">
                    <ShieldAlert className="w-7 h-7 text-slate-600 mx-auto mb-2" />
                    No threats match the active filter criteria.
                  </td>
                </tr>
              ) : (
                filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono text-slate-300">{ev.category}</td>
                    <td className="py-3 px-4 max-w-md">
                      <p className="text-slate-200">{ev.description}</p>
                      <p className="text-[11px] text-slate-500 mt-0.5">
                        {ev.event_type} · {ev.is_demo_seed ? 'Demo Seed' : 'Live Telemetry'}
                      </p>
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={ev.severity} />
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">{ev.source_context ?? 'system'}</td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={ev.status} />
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                      {new Date(ev.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      {ev.status !== 'resolved' ? (
                        <button
                          type="button"
                          onClick={() => handleResolve(ev.id, 'resolved')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-emerald-400 hover:bg-emerald-500/10 rounded"
                        >
                          <CheckCircle className="w-3.5 h-3.5" />
                          <span>Resolve</span>
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">Closed</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
