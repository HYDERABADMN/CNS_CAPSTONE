import { useEffect, useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { securityApi } from '../../services/api';
import type { SecurityEventRecord } from '../../types/security';
import { downloadCsvFile } from '../../utils/crypto';

export default function SecurityLogsPage() {
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('all');

  useEffect(() => {
    let active = true;
    securityApi
      .getAdminDashboard()
      .then((res) => {
        if (active) setEvents(res.events);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((e) => {
      if (severity !== 'all' && e.severity !== severity) return false;
      if (!q) return true;
      return (
        e.description.toLowerCase().includes(q) ||
        e.event_type.toLowerCase().includes(q) ||
        e.category.toLowerCase().includes(q) ||
        e.id.toLowerCase().includes(q)
      );
    });
  }, [events, search, severity]);

  const exportCsv = () => {
    downloadCsvFile(
      'aegisgate-security-audit-logs.csv',
      ['Event ID', 'User ID', 'Event Type', 'Category', 'Severity', 'Status', 'Description', 'Source', 'Timestamp', 'Demo Seed'],
      filtered.map((e) => [
        e.id,
        e.user_id ?? '',
        e.event_type,
        e.category,
        e.severity,
        e.status,
        e.description,
        e.source_context ?? '',
        e.created_at,
        e.is_demo_seed ? 'Yes' : 'No',
      ]),
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">Security Audit Logs</h1>
          <p className="text-sm text-slate-400 mt-1">
            Immutable audit trail. Passwords, bearer tokens, refresh tokens, and raw session identifiers are strictly excluded.
          </p>
        </div>

        <button
          type="button"
          onClick={exportCsv}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-4 h-4" />
          <span>Export Audit CSV</span>
        </button>
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by Event ID, type, category, or description..."
            className="w-full pl-10 pr-4 py-2 text-xs bg-[#0D1424] border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-blue-500"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3.5 py-2 text-xs bg-[#0D1424] border border-slate-800 rounded-lg text-slate-200"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">Event ID</th>
                <th className="py-3 px-4">Event Type</th>
                <th className="py-3 px-4">Description</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    Loading audit logs...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No matching audit records.
                  </td>
                </tr>
              ) : (
                filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono text-slate-400">{ev.id.slice(0, 12)}...</td>
                    <td className="py-3 px-4 font-mono text-slate-200">{ev.event_type}</td>
                    <td className="py-3 px-4 text-slate-300 max-w-md">{ev.description}</td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={ev.severity} />
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={ev.status} />
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                      {new Date(ev.created_at).toLocaleString()}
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
