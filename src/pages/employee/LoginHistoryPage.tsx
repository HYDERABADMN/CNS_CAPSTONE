import { useEffect, useMemo, useState } from 'react';
import { Download } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { securityApi } from '../../services/api';
import type { LoginHistoryRecord } from '../../types/security';
import { downloadCsvFile } from '../../utils/crypto';

export default function LoginHistoryPage() {
  const [logins, setLogins] = useState<LoginHistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterStatus, setFilterStatus] = useState<'all' | 'success' | 'failed'>('all');

  useEffect(() => {
    let active = true;
    securityApi
      .getUserOverview()
      .then((res) => {
        if (active) setLogins(res.logins);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const filtered = useMemo(() => {
    if (filterStatus === 'all') return logins;
    return logins.filter((l) => (filterStatus === 'success' ? Boolean(l.success) : !Boolean(l.success)));
  }, [logins, filterStatus]);

  const handleExport = () => {
    downloadCsvFile(
      'aegisgate-login-history.csv',
      ['Timestamp', 'Email', 'Outcome', 'Auth Method', 'Device', 'Browser', 'Masked IP', 'Failure Reason'],
      filtered.map((l) => [
        l.created_at,
        l.email,
        l.success ? 'Success' : 'Failed',
        l.auth_method,
        l.device_info,
        l.browser_info,
        l.ip_masked,
        l.failure_reason ?? '',
      ]),
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">Login History</h1>
          <p className="text-sm text-slate-400 mt-1">
            Chronological authentication attempts associated with your account.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0D1424] border border-slate-800 rounded-lg">
            {(['all', 'success', 'failed'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilterStatus(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize transition-colors ${
                  filterStatus === tab ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-800 hover:border-slate-600 rounded-lg"
          >
            <Download className="w-3.5 h-3.5" />
            <span>CSV</span>
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Outcome</th>
                <th className="py-3 px-4">Method</th>
                <th className="py-3 px-4">Device / Browser</th>
                <th className="py-3 px-4">Masked IP</th>
                <th className="py-3 px-4">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    Loading authentication records...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No matching login records found.
                  </td>
                </tr>
              ) : (
                filtered.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono text-slate-300 tabular-nums">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator
                        status={item.success ? 'success' : 'failed'}
                        label={item.success ? 'Verified' : 'Failed'}
                      />
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">{item.auth_method}</td>
                    <td className="py-3 px-4 text-slate-300">
                      {item.device_info} · {item.browser_info}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">{item.ip_masked}</td>
                    <td className="py-3 px-4 text-slate-400">
                      {item.failure_reason ?? (item.is_demo_seed ? 'Demonstration Seed' : 'Authenticated')}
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
