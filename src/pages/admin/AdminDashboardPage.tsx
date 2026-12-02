import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertOctagon,
  FlaskConical,
  Lock,
  MonitorSmartphone,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { StatusIndicator } from '../../components/StatusIndicator';
import { securityApi } from '../../services/api';
import type {
  DashboardStats,
  LoginHistoryRecord,
  SecurityEventRecord,
} from '../../types/security';

const CATEGORY_COLORS = ['#3B82F6', '#06B6D4', '#EF4444', '#F59E0B', '#10B981', '#6366F1'];

export default function AdminDashboardPage() {
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [logins, setLogins] = useState<LoginHistoryRecord[]>([]);
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [includeDemoSeed, setIncludeDemoSeed] = useState(true);

  useEffect(() => {
    let active = true;
    securityApi
      .getAdminDashboard()
      .then((res) => {
        if (!active) return;
        setStats(res.stats);
        setLogins(res.logins);
        setEvents(res.events);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const filteredEvents = useMemo(
    () => (includeDemoSeed ? events : events.filter((e) => !Boolean(e.is_demo_seed))),
    [events, includeDemoSeed],
  );

  const filteredLogins = useMemo(
    () => (includeDemoSeed ? logins : logins.filter((l) => !Boolean(l.is_demo_seed))),
    [logins, includeDemoSeed],
  );

  const loginTimeSeries = useMemo(() => {
    const byDay = new Map<string, { day: string; successful: number; failed: number }>();
    for (const row of filteredLogins) {
      const day = new Date(row.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      const entry = byDay.get(day) ?? { day, successful: 0, failed: 0 };
      if (row.success) entry.successful += 1;
      else entry.failed += 1;
      byDay.set(day, entry);
    }
    return Array.from(byDay.values()).reverse();
  }, [filteredLogins]);

  const categoryBreakdown = useMemo(() => {
    const counts = new Map<string, number>();
    for (const ev of filteredEvents) {
      counts.set(ev.category, (counts.get(ev.category) ?? 0) + 1);
    }
    return Array.from(counts.entries()).map(([name, value]) => ({
      name: name.replace(/_/g, ' '),
      value,
    }));
  }, [filteredEvents]);

  const dailyEventsSeries = useMemo(() => {
    const map = new Map<string, { day: string; total: number; blocked: number }>();
    for (const ev of filteredEvents) {
      const day = new Date(ev.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      const entry = map.get(day) ?? { day, total: 0, blocked: 0 };
      entry.total += 1;
      if (ev.status === 'blocked') entry.blocked += 1;
      map.set(day, entry);
    }
    return Array.from(map.values()).reverse();
  }, [filteredEvents]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold tracking-tight text-slate-100">
            Enterprise SOC Security Dashboard
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Live database telemetry across authentication, MITM posture, active sessions, and replay defense.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0D1424] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setIncludeDemoSeed(true)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                includeDemoSeed ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All + Demo Seed
            </button>
            <button
              type="button"
              onClick={() => setIncludeDemoSeed(false)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                !includeDemoSeed ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Live Events Only
            </button>
          </div>
          <Link
            to="/admin/attack-lab"
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <FlaskConical className="w-4 h-4" />
            <span>Run Attack Lab</span>
          </Link>
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          {
            label: 'Total / Active Users',
            value: stats ? `${stats.totalUsers} / ${stats.activeUsers}` : '—',
            sub: `${stats?.mfaAdoptionCount ?? 0} MFA enrolled`,
            icon: Users,
            tone: 'text-blue-400',
          },
          {
            label: 'Active Sessions',
            value: stats ? String(stats.activeSessions) : '—',
            sub: 'Cookie & token bounded',
            icon: MonitorSmartphone,
            tone: 'text-cyan-400',
          },
          {
            label: 'Logins (Success / Failed)',
            value: stats ? `${stats.successfulLogins} / ${stats.failedLogins}` : '—',
            sub: `${stats?.suspiciousActivities ?? 0} high/critical alerts`,
            icon: Activity,
            tone: 'text-emerald-400',
          },
          {
            label: 'Replay & Blocked Requests',
            value: stats ? `${stats.detectedReplayAttempts} / ${stats.blockedRequests}` : '—',
            sub: `${stats?.openSecurityAlerts ?? 0} open investigations`,
            icon: AlertOctagon,
            tone: 'text-red-400',
          },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>{kpi.label}</span>
                <Icon className={`w-4 h-4 ${kpi.tone}`} />
              </div>
              <p className="mt-2 text-2xl font-display font-bold text-slate-100 font-mono tabular-nums">
                {loading ? '—' : kpi.value}
              </p>
              <p className="mt-1 text-xs text-slate-400">{kpi.sub}</p>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Successful vs. Failed Logins</h2>
              <p className="text-xs text-slate-400">Aggregated from login_history database records</p>
            </div>
            <Lock className="w-4 h-4 text-blue-400" />
          </div>
          <div className="h-64">
            {loginTimeSeries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No login records in selected view.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={loginTimeSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="day" stroke="#64748B" fontSize={11} />
                  <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#060A13', borderColor: '#1E293B', fontSize: 12 }}
                  />
                  <Bar dataKey="successful" name="Successful" fill="#10B981" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="failed" name="Failed" fill="#EF4444" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Threat & Event Categories</h2>
              <p className="text-xs text-slate-400">Distribution across defense layers</p>
            </div>
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="h-64">
            {categoryBreakdown.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No events recorded in selected view.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={categoryBreakdown}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={82}
                    paddingAngle={3}
                  >
                    {categoryBreakdown.map((_, idx) => (
                      <Cell key={idx} fill={CATEGORY_COLORS[idx % CATEGORY_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#060A13', borderColor: '#1E293B', fontSize: 12 }}
                  />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Daily Security Events & Blocked Requests Area Chart + Live Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Daily Security Events & Blocked Requests</h2>
              <p className="text-xs text-slate-400">Real-time vs. baseline blocked actions</p>
            </div>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={dailyEventsSeries}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="day" stroke="#64748B" fontSize={11} />
                <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#060A13', borderColor: '#1E293B', fontSize: 12 }} />
                <Area type="monotone" dataKey="total" name="Total Events" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.18} />
                <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#EF4444" fill="#EF4444" fillOpacity={0.22} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-6 rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Recent Security Events</h2>
            <Link to="/admin/security-logs" className="text-xs text-blue-400 hover:text-blue-300">
              Audit Logs
            </Link>
          </div>
          <div className="divide-y divide-slate-800/70 max-h-64 overflow-y-auto">
            {filteredEvents.slice(0, 8).map((ev) => (
              <div key={ev.id} className="px-5 py-3 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-200 truncate">{ev.description}</p>
                  <p className="text-[11px] text-slate-400 mt-0.5 flex items-center gap-2">
                    <span className="font-mono">{ev.category}</span>
                    <span aria-hidden="true">·</span>
                    <span>{ev.is_demo_seed ? 'Demo Seed' : 'Live Event'}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{new Date(ev.created_at).toLocaleTimeString()}</span>
                  </p>
                </div>
                <StatusIndicator status={ev.severity} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
