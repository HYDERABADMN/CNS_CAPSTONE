import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  Clock,
  KeyRound,
  MonitorSmartphone,
  ShieldCheck,
} from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useAuth } from '../../contexts/AuthContext';
import { securityApi } from '../../services/api';
import type {
  LoginHistoryRecord,
  SecurityEventRecord,
  SecurityNotificationRecord,
  SessionActivityRecord,
} from '../../types/security';

export default function EmployeeOverviewPage() {
  const { user } = useAuth();
  const [loading, setLoading] = useState(true);
  const [sessions, setSessions] = useState<SessionActivityRecord[]>([]);
  const [logins, setLogins] = useState<LoginHistoryRecord[]>([]);
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [notifications, setNotifications] = useState<SecurityNotificationRecord[]>([]);

  useEffect(() => {
    let active = true;
    securityApi
      .getUserOverview()
      .then((res) => {
        if (!active) return;
        setSessions(res.sessions);
        setLogins(res.logins);
        setEvents(res.events);
        setNotifications(res.notifications);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const activeSessions = sessions.filter((s) => s.status === 'active');
  const unreadAlerts = notifications.filter((n) => !n.is_read);
  const lastLogin = logins.find((l) => Boolean(l.success));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold tracking-tight text-slate-100">
            Account Security Overview
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Signed in as {user?.fullName} · {user?.department} · Role: {user?.role}
          </p>
        </div>
        {!user?.mfaEnabled && (
          <Link
            to="/security-settings"
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <KeyRound className="w-4 h-4" />
            <span>Enable TOTP MFA</span>
          </Link>
        )}
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Account Security Status</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2.5">
            <StatusIndicator
              status={user?.accountStatus === 'active' ? 'protected' : 'warning'}
              label={user?.accountStatus === 'active' ? 'Protected & Active' : user?.accountStatus}
            />
          </div>
          <p className="mt-2 text-xs text-slate-400">RBAC Role: {user?.role}</p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>MFA Status</span>
            <KeyRound className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2.5">
            <StatusIndicator
              status={user?.mfaEnabled ? 'enabled' : 'warning'}
              label={user?.mfaEnabled ? 'TOTP Verified' : 'Not Configured'}
            />
          </div>
          <Link to="/security-settings" className="mt-2 inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300">
            <span>Manage MFA</span>
            <ArrowRight className="w-3 h-3" />
          </Link>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Sessions</span>
            <MonitorSmartphone className="w-4 h-4 text-blue-400" />
          </div>
          <p className="mt-2 text-2xl font-display font-bold text-slate-100 font-mono tabular-nums">
            {loading ? '—' : activeSessions.length}
          </p>
          <Link to="/active-sessions" className="mt-1 inline-flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300">
            <span>Inspect or revoke</span>
            <ArrowRight className="w-3 h-3" />
          </Link>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Unread Alerts</span>
            <Bell className="w-4 h-4 text-amber-400" />
          </div>
          <p className="mt-2 text-2xl font-display font-bold text-slate-100 font-mono tabular-nums">
            {loading ? '—' : unreadAlerts.length}
          </p>
          <p className="mt-1 text-xs text-slate-400 truncate">
            Last login:{' '}
            <span className="font-mono tabular-nums">
              {lastLogin ? new Date(lastLogin.created_at).toLocaleString() : 'Current session'}
            </span>
          </p>
        </div>
      </div>

      {/* Main Content Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Recent Account Activity</h2>
            <Link to="/login-history" className="text-xs text-blue-400 hover:text-blue-300">
              Full Login History
            </Link>
          </div>
          <div className="divide-y divide-slate-800/70">
            {loading ? (
              <div className="p-6 text-xs text-slate-400">Loading recent activity...</div>
            ) : events.length === 0 ? (
              <div className="p-6 text-xs text-slate-400">No recent security events recorded for your account.</div>
            ) : (
              events.slice(0, 7).map((ev) => (
                <div key={ev.id} className="px-5 py-3.5 flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-200">{ev.description}</p>
                    <p className="text-[11px] text-slate-400 mt-1 flex items-center gap-2">
                      <span className="font-mono">{ev.event_type}</span>
                      <span aria-hidden="true">·</span>
                      <span>{ev.source_context ?? 'system'}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">{new Date(ev.created_at).toLocaleString()}</span>
                    </p>
                  </div>
                  <StatusIndicator status={ev.status} />
                </div>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-5 space-y-6">
          <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Security Alerts</h2>
              <Link to="/notifications" className="text-xs text-blue-400 hover:text-blue-300">
                Manage All
              </Link>
            </div>
            <div className="divide-y divide-slate-800/70">
              {notifications.length === 0 ? (
                <div className="p-6 text-xs text-slate-400">No alerts at this time.</div>
              ) : (
                notifications.slice(0, 4).map((n) => (
                  <div key={n.id} className="px-5 py-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                        {n.severity === 'critical' || n.severity === 'high' ? (
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        ) : (
                          <Clock className="w-3.5 h-3.5 text-blue-400 shrink-0" />
                        )}
                        {n.title}
                      </span>
                      <span className="text-[11px] text-slate-500 font-mono tabular-nums">
                        {new Date(n.created_at).toLocaleDateString()}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{n.message}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
