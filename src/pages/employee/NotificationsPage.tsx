import { useEffect, useState } from 'react';
import { Bell, CheckCheck } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';
import type { SecurityNotificationRecord } from '../../types/security';

export default function NotificationsPage() {
  const { showToast } = useToast();
  const [items, setItems] = useState<SecurityNotificationRecord[]>([]);
  const [filter, setFilter] = useState<'all' | 'unread'>('all');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    securityApi
      .getUserOverview()
      .then((res) => {
        if (active) setItems(res.notifications);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const visible = filter === 'unread' ? items.filter((i) => !i.is_read) : items;

  const markRead = async (id?: string) => {
    try {
      await securityApi.markNotificationRead(id);
      setItems((prev) => prev.map((n) => (!id || n.id === id ? { ...n, is_read: 1 } : n)));
      showToast('Notifications updated', id ? 'Marked notification as read.' : 'All notifications marked read.', 'success');
    } catch {
      showToast('Error', 'Unable to update notification.', 'error');
    }
  };

  return (
    <div className="max-w-4xl space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">Security Notifications</h1>
          <p className="text-sm text-slate-400 mt-1">
            Real-time alerts for new logins, replay detections, session revocations, and administrator updates.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0D1424] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setFilter('all')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md ${
                filter === 'all' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({items.length})
            </button>
            <button
              type="button"
              onClick={() => setFilter('unread')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md ${
                filter === 'unread' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Unread ({items.filter((i) => !i.is_read).length})
            </button>
          </div>

          <button
            type="button"
            onClick={() => markRead()}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-800 hover:border-slate-600 rounded-lg"
          >
            <CheckCheck className="w-3.5 h-3.5 text-blue-400" />
            <span>Mark All Read</span>
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 divide-y divide-slate-800/70">
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading notifications...</div>
        ) : visible.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <Bell className="w-8 h-8 text-slate-600 mx-auto" />
            <p className="text-sm text-slate-300 font-medium">No notifications match this view</p>
          </div>
        ) : (
          visible.map((n) => (
            <div
              key={n.id}
              className={`p-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4 ${
                !n.is_read ? 'bg-blue-500/[0.04]' : ''
              }`}
            >
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-3">
                  <h3 className="text-sm font-semibold text-slate-100">{n.title}</h3>
                  <StatusIndicator status={n.severity} />
                  {!n.is_read && <span className="text-[11px] font-medium text-blue-400">Unread</span>}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{n.message}</p>
                <p className="text-[11px] text-slate-500 font-mono tabular-nums">
                  {n.notification_type} · {new Date(n.created_at).toLocaleString()}
                </p>
              </div>
              {!n.is_read && (
                <button
                  type="button"
                  onClick={() => markRead(n.id)}
                  className="px-3 py-1.5 text-xs font-medium text-blue-400 hover:text-blue-300 bg-blue-500/10 rounded-lg shrink-0"
                >
                  Mark Read
                </button>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
