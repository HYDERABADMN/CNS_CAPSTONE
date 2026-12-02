import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronDown,
  ChevronRight,
  FileBarChart2,
  FlaskConical,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  MonitorSmartphone,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
  User,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../contexts/ToastContext';
import { securityApi } from '../services/api';
import type { SecurityNotificationRecord } from '../types/security';

interface NavItem {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
}

const EMPLOYEE_NAV: NavItem[] = [
  { label: 'Overview', to: '/dashboard', icon: LayoutDashboard },
  { label: 'My Profile', to: '/profile', icon: User },
  { label: 'Security Settings', to: '/security-settings', icon: KeyRound },
  { label: 'Active Sessions', to: '/active-sessions', icon: MonitorSmartphone },
  { label: 'Login History', to: '/login-history', icon: History },
  { label: 'Notifications', to: '/notifications', icon: Bell },
];

const ADMIN_NAV: NavItem[] = [
  { label: 'Dashboard', to: '/admin', icon: LayoutDashboard },
  { label: 'User Management', to: '/admin/users', icon: Users },
  { label: 'MITM Protection', to: '/admin/mitm-protection', icon: Lock },
  { label: 'Session Security', to: '/admin/session-security', icon: MonitorSmartphone },
  { label: 'Replay Protection', to: '/admin/replay-protection', icon: ShieldCheck },
  { label: 'Attack Simulation Lab', to: '/admin/attack-lab', icon: FlaskConical },
  { label: 'Threat Monitoring', to: '/admin/threat-monitoring', icon: ShieldAlert },
  { label: 'Security Logs', to: '/admin/security-logs', icon: TerminalSquare },
  { label: 'Reports', to: '/admin/reports', icon: FileBarChart2 },
  { label: 'System Settings', to: '/admin/settings', icon: Settings },
];

const ROUTE_TITLES: Record<string, string> = {
  '/dashboard': 'Employee Overview',
  '/profile': 'My Profile',
  '/security-settings': 'Security Settings',
  '/active-sessions': 'Active Sessions',
  '/login-history': 'Login History',
  '/notifications': 'Notifications',
  '/admin': 'SOC Security Dashboard',
  '/admin/users': 'User Management',
  '/admin/mitm-protection': 'MITM Protection',
  '/admin/session-security': 'Session Security',
  '/admin/replay-protection': 'Replay Protection',
  '/admin/attack-lab': 'Attack Simulation Lab',
  '/admin/threat-monitoring': 'Threat Monitoring',
  '/admin/security-logs': 'Security Logs',
  '/admin/reports': 'Security Reports',
  '/admin/settings': 'System Settings',
};

export function DashboardLayout({
  children,
  mode,
}: {
  children: React.ReactNode;
  mode: 'employee' | 'admin';
}) {
  const { user, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [notifications, setNotifications] = useState<SecurityNotificationRecord[]>([]);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  const navItems = mode === 'admin' ? ADMIN_NAV : EMPLOYEE_NAV;

  useEffect(() => {
    let active = true;
    securityApi
      .getUserOverview()
      .then((res) => {
        if (active) setNotifications(res.notifications);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [location.pathname]);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) setNotifOpen(false);
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) setProfileOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const unreadCount = useMemo(
    () => notifications.filter((n) => !Boolean(n.is_read)).length,
    [notifications],
  );

  const filteredNavMatches = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    const pool = user?.role === 'admin' ? [...ADMIN_NAV, ...EMPLOYEE_NAV] : EMPLOYEE_NAV;
    return pool.filter((item) => item.label.toLowerCase().includes(q)).slice(0, 6);
  }, [searchQuery, user?.role]);

  const handleMarkRead = async (id?: string) => {
    try {
      await securityApi.markNotificationRead(id);
      setNotifications((prev) =>
        prev.map((n) => (!id || n.id === id ? { ...n, is_read: 1 } : n)),
      );
    } catch {
      showToast('Update failed', 'Could not update notification status.', 'error');
    }
  };

  const handleLogout = async () => {
    await logout();
    showToast('Signed out', 'Your authenticated session has been terminated.', 'info');
    navigate('/login');
  };

  const currentPageTitle = ROUTE_TITLES[location.pathname] ?? 'Security Console';

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-[#0D1424] border-r border-slate-800/80 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800/80 shrink-0">
          <Link to="/" className="flex items-center gap-2.5 text-slate-100 font-display font-bold text-lg tracking-tight whitespace-nowrap">
            <Shield className="w-5 h-5 text-blue-500 shrink-0" />
            <span>AegisGate</span>
          </Link>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden text-slate-400 hover:text-slate-200 p-1"
            aria-label="Close navigation menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Workspace Switcher for Admins */}
        {user?.role === 'admin' && (
          <div className="px-4 pt-4">
            <div className="grid grid-cols-2 gap-1 p-1 rounded-lg bg-[#060A13] border border-slate-800">
              <button
                type="button"
                onClick={() => navigate('/admin')}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  mode === 'admin'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Admin SOC
              </button>
              <button
                type="button"
                onClick={() => navigate('/dashboard')}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  mode === 'employee'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                My Account
              </button>
            </div>
          </div>
        )}

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/admin' || item.to === '/dashboard'}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-blue-600/15 text-blue-400 border border-blue-500/25'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-800/80">
          <button
            type="button"
            onClick={handleLogout}
            className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition-colors whitespace-nowrap"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            <span>Logout</span>
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-16 bg-[#0D1424]/90 backdrop-blur-md border-b border-slate-800/80 px-4 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 text-slate-400 hover:text-slate-100 rounded-lg hover:bg-slate-800/60"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>

            {/* Breadcrumbs */}
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 hidden sm:inline whitespace-nowrap">
                {mode === 'admin' ? 'Admin SOC' : 'Employee Portal'}
              </span>
              <ChevronRight className="w-4 h-4 text-slate-600 hidden sm:inline shrink-0" />
              <span className="font-medium text-slate-100 truncate">{currentPageTitle}</span>
            </nav>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {/* Quick Search */}
            <div className="relative hidden md:block w-64">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Jump to module..."
                className="w-full pl-9 pr-3 py-1.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
              {filteredNavMatches.length > 0 && (
                <div className="absolute left-0 right-0 mt-1.5 bg-[#0D1424] border border-slate-800 rounded-lg shadow-xl py-1 z-50">
                  {filteredNavMatches.map((match) => (
                    <button
                      key={match.to}
                      type="button"
                      onClick={() => {
                        navigate(match.to);
                        setSearchQuery('');
                      }}
                      className="w-full text-left px-3 py-2 text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white flex items-center gap-2"
                    >
                      <match.icon className="w-4 h-4 text-blue-400" />
                      <span>{match.label}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Notification Bell */}
            <div className="relative" ref={notifRef}>
              <button
                type="button"
                onClick={() => setNotifOpen((prev) => !prev)}
                className="relative p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800/70 transition-colors"
                aria-label="Notifications"
              >
                <Bell className="w-5 h-5" />
                {unreadCount > 0 && (
                  <span className="absolute -top-0.5 -right-0.5 min-w-[18px] h-[18px] px-1 rounded-full bg-blue-600 text-[11px] font-semibold text-white flex items-center justify-center tabular-nums">
                    {unreadCount > 9 ? '9+' : unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl bg-[#0D1424] border border-slate-800 shadow-2xl z-50 overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                    <span className="text-sm font-semibold text-slate-100">Security Notifications</span>
                    {unreadCount > 0 && (
                      <button
                        type="button"
                        onClick={() => handleMarkRead()}
                        className="text-xs text-blue-400 hover:text-blue-300 font-medium"
                      >
                        Mark all read
                      </button>
                    )}
                  </div>
                  <div className="max-h-80 overflow-y-auto divide-y divide-slate-800/70">
                    {notifications.length === 0 ? (
                      <p className="p-4 text-sm text-slate-400 text-center">No notifications recorded.</p>
                    ) : (
                      notifications.slice(0, 6).map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          onClick={() => {
                            handleMarkRead(n.id);
                            setNotifOpen(false);
                            navigate('/notifications');
                          }}
                          className={`w-full text-left px-4 py-3 hover:bg-slate-800/50 transition-colors ${
                            !n.is_read ? 'bg-blue-500/5' : ''
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-200 truncate">{n.title}</span>
                            <span className="text-[11px] text-slate-500 tabular-nums shrink-0">
                              {new Date(n.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                            </span>
                          </div>
                          <p className="text-xs text-slate-400 mt-1 line-clamp-2">{n.message}</p>
                        </button>
                      ))
                    )}
                  </div>
                  <Link
                    to="/notifications"
                    onClick={() => setNotifOpen(false)}
                    className="block text-center py-2.5 text-xs font-medium text-blue-400 hover:text-blue-300 border-t border-slate-800 bg-[#060A13]/40"
                  >
                    View all notifications
                  </Link>
                </div>
              )}
            </div>

            {/* User Profile Dropdown */}
            <div className="relative" ref={profileRef}>
              <button
                type="button"
                onClick={() => setProfileOpen((prev) => !prev)}
                className="flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg hover:bg-slate-800/70 transition-colors"
              >
                {user?.avatarUrl ? (
                  <img
                    src={user.avatarUrl}
                    alt={user.fullName}
                    referrerPolicy="no-referrer"
                    className="w-7 h-7 rounded-full object-cover border border-slate-700"
                  />
                ) : (
                  <div className="w-7 h-7 rounded-full bg-blue-600/20 border border-blue-500/40 text-blue-300 flex items-center justify-center text-xs font-semibold">
                    {(user?.fullName || user?.email || 'U').slice(0, 2).toUpperCase()}
                  </div>
                )}
                <div className="hidden sm:block text-left">
                  <p className="text-xs font-semibold text-slate-200 leading-tight max-w-[130px] truncate">
                    {user?.fullName || user?.email}
                  </p>
                  <p className="text-[11px] text-slate-400 leading-tight capitalize">{user?.role}</p>
                </div>
                <ChevronDown className="w-4 h-4 text-slate-400 hidden sm:block" />
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-56 rounded-xl bg-[#0D1424] border border-slate-800 shadow-2xl py-1.5 z-50">
                  <div className="px-3.5 py-2 border-b border-slate-800">
                    <p className="text-xs font-semibold text-slate-200 truncate">{user?.fullName}</p>
                    <p className="text-[11px] text-slate-400 truncate">{user?.email}</p>
                  </div>
                  <Link
                    to="/profile"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-300 hover:bg-slate-800/60 hover:text-white"
                  >
                    <User className="w-4 h-4 text-slate-400" />
                    <span>My Profile</span>
                  </Link>
                  <Link
                    to="/security-settings"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-300 hover:bg-slate-800/60 hover:text-white"
                  >
                    <Activity className="w-4 h-4 text-slate-400" />
                    <span>Security Settings</span>
                  </Link>
                  {user?.role === 'admin' && (
                    <Link
                      to="/admin"
                      onClick={() => setProfileOpen(false)}
                      className="flex items-center gap-2.5 px-3.5 py-2 text-sm text-cyan-400 hover:bg-slate-800/60"
                    >
                      <ShieldAlert className="w-4 h-4" />
                      <span>SOC Admin Console</span>
                    </Link>
                  )}
                  <div className="border-t border-slate-800 mt-1 pt-1">
                    <button
                      type="button"
                      onClick={handleLogout}
                      className="w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-red-400 hover:bg-red-500/10"
                    >
                      <LogOut className="w-4 h-4" />
                      <span>Sign Out</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Viewport */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
