import { useCallback, useEffect, useMemo, useState } from 'react';
import { Search, Shield, UserCheck, UserX } from 'lucide-react';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useAuth } from '../../contexts/AuthContext';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';

interface ManagedUser {
  id: string;
  email: string;
  full_name: string;
  department: string;
  job_title: string;
  account_status: 'active' | 'deactivated' | 'locked';
  mfa_enabled: number | boolean;
  last_login_at: string | null;
  role: 'admin' | 'employee';
}

export default function UserManagementPage() {
  const { user: currentUser } = useAuth();
  const { showToast } = useToast();

  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | 'admin' | 'employee'>('all');
  const [selectedUser, setSelectedUser] = useState<ManagedUser | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    target: ManagedUser;
    role?: 'admin' | 'employee';
    accountStatus?: 'active' | 'deactivated';
    revokeSessions?: boolean;
  } | null>(null);
  const [processing, setProcessing] = useState(false);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await securityApi.getAdminDashboard();
      setUsers(res.profiles as unknown as ManagedUser[]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (roleFilter !== 'all' && u.role !== roleFilter) return false;
      if (!q) return true;
      return (
        u.email.toLowerCase().includes(q) ||
        u.full_name.toLowerCase().includes(q) ||
        u.department.toLowerCase().includes(q)
      );
    });
  }, [users, search, roleFilter]);

  const executeAction = async () => {
    if (!confirmAction) return;
    setProcessing(true);
    try {
      if (confirmAction.revokeSessions) {
        await securityApi.revokeSession({
          scope: 'all_for_user',
          targetUserId: confirmAction.target.id,
        });
        showToast('Sessions revoked', `All active sessions for ${confirmAction.target.email} terminated.`, 'success');
      } else {
        await securityApi.manageUserRole({
          targetUserId: confirmAction.target.id,
          role: confirmAction.role,
          accountStatus: confirmAction.accountStatus,
        });
        showToast('Governance updated', `Updated permissions for ${confirmAction.target.email}.`, 'success');
      }
      await loadUsers();
    } catch (err) {
      showToast('Action failed', err instanceof Error ? err.message : 'Operation denied.', 'error');
    } finally {
      setProcessing(false);
      setConfirmAction(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">User Management & RBAC</h1>
          <p className="text-sm text-slate-400 mt-1">
            Server-enforced role governance. Privilege updates are audited in security_events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative w-60">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search name, email, dept..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#0D1424] border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div className="flex items-center gap-1 p-1 bg-[#0D1424] border border-slate-800 rounded-lg">
            {(['all', 'admin', 'employee'] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRoleFilter(r)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize ${
                  roleFilter === r ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {r}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4">Department</th>
                <th className="py-3 px-4">Role</th>
                <th className="py-3 px-4">MFA</th>
                <th className="py-3 px-4">Account Status</th>
                <th className="py-3 px-4">Last Login</th>
                <th className="py-3 px-4 text-right">Governance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    Loading enterprise directory...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No matching users found.
                  </td>
                </tr>
              ) : (
                filtered.map((u) => {
                  const isSelf = u.id === currentUser?.id;
                  return (
                    <tr key={u.id} className="hover:bg-slate-800/30">
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => setSelectedUser(u)}
                          className="text-left hover:underline"
                        >
                          <p className="font-semibold text-slate-100">{u.full_name}</p>
                          <p className="text-[11px] text-slate-400 font-mono">{u.email}</p>
                        </button>
                      </td>
                      <td className="py-3 px-4 text-slate-300">{u.department}</td>
                      <td className="py-3 px-4">
                        <StatusIndicator
                          status={u.role === 'admin' ? 'admin' : 'active'}
                          label={u.role === 'admin' ? 'Admin' : 'Employee'}
                        />
                      </td>
                      <td className="py-3 px-4">
                        <StatusIndicator
                          status={u.mfa_enabled ? 'enabled' : 'warning'}
                          label={u.mfa_enabled ? 'Verified' : 'Disabled'}
                        />
                      </td>
                      <td className="py-3 px-4">
                        <StatusIndicator status={u.account_status} />
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                        {u.last_login_at ? new Date(u.last_login_at).toLocaleDateString() : 'Never'}
                      </td>
                      <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                        {!isSelf && (
                          <button
                            type="button"
                            onClick={() =>
                              setConfirmAction({
                                target: u,
                                role: u.role === 'admin' ? 'employee' : 'admin',
                              })
                            }
                            className="px-2.5 py-1 text-xs font-medium text-blue-400 hover:bg-blue-500/10 rounded"
                          >
                            {u.role === 'admin' ? 'Set Employee' : 'Promote Admin'}
                          </button>
                        )}
                        {!isSelf && (
                          <button
                            type="button"
                            onClick={() =>
                              setConfirmAction({
                                target: u,
                                accountStatus: u.account_status === 'active' ? 'deactivated' : 'active',
                              })
                            }
                            className={`px-2.5 py-1 text-xs font-medium rounded ${
                              u.account_status === 'active'
                                ? 'text-amber-400 hover:bg-amber-500/10'
                                : 'text-emerald-400 hover:bg-emerald-500/10'
                            }`}
                          >
                            {u.account_status === 'active' ? 'Deactivate' : 'Activate'}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setConfirmAction({ target: u, revokeSessions: true })}
                          className="px-2.5 py-1 text-xs font-medium text-red-400 hover:bg-red-500/10 rounded"
                        >
                          Revoke Sessions
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected User Detail Drawer/Card */}
      {selectedUser && (
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">{selectedUser.full_name}</h3>
            </div>
            <p className="text-xs text-slate-400">
              {selectedUser.email} · {selectedUser.job_title} · {selectedUser.department}
            </p>
            <p className="text-[11px] font-mono text-slate-500">UUID: {selectedUser.id}</p>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-300 inline-flex items-center gap-1">
              {selectedUser.account_status === 'active' ? (
                <UserCheck className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <UserX className="w-3.5 h-3.5 text-red-400" />
              )}
              {selectedUser.account_status}
            </span>
            <button
              type="button"
              onClick={() => setSelectedUser(null)}
              className="px-3 py-1.5 text-xs text-slate-400 hover:text-white bg-slate-800/60 rounded-lg"
            >
              Close
            </button>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmAction)}
        destructive={Boolean(confirmAction?.revokeSessions || confirmAction?.accountStatus === 'deactivated')}
        loading={processing}
        title={
          confirmAction?.revokeSessions
            ? 'Revoke All User Sessions?'
            : confirmAction?.role
              ? `Change Role to ${confirmAction.role.toUpperCase()}?`
              : `${confirmAction?.accountStatus === 'active' ? 'Activate' : 'Deactivate'} User Account?`
        }
        description={
          confirmAction
            ? `This privileged action affects ${confirmAction.target.email} and will be permanently logged to the audit trail.`
            : ''
        }
        confirmLabel="Confirm Action"
        onConfirm={executeAction}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
}
