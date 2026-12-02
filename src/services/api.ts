import { getSupabaseClient, isSupabaseConfigured } from '../lib/supabase';
import type {
  DashboardStats,
  LoginHistoryRecord,
  ReplayRequestRecord,
  SecurityEventRecord,
  SecurityNotificationRecord,
  SecurityTestResultRecord,
  SessionActivityRecord,
  UserProfile,
} from '../types/security';
import { detectClientDeviceInfo, sha256Hex } from '../utils/crypto';

let memorySessionToken: string | null = null;

export function isGitHubPagesHosting(): boolean {
  return typeof window !== 'undefined' && window.location.hostname.endsWith('.github.io');
}

function requireConfiguredBackend(): void {
  if (isGitHubPagesHosting() && !isSupabaseConfigured()) {
    throw new Error('AegisGate authentication is not configured for this GitHub Pages deployment. Add VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY as GitHub Actions repository secrets, then run the Deploy CNS_CAPSTONE workflow again.');
  }
}

async function apiFetch<T>(url: string, options?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options?.headers as Record<string, string> | undefined) ?? {}),
  };
  if (memorySessionToken && !headers.Authorization) {
    headers.Authorization = `Bearer ${memorySessionToken}`;
  }

  const res = await fetch(url, {
    credentials: 'include',
    ...options,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error((data as { error?: string; reason?: string }).error || (data as { reason?: string }).reason || `HTTP ${res.status}`) as Error & {
      status?: number;
      data?: unknown;
    };
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data as T;
}

async function invokeEdge<T>(fnName: string, body?: unknown): Promise<T> {
  const supabase = getSupabaseClient();
  if (supabase) {
    const { data, error } = await supabase.functions.invoke(fnName, {
      body: body ?? {},
    });
    if (error) {
      throw new Error(error.message || `Edge Function ${fnName} failed`);
    }
    return data as T;
  }
  return apiFetch<T>(`/api/edge/${fnName}`, {
    method: 'POST',
    body: JSON.stringify(body ?? {}),
  });
}

export const securityApi = {
  isSupabaseMode(): boolean {
    return isSupabaseConfigured();
  },

  async getHealth() {
    if (isSupabaseConfigured()) {
      return {
        status: 'operational',
        backendMode: 'supabase-cloud',
        isHttps: window.location.protocol === 'https:',
        protocol: window.location.protocol.replace(':', ''),
        headers: {
          hsts: 'Enforced by Supabase & Edge Hosting Gateway',
          xContentTypeOptions: 'nosniff',
          xFrameOptions: 'DENY',
          referrerPolicy: 'strict-origin-when-cross-origin',
        },
        timestamp: new Date().toISOString(),
      };
    }
    return apiFetch<{
      status: string;
      backendMode: string;
      protocol: string;
      isHttps: boolean;
      headers: Record<string, string>;
      timestamp: string;
    }>('/api/health');
  },

  async getCurrentSession(): Promise<{ user: UserProfile | null; currentSessionHandle?: string }> {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data: sessionData } = await supabase.auth.getSession();
      if (!sessionData.session?.user) return { user: null };
      const uid = sessionData.session.user.id;
      const [profileRes, roleRes] = await Promise.all([
        supabase.from('profiles').select('*').eq('id', uid).single(),
        supabase.from('user_roles').select('role').eq('user_id', uid).single(),
      ]);
      if (!profileRes.data) return { user: null };
      const p = profileRes.data;
      return {
        user: {
          id: p.id,
          email: p.email,
          fullName: p.full_name,
          department: p.department,
          jobTitle: p.job_title,
          accountStatus: p.account_status,
          mfaEnabled: Boolean(p.mfa_enabled),
          lastLoginAt: p.last_login_at,
          avatarUrl: p.avatar_url,
          createdAt: p.created_at,
          role: roleRes.data?.role === 'admin' ? 'admin' : 'employee',
        },
      };
    }

    try {
      return await apiFetch<{ user: UserProfile; currentSessionHandle: string }>('/api/auth/me');
    } catch {
      return { user: null };
    }
  },

  async register(params: { email: string; password: string; fullName: string; department: string }) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data, error } = await supabase.auth.signUp({
        email: params.email,
        password: params.password,
        options: {
          data: { full_name: params.fullName, department: params.department },
        },
      });
      if (error) throw new Error(error.message);
      // Email-confirmation signups have no access token yet. Provision the profile
      // after the user verifies their email and signs in, when the JWT is available.
      if (data.user && data.session) {
        await invokeEdge('secure-register', {
          userId: data.user.id,
          email: params.email,
          fullName: params.fullName,
          department: params.department,
        });
      }
      return {
        needsEmailVerification: !data.session,
        user: data.session ? (await this.getCurrentSession()).user : null,
      };
    }

    const res = await apiFetch<{ user: UserProfile; sessionHandle?: string; ephemeralToken?: string }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(params),
    });
    if (res.ephemeralToken) {
      memorySessionToken = res.ephemeralToken;
    }
    return { needsEmailVerification: false, user: res.user, sessionHandle: res.sessionHandle };
  },

  async login(params: { email: string; password: string; totpCode?: string }) {
    requireConfiguredBackend();
    const supabase = getSupabaseClient();
    if (supabase) {
      const device = detectClientDeviceInfo();
      const { data, error } = await supabase.auth.signInWithPassword({
        email: params.email,
        password: params.password,
      });
      if (error) {
        await invokeEdge('secure-login-audit', {
          success: false,
          email: params.email,
          failureReason: error.message,
          ...device,
        }).catch(() => undefined);
        throw new Error(error.message);
      }

      // Ensure the profile and default employee role exist after verified sign-in.
      // This also completes provisioning for users who had to confirm their email.
      if (data.user) {
        const metadata = data.user.user_metadata ?? {};
        await invokeEdge('secure-register', {
          userId: data.user.id,
          email: data.user.email ?? params.email,
          fullName: typeof metadata.full_name === 'string' && metadata.full_name.trim()
            ? metadata.full_name.trim()
            : (data.user.email ?? params.email).split('@')[0],
          department: typeof metadata.department === 'string' && metadata.department.trim()
            ? metadata.department.trim()
            : 'Engineering',
        });
      }

      // Check TOTP MFA assurance level if enrolled
      const { data: factors } = await supabase.auth.mfa.listFactors();
      const verifiedTotp = factors?.totp?.find((f) => f.status === 'verified');
      if (verifiedTotp) {
        if (!params.totpCode) {
          return { mfaRequired: true, user: null };
        }
        const challenge = await supabase.auth.mfa.challenge({ factorId: verifiedTotp.id });
        if (challenge.error) throw new Error(challenge.error.message);
        const verify = await supabase.auth.mfa.verify({
          factorId: verifiedTotp.id,
          challengeId: challenge.data.id,
          code: params.totpCode,
        });
        if (verify.error) throw new Error(verify.error.message);
      }

      const handle = data.session?.access_token ? (await sha256Hex(data.session.access_token)).slice(0, 16) : undefined;
      await invokeEdge('secure-login-audit', {
        success: true,
        email: params.email,
        authMethod: verifiedTotp ? 'mfa_totp' : 'password',
        sessionHandle: handle ? `sh_${handle}` : undefined,
        ...device,
      }).catch(() => undefined);

      const current = await this.getCurrentSession();
      return { mfaRequired: false, user: current.user };
    }

    const res = await apiFetch<{ user?: UserProfile; sessionHandle?: string; ephemeralToken?: string; mfaRequired?: boolean }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(params),
    });
    if (res.ephemeralToken) {
      memorySessionToken = res.ephemeralToken;
    }
    return res;
  },

  async logout() {
    const supabase = getSupabaseClient();
    if (supabase) {
      await supabase.auth.signOut();
      return;
    }
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      memorySessionToken = null;
    }
  },

  async forgotPassword(email: string) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { error } = await supabase.auth.resetPasswordForEmail(email, {
        redirectTo: `${window.location.origin}/reset-password`,
      });
      if (error) throw new Error(error.message);
      return { message: 'Password reset link sent to your email address.' };
    }
    return apiFetch<{ message: string; localResetToken?: string }>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
  },

  async resetPassword(params: { token?: string; newPassword: string }) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { error } = await supabase.auth.updateUser({ password: params.newPassword });
      if (error) throw new Error(error.message);
      return { reset: true };
    }
    return apiFetch<{ reset: boolean }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  },

  async updateProfile(params: { fullName: string; department: string; jobTitle: string }) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data: u } = await supabase.auth.getUser();
      if (!u.user) throw new Error('Not authenticated');
      const { error } = await supabase
        .from('profiles')
        .update({ full_name: params.fullName, department: params.department, job_title: params.jobTitle })
        .eq('id', u.user.id);
      if (error) throw new Error(error.message);
      const current = await this.getCurrentSession();
      return { user: current.user! };
    }
    return apiFetch<{ user: UserProfile }>('/api/user/profile', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  },

  async changePassword(params: { currentPassword: string; newPassword: string }) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data: u } = await supabase.auth.getUser();
      if (!u.user?.email) throw new Error('Not authenticated');
      const reauth = await supabase.auth.signInWithPassword({ email: u.user.email, password: params.currentPassword });
      if (reauth.error) throw new Error('Current password reauthentication failed');
      const { error } = await supabase.auth.updateUser({ password: params.newPassword });
      if (error) throw new Error(error.message);
      return { updated: true };
    }
    return apiFetch<{ updated: boolean }>('/api/user/change-password', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  },

  async enrollMfa() {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data, error } = await supabase.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'AegisGate Authenticator' });
      if (error) throw new Error(error.message);
      return {
        factorId: data.id,
        secret: data.totp.secret,
        otpauthUri: data.totp.uri,
        qrCode: data.totp.qr_code,
      };
    }
    return apiFetch<{ secret: string; otpauthUri: string }>('/api/user/mfa/enroll', { method: 'POST' });
  },

  async verifyMfa(params: { code: string; factorId?: string }) {
    const supabase = getSupabaseClient();
    if (supabase && params.factorId) {
      const challenge = await supabase.auth.mfa.challenge({ factorId: params.factorId });
      if (challenge.error) throw new Error(challenge.error.message);
      const verify = await supabase.auth.mfa.verify({
        factorId: params.factorId,
        challengeId: challenge.data.id,
        code: params.code,
      });
      if (verify.error) throw new Error(verify.error.message);
      const { data: u } = await supabase.auth.getUser();
      if (u.user) {
        await supabase.from('profiles').update({ mfa_enabled: true }).eq('id', u.user.id);
      }
      const current = await this.getCurrentSession();
      return { enabled: true, user: current.user };
    }
    return apiFetch<{ enabled: boolean; user: UserProfile }>('/api/user/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ code: params.code }),
    });
  },

  async disableMfa(password: string) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data: u } = await supabase.auth.getUser();
      if (!u.user?.email) throw new Error('Not authenticated');
      const reauth = await supabase.auth.signInWithPassword({ email: u.user.email, password });
      if (reauth.error) throw new Error('Password reauthentication failed');
      const { data: factors } = await supabase.auth.mfa.listFactors();
      for (const f of factors?.totp ?? []) {
        await supabase.auth.mfa.unenroll({ factorId: f.id });
      }
      await supabase.from('profiles').update({ mfa_enabled: false }).eq('id', u.user.id);
      const current = await this.getCurrentSession();
      return { disabled: true, user: current.user };
    }
    return apiFetch<{ disabled: boolean; user: UserProfile }>('/api/user/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
  },

  async getUserOverview() {
    const supabase = getSupabaseClient();
    if (supabase) {
      const current = await this.getCurrentSession();
      if (!current.user) throw new Error('Not authenticated');
      const uid = current.user.id;
      const [sessions, logins, events, notifications] = await Promise.all([
        supabase.from('session_activity').select('*').eq('user_id', uid).order('login_at', { ascending: false }).limit(30),
        supabase.from('login_history').select('*').eq('user_id', uid).order('created_at', { ascending: false }).limit(40),
        supabase.from('security_events').select('*').eq('user_id', uid).order('created_at', { ascending: false }).limit(30),
        supabase.from('security_notifications').select('*').eq('user_id', uid).order('created_at', { ascending: false }).limit(50),
      ]);
      return {
        user: current.user,
        currentSessionHandle: current.currentSessionHandle ?? '',
        sessions: (sessions.data ?? []) as SessionActivityRecord[],
        logins: (logins.data ?? []) as LoginHistoryRecord[],
        events: (events.data ?? []) as SecurityEventRecord[],
        notifications: (notifications.data ?? []) as SecurityNotificationRecord[],
      };
    }
    return apiFetch<{
      user: UserProfile;
      currentSessionHandle: string;
      sessions: SessionActivityRecord[];
      logins: LoginHistoryRecord[];
      events: SecurityEventRecord[];
      notifications: SecurityNotificationRecord[];
    }>('/api/user/overview');
  },

  async markNotificationRead(notificationId?: string) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data: u } = await supabase.auth.getUser();
      if (!u.user) return;
      if (notificationId) {
        await supabase.from('security_notifications').update({ is_read: true }).eq('id', notificationId).eq('user_id', u.user.id);
      } else {
        await supabase.from('security_notifications').update({ is_read: true }).eq('user_id', u.user.id);
      }
      return;
    }
    await apiFetch('/api/user/notifications/read', {
      method: 'POST',
      body: JSON.stringify({ notificationId }),
    });
  },

  async validateSensitiveRequest(params: {
    requestId: string;
    nonce: string;
    timestamp: string;
    category: string;
    payload: unknown;
    payloadHash?: string;
  }) {
    if (isSupabaseConfigured()) {
      return invokeEdge<{
        accepted: boolean;
        status: number;
        recordId?: string;
        requestId: string;
        payloadHash?: string;
        reason?: string;
        message?: string;
      }>('validate-sensitive-request', params);
    }

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (memorySessionToken) {
      headers.Authorization = `Bearer ${memorySessionToken}`;
    }
    const res = await fetch('/api/edge/validate-sensitive-request', {
      method: 'POST',
      credentials: 'include',
      headers,
      body: JSON.stringify(params),
    });
    const data = await res.json();
    return { ...data, status: res.status };
  },

  async getReplayRequests() {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data } = await supabase.from('replay_requests').select('*').order('created_at', { ascending: false }).limit(100);
      return { requests: (data ?? []) as ReplayRequestRecord[] };
    }
    return apiFetch<{ requests: ReplayRequestRecord[] }>('/api/replay/requests');
  },

  async revokeSession(params: { sessionId?: string; scope: 'single' | 'others' | 'all_for_user'; targetUserId?: string }) {
    return invokeEdge<{ revoked: boolean; scope: string }>('revoke-session', params);
  },

  async getSettings() {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { data } = await supabase.from('security_settings').select('*');
      const settings: Record<string, { value: Record<string, unknown>; description: string; updatedAt: string }> = {};
      for (const row of data ?? []) {
        settings[row.setting_key] = { value: row.setting_value, description: row.description, updatedAt: row.updated_at };
      }
      return { settings };
    }
    return apiFetch<{
      settings: Record<string, { value: Record<string, unknown>; description: string; updatedAt: string }>;
    }>('/api/settings');
  },

  async updateSetting(settingKey: string, value: Record<string, unknown>) {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { error } = await supabase.from('security_settings').update({ setting_value: value }).eq('setting_key', settingKey);
      if (error) throw new Error(error.message);
      return { updated: true };
    }
    return apiFetch<{ updated: boolean }>('/api/admin/settings', {
      method: 'POST',
      body: JSON.stringify({ settingKey, value }),
    });
  },

  async getAdminDashboard() {
    if (isSupabaseConfigured()) {
      const supabase = getSupabaseClient()!;
      const [edgeRes, profilesRes, rolesRes, sessionsRes] = await Promise.all([
        invokeEdge<{
          stats: DashboardStats;
          recentEvents: SecurityEventRecord[];
          recentLogins: LoginHistoryRecord[];
          recentReplays: ReplayRequestRecord[];
          testResults: SecurityTestResultRecord[];
        }>('get-security-dashboard'),
        supabase.from('profiles').select('*').order('created_at', { ascending: false }),
        supabase.from('user_roles').select('*'),
        supabase.from('session_activity').select('*').order('login_at', { ascending: false }).limit(100),
      ]);
      const roleMap = new Map((rolesRes.data ?? []).map((r) => [r.user_id, r.role]));
      const profiles = (profilesRes.data ?? []).map((p) => ({
        ...p,
        role: roleMap.get(p.id) ?? 'employee',
      }));
      return {
        stats: edgeRes.stats,
        profiles,
        sessions: (sessionsRes.data ?? []) as SessionActivityRecord[],
        logins: edgeRes.recentLogins,
        events: edgeRes.recentEvents,
        replays: edgeRes.recentReplays,
        testResults: edgeRes.testResults,
      };
    }

    return apiFetch<{
      stats: DashboardStats;
      profiles: Array<Record<string, unknown>>;
      sessions: SessionActivityRecord[];
      logins: LoginHistoryRecord[];
      events: SecurityEventRecord[];
      replays: ReplayRequestRecord[];
      testResults: SecurityTestResultRecord[];
    }>('/api/admin/dashboard');
  },

  async manageUserRole(params: { targetUserId: string; role?: 'admin' | 'employee'; accountStatus?: 'active' | 'deactivated' | 'locked' }) {
    return invokeEdge<{ updated: boolean }>('manage-user-role', params);
  },

  async resolveSecurityEvent(eventId: string, status: 'resolved' | 'investigating') {
    const supabase = getSupabaseClient();
    if (supabase) {
      const { error } = await supabase.from('security_events').update({ status }).eq('id', eventId);
      if (error) throw new Error(error.message);
      return { updated: true };
    }
    return apiFetch<{ updated: boolean }>('/api/admin/events/resolve', {
      method: 'POST',
      body: JSON.stringify({ eventId, status }),
    });
  },

  async runMitmTest() {
    return invokeEdge<{
      testName: string;
      attackCategory: string;
      protectionMechanism: string;
      status: 'pass' | 'fail';
      executionTimeMs: number;
      explanation: string;
      details: Record<string, unknown>;
    }>('run-mitm-test', { clientOrigin: window.location.origin });
  },

  async runSessionTest() {
    return invokeEdge<{
      testName: string;
      attackCategory: string;
      protectionMechanism: string;
      status: 'pass' | 'fail';
      executionTimeMs: number;
      explanation: string;
      details: Record<string, unknown>;
    }>('run-session-test', {});
  },

  async runReplayTest() {
    return invokeEdge<{
      testName: string;
      attackCategory: string;
      protectionMechanism: string;
      status: 'pass' | 'fail';
      executionTimeMs: number;
      explanation: string;
      details: Record<string, unknown>;
    }>('run-replay-test', {});
  },

  async runAllSecurityTests() {
    return invokeEdge<{
      executedAt: string;
      results: Array<{
        testName: string;
        attackCategory: string;
        protectionMechanism: string;
        status: 'pass' | 'fail';
        executionTimeMs: number;
        explanation: string;
        details: Record<string, unknown>;
      }>;
    }>('run-all-security-tests', { clientOrigin: window.location.origin });
  },

  async exportSecurityReport(params: { startDate: string; endDate: string }) {
    return invokeEdge<{
      generatedAt: string;
      generatedBy: string;
      range: { startDate: string; endDate: string };
      loginHistory: LoginHistoryRecord[];
      sessions: SessionActivityRecord[];
      replayRequests: ReplayRequestRecord[];
      securityEvents: SecurityEventRecord[];
      testResults: SecurityTestResultRecord[];
      settings: Array<{ setting_key: string; setting_value: unknown }>;
    }>('export-security-report', params);
  },
};
