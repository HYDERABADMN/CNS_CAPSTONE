export type AppRole = 'admin' | 'employee';

export interface UserProfile {
  id: string;
  email: string;
  fullName: string;
  department: string;
  jobTitle: string;
  accountStatus: 'active' | 'deactivated' | 'locked';
  mfaEnabled: boolean;
  lastLoginAt: string | null;
  avatarUrl: string | null;
  createdAt: string;
  role: AppRole;
}

export interface SessionActivityRecord {
  id: string;
  user_id?: string;
  email?: string;
  full_name?: string;
  session_handle: string;
  device_info: string;
  browser_info: string;
  os_info: string;
  ip_masked: string;
  login_at: string;
  last_activity_at: string;
  expires_at: string;
  status: 'active' | 'expired' | 'revoked' | 'logged_out';
  is_suspicious: number | boolean;
  revocation_reason: string | null;
}

export interface LoginHistoryRecord {
  id: string;
  user_id: string | null;
  email: string;
  success: number | boolean;
  auth_method: string;
  failure_reason: string | null;
  device_info: string;
  browser_info: string;
  ip_masked: string;
  is_suspicious: number | boolean;
  is_demo_seed: number | boolean;
  created_at: string;
}

export interface SecurityEventRecord {
  id: string;
  user_id: string | null;
  event_type: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'detected' | 'blocked' | 'investigating' | 'resolved';
  description: string;
  source_context: string | null;
  metadata?: string | Record<string, unknown>;
  is_demo_seed: number | boolean;
  created_at: string;
  resolved_at?: string | null;
}

export interface ReplayRequestRecord {
  id: string;
  user_id: string;
  email?: string;
  request_id: string;
  nonce: string;
  category: string;
  request_timestamp: string;
  expires_at: string;
  payload_hash: string;
  validation_status:
    | 'valid'
    | 'rejected_duplicate'
    | 'rejected_expired'
    | 'rejected_invalid_nonce'
    | 'rejected_integrity';
  rejection_reason: string | null;
  attempt_count: number;
  is_demo_seed: number | boolean;
  created_at: string;
}

export interface SecurityNotificationRecord {
  id: string;
  user_id: string;
  notification_type: string;
  title: string;
  message: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  is_read: number | boolean;
  is_demo_seed: number | boolean;
  created_at: string;
}

export interface SecurityTestResultRecord {
  id: string;
  executed_by?: string | null;
  test_suite: string;
  test_name: string;
  attack_category: string;
  protection_mechanism: string;
  status: 'pass' | 'fail';
  execution_time_ms: number;
  is_simulation: number | boolean;
  explanation: string;
  details: string | Record<string, unknown>;
  created_at: string;
}

export interface DashboardStats {
  totalUsers: number;
  activeUsers: number;
  mfaAdoptionCount: number;
  activeSessions: number;
  successfulLogins: number;
  failedLogins: number;
  suspiciousActivities: number;
  detectedReplayAttempts: number;
  blockedRequests: number;
  openSecurityAlerts: number;
}
