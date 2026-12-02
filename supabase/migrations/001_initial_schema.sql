-- AegisGate Enterprise Security Platform
-- Migration 001: Complete PostgreSQL Schema, Indexes, Constraints, Atomic Replay RPC & RLS Policies

-- Enable cryptographic UUID generation
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- 1. PROFILES TABLE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL DEFAULT '',
  department TEXT NOT NULL DEFAULT 'Engineering',
  job_title TEXT NOT NULL DEFAULT 'Security Analyst',
  account_status TEXT NOT NULL DEFAULT 'active' CHECK (account_status IN ('active', 'deactivated', 'locked')),
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  last_login_at TIMESTAMPTZ,
  avatar_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_profiles_email ON public.profiles(email);
CREATE INDEX IF NOT EXISTS idx_profiles_status ON public.profiles(account_status);

-- ============================================================================
-- 2. USER ROLES TABLE (Protected RBAC — never self-assignable)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'employee' CHECK (role IN ('admin', 'employee')),
  assigned_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON public.user_roles(user_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_role ON public.user_roles(role);

-- Helper function to check admin role without RLS recursion
CREATE OR REPLACE FUNCTION public.is_admin(check_user_id UUID DEFAULT auth.uid())
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.user_roles
    WHERE user_id = check_user_id
      AND role = 'admin'
  );
$$;

-- ============================================================================
-- 3. LOGIN HISTORY TABLE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.login_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  email TEXT NOT NULL,
  success BOOLEAN NOT NULL,
  auth_method TEXT NOT NULL DEFAULT 'password',
  failure_reason TEXT,
  device_info TEXT NOT NULL DEFAULT 'Unknown Device',
  browser_info TEXT NOT NULL DEFAULT 'Unknown Browser',
  ip_masked TEXT NOT NULL DEFAULT '0.0.0.x',
  user_agent TEXT,
  is_suspicious BOOLEAN NOT NULL DEFAULT FALSE,
  is_demo_seed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_login_history_user_id ON public.login_history(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_history_created_at ON public.login_history(created_at DESC);

-- ============================================================================
-- 4. SECURITY EVENTS TABLE (Immutable audit trail for SOC & SIEM)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.security_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('authentication', 'mitm_protection', 'session_security', 'replay_protection', 'rate_limit', 'admin_action', 'attack_simulation', 'configuration')),
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL DEFAULT 'detected' CHECK (status IN ('detected', 'blocked', 'investigating', 'resolved')),
  description TEXT NOT NULL,
  source_context TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  is_demo_seed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  resolved_by UUID REFERENCES auth.users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON public.security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON public.security_events(severity);
CREATE INDEX IF NOT EXISTS idx_security_events_category ON public.security_events(category);
CREATE INDEX IF NOT EXISTS idx_security_events_user_id ON public.security_events(user_id);

-- ============================================================================
-- 5. REPLAY REQUESTS TABLE (Atomic nonce + request_id uniqueness enforcement)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.replay_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL UNIQUE,
  nonce TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL,
  request_timestamp TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  payload_hash TEXT NOT NULL,
  validation_status TEXT NOT NULL CHECK (validation_status IN ('valid', 'rejected_duplicate', 'rejected_expired', 'rejected_invalid_nonce', 'rejected_integrity')),
  rejection_reason TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 1,
  is_demo_seed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_replay_requests_user_id ON public.replay_requests(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_replay_requests_status ON public.replay_requests(validation_status);

-- ============================================================================
-- 6. SECURITY NOTIFICATIONS TABLE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.security_notifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  notification_type TEXT NOT NULL CHECK (notification_type IN ('new_login', 'suspicious_login', 'multiple_failed_attempts', 'replay_attack_detected', 'session_expiration', 'session_revocation', 'admin_alert')),
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  is_demo_seed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_unread ON public.security_notifications(user_id, is_read, created_at DESC);

-- ============================================================================
-- 7. SECURITY SETTINGS TABLE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.security_settings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  setting_key TEXT NOT NULL UNIQUE,
  setting_value JSONB NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  updated_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 8. SESSION ACTIVITY TABLE (Stores hashed handles only, NEVER raw tokens)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.session_activity (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  session_handle TEXT NOT NULL UNIQUE,
  device_info TEXT NOT NULL DEFAULT 'Desktop Workstation',
  browser_info TEXT NOT NULL DEFAULT 'Modern Browser',
  os_info TEXT NOT NULL DEFAULT 'Unknown OS',
  ip_masked TEXT NOT NULL DEFAULT '0.0.0.x',
  login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'revoked', 'logged_out')),
  is_suspicious BOOLEAN NOT NULL DEFAULT FALSE,
  revocation_reason TEXT,
  is_demo_seed BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_session_activity_user_status ON public.session_activity(user_id, status);
CREATE INDEX IF NOT EXISTS idx_session_activity_handle ON public.session_activity(session_handle);

-- ============================================================================
-- 9. SECURITY TEST RESULTS TABLE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.security_test_results (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  executed_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  test_suite TEXT NOT NULL,
  test_name TEXT NOT NULL,
  attack_category TEXT NOT NULL CHECK (attack_category IN ('MITM', 'Session Hijacking', 'Replay Attack', 'Authentication', 'Authorization')),
  protection_mechanism TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pass', 'fail')),
  execution_time_ms INTEGER NOT NULL DEFAULT 0,
  is_simulation BOOLEAN NOT NULL DEFAULT TRUE,
  explanation TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_test_results_created_at ON public.security_test_results(created_at DESC);

-- ============================================================================
-- 10. PASSWORD RESET AUDIT TABLE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.password_reset_audit (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  email TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('requested', 'completed', 'failed')),
  ip_masked TEXT NOT NULL DEFAULT '0.0.0.x',
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_password_reset_audit_email ON public.password_reset_audit(email, created_at DESC);

-- ============================================================================
-- ATOMIC REPLAY PREVENTION TRANSACTIONAL FUNCTION
-- Prevents race conditions when two concurrent duplicate requests arrive together.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.consume_replay_nonce(
  p_user_id UUID,
  p_request_id TEXT,
  p_nonce TEXT,
  p_category TEXT,
  p_request_timestamp TIMESTAMPTZ,
  p_payload_hash TEXT,
  p_window_seconds INTEGER DEFAULT 120
)
RETURNS TABLE (
  accepted BOOLEAN,
  http_status INTEGER,
  reason TEXT,
  record_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now TIMESTAMPTZ := NOW();
  v_expires TIMESTAMPTZ := p_request_timestamp + make_interval(secs => p_window_seconds);
  v_inserted_id UUID;
BEGIN
  -- 1. Validate timestamp window (reject expired or far-future skewed timestamps)
  IF p_request_timestamp < (v_now - make_interval(secs => p_window_seconds)) THEN
    RETURN QUERY SELECT FALSE, 400, 'Request timestamp outside allowed replay window (expired)', NULL::UUID;
    RETURN;
  END IF;

  IF p_request_timestamp > (v_now + INTERVAL '30 seconds') THEN
    RETURN QUERY SELECT FALSE, 400, 'Request timestamp exceeds allowed future clock skew (+30s)', NULL::UUID;
    RETURN;
  END IF;

  -- 2. Validate nonce entropy/format (minimum 24 chars hex/base64url)
  IF length(trim(p_nonce)) < 24 OR length(trim(p_request_id)) < 16 THEN
    RETURN QUERY SELECT FALSE, 400, 'Invalid cryptographic nonce or request identifier format', NULL::UUID;
    RETURN;
  END IF;

  -- 3. Atomic single-statement insert guarded by UNIQUE constraints on request_id & nonce
  INSERT INTO public.replay_requests (
    user_id,
    request_id,
    nonce,
    category,
    request_timestamp,
    expires_at,
    payload_hash,
    validation_status,
    rejection_reason
  )
  VALUES (
    p_user_id,
    p_request_id,
    p_nonce,
    p_category,
    p_request_timestamp,
    v_expires,
    p_payload_hash,
    'valid',
    NULL
  )
  ON CONFLICT DO NOTHING
  RETURNING id INTO v_inserted_id;

  IF v_inserted_id IS NULL THEN
    -- Increment attempt counter on existing record for forensic visibility
    UPDATE public.replay_requests
       SET attempt_count = attempt_count + 1
     WHERE request_id = p_request_id OR nonce = p_nonce;

    RETURN QUERY SELECT FALSE, 409, 'Duplicate request ID or cryptographic nonce detected (Replay Blocked)', NULL::UUID;
    RETURN;
  END IF;

  RETURN QUERY SELECT TRUE, 200, 'Request validated and nonce atomically consumed', v_inserted_id;
END;
$$;

-- ============================================================================
-- ENABLE ROW LEVEL SECURITY (RLS) ON ALL SENSITIVE TABLES
-- ============================================================================
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.login_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.replay_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.session_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_test_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.password_reset_audit ENABLE ROW LEVEL SECURITY;

-- PROFILES POLICIES
CREATE POLICY "profiles_select_own_or_admin"
  ON public.profiles FOR SELECT
  USING (auth.uid() = id OR public.is_admin());

CREATE POLICY "profiles_update_own_safe_fields"
  ON public.profiles FOR UPDATE
  USING (auth.uid() = id)
  WITH CHECK (
    auth.uid() = id
    AND account_status = (SELECT account_status FROM public.profiles WHERE id = auth.uid())
  );

CREATE POLICY "profiles_admin_update"
  ON public.profiles FOR UPDATE
  USING (public.is_admin());

-- USER ROLES POLICIES (Users can read their own role; ONLY admins or service_role can assign/update)
CREATE POLICY "user_roles_select_own_or_admin"
  ON public.user_roles FOR SELECT
  USING (auth.uid() = user_id OR public.is_admin());

-- No INSERT/UPDATE/DELETE policies for regular authenticated users on user_roles
-- so users can NEVER modify their own role. Privileged changes go through Edge Functions.

-- LOGIN HISTORY POLICIES (Read-only for users on own history, admins read all; writes via Edge Functions)
CREATE POLICY "login_history_select_own_or_admin"
  ON public.login_history FOR SELECT
  USING (auth.uid() = user_id OR public.is_admin());

-- SECURITY EVENTS POLICIES (Immutable to clients; admins read all, employees read own non-admin events)
CREATE POLICY "security_events_select_own_or_admin"
  ON public.security_events FOR SELECT
  USING (auth.uid() = user_id OR public.is_admin());

CREATE POLICY "security_events_admin_update_resolution"
  ON public.security_events FOR UPDATE
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- REPLAY REQUESTS POLICIES (Employees see own requests, admins see all; writes ONLY via Edge Function / RPC)
CREATE POLICY "replay_requests_select_own_or_admin"
  ON public.replay_requests FOR SELECT
  USING (auth.uid() = user_id OR public.is_admin());

-- SECURITY NOTIFICATIONS POLICIES (Users read & mark-read own notifications; admins see all)
CREATE POLICY "notifications_select_own_or_admin"
  ON public.security_notifications FOR SELECT
  USING (auth.uid() = user_id OR public.is_admin());

CREATE POLICY "notifications_update_own_read_flag"
  ON public.security_notifications FOR UPDATE
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

-- SECURITY SETTINGS POLICIES (Readable by authenticated users for policy display; mutable only by admin)
CREATE POLICY "security_settings_select_authenticated"
  ON public.security_settings FOR SELECT
  USING (auth.role() = 'authenticated');

CREATE POLICY "security_settings_admin_modify"
  ON public.security_settings FOR ALL
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- SESSION ACTIVITY POLICIES (Users view own sessions; admins view all; revocations via Edge Functions)
CREATE POLICY "session_activity_select_own_or_admin"
  ON public.session_activity FOR SELECT
  USING (auth.uid() = user_id OR public.is_admin());

-- SECURITY TEST RESULTS POLICIES (Admins view & trigger; writes via Edge Functions)
CREATE POLICY "security_test_results_select_admin"
  ON public.security_test_results FOR SELECT
  USING (public.is_admin());

-- PASSWORD RESET AUDIT POLICIES (Admin only read; writes via Edge Functions)
CREATE POLICY "password_reset_audit_select_admin"
  ON public.password_reset_audit FOR SELECT
  USING (public.is_admin());
