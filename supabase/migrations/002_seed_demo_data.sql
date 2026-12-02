-- AegisGate Enterprise Security Platform
-- Migration 002: Default Security Configuration & Clearly Labeled Demonstration Seed Records

INSERT INTO public.security_settings (setting_key, setting_value, description)
VALUES
  (
    'mitm_policy',
    '{"enforce_https": true, "hsts_max_age": 31536000, "hsts_include_subdomains": true, "csp_enabled": true, "x_frame_options": "DENY", "referrer_policy": "strict-origin-when-cross-origin"}'::jsonb,
    'Transport Layer Security, HSTS, and HTTP response security header baseline'
  ),
  (
    'session_policy',
    '{"max_session_lifetime_minutes": 480, "idle_timeout_minutes": 30, "require_reauth_for_sensitive_actions": true, "concurrent_session_limit": 3, "cookie_http_only": true, "cookie_same_site": "Strict"}'::jsonb,
    'Session lifetime, idle timeout, and hijacking prevention controls'
  ),
  (
    'replay_policy',
    '{"timestamp_window_seconds": 120, "max_future_skew_seconds": 30, "min_nonce_length": 24, "require_payload_hmac_sha256": true, "atomic_db_deduplication": true}'::jsonb,
    'Replay attack prevention time window, nonce entropy, and integrity policy'
  ),
  (
    'rate_limit_policy',
    '{"login_max_attempts": 5, "login_window_minutes": 15, "edge_requests_per_minute": 60, "lockout_duration_minutes": 15}'::jsonb,
    'Authentication and API rate-limiting thresholds'
  )
ON CONFLICT (setting_key) DO NOTHING;
