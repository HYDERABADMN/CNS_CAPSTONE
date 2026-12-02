# Supabase Setup, Migration & Deployment Guide

## 1. Create a Supabase Project
1. Sign in to the Supabase Dashboard and create a new PostgreSQL project.
2. Copy your **Project URL** and **anon public key** from *Project Settings -> API*.
3. Add them to `.env`:
   ```env
   VITE_SUPABASE_URL="https://your-project-ref.supabase.co"
   VITE_SUPABASE_ANON_KEY="your-public-anon-key"
   ```
   **Important**: Never place `SUPABASE_SERVICE_ROLE_KEY` in any `VITE_*` variable or frontend source file.

## 2. Execute SQL Migrations
Run the SQL files in order inside the Supabase SQL Editor (or via `supabase db push`):
1. `supabase/migrations/001_initial_schema.sql` — Creates all 10 tables, indexes, `is_admin()`, `consume_replay_nonce()`, and strict RLS policies.
2. `supabase/migrations/002_seed_demo_data.sql` — Seeds baseline security policy configurations.

## 3. Enable Authentication & TOTP MFA
1. In Supabase Dashboard -> *Authentication -> Providers*, enable **Email**.
2. In *Authentication -> Multi-Factor Authentication*, enable **TOTP (App Authenticator)**.
3. Set your Site URL and Redirect URLs to include `/reset-password`.

## 4. Deploy Edge Functions
Using the Supabase CLI:
```bash
supabase login
supabase link --project-ref your-project-ref
supabase functions deploy secure-register
supabase functions deploy secure-login-audit
supabase functions deploy validate-sensitive-request
supabase functions deploy revoke-session
supabase functions deploy record-security-event
supabase functions deploy run-mitm-test
supabase functions deploy run-session-test
supabase functions deploy run-replay-test
supabase functions deploy run-all-security-tests
supabase functions deploy get-security-dashboard
supabase functions deploy manage-user-role
supabase functions deploy export-security-report
```

## 5. Production Hosting & MITM Hardening
Deploy the built frontend (`npm run build`) behind an HTTPS-enforcing platform (Cloud Run, Vercel, Netlify, or Cloudflare Pages) with HSTS enabled (`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`).
