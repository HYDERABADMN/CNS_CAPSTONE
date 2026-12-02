# AegisGate — Secure Enterprise Web Application for Preventing MITM, Session Hijacking, and Replay Attacks

AegisGate is an academic capstone enterprise cybersecurity platform engineered with **React, TypeScript, Tailwind CSS, Recharts, Zod, Supabase (Auth, PostgreSQL, RLS, Edge Functions)**, and a self-contained **Express + SQLite Cryptographic Security Engine** for immediate local verification.

## Core Threat Prevention Modules

1. **Man-in-the-Middle (MITM) Attack Prevention**
   - Platform HTTPS/TLS transport boundary verification
   - `Strict-Transport-Security` (HSTS `max-age=31536000; includeSubDomains; preload`)
   - `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Cache-Control: no-store` on API responses
   - Clear separation between hosting-gateway TLS termination and application-layer header enforcement

2. **Session Hijacking Prevention**
   - Supabase Auth PKCE session handling / `HttpOnly; SameSite=Strict` server cookies (no sensitive tokens stored in `localStorage` or logged)
   - Hashed session handle tracking (`session_activity`) with device/browser metadata
   - Remote single-session revocation and "Sign Out Other Sessions" capability
   - RFC 6238 TOTP Multi-Factor Authentication (MFA) enrollment & verification
   - Reauthentication gates before password changes or MFA removal

3. **Replay Attack Prevention**
   - CSPRNG 128-bit cryptographic nonce + UUID Request ID + ISO-8601 timestamp + SHA-256 payload digest
   - Server-side 120-second timestamp window validation (+30s future skew tolerance)
   - Atomic database consumption (`consume_replay_nonce` PostgreSQL function / SQLite transaction with `UNIQUE` constraints on `request_id` and `nonce`)
   - Concurrent duplicate submissions return **HTTP 409 Conflict** and write SIEM alerts

## Project Structure

- `src/` — React + TypeScript application (Public landing/auth pages, Employee Portal, Admin SOC Console)
- `supabase/migrations/` — Complete PostgreSQL schema (`001_initial_schema.sql`) with 10 RLS-protected tables and atomic replay RPC + baseline seed (`002_seed_demo_data.sql`)
- `supabase/functions/` — 12 Deno Edge Functions (`secure-register`, `secure-login-audit`, `validate-sensitive-request`, `revoke-session`, `record-security-event`, `run-mitm-test`, `run-session-test`, `run-replay-test`, `run-all-security-tests`, `get-security-dashboard`, `manage-user-role`, `export-security-report`)
- `server.ts` & `server/` — Express + Node `sqlite` security engine mirroring Edge Function validation for zero-config preview and testing
- `tests/` — Vitest automated security verification suite
- `docs/` — Security architecture and Supabase deployment guides

## Local Development

```bash
npm install
npm run dev
```

Run automated security tests:

```bash
npm test
```

See `docs/SUPABASE_SETUP_GUIDE.md` for connecting a hosted Supabase project and deploying Edge Functions.
