# Security Architecture & Attack Prevention Methodology

## 1. Defense-in-Depth Boundary

AegisGate enforces security invariants at the **server and database boundary** rather than relying on React UI checks:

- **RBAC Enforcement**: User roles (`admin`, `employee`) reside in `public.user_roles`. Regular authenticated users have `SELECT` access to their own role only and zero `INSERT`/`UPDATE`/`DELETE` policies. Only the `manage-user-role` Edge Function (after verifying `is_admin()`) can modify roles using the server-side service role key.
- **Immutable Audit Trail**: Clients cannot directly insert forged records into `security_events`, `login_history`, or `replay_requests`. All trusted writes occur inside Edge Functions or `SECURITY DEFINER` RPCs.
- **No Secret Leakage**: Raw passwords (`scrypt` salted hashes), bearer tokens, refresh tokens, and raw session identifiers are never returned in API responses, stored in audit logs, or rendered in the UI.

## 2. Atomic Replay Request Validation Pipeline

1. Client calls `generateUniqueRequestId()`, `generateCryptographicNonce(16)`, and computes `sha256Hex(payload)`.
2. Envelope `{ requestId, nonce, timestamp, category, payload, payloadHash }` is transmitted over HTTPS to `validate-sensitive-request`.
3. Server authenticates the user session and enforces per-user rate limiting.
4. Server recomputes the SHA-256 payload digest to detect mid-flight tampering.
5. Database executes `consume_replay_nonce(...)`:
   - Rejects timestamps older than 120s (`400 Bad Request`).
   - Rejects future clock skew greater than 30s (`400 Bad Request`).
   - Executes `INSERT ... ON CONFLICT DO NOTHING RETURNING id` guarded by `UNIQUE(request_id)` and `UNIQUE(nonce)`.
   - On conflict (including simultaneous parallel requests), increments `attempt_count`, logs a `critical` `replay_attack_detected` event, dispatches a notification, and returns **HTTP 409 Conflict**.
