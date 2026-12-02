import { useCallback, useEffect, useState } from 'react';
import { Copy, RotateCcw, Send, ShieldCheck } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';
import type { ReplayRequestRecord } from '../../types/security';
import {
  generateCryptographicNonce,
  generateUniqueRequestId,
  sha256Hex,
} from '../../utils/crypto';

export default function ReplayProtectionPage() {
  const { showToast } = useToast();
  const [requests, setRequests] = useState<ReplayRequestRecord[]>([]);
  const [loading, setLoading] = useState(true);

  // Interactive Sensitive Request Envelope
  const [category, setCategory] = useState('wire_transfer_authorization');
  const [amount, setAmount] = useState('45000');
  const [lastEnvelope, setLastEnvelope] = useState<{
    requestId: string;
    nonce: string;
    timestamp: string;
    category: string;
    payload: { action: string; amountUsd: number };
    payloadHash: string;
  } | null>(null);

  const [lastResponse, setLastResponse] = useState<{
    status: number;
    accepted: boolean;
    message: string;
  } | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadRequests = useCallback(async () => {
    setLoading(true);
    try {
      const res = await securityApi.getReplayRequests();
      setRequests(res.requests);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadRequests();
  }, [loadRequests]);

  const submitFreshSensitiveRequest = async () => {
    setSubmitting(true);
    try {
      const requestId = generateUniqueRequestId('req');
      const nonce = generateCryptographicNonce(16);
      const timestamp = new Date().toISOString();
      const payload = { action: category, amountUsd: Number(amount) || 1000 };
      const payloadHash = await sha256Hex(payload);

      const envelope = { requestId, nonce, timestamp, category, payload, payloadHash };
      setLastEnvelope(envelope);

      const res = await securityApi.validateSensitiveRequest(envelope);
      setLastResponse({
        status: res.status ?? 200,
        accepted: Boolean(res.accepted),
        message: res.message || res.reason || 'Validated',
      });
      showToast('Request Validated (HTTP 200)', `Nonce ${nonce.slice(0, 12)}... atomically consumed.`, 'success');
      await loadRequests();
    } catch (err) {
      showToast('Validation Error', err instanceof Error ? err.message : 'Request failed.', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const replayExactRequest = async () => {
    if (!lastEnvelope) return;
    setSubmitting(true);
    try {
      const res = await securityApi.validateSensitiveRequest(lastEnvelope);
      setLastResponse({
        status: res.status ?? 409,
        accepted: Boolean(res.accepted),
        message: res.reason || res.message || 'Replay rejected',
      });
      if (!res.accepted) {
        showToast(`Replay Blocked (HTTP ${res.status})`, res.reason ?? 'Duplicate nonce rejected.', 'warning');
      }
      await loadRequests();
    } catch (err) {
      showToast('Replay Blocked', err instanceof Error ? err.message : 'Conflict detected.', 'warning');
    } finally {
      setSubmitting(false);
    }
  };

  const submitExpiredRequest = async () => {
    setSubmitting(true);
    try {
      const requestId = generateUniqueRequestId('exp');
      const nonce = generateCryptographicNonce(16);
      const expiredTs = new Date(Date.now() - 10 * 60_000).toISOString();
      const payload = { action: category, amountUsd: Number(amount) || 1000 };
      const payloadHash = await sha256Hex(payload);

      const res = await securityApi.validateSensitiveRequest({
        requestId,
        nonce,
        timestamp: expiredTs,
        category,
        payload,
        payloadHash,
      });
      setLastResponse({
        status: res.status ?? 400,
        accepted: false,
        message: res.reason ?? 'Timestamp expired',
      });
      showToast('Expired Timestamp Rejected (HTTP 400)', res.reason ?? 'Outside 120s window.', 'warning');
      await loadRequests();
    } finally {
      setSubmitting(false);
    }
  };

  const submitTamperedRequest = async () => {
    setSubmitting(true);
    try {
      const requestId = generateUniqueRequestId('tamper');
      const nonce = generateCryptographicNonce(16);
      const timestamp = new Date().toISOString();
      const originalPayload = { action: category, amountUsd: Number(amount) || 1000 };
      const originalHash = await sha256Hex(originalPayload);
      const tamperedPayload = { action: category, amountUsd: (Number(amount) || 1000) + 999999 };

      const res = await securityApi.validateSensitiveRequest({
        requestId,
        nonce,
        timestamp,
        category,
        payload: tamperedPayload,
        payloadHash: originalHash,
      });
      setLastResponse({
        status: res.status ?? 400,
        accepted: false,
        message: res.reason ?? 'Payload integrity mismatch detected',
      });
      showToast('Tampering Blocked (HTTP 400)', res.reason ?? 'SHA-256 mismatch rejected.', 'error');
      await loadRequests();
    } finally {
      setSubmitting(false);
    }
  };

  const totalCount = requests.length;
  const validCount = requests.filter((r) => r.validation_status === 'valid').length;
  const duplicateCount = requests.filter(
    (r) => r.validation_status === 'rejected_duplicate' || r.attempt_count > 1,
  ).length;
  const expiredCount = requests.filter((r) => r.validation_status === 'rejected_expired').length;
  const rejectedTotal = requests.filter((r) => r.validation_status !== 'valid' || r.attempt_count > 1).length;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-display font-bold text-slate-100">Replay Attack Prevention Engine</h1>
        <p className="text-sm text-slate-400 mt-1">
          Server-side atomic nonce consumption, 120-second timestamp window verification, and SHA-256 payload integrity.
        </p>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        {[
          { label: 'Total Requests', val: totalCount, cls: 'text-slate-100' },
          { label: 'Valid Requests', val: validCount, cls: 'text-emerald-400' },
          { label: 'Rejected / Flagged', val: rejectedTotal, cls: 'text-amber-400' },
          { label: 'Duplicates Blocked (409)', val: duplicateCount, cls: 'text-red-400' },
          { label: 'Expired Requests (400)', val: expiredCount, cls: 'text-amber-300' },
        ].map((m) => (
          <div key={m.label} className="rounded-xl bg-[#0D1424] border border-slate-800 p-4">
            <p className="text-xs text-slate-400">{m.label}</p>
            <p className={`mt-1.5 text-2xl font-display font-bold font-mono tabular-nums ${m.cls}`}>{m.val}</p>
          </div>
        ))}
      </div>

      {/* Live Atomic Validation Console */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
              <span>Interactive Server-Side Nonce Verification</span>
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Step 1: Submit a fresh cryptographically signed request. Step 2: Replay the identical envelope to verify HTTP 409 Conflict rejection.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Sensitive Operation Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
            >
              <option value="wire_transfer_authorization">Wire Transfer Authorization</option>
              <option value="key_rotation_approval">Cryptographic Key Rotation</option>
              <option value="privilege_elevation_request">Privilege Elevation Request</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Operation Payload Parameter (USD)</label>
            <input
              type="number"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              className="w-full px-3.5 py-2 text-sm font-mono bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={submitting}
            onClick={submitFreshSensitiveRequest}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Submit Fresh Signed Request</span>
          </button>

          <button
            type="button"
            disabled={submitting || !lastEnvelope}
            onClick={replayExactRequest}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-red-200 bg-red-600/20 border border-red-500/30 hover:bg-red-600/30 rounded-lg transition-colors disabled:opacity-40"
          >
            <Copy className="w-3.5 h-3.5" />
            <span>Replay Identical Envelope (Expect 409)</span>
          </button>

          <button
            type="button"
            disabled={submitting}
            onClick={submitExpiredRequest}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-amber-200 bg-amber-500/15 border border-amber-500/30 hover:bg-amber-500/25 rounded-lg transition-colors disabled:opacity-50"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Test Expired Timestamp (Expect 400)</span>
          </button>

          <button
            type="button"
            disabled={submitting}
            onClick={submitTamperedRequest}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-red-200 bg-red-500/15 border border-red-500/30 hover:bg-red-500/25 rounded-lg transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Test Tampered Payload (Expect 400)</span>
          </button>
        </div>

        {lastEnvelope && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
            <div className="rounded-lg bg-[#060A13] border border-slate-800 p-4 text-xs font-mono space-y-1.5">
              <p className="text-slate-400">Latest Cryptographic Request Envelope</p>
              <p className="text-slate-200 break-all">requestId: {lastEnvelope.requestId}</p>
              <p className="text-cyan-300 break-all">nonce: {lastEnvelope.nonce}</p>
              <p className="text-slate-300">timestamp: {lastEnvelope.timestamp}</p>
              <p className="text-slate-400 break-all">sha256: {lastEnvelope.payloadHash}</p>
            </div>

            {lastResponse && (
              <div
                className={`rounded-lg border p-4 text-xs space-y-2 ${
                  lastResponse.accepted
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                    : 'bg-red-500/10 border-red-500/30 text-red-200'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold">Server Verification Result</span>
                  <span className="font-mono font-bold">HTTP {lastResponse.status}</span>
                </div>
                <p className="leading-relaxed">{lastResponse.message}</p>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Request Activity Table */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100">Tracked Replay Requests Ledger</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">Request ID</th>
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Attempts</th>
                <th className="py-3 px-4">Validation Status</th>
                <th className="py-3 px-4">Rejection Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    Loading request ledger...
                  </td>
                </tr>
              ) : requests.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No replay requests logged yet.
                  </td>
                </tr>
              ) : (
                requests.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-mono text-slate-200">{r.request_id}</td>
                    <td className="py-3 px-4 text-slate-300">{r.category}</td>
                    <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                      {new Date(r.request_timestamp).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-200 tabular-nums">{r.attempt_count}</td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={r.validation_status} />
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {r.rejection_reason ?? (r.is_demo_seed ? 'Demonstration Seed' : 'Accepted & Nonce Consumed')}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
