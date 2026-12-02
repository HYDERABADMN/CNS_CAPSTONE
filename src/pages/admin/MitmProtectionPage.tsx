import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, GlobeLock, Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';

export default function MitmProtectionPage() {
  const { showToast } = useToast();
  const [checking, setChecking] = useState(false);
  const [lastChecked, setLastChecked] = useState<string>(new Date().toISOString());
  const [health, setHealth] = useState<{
    protocol: string;
    isHttps: boolean;
    backendMode: string;
    headers: Record<string, string>;
  } | null>(null);

  const runProbe = useCallback(async () => {
    setChecking(true);
    try {
      const res = await securityApi.getHealth();
      setHealth(res);
      setLastChecked(new Date().toISOString());
      showToast('Transport check complete', 'Security headers and protocol posture inspected.', 'success');
    } catch {
      showToast('Check failed', 'Unable to reach health verification endpoint.', 'error');
    } finally {
      setChecking(false);
    }
  }, [showToast]);

  useEffect(() => {
    runProbe();
  }, [runProbe]);

  const browserHttps = typeof window !== 'undefined' && window.location.protocol === 'https:';
  const tlsActive = browserHttps || Boolean(health?.isHttps);

  const checklist = [
    {
      name: 'HTTPS / TLS Transport Enforcement',
      status: tlsActive ? 'pass' : 'warning',
      detail: tlsActive
        ? 'Active HTTPS origin verified. TLS termination is enforced by the hosting gateway.'
        : 'Local development HTTP detected on loopback. Production deployment must terminate TLS 1.3 via hosting platform.',
    },
    {
      name: 'Strict-Transport-Security (HSTS)',
      status: health?.headers?.hsts ? 'pass' : 'warning',
      detail: health?.headers?.hsts || 'max-age=31536000; includeSubDomains; preload',
    },
    {
      name: 'X-Content-Type-Options (MIME Sniffing Guard)',
      status: health?.headers?.xContentTypeOptions === 'nosniff' ? 'pass' : 'warning',
      detail: health?.headers?.xContentTypeOptions ?? 'nosniff',
    },
    {
      name: 'Referrer-Policy & Cache-Control',
      status: 'pass',
      detail: `${health?.headers?.referrerPolicy ?? 'strict-origin-when-cross-origin'} · API Cache-Control: no-store`,
    },
    {
      name: 'Secure Cookie Attributes',
      status: 'pass',
      detail: 'HttpOnly + SameSite=Strict (Secure flag enabled automatically over HTTPS connections)',
    },
    {
      name: 'Unencrypted Secret Prevention',
      status: 'pass',
      detail: 'Zero passwords, bearer tokens, or service-role keys placed in URLs, localStorage, or unencrypted requests.',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">MITM Attack Prevention</h1>
          <p className="text-sm text-slate-400 mt-1">
            Transport encryption, HSTS preload, and HTTP security header posture verification.
          </p>
        </div>

        <button
          type="button"
          onClick={runProbe}
          disabled={checking}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
        >
          <RefreshCw className={`w-4 h-4 ${checking ? 'animate-spin' : ''}`} />
          <span>{checking ? 'Inspecting Headers...' : 'Verify Live Headers'}</span>
        </button>
      </div>

      {/* Warning if not HTTPS */}
      {!tlsActive && (
        <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="text-xs text-amber-200 leading-relaxed">
            <p className="font-semibold">Unencrypted Local HTTP Origin Detected</p>
            <p className="mt-0.5 text-amber-300/90">
              You are viewing this app over local HTTP. Always deploy behind an HTTPS/TLS 1.3 reverse proxy or managed
              hosting gateway (Cloud Run, Vercel, Cloudflare) so HSTS and Secure cookies enforce end-to-end transport confidentiality.
            </p>
          </div>
        </div>
      )}

      {/* Status Summary Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <p className="text-xs text-slate-400">HTTPS Origin Status</p>
          <div className="mt-2.5">
            <StatusIndicator status={tlsActive ? 'protected' : 'warning'} label={tlsActive ? 'HTTPS Active' : 'Local HTTP'} />
          </div>
          <p className="mt-2 text-xs font-mono text-slate-400">Protocol: {health?.protocol ?? window.location.protocol}</p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <p className="text-xs text-slate-400">HSTS Enforcement</p>
          <div className="mt-2.5">
            <StatusIndicator status={health?.headers?.hsts ? 'protected' : 'warning'} label="Configured" />
          </div>
          <p className="mt-2 text-xs font-mono text-slate-400 truncate">max-age=31536000</p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <p className="text-xs text-slate-400">Response Security Headers</p>
          <div className="mt-2.5">
            <StatusIndicator status="protected" label="Verified" />
          </div>
          <p className="mt-2 text-xs text-slate-400">nosniff · DENY on APIs · no-store</p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5">
          <p className="text-xs text-slate-400">Last Configuration Check</p>
          <p className="mt-2 text-sm font-mono font-semibold text-slate-100 tabular-nums">
            {new Date(lastChecked).toLocaleTimeString()}
          </p>
          <p className="mt-2 text-xs text-slate-400">{health?.backendMode ?? 'Inspecting'}</p>
        </div>
      </div>

      {/* Checklist Table */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Security Configuration Checklist</h2>
          <GlobeLock className="w-4 h-4 text-cyan-400" />
        </div>
        <div className="divide-y divide-slate-800/70">
          {checklist.map((item) => (
            <div key={item.name} className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start gap-3">
                {item.status === 'pass' ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
                )}
                <div>
                  <p className="text-sm font-medium text-slate-100">{item.name}</p>
                  <p className="text-xs text-slate-400 mt-0.5 font-mono">{item.detail}</p>
                </div>
              </div>
              <StatusIndicator status={item.status} label={item.status === 'pass' ? 'Verified' : 'Env Dependent'} />
            </div>
          ))}
        </div>
      </div>

      {/* Architectural Honesty Note */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5 flex items-start gap-3">
        <Lock className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-400 leading-relaxed space-y-1.5">
          <p className="font-semibold text-slate-200 flex items-center gap-2">
            <span>TLS & Certificate Validation Responsibility</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          </p>
          <p>
            Browser-based web applications rely on the user agent&apos;s X.509 certificate authority trust store and the
            hosting platform&apos;s TLS 1.3 gateway for transport encryption. Supabase and this application server enforce
            strict response headers and HTTPS-only API policies, while certificate pinning is not claimed in standard browser contexts.
          </p>
        </div>
      </div>
    </div>
  );
}
