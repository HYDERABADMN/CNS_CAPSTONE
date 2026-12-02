import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle2,
  Fingerprint,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../contexts/ToastContext';

export default function LandingPage() {
  const { user } = useAuth();
  const { showToast } = useToast();
  const [heroImgError, setHeroImgError] = useState(false);
  const [archImgError, setArchImgError] = useState(false);

  const [contactEmail, setContactEmail] = useState('');
  const [contactOrg, setContactOrg] = useState('');
  const [contactMessage, setContactMessage] = useState('');
  const [contactSubmitted, setContactSubmitted] = useState(false);

  const handleContactSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail.trim()) || contactMessage.trim().length < 10) {
      showToast('Validation required', 'Enter a valid email address and a message of at least 10 characters.', 'warning');
      return;
    }
    setContactSubmitted(true);
    showToast('Inquiry recorded', 'Security architecture inquiry received.', 'success');
    setContactEmail('');
    setContactOrg('');
    setContactMessage('');
  };

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex flex-col">
      {/* Top Bar: Strictly 3 Zones */}
      <header className="sticky top-0 z-40 bg-[#060A13]/90 backdrop-blur-md border-b border-slate-800/80">
        <div className="max-w-[1280px] mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <Link
            to="/"
            className="text-lg font-display font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 flex items-center gap-2"
          >
            <Shield className="w-5 h-5 text-blue-500 shrink-0" />
            <span>AegisGate</span>
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
            <a href="#threats" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              Threat Defense
            </a>
            <a href="#architecture" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              Architecture
            </a>
            <a href="#workflow" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              How It Works
            </a>
            <a href="#contact" className="hover:text-white transition-colors whitespace-nowrap shrink-0">
              Contact
            </a>
          </nav>

          <div className="flex items-center shrink-0">
            {user ? (
              <Link
                to={user.role === 'admin' ? '/admin' : '/dashboard'}
                className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                Open Console
              </Link>
            ) : (
              <Link
                to="/login"
                className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                Sign In
              </Link>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section */}
        <section className="max-w-[1280px] mx-auto px-6 pt-14 pb-16 lg:pt-20 lg:pb-24">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center">
              <p className="text-xs font-medium text-cyan-400 tracking-wide mb-4">
                Enterprise Web Application Security · Capstone Architecture
              </p>
              <h1
                className="font-display font-bold tracking-tight text-slate-50 leading-[1.12]"
                style={{ fontSize: 'clamp(2.25rem, 3.6vw, 3.5rem)', textWrap: 'balance' }}
              >
                Prevent MITM, Session Hijacking, and Replay Attacks
              </h1>
              <p className="mt-5 text-base text-slate-300 leading-relaxed max-w-xl">
                AegisGate is a full-stack cybersecurity platform combining transport-layer enforcement,
                Supabase authentication with TOTP multi-factor verification, row-level access isolation,
                and server-side atomic nonce validation.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <Link
                  to="/register"
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <span>Create Enterprise Account</span>
                  <ArrowRight className="w-4 h-4" />
                </Link>
                <Link
                  to="/login"
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-slate-200 bg-[#0D1424] border border-slate-700 hover:border-slate-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <span>Login to Portal</span>
                </Link>
              </div>

              <div className="mt-8 pt-6 border-t border-slate-800/80 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-400">
                <span>PostgreSQL Row Level Security</span>
                <span aria-hidden="true">·</span>
                <span>Atomic 409 Replay Shield</span>
                <span aria-hidden="true">·</span>
                <span>RFC 6238 TOTP MFA</span>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="h-full min-h-[280px] rounded-xl overflow-hidden border border-slate-800 bg-[#0D1424] relative">
                {!heroImgError ? (
                  <img
                    src="/src/assets/images/hero_security_center_1794919962225.jpg"
                    alt="Enterprise Security Operations Center monitoring network integrity"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgError(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex flex-col items-center justify-center p-8 text-center bg-[#0D1424]">
                    <ShieldCheck className="w-12 h-12 text-blue-500 mb-3" />
                    <p className="text-sm font-medium text-slate-200">Security Operations Center Console</p>
                  </div>
                )}
                <div className="absolute inset-0 bg-gradient-to-t from-[#060A13]/85 via-transparent to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-5 right-5 flex items-center justify-between text-xs text-slate-300">
                  <span>TLS Transport Boundary · Edge Request Validation</span>
                  <span className="font-mono text-cyan-400 tabular-nums">SOC Telemetry</span>
                </div>
              </div>
            </div>
          </div>

          {/* 4-Column Quantitative Protection Strip */}
          <div className="mt-12 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-xl bg-[#0D1424] border border-slate-800/90 p-5">
              <p className="text-xs text-slate-400">Replay Window Enforcement</p>
              <p className="mt-1.5 text-2xl font-display font-bold text-slate-100 font-mono tabular-nums">120s TTL</p>
              <p className="mt-1 text-xs text-slate-400">Server-side timestamp & unique nonce lock</p>
            </div>
            <div className="rounded-xl bg-[#0D1424] border border-slate-800/90 p-5">
              <p className="text-xs text-slate-400">Duplicate Submission Defense</p>
              <p className="mt-1.5 text-2xl font-display font-bold text-emerald-400 font-mono tabular-nums">HTTP 409</p>
              <p className="mt-1 text-xs text-slate-400">Atomic database UNIQUE constraint conflict</p>
            </div>
            <div className="rounded-xl bg-[#0D1424] border border-slate-800/90 p-5">
              <p className="text-xs text-slate-400">HSTS Transport Policy</p>
              <p className="mt-1.5 text-2xl font-display font-bold text-slate-100 font-mono tabular-nums">31,536,000s</p>
              <p className="mt-1 text-xs text-slate-400">includeSubDomains & strict header suite</p>
            </div>
            <div className="rounded-xl bg-[#0D1424] border border-slate-800/90 p-5">
              <p className="text-xs text-slate-400">Database Isolation</p>
              <p className="mt-1.5 text-2xl font-display font-bold text-cyan-400 font-mono tabular-nums">10 Tables RLS</p>
              <p className="mt-1 text-xs text-slate-400">Zero client-side role self-escalation</p>
            </div>
          </div>
        </section>

        {/* Threat Prevention Modules */}
        <section id="threats" className="border-t border-slate-800/70 bg-[#080D1A]">
          <div className="max-w-[1280px] mx-auto px-6 py-16 lg:py-20">
            <div className="max-w-2xl">
              <h2 className="text-2xl lg:text-3xl font-display font-bold tracking-tight text-slate-100">
                Three-Layer Threat Prevention Architecture
              </h2>
              <p className="mt-3 text-sm sm:text-base text-slate-400 leading-relaxed">
                Every defensive control is enforced on the server and database boundary rather than relying on client-side checks.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-7 rounded-xl bg-[#0D1424] border border-slate-800 p-7 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-xs font-mono text-cyan-400">01. Replay Attack Prevention</span>
                    <ShieldCheck className="w-5 h-5 text-blue-400" />
                  </div>
                  <h3 className="mt-3 text-xl font-display font-semibold text-slate-100">
                    Cryptographic Nonce & Atomic Request Deduplication
                  </h3>
                  <p className="mt-3 text-sm text-slate-300 leading-relaxed">
                    Sensitive operations bind a 128-bit cryptographic nonce, a unique request ID, an ISO-8601
                    timestamp, and a SHA-256 payload digest. The backend validates the 120-second time window
                    and executes an atomic single-statement PostgreSQL insert—guaranteeing concurrent duplicate
                    requests cannot both succeed.
                  </p>
                </div>
                <div className="mt-6 pt-5 border-t border-slate-800/80 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs text-slate-400">
                  <div>
                    <p className="font-semibold text-slate-200">Nonce Entropy</p>
                    <p className="mt-0.5">CSPRNG 128-bit hex</p>
                  </div>
                  <div>
                    <p className="font-semibold text-slate-200">Time Window</p>
                    <p className="mt-0.5">120s expiry + 30s skew guard</p>
                  </div>
                  <div>
                    <p className="font-semibold text-slate-200">Conflict Response</p>
                    <p className="mt-0.5">HTTP 409 + SIEM alert</p>
                  </div>
                </div>
              </div>

              <div className="lg:col-span-5 rounded-xl bg-[#0D1424] border border-slate-800 p-7 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-xs font-mono text-cyan-400">02. MITM Protection</span>
                    <Lock className="w-5 h-5 text-blue-400" />
                  </div>
                  <h3 className="mt-3 text-xl font-display font-semibold text-slate-100">
                    Encrypted Transport & Security Headers
                  </h3>
                  <p className="mt-3 text-sm text-slate-300 leading-relaxed">
                    Enforces HTTPS transport through platform TLS termination, Strict-Transport-Security (HSTS),
                    X-Content-Type-Options, Referrer-Policy, and no-store cache directives on sensitive API payloads.
                    Explicitly distinguishes platform TLS enforcement from application-layer header verification.
                  </p>
                </div>
                <ul className="mt-6 pt-5 border-t border-slate-800/80 space-y-2 text-xs text-slate-300">
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>HSTS max-age 31536000 with includeSubDomains</span>
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>Zero sensitive credentials in unencrypted URLs or storage</span>
                  </li>
                </ul>
              </div>

              <div className="lg:col-span-5 rounded-xl bg-[#0D1424] border border-slate-800 p-7 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-xs font-mono text-cyan-400">03. Session Hijacking Defense</span>
                    <Fingerprint className="w-5 h-5 text-blue-400" />
                  </div>
                  <h3 className="mt-3 text-xl font-display font-semibold text-slate-100">
                    Protected Session Lifecycle & TOTP MFA
                  </h3>
                  <p className="mt-3 text-sm text-slate-300 leading-relaxed">
                    Uses Supabase Auth PKCE session handling or HttpOnly SameSite=Strict server cookies without
                    exposing raw tokens to scripts or audit logs. Includes multi-device monitoring, remote
                    revocation, MFA verification, and reauthentication before sensitive changes.
                  </p>
                </div>
                <ul className="mt-6 pt-5 border-t border-slate-800/80 space-y-2 text-xs text-slate-300">
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>Instant server-side session revocation</span>
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>Hashed session handles only — never raw JWTs in DB</span>
                  </li>
                </ul>
              </div>

              <div className="lg:col-span-7 rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden grid grid-cols-1 sm:grid-cols-2 items-stretch">
                <div className="p-7 flex flex-col justify-between">
                  <div>
                    <span className="text-xs font-mono text-cyan-400">04. Interactive Verification</span>
                    <h3 className="mt-3 text-xl font-display font-semibold text-slate-100">
                      Live Attack Simulation Lab
                    </h3>
                    <p className="mt-3 text-sm text-slate-300 leading-relaxed">
                      Administrators can trigger controlled MITM header probes, revoked session probes, and
                      real duplicate nonce replay attacks against live Edge endpoints and export audit reports.
                    </p>
                  </div>
                  <Link
                    to="/login"
                    className="mt-6 inline-flex items-center gap-1.5 text-xs font-semibold text-blue-400 hover:text-blue-300"
                  >
                    <span>Explore SOC Lab after sign-in</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </Link>
                </div>
                <div className="min-h-[220px] bg-[#090F1D]">
                  {!archImgError ? (
                    <img
                      src="/src/assets/images/architecture_vault_1794919963162.jpg"
                      alt="Cryptographic gateway and hardware security module architecture"
                      referrerPolicy="no-referrer"
                      onError={() => setArchImgError(true)}
                      className="w-full h-full object-cover"
                    />
                  ) : (
                    <div className="w-full h-full flex items-center justify-center p-6">
                      <Terminal className="w-10 h-10 text-blue-400" />
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Architecture & Request Validation Workflow */}
        <section id="architecture" className="max-w-[1280px] mx-auto px-6 py-16 lg:py-20">
          <div id="workflow" className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
            <div className="lg:col-span-5">
              <h2 className="text-2xl lg:text-3xl font-display font-bold tracking-tight text-slate-100">
                How Sensitive Request Validation Works
              </h2>
              <p className="mt-3 text-sm sm:text-base text-slate-400 leading-relaxed">
                Every high-risk enterprise action passes through a deterministic 5-stage server verification pipeline.
              </p>
              <div className="mt-6 rounded-xl bg-[#0D1424] border border-slate-800 p-5 space-y-3">
                <div className="flex items-center gap-2.5 text-sm font-semibold text-slate-200">
                  <KeyRound className="w-4 h-4 text-cyan-400" />
                  <span>Zero-Trust Authorization Boundary</span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Role assignments live exclusively in a protected <code className="text-slate-200">user_roles</code> table
                  with no client write policies. Only server-verified administrators can elevate roles or deactivate accounts.
                </p>
              </div>
            </div>

            <div className="lg:col-span-7 divide-y divide-slate-800/80 border border-slate-800 rounded-xl bg-[#0D1424]">
              {[
                {
                  step: '01',
                  title: 'Cryptographic Client Envelope',
                  desc: 'Client generates a CSPRNG 128-bit nonce, UUID request ID, ISO timestamp, and SHA-256 payload digest.',
                },
                {
                  step: '02',
                  title: 'TLS & Security Header Transport',
                  desc: 'Payload travels over HTTPS with HSTS enforcement; credentials never appear in URLs or plain local storage.',
                },
                {
                  step: '03',
                  title: 'Authenticated Session & RBAC Check',
                  desc: 'Edge Function verifies active session, checks revocation status, and enforces employee or admin permissions.',
                },
                {
                  step: '04',
                  title: 'Atomic Timestamp & Nonce Lock',
                  desc: 'PostgreSQL consume_replay_nonce() verifies the 120s window and atomically consumes the nonce, returning 409 Conflict on replay.',
                },
                {
                  step: '05',
                  title: 'Immutable SIEM Audit & Alerting',
                  desc: 'Validation outcomes and blocked replay attempts are logged to security_events and pushed to security notifications.',
                },
              ].map((item) => (
                <div key={item.step} className="p-5 flex items-start gap-4">
                  <span className="font-mono text-xs font-semibold text-blue-400 pt-0.5 tabular-nums shrink-0">
                    {item.step}
                  </span>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">{item.title}</h3>
                    <p className="mt-1 text-xs text-slate-400 leading-relaxed">{item.desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Contact & Capstone About Section */}
        <section id="contact" className="border-t border-slate-800/70 bg-[#080D1A]">
          <div className="max-w-[1280px] mx-auto px-6 py-16 grid grid-cols-1 lg:grid-cols-12 gap-10">
            <div className="lg:col-span-6">
              <h2 className="text-2xl font-display font-bold text-slate-100">
                Academic Capstone & Security Documentation
              </h2>
              <p className="mt-3 text-sm text-slate-400 leading-relaxed max-w-lg">
                Designed for enterprise cybersecurity verification and academic evaluation. Includes full SQL
                migrations, Row Level Security policies, 12 Supabase Edge Functions, automated Vitest security
                suites, and interactive threat telemetry.
              </p>
              <div className="mt-6 space-y-2 text-xs text-slate-300">
                <p>Architecture: React + TypeScript + Tailwind CSS + Supabase PostgreSQL + Edge Functions</p>
                <p>Threat Focus: MITM (Transport/Headers) · Session Hijacking (Cookies/MFA/Revocation) · Replay (Atomic Nonce)</p>
              </div>
            </div>

            <div className="lg:col-span-6">
              <form
                onSubmit={handleContactSubmit}
                className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 space-y-4"
              >
                <h3 className="text-base font-semibold text-slate-100">Request Security Architecture Brief</h3>
                {contactSubmitted && (
                  <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 px-3.5 py-2.5 text-xs text-emerald-300">
                    Your inquiry has been logged. Sign in or create an account to explore the live console.
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
                    <input
                      type="email"
                      required
                      value={contactEmail}
                      onChange={(e) => setContactEmail(e.target.value)}
                      placeholder="evaluator@university.edu"
                      className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Department / Organization</label>
                    <input
                      type="text"
                      value={contactOrg}
                      onChange={(e) => setContactOrg(e.target.value)}
                      placeholder="Computer Science Dept."
                      className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Inquiry Details</label>
                  <textarea
                    rows={3}
                    required
                    value={contactMessage}
                    onChange={(e) => setContactMessage(e.target.value)}
                    placeholder="Questions regarding RLS policies, Edge Functions, or Attack Simulation Lab..."
                    className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors"
                >
                  Submit Inquiry
                </button>
              </form>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-800/80 bg-[#060A13]">
        <div className="max-w-[1280px] mx-auto px-6 py-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div className="flex items-center gap-2 text-slate-300 font-medium">
            <Shield className="w-4 h-4 text-blue-500" />
            <span>AegisGate Enterprise Security</span>
            <span aria-hidden="true">·</span>
            <span>MITM, Session & Replay Defense</span>
          </div>
          <div className="flex items-center gap-6">
            <Link to="/login" className="hover:text-slate-200 transition-colors">
              Sign In
            </Link>
            <Link to="/register" className="hover:text-slate-200 transition-colors">
              Register
            </Link>
            <Link to="/forgot-password" className="hover:text-slate-200 transition-colors">
              Password Recovery
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
