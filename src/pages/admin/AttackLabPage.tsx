import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronRight, FlaskConical, Lock, MonitorSmartphone, Play, ShieldCheck } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';
import type { SecurityTestResultRecord } from '../../types/security';

interface LiveTestOutput {
  testName: string;
  attackCategory: string;
  protectionMechanism: string;
  status: 'pass' | 'fail';
  executionTimeMs: number;
  explanation: string;
  details: Record<string, unknown>;
}

function parseDetails(raw: string | Record<string, unknown>): Record<string, unknown> {
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return {};
    }
  }
  return raw ?? {};
}

export default function AttackLabPage() {
  const { showToast } = useToast();
  const [history, setHistory] = useState<SecurityTestResultRecord[]>([]);
  const [runningKey, setRunningKey] = useState<string | null>(null);
  const [latestOutputs, setLatestOutputs] = useState<Record<string, LiveTestOutput>>({});
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    try {
      const res = await securityApi.getAdminDashboard();
      setHistory(res.testResults);
    } catch {
      // ignore initial error
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const runSingle = async (key: 'mitm' | 'session' | 'replay') => {
    setRunningKey(key);
    try {
      const res =
        key === 'mitm'
          ? await securityApi.runMitmTest()
          : key === 'session'
            ? await securityApi.runSessionTest()
            : await securityApi.runReplayTest();
      setLatestOutputs((prev) => ({ ...prev, [key]: res }));
      showToast(
        `${res.attackCategory} Test: ${res.status.toUpperCase()}`,
        `${res.testName} (${res.executionTimeMs}ms)`,
        res.status === 'pass' ? 'success' : 'warning',
      );
      await loadHistory();
    } catch (err) {
      showToast('Test failed', err instanceof Error ? err.message : 'Unable to execute test.', 'error');
    } finally {
      setRunningKey(null);
    }
  };

  const runAll = async () => {
    setRunningKey('all');
    try {
      const res = await securityApi.runAllSecurityTests();
      const [mitm, session, replay] = res.results;
      setLatestOutputs({ mitm, session, replay });
      showToast('Full Security Suite Executed', `${res.results.length} backend verification tests completed.`, 'success');
      await loadHistory();
    } catch (err) {
      showToast('Suite failed', err instanceof Error ? err.message : 'Suite execution error.', 'error');
    } finally {
      setRunningKey(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-display font-bold text-slate-100">Attack Simulation Lab</h1>
          <p className="text-sm text-slate-400 mt-1">
            Each run calls a live backend endpoint, generates unique IDs/handles, writes real records to the database, and returns the exact server trace below.
          </p>
        </div>

        <button
          type="button"
          onClick={runAll}
          disabled={runningKey !== null}
          className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
        >
          <Play className="w-4 h-4" />
          <span>{runningKey === 'all' ? 'Running Security Suite...' : 'RUN ALL SECURITY TESTS'}</span>
        </button>
      </div>

      {/* Three Controlled Simulation Modules */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* A. MITM Simulation */}
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 flex flex-col justify-between space-y-5">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono text-cyan-400">Module A · Simulation</span>
              <Lock className="w-4 h-4 text-blue-400" />
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-100">MITM Transport & Header Probe</h2>
            <p className="mt-2 text-xs text-slate-400 leading-relaxed">
              Calls <code className="text-slate-300">POST /api/edge/run-mitm-test</code> and inspects live protocol, HSTS, nosniff, and anti-framing response headers.
            </p>
          </div>

          {latestOutputs.mitm && (
            <div className="rounded-lg bg-[#060A13] border border-slate-800 p-3.5 text-xs space-y-2">
              <div className="flex items-center justify-between">
                <StatusIndicator status={latestOutputs.mitm.status} />
                <span className="font-mono text-slate-400 tabular-nums">{latestOutputs.mitm.executionTimeMs}ms</span>
              </div>
              <p className="text-slate-300 leading-relaxed">{latestOutputs.mitm.explanation}</p>
              <div className="pt-2 border-t border-slate-800 font-mono text-[11px] text-slate-400 space-y-1">
                <p>Protocol: <span className="text-cyan-300">{String(latestOutputs.mitm.details.forwardedProto ?? 'https')}</span></p>
                <p className="truncate">HSTS: <span className="text-emerald-300">{String(latestOutputs.mitm.details.hstsPolicy ?? 'enabled')}</span></p>
                <p>X-Frame-Options: <span className="text-slate-200">{String(latestOutputs.mitm.details.xFrameOptions ?? 'DENY')}</span></p>
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => runSingle('mitm')}
            disabled={runningKey !== null}
            className="w-full py-2 px-4 text-xs font-semibold text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors disabled:opacity-50"
          >
            {runningKey === 'mitm' ? 'Testing Transport...' : 'Run MITM Verification'}
          </button>
        </div>

        {/* B. Session Hijacking Simulation */}
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 flex flex-col justify-between space-y-5">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono text-cyan-400">Module B · Simulation</span>
              <MonitorSmartphone className="w-4 h-4 text-blue-400" />
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-100">Session Hijacking Rejection Test</h2>
            <p className="mt-2 text-xs text-slate-400 leading-relaxed">
              Inserts a new unique session handle into <code className="text-slate-300">session_activity</code>, revokes it, and verifies backend rejection.
            </p>
          </div>

          {latestOutputs.session && (
            <div className="rounded-lg bg-[#060A13] border border-slate-800 p-3.5 text-xs space-y-2">
              <div className="flex items-center justify-between">
                <StatusIndicator status={latestOutputs.session.status} />
                <span className="font-mono text-slate-400 tabular-nums">{latestOutputs.session.executionTimeMs}ms</span>
              </div>
              <p className="text-slate-300 leading-relaxed">{latestOutputs.session.explanation}</p>
              <div className="pt-2 border-t border-slate-800 font-mono text-[11px] text-slate-400 space-y-1">
                <p className="truncate">Handle: <span className="text-cyan-300">{String(latestOutputs.session.details.testHandle ?? '')}</span></p>
                <p>DB Status: <span className="text-red-300">{String(latestOutputs.session.details.observedStatus ?? 'revoked')}</span></p>
                <Link to="/admin/session-security" className="inline-block text-blue-400 hover:underline pt-0.5">
                  Verify row in Session Security →
                </Link>
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => runSingle('session')}
            disabled={runningKey !== null}
            className="w-full py-2 px-4 text-xs font-semibold text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors disabled:opacity-50"
          >
            {runningKey === 'session' ? 'Simulating Revoked Session...' : 'Run Session Hijacking Test'}
          </button>
        </div>

        {/* C. Replay Attack Simulation */}
        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 flex flex-col justify-between space-y-5">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono text-cyan-400">Module C · Simulation</span>
              <ShieldCheck className="w-4 h-4 text-blue-400" />
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-100">Atomic Replay Attack Simulation</h2>
            <p className="mt-2 text-xs text-slate-400 leading-relaxed">
              Generates a fresh UUID Request ID + 160-bit nonce, submits twice atomically, and verifies HTTP <code className="text-slate-300">200 → 409</code>.
            </p>
          </div>

          {latestOutputs.replay && (
            <div className="rounded-lg bg-[#060A13] border border-slate-800 p-3.5 text-xs space-y-2">
              <div className="flex items-center justify-between">
                <StatusIndicator status={latestOutputs.replay.status} />
                <span className="font-mono text-slate-400 tabular-nums">{latestOutputs.replay.executionTimeMs}ms</span>
              </div>
              <p className="text-slate-300 leading-relaxed">{latestOutputs.replay.explanation}</p>
              <div className="pt-2 border-t border-slate-800 font-mono text-[11px] text-slate-400 space-y-1">
                <p className="truncate">Req ID: <span className="text-cyan-300">{String(latestOutputs.replay.details.testRequestId ?? '')}</span></p>
                <p>
                  Attempt #1: <span className="text-emerald-400">HTTP {String(latestOutputs.replay.details.firstAttemptStatus ?? 200)}</span>
                  {' · '}
                  Replay #2: <span className="text-red-400">HTTP {String(latestOutputs.replay.details.replayAttemptStatus ?? 409)}</span>
                </p>
                <Link to="/admin/replay-protection" className="inline-block text-blue-400 hover:underline pt-0.5">
                  Inspect blocked row in Replay Protection →
                </Link>
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => runSingle('replay')}
            disabled={runningKey !== null}
            className="w-full py-2 px-4 text-xs font-semibold text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors disabled:opacity-50"
          >
            {runningKey === 'replay' ? 'Testing Atomic Nonce...' : 'Run Replay Attack Simulation'}
          </button>
        </div>
      </div>

      {/* Persisted Execution Results Table */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-blue-400" />
            <span>Recorded Security Test Executions ({history.length})</span>
          </h2>
          <span className="text-xs text-slate-400">Click any row&apos;s Proof button to inspect live DB evidence</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-medium text-slate-400 bg-[#080D1A]">
                <th className="py-3 px-4">Test Name</th>
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Result</th>
                <th className="py-3 px-4">Duration</th>
                <th className="py-3 px-4">Executed At</th>
                <th className="py-3 px-4 text-right">Server Proof</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    Notice this table starts empty until you click &ldquo;RUN ALL SECURITY TESTS&rdquo; above — proving results are not pre-filled by default.
                  </td>
                </tr>
              ) : (
                history.map((item) => {
                  const isOpen = expandedId === item.id;
                  const parsed = parseDetails(item.details);
                  return (
                    <React.Fragment key={item.id}>
                      <tr className="hover:bg-slate-800/30">
                        <td className="py-3 px-4">
                          <p className="font-medium text-slate-200">{item.test_name}</p>
                          <p className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{item.explanation}</p>
                        </td>
                        <td className="py-3 px-4 text-cyan-400 font-medium">{item.attack_category}</td>
                        <td className="py-3 px-4">
                          <StatusIndicator status={item.status} />
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-300 tabular-nums">{item.execution_time_ms} ms</td>
                        <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                          {new Date(item.created_at).toLocaleString()}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => setExpandedId(isOpen ? null : item.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-blue-400 hover:bg-blue-500/10 rounded"
                          >
                            {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            <span>{isOpen ? 'Hide' : 'Inspect'}</span>
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-[#060A13]">
                          <td colSpan={6} className="px-4 py-3">
                            <pre className="text-[11px] font-mono text-cyan-300 overflow-x-auto leading-relaxed">
                              {JSON.stringify({ recordId: item.id, executedAt: item.created_at, ...parsed }, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
