import { useEffect, useState } from 'react';
import { Database, Save, Settings } from 'lucide-react';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';

export default function SystemSettingsPage() {
  const { showToast } = useToast();
  const [settings, setSettings] = useState<
    Record<string, { value: Record<string, unknown>; description: string; updatedAt: string }>
  >({});
  const [replayWindow, setReplayWindow] = useState('120');
  const [maxLoginAttempts, setMaxLoginAttempts] = useState('5');
  const [idleTimeout, setIdleTimeout] = useState('30');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    securityApi.getSettings().then((res) => {
      setSettings(res.settings);
      const replay = res.settings.replay_policy?.value;
      const rate = res.settings.rate_limit_policy?.value;
      const sess = res.settings.session_policy?.value;
      if (replay?.timestamp_window_seconds) setReplayWindow(String(replay.timestamp_window_seconds));
      if (rate?.login_max_attempts) setMaxLoginAttempts(String(rate.login_max_attempts));
      if (sess?.idle_timeout_minutes) setIdleTimeout(String(sess.idle_timeout_minutes));
    });
  }, []);

  const handleSave = async () => {
    setSaving(true);
    try {
      await Promise.all([
        securityApi.updateSetting('replay_policy', {
          ...(settings.replay_policy?.value ?? {}),
          timestamp_window_seconds: Number(replayWindow) || 120,
        }),
        securityApi.updateSetting('rate_limit_policy', {
          ...(settings.rate_limit_policy?.value ?? {}),
          login_max_attempts: Number(maxLoginAttempts) || 5,
        }),
        securityApi.updateSetting('session_policy', {
          ...(settings.session_policy?.value ?? {}),
          idle_timeout_minutes: Number(idleTimeout) || 30,
        }),
      ]);
      showToast('Policies updated', 'Enterprise security thresholds persisted to database.', 'success');
    } catch (err) {
      showToast('Save failed', err instanceof Error ? err.message : 'Unable to update settings.', 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-display font-bold text-slate-100">System Security Settings</h1>
        <p className="text-sm text-slate-400 mt-1">
          Configure replay window tolerances, session idle timeouts, rate-limiting thresholds, and view backend mode.
        </p>
      </div>

      {/* Backend Integration Status */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-5 flex items-start gap-3">
        <Database className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="text-xs space-y-1">
          <p className="font-semibold text-slate-100">
            Active Backend Mode:{' '}
            <span className="text-cyan-400">
              {securityApi.isSupabaseMode() ? 'Supabase Cloud (PostgreSQL + Edge Functions)' : 'Local SQLite Security Engine'}
            </span>
          </p>
          <p className="text-slate-400 leading-relaxed">
            {securityApi.isSupabaseMode()
              ? 'VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY are configured. All authentication, RLS queries, and Edge Function calls target your Supabase project.'
              : 'Running against the self-contained Express + SQLite cryptographic backend. Set VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY in .env to switch directly to your hosted Supabase project.'}
          </p>
        </div>
      </div>

      {/* Tunable Security Thresholds */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 space-y-5">
        <div className="flex items-center gap-2">
          <Settings className="w-4 h-4 text-blue-400" />
          <h2 className="text-base font-semibold text-slate-100">Security Policy Thresholds</h2>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Replay Window (Seconds)</label>
            <input
              type="number"
              min={30}
              max={600}
              value={replayWindow}
              onChange={(e) => setReplayWindow(e.target.value)}
              className="w-full px-3.5 py-2 text-sm font-mono bg-[#060A13] border border-slate-800 rounded-lg text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Session Idle Timeout (Minutes)</label>
            <input
              type="number"
              min={5}
              max={240}
              value={idleTimeout}
              onChange={(e) => setIdleTimeout(e.target.value)}
              className="w-full px-3.5 py-2 text-sm font-mono bg-[#060A13] border border-slate-800 rounded-lg text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Max Login Failures (15m Window)</label>
            <input
              type="number"
              min={3}
              max={20}
              value={maxLoginAttempts}
              onChange={(e) => setMaxLoginAttempts(e.target.value)}
              className="w-full px-3.5 py-2 text-sm font-mono bg-[#060A13] border border-slate-800 rounded-lg text-slate-100"
            />
          </div>
        </div>

        <button
          type="button"
          onClick={handleSave}
          disabled={saving}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
        >
          <Save className="w-4 h-4" />
          <span>{saving ? 'Saving Policies...' : 'Save Security Policies'}</span>
        </button>
      </div>
    </div>
  );
}
