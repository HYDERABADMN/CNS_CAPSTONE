import React, { useState } from 'react';
import { KeyRound, Lock, ShieldCheck, ShieldOff } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useAuth } from '../../contexts/AuthContext';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';

export default function SecuritySettingsPage() {
  const { user, refreshUser } = useAuth();
  const { showToast } = useToast();

  // Password Change State
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwLoading, setPwLoading] = useState(false);

  // MFA Enrollment State
  const [mfaEnrollment, setMfaEnrollment] = useState<{
    factorId?: string;
    secret: string;
    otpauthUri: string;
    qrCode?: string;
  } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [disablePassword, setDisablePassword] = useState('');
  const [mfaLoading, setMfaLoading] = useState(false);

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      showToast('Validation error', 'New passwords do not match.', 'warning');
      return;
    }
    setPwLoading(true);
    try {
      await securityApi.changePassword({ currentPassword, newPassword });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      showToast('Password updated', 'Your password was changed after reauthentication.', 'success');
    } catch (err) {
      showToast('Update failed', err instanceof Error ? err.message : 'Unable to change password.', 'error');
    } finally {
      setPwLoading(false);
    }
  };

  const handleStartMfa = async () => {
    setMfaLoading(true);
    try {
      const data = await securityApi.enrollMfa();
      setMfaEnrollment(data);
      showToast('MFA setup initialized', 'Add the secret to Google Authenticator or Authy, then verify.', 'info');
    } catch (err) {
      showToast('MFA error', err instanceof Error ? err.message : 'Failed to start MFA enrollment.', 'error');
    } finally {
      setMfaLoading(false);
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaEnrollment) return;
    setMfaLoading(true);
    try {
      await securityApi.verifyMfa({ code: totpVerifyCode, factorId: mfaEnrollment.factorId });
      setMfaEnrollment(null);
      setTotpVerifyCode('');
      await refreshUser();
      showToast('TOTP MFA Activated', 'Two-factor authentication is now enforced on sign-in.', 'success');
    } catch (err) {
      showToast('Verification failed', err instanceof Error ? err.message : 'Invalid TOTP code.', 'error');
    } finally {
      setMfaLoading(false);
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaLoading(true);
    try {
      await securityApi.disableMfa(disablePassword);
      setDisablePassword('');
      await refreshUser();
      showToast('MFA Disabled', 'TOTP factor removed after password reauthentication.', 'warning');
    } catch (err) {
      showToast('Action denied', err instanceof Error ? err.message : 'Password verification failed.', 'error');
    } finally {
      setMfaLoading(false);
    }
  };

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-display font-bold text-slate-100">Security Settings</h1>
        <p className="text-sm text-slate-400 mt-1">
          Configure TOTP multi-factor authentication and rotate account credentials with reauthentication.
        </p>
      </div>

      {/* TOTP MFA Section */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <KeyRound className="w-5 h-5 text-cyan-400 mt-0.5 shrink-0" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">TOTP Multi-Factor Authentication</h2>
              <p className="text-xs text-slate-400 mt-1">
                Protects against credential theft and session hijacking using RFC 6238 time-based 6-digit codes.
              </p>
            </div>
          </div>
          <StatusIndicator
            status={user?.mfaEnabled ? 'enabled' : 'warning'}
            label={user?.mfaEnabled ? 'MFA Active' : 'MFA Inactive'}
          />
        </div>

        {!user?.mfaEnabled && !mfaEnrollment && (
          <button
            type="button"
            onClick={handleStartMfa}
            disabled={mfaLoading}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>{mfaLoading ? 'Generating Secret...' : 'Enable TOTP Authenticator'}</span>
          </button>
        )}

        {mfaEnrollment && (
          <form onSubmit={handleVerifyMfa} className="rounded-lg bg-[#060A13] border border-slate-800 p-5 space-y-4">
            <p className="text-xs text-slate-300 leading-relaxed">
              Add this Base32 TOTP secret to any authenticator app (Google Authenticator, 1Password, Authy) and enter the
              current 6-digit code below to activate MFA:
            </p>
            {mfaEnrollment.qrCode && (
              <div className="bg-white p-2 rounded-lg w-fit">
                <img src={mfaEnrollment.qrCode} alt="TOTP MFA QR Code" className="w-36 h-36" />
              </div>
            )}
            <div className="space-y-1">
              <p className="text-[11px] text-slate-400">Manual Setup Key (Base32 Secret)</p>
              <code className="block px-3 py-2 rounded bg-[#0D1424] border border-slate-800 text-xs font-mono text-cyan-300 select-all break-all">
                {mfaEnrollment.secret}
              </code>
            </div>
            <div className="flex flex-wrap items-end gap-3">
              <div className="w-48">
                <label className="block text-xs font-medium text-slate-300 mb-1">6-Digit Code</label>
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  required
                  value={totpVerifyCode}
                  onChange={(e) => setTotpVerifyCode(e.target.value)}
                  placeholder="123456"
                  className="w-full px-3 py-2 text-sm font-mono tracking-widest bg-[#0D1424] border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>
              <button
                type="submit"
                disabled={mfaLoading}
                className="px-4 py-2 text-xs font-semibold text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg transition-colors"
              >
                Verify & Activate MFA
              </button>
              <button
                type="button"
                onClick={() => setMfaEnrollment(null)}
                className="px-3 py-2 text-xs text-slate-400 hover:text-slate-200"
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        {user?.mfaEnabled && (
          <form onSubmit={handleDisableMfa} className="rounded-lg bg-[#060A13] border border-slate-800 p-4 space-y-3">
            <p className="text-xs text-slate-300">
              Reauthentication required: enter your current account password to disable TOTP MFA.
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <input
                type="password"
                required
                value={disablePassword}
                onChange={(e) => setDisablePassword(e.target.value)}
                placeholder="Current password"
                className="flex-1 min-w-[220px] px-3.5 py-2 text-sm bg-[#0D1424] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-red-500"
              />
              <button
                type="submit"
                disabled={mfaLoading}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-red-300 bg-red-500/10 border border-red-500/30 hover:bg-red-500/20 rounded-lg transition-colors"
              >
                <ShieldOff className="w-4 h-4" />
                <span>Disable MFA</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Password Rotation */}
      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6">
        <div className="flex items-start gap-3 mb-5">
          <Lock className="w-5 h-5 text-blue-400 mt-0.5 shrink-0" />
          <div>
            <h2 className="text-base font-semibold text-slate-100">Change Account Password</h2>
            <p className="text-xs text-slate-400 mt-1">
              Requires current password reauthentication before updating credentials.
            </p>
          </div>
        </div>

        <form onSubmit={handlePasswordChange} className="space-y-4 max-w-md">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Current Password</label>
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">New Password</label>
            <input
              type="password"
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Min 10 chars, upper, digit, symbol"
              className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm New Password</label>
            <input
              type="password"
              required
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full px-3.5 py-2 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
          <button
            type="submit"
            disabled={pwLoading}
            className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
          >
            {pwLoading ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>
    </div>
  );
}
