import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Eye, EyeOff, KeyRound, Lock, Shield } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../contexts/ToastContext';
import { isGitHubPagesHosting, securityApi } from '../services/api';

const loginSchema = z.object({
  email: z.string().email('Enter a valid enterprise email address'),
  password: z.string().min(1, 'Password is required'),
  totpCode: z.string().optional(),
});

type LoginForm = z.infer<typeof loginSchema>;

export default function LoginPage() {
  const { setAuthenticatedUser } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();

  const [showPassword, setShowPassword] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: '', password: '', totpCode: '' },
  });

  const onSubmit = async (values: LoginForm) => {
    setServerError(null);
    try {
      const res = await securityApi.login({
        email: values.email,
        password: values.password,
        totpCode: values.totpCode || undefined,
      });

      if (res.mfaRequired) {
        setMfaRequired(true);
        showToast('MFA verification required', 'Enter the 6-digit code from your authenticator app.', 'info');
        return;
      }

      if (!res.user) {
        setServerError('Session initialization failed. Please try again.');
        return;
      }

      setAuthenticatedUser(res.user, 'sessionHandle' in res ? res.sessionHandle : undefined);
      showToast('Authentication verified', 'Your protected session is now active.', 'success');

      const from = (location.state as { from?: string } | null)?.from;
      if (from) {
        navigate(from, { replace: true });
      } else if (res.user.role === 'admin') {
        navigate('/admin', { replace: true });
      } else {
        navigate('/dashboard', { replace: true });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Authentication failed';
      setServerError(message);
    }
  };

  const fillDemo = (email: string, password: string) => {
    setValue('email', email);
    setValue('password', password);
    setServerError(null);
  };

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex flex-col justify-center px-4 py-12">
      <div className="w-full max-w-md mx-auto">
        <div className="mb-8 text-center">
          <Link to="/" className="inline-flex items-center gap-2 text-xl font-display font-bold text-slate-100">
            <Shield className="w-6 h-6 text-blue-500" />
            <span>AegisGate</span>
          </Link>
          <h1 className="mt-4 text-2xl font-display font-bold tracking-tight text-slate-100">
            Sign in to Security Console
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Protected by encrypted transport, rate limiting, and TOTP MFA.
          </p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 sm:p-7">
          {serverError && (
            <div className="mb-4 rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
              {serverError}
            </div>
          )}

          {isGitHubPagesHosting() && !securityApi.isSupabaseMode() && (
            <div className="mb-4 rounded-lg bg-amber-500/10 border border-amber-500/30 px-3.5 py-2.5 text-xs text-amber-200">
              Authentication service is not connected. The site is hosted on GitHub Pages, which cannot run the local Express login API. Configure the Supabase URL and anon key in GitHub Actions repository secrets, then redeploy.
            </div>
          )}

          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Enterprise Email</label>
              <input
                type="email"
                autoComplete="email"
                {...register('email')}
                placeholder="name@aegisgate.sec"
                className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
              />
              {errors.email && <p className="mt-1 text-xs text-red-400">{errors.email.message}</p>}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-xs font-medium text-slate-300">Password</label>
                <Link to="/forgot-password" className="text-xs text-blue-400 hover:text-blue-300">
                  Forgot password?
                </Link>
              </div>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  {...register('password')}
                  placeholder="Enter password"
                  className="w-full pl-3.5 pr-10 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  aria-label="Toggle password visibility"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {errors.password && <p className="mt-1 text-xs text-red-400">{errors.password.message}</p>}
            </div>

            {mfaRequired && (
              <div className="pt-2 border-t border-slate-800">
                <label className="flex items-center gap-1.5 text-xs font-medium text-cyan-400 mb-1.5">
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>6-Digit TOTP Authenticator Code</span>
                </label>
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  {...register('totpCode')}
                  placeholder="000000"
                  className="w-full px-3.5 py-2.5 text-sm font-mono tracking-widest bg-[#060A13] border border-cyan-500/40 rounded-lg text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
            >
              <Lock className="w-4 h-4" />
              <span>{isSubmitting ? 'Verifying...' : mfaRequired ? 'Verify MFA & Sign In' : 'Sign In'}</span>
            </button>
          </form>

          {!securityApi.isSupabaseMode() && !isGitHubPagesHosting() && (
            <div className="mt-6 pt-5 border-t border-slate-800">
              <p className="text-xs font-medium text-slate-400 mb-2.5">
                Capstone Demonstration Accounts (Local Security Engine)
              </p>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => fillDemo('admin@aegisgate.sec', 'AegisAdmin#2026!')}
                  className="px-3 py-2 text-left rounded-lg bg-[#060A13] border border-slate-800 hover:border-blue-500/50 transition-colors"
                >
                  <p className="text-xs font-semibold text-cyan-400">Admin Account</p>
                  <p className="text-[11px] text-slate-400 truncate mt-0.5">admin@aegisgate.sec</p>
                </button>
                <button
                  type="button"
                  onClick={() => fillDemo('analyst@aegisgate.sec', 'AnalystSec#2026!')}
                  className="px-3 py-2 text-left rounded-lg bg-[#060A13] border border-slate-800 hover:border-blue-500/50 transition-colors"
                >
                  <p className="text-xs font-semibold text-slate-200">Employee Account</p>
                  <p className="text-[11px] text-slate-400 truncate mt-0.5">analyst@aegisgate.sec</p>
                </button>
              </div>
            </div>
          )}
        </div>

        <p className="mt-6 text-center text-xs text-slate-400">
          Need an enterprise account?{' '}
          <Link to="/register" className="text-blue-400 hover:text-blue-300 font-medium">
            Register employee account
          </Link>
        </p>
      </div>
    </div>
  );
}
