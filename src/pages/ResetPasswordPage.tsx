import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { CheckCircle2, Shield } from 'lucide-react';
import { useToast } from '../contexts/ToastContext';
import { securityApi } from '../services/api';

const resetSchema = z
  .object({
    token: z.string().optional(),
    newPassword: z
      .string()
      .min(10, 'Minimum 10 characters required')
      .regex(/[A-Z]/, 'Include at least one uppercase letter')
      .regex(/[0-9]/, 'Include at least one numeric digit')
      .regex(/[^A-Za-z0-9]/, 'Include at least one special symbol'),
    confirmPassword: z.string(),
  })
  .refine((d) => d.newPassword === d.confirmPassword, {
    path: ['confirmPassword'],
    message: 'Passwords do not match',
  });

type ResetForm = z.infer<typeof resetSchema>;

export default function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { showToast } = useToast();
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [completed, setCompleted] = useState(false);

  const tokenFromUrl = searchParams.get('token') ?? '';

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<ResetForm>({
    resolver: zodResolver(resetSchema),
    defaultValues: { token: tokenFromUrl, newPassword: '', confirmPassword: '' },
  });

  const onSubmit = async (values: ResetForm) => {
    setErrorMsg(null);
    try {
      await securityApi.resetPassword({
        token: values.token,
        newPassword: values.newPassword,
      });
      setCompleted(true);
      showToast('Password updated', 'All previous active sessions have been revoked.', 'success');
      setTimeout(() => navigate('/login'), 1500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Password reset failed');
    }
  };

  return (
    <div className="min-h-screen bg-[#060A13] text-slate-100 flex flex-col justify-center px-4 py-12">
      <div className="w-full max-w-md mx-auto">
        <div className="mb-8 text-center">
          <Link to="/" className="inline-flex items-center gap-2 text-xl font-display font-bold text-slate-100">
            <Shield className="w-6 h-6 text-blue-500" />
            <span>AegisGate</span>
          </Link>
          <h1 className="mt-4 text-2xl font-display font-bold text-slate-100">Set New Password</h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Completing a reset automatically revokes prior active sessions.
          </p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 sm:p-7">
          {completed ? (
            <div className="text-center py-4 space-y-3">
              <CheckCircle2 className="w-10 h-10 text-emerald-400 mx-auto" />
              <p className="text-sm font-medium text-slate-100">Password Updated Successfully</p>
              <Link to="/login" className="inline-block text-xs text-blue-400 hover:text-blue-300">
                Proceed to Sign In
              </Link>
            </div>
          ) : (
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
              {errorMsg && (
                <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
                  {errorMsg}
                </div>
              )}
              {!securityApi.isSupabaseMode() && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Recovery Token</label>
                  <input
                    type="text"
                    {...register('token')}
                    placeholder="Paste recovery token"
                    className="w-full px-3.5 py-2.5 text-xs font-mono bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
              )}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">New Password</label>
                <input
                  type="password"
                  {...register('newPassword')}
                  placeholder="Minimum 10 chars, upper, digit, symbol"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                {errors.newPassword && <p className="mt-1 text-xs text-red-400">{errors.newPassword.message}</p>}
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm New Password</label>
                <input
                  type="password"
                  {...register('confirmPassword')}
                  placeholder="Repeat new password"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                {errors.confirmPassword && (
                  <p className="mt-1 text-xs text-red-400">{errors.confirmPassword.message}</p>
                )}
              </div>
              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
              >
                {isSubmitting ? 'Updating Password...' : 'Reset Password'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
