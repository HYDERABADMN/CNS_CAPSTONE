import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { ArrowLeft, MailCheck, Shield } from 'lucide-react';
import { securityApi } from '../services/api';

const forgotSchema = z.object({
  email: z.string().email('Enter a valid email address'),
});

type ForgotForm = z.infer<typeof forgotSchema>;

export default function ForgotPasswordPage() {
  const [submittedMsg, setSubmittedMsg] = useState<string | null>(null);
  const [localResetToken, setLocalResetToken] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<ForgotForm>({
    resolver: zodResolver(forgotSchema),
  });

  const onSubmit = async (values: ForgotForm) => {
    setErrorMsg(null);
    try {
      const res = await securityApi.forgotPassword(values.email);
      setSubmittedMsg(res.message);
      if (res.localResetToken) {
        setLocalResetToken(res.localResetToken);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Request failed');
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
          <h1 className="mt-4 text-2xl font-display font-bold text-slate-100">Password Recovery</h1>
          <p className="mt-1.5 text-sm text-slate-400">
            All password reset requests are logged in the security audit trail.
          </p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 sm:p-7">
          {submittedMsg ? (
            <div className="space-y-4">
              <div className="flex items-start gap-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-3.5 text-xs text-emerald-300">
                <MailCheck className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{submittedMsg}</span>
              </div>
              {localResetToken && (
                <div className="rounded-lg bg-[#060A13] border border-slate-800 p-3.5 text-xs space-y-2">
                  <p className="text-slate-300 font-medium">Local Security Engine Recovery Link:</p>
                  <Link
                    to={`/reset-password?token=${encodeURIComponent(localResetToken)}`}
                    className="inline-block text-blue-400 hover:text-blue-300 underline font-mono break-all"
                  >
                    Proceed to Reset Password
                  </Link>
                </div>
              )}
              <Link
                to="/login"
                className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back to Sign In</span>
              </Link>
            </div>
          ) : (
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
              {errorMsg && (
                <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
                  {errorMsg}
                </div>
              )}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Registered Email</label>
                <input
                  type="email"
                  {...register('email')}
                  placeholder="name@aegisgate.sec"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                {errors.email && <p className="mt-1 text-xs text-red-400">{errors.email.message}</p>}
              </div>
              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
              >
                {isSubmitting ? 'Issuing Recovery Token...' : 'Send Recovery Instructions'}
              </button>
              <div className="pt-2 text-center">
                <Link to="/login" className="text-xs text-slate-400 hover:text-slate-200">
                  Return to Sign In
                </Link>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
