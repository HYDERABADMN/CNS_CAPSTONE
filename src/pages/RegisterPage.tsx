import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { CheckCircle2, Eye, EyeOff, Shield, UserPlus, XCircle } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../contexts/ToastContext';
import { securityApi } from '../services/api';
import { evaluatePasswordStrength } from '../utils/crypto';

const registerSchema = z
  .object({
    fullName: z.string().min(2, 'Full name must be at least 2 characters'),
    email: z.string().email('Enter a valid enterprise email address'),
    department: z.string().min(2, 'Department is required'),
    password: z
      .string()
      .min(10, 'Minimum 10 characters required')
      .regex(/[A-Z]/, 'Include at least one uppercase letter')
      .regex(/[0-9]/, 'Include at least one numeric digit')
      .regex(/[^A-Za-z0-9]/, 'Include at least one special symbol'),
    confirmPassword: z.string(),
  })
  .refine((data) => data.password === data.confirmPassword, {
    path: ['confirmPassword'],
    message: 'Passwords do not match',
  });

type RegisterForm = z.infer<typeof registerSchema>;

export default function RegisterPage() {
  const { setAuthenticatedUser } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [showPassword, setShowPassword] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [verificationSent, setVerificationSent] = useState(false);

  const {
    register,
    handleSubmit,
    watch,
    formState: { errors, isSubmitting },
  } = useForm<RegisterForm>({
    resolver: zodResolver(registerSchema),
    defaultValues: {
      fullName: '',
      email: '',
      department: 'Security Engineering',
      password: '',
      confirmPassword: '',
    },
  });

  const watchedPassword = watch('password', '');
  const strength = evaluatePasswordStrength(watchedPassword);

  const onSubmit = async (values: RegisterForm) => {
    setServerError(null);
    try {
      const res = await securityApi.register({
        email: values.email,
        password: values.password,
        fullName: values.fullName,
        department: values.department,
      });

      if (res.needsEmailVerification) {
        setVerificationSent(true);
        showToast('Verification email sent', 'Check your inbox to verify your account before signing in.', 'info');
        return;
      }

      if (res.user) {
        setAuthenticatedUser(res.user, res.sessionHandle);
      }
      showToast('Account provisioned', 'Employee role assigned securely via backend policy.', 'success');
      navigate('/dashboard', { replace: true });
    } catch (err) {
      setServerError(err instanceof Error ? err.message : 'Registration failed');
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
          <h1 className="mt-4 text-2xl font-display font-bold tracking-tight text-slate-100">
            Create Enterprise Account
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            New registrations are provisioned with standard Employee access under RBAC.
          </p>
        </div>

        <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 sm:p-7">
          {verificationSent ? (
            <div className="text-center py-4 space-y-3">
              <CheckCircle2 className="w-10 h-10 text-emerald-400 mx-auto" />
              <h2 className="text-lg font-semibold text-slate-100">Verify Your Email</h2>
              <p className="text-xs text-slate-400 leading-relaxed">
                A verification link has been sent to your email address via Supabase Auth. Complete verification
                and then sign in.
              </p>
              <Link
                to="/login"
                className="inline-block mt-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg"
              >
                Return to Sign In
              </Link>
            </div>
          ) : (
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
              {serverError && (
                <div className="rounded-lg bg-red-500/10 border border-red-500/30 px-3.5 py-2.5 text-xs text-red-300">
                  {serverError}
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                <input
                  type="text"
                  {...register('fullName')}
                  placeholder="Alex Rivera"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                {errors.fullName && <p className="mt-1 text-xs text-red-400">{errors.fullName.message}</p>}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Enterprise Email</label>
                <input
                  type="email"
                  {...register('email')}
                  placeholder="alex.rivera@enterprise.com"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                {errors.email && <p className="mt-1 text-xs text-red-400">{errors.email.message}</p>}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Department</label>
                <select
                  {...register('department')}
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                >
                  <option value="Security Engineering">Security Engineering</option>
                  <option value="Enterprise Operations">Enterprise Operations</option>
                  <option value="Cloud Infrastructure">Cloud Infrastructure</option>
                  <option value="Compliance & Audit">Compliance & Audit</option>
                  <option value="Software Development">Software Development</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    {...register('password')}
                    placeholder="Minimum 10 chars, upper, digit, symbol"
                    className="w-full pl-3.5 pr-10 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((p) => !p)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>

                {/* Password Strength Meter */}
                <div className="mt-2.5 space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-400">Password Strength</span>
                    <span
                      className={`font-medium ${
                        strength.score <= 2
                          ? 'text-red-400'
                          : strength.score === 3
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                      }`}
                    >
                      {strength.label}
                    </span>
                  </div>
                  <div className="grid grid-cols-5 gap-1">
                    {[1, 2, 3, 4, 5].map((idx) => (
                      <div
                        key={idx}
                        className={`h-1 rounded-full transition-colors ${
                          strength.score >= idx
                            ? strength.score <= 2
                              ? 'bg-red-500'
                              : strength.score === 3
                                ? 'bg-amber-500'
                                : 'bg-emerald-500'
                            : 'bg-slate-800'
                        }`}
                      />
                    ))}
                  </div>
                  <div className="grid grid-cols-2 gap-1 text-[11px] text-slate-400">
                    {[
                      { ok: strength.checks.length, text: '10+ characters' },
                      { ok: strength.checks.upper, text: 'Uppercase letter' },
                      { ok: strength.checks.number, text: 'Numeric digit' },
                      { ok: strength.checks.symbol, text: 'Special symbol' },
                    ].map((req) => (
                      <span key={req.text} className="inline-flex items-center gap-1">
                        {req.ok ? (
                          <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />
                        ) : (
                          <XCircle className="w-3 h-3 text-slate-600 shrink-0" />
                        )}
                        <span className={req.ok ? 'text-slate-200' : 'text-slate-500'}>{req.text}</span>
                      </span>
                    ))}
                  </div>
                </div>
                {errors.password && <p className="mt-1 text-xs text-red-400">{errors.password.message}</p>}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm Password</label>
                <input
                  type={showPassword ? 'text' : 'password'}
                  {...register('confirmPassword')}
                  placeholder="Repeat password"
                  className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
                />
                {errors.confirmPassword && (
                  <p className="mt-1 text-xs text-red-400">{errors.confirmPassword.message}</p>
                )}
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
              >
                <UserPlus className="w-4 h-4" />
                <span>{isSubmitting ? 'Provisioning Account...' : 'Create Employee Account'}</span>
              </button>
            </form>
          )}
        </div>

        <p className="mt-6 text-center text-xs text-slate-400">
          Already registered?{' '}
          <Link to="/login" className="text-blue-400 hover:text-blue-300 font-medium">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
