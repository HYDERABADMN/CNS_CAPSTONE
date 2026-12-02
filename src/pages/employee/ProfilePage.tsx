import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Save, UserCheck } from 'lucide-react';
import { StatusIndicator } from '../../components/StatusIndicator';
import { useAuth } from '../../contexts/AuthContext';
import { useToast } from '../../contexts/ToastContext';
import { securityApi } from '../../services/api';

const profileSchema = z.object({
  fullName: z.string().min(2, 'Full name is required'),
  department: z.string().min(2, 'Department is required'),
  jobTitle: z.string().min(2, 'Job title is required'),
});

type ProfileForm = z.infer<typeof profileSchema>;

export default function ProfilePage() {
  const { user, refreshUser } = useAuth();
  const { showToast } = useToast();
  const [saving, setSaving] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ProfileForm>({
    resolver: zodResolver(profileSchema),
    values: {
      fullName: user?.fullName ?? '',
      department: user?.department ?? '',
      jobTitle: user?.jobTitle ?? '',
    },
  });

  const onSubmit = async (values: ProfileForm) => {
    setSaving(true);
    try {
      await securityApi.updateProfile(values);
      await refreshUser();
      showToast('Profile saved', 'Your profile attributes have been updated.', 'success');
    } catch (err) {
      showToast('Update failed', err instanceof Error ? err.message : 'Unable to save profile.', 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-display font-bold text-slate-100">My Profile</h1>
        <p className="text-sm text-slate-400 mt-1">
          Role assignments and account status are controlled strictly by administrator governance policies.
        </p>
      </div>

      <div className="rounded-xl bg-[#0D1424] border border-slate-800 p-6 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-slate-800">
          <div className="flex items-center gap-3.5">
            <div className="w-12 h-12 rounded-full bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-sm font-bold text-blue-300">
              {(user?.fullName || user?.email || 'U').slice(0, 2).toUpperCase()}
            </div>
            <div>
              <p className="text-base font-semibold text-slate-100">{user?.fullName}</p>
              <p className="text-xs text-slate-400 font-mono">{user?.email}</p>
            </div>
          </div>
          <div className="flex items-center gap-4">
            <StatusIndicator status={user?.role === 'admin' ? 'admin' : 'active'} label={`Role: ${user?.role}`} />
            <StatusIndicator status={user?.accountStatus ?? 'active'} />
          </div>
        </div>

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
              <input
                type="text"
                {...register('fullName')}
                className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
              />
              {errors.fullName && <p className="mt-1 text-xs text-red-400">{errors.fullName.message}</p>}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Email (Read-Only)</label>
              <input
                type="email"
                disabled
                value={user?.email ?? ''}
                className="w-full px-3.5 py-2.5 text-sm bg-[#060A13]/50 border border-slate-800/70 rounded-lg text-slate-400 cursor-not-allowed"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Department</label>
              <input
                type="text"
                {...register('department')}
                className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
              />
              {errors.department && <p className="mt-1 text-xs text-red-400">{errors.department.message}</p>}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Job Title</label>
              <input
                type="text"
                {...register('jobTitle')}
                className="w-full px-3.5 py-2.5 text-sm bg-[#060A13] border border-slate-800 rounded-lg text-slate-100 focus:outline-none focus:border-blue-500"
              />
              {errors.jobTitle && <p className="mt-1 text-xs text-red-400">{errors.jobTitle.message}</p>}
            </div>
          </div>

          <div className="pt-2 flex items-center justify-between gap-4">
            <span className="text-xs text-slate-400 inline-flex items-center gap-1.5">
              <UserCheck className="w-3.5 h-3.5 text-cyan-400" />
              User ID: <code className="font-mono text-slate-300">{user?.id}</code>
            </span>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors disabled:opacity-50"
            >
              <Save className="w-4 h-4" />
              <span>{saving ? 'Saving...' : 'Save Changes'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
