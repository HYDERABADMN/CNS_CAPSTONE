import { AlertTriangle, CheckCircle2, Info, ShieldAlert, XCircle } from 'lucide-react';

interface StatusIndicatorProps {
  status: string;
  label?: string;
}

export function StatusIndicator({ status, label }: StatusIndicatorProps) {
  const normalized = status.toLowerCase();
  const display = label ?? status.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

  if (['active', 'valid', 'pass', 'resolved', 'enabled', 'protected', 'success'].includes(normalized)) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        <span>{display}</span>
      </span>
    );
  }

  if (
    ['critical', 'high', 'blocked', 'fail', 'revoked', 'locked', 'rejected_duplicate', 'rejected_integrity', 'failed'].includes(
      normalized,
    )
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400 whitespace-nowrap">
        <XCircle className="w-3.5 h-3.5 shrink-0" />
        <span>{display}</span>
      </span>
    );
  }

  if (['medium', 'warning', 'investigating', 'expired', 'rejected_expired', 'deactivated', 'detected'].includes(normalized)) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        <span>{display}</span>
      </span>
    );
  }

  if (['admin'].includes(normalized)) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        <span>{display}</span>
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 whitespace-nowrap">
      <Info className="w-3.5 h-3.5 shrink-0 text-blue-400" />
      <span>{display}</span>
    </span>
  );
}
