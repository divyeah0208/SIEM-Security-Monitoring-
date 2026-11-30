import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import { AlertStatus, SeverityLevel } from '../types/siem';

export function SeverityText({ severity }: { severity: SeverityLevel }) {
  if (severity === 'Critical') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400 tabular-nums whitespace-nowrap">
        <AlertOctagon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Critical
      </span>
    );
  }
  if (severity === 'High') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400 tabular-nums whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        High
      </span>
    );
  }
  if (severity === 'Medium') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 tabular-nums whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Medium
      </span>
    );
  }
  if (severity === 'Low') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
        <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Low
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-normal text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      Info
    </span>
  );
}

export function AlertStatusText({ status }: { status: AlertStatus }) {
  const styles: Record<AlertStatus, string> = {
    Open: 'text-red-700 dark:text-red-400 font-semibold',
    Investigating: 'text-amber-700 dark:text-amber-400 font-semibold',
    Escalated: 'text-rose-700 dark:text-rose-400 font-semibold',
    Resolved: 'text-emerald-700 dark:text-emerald-400 font-medium',
    'False Positive': 'text-slate-500 dark:text-slate-400 font-medium',
  };

  return (
    <span className={`text-xs whitespace-nowrap ${styles[status]}`}>
      {status}
    </span>
  );
}
