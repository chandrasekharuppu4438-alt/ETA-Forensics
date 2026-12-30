import { AlertTriangle, CheckCircle2, Clock, HelpCircle, XCircle } from 'lucide-react';

export type BadgeTone = 'pass' | 'fail' | 'warning' | 'pending' | 'info' | 'neutral';

interface StatusBadgeProps {
  label: string;
  tone?: BadgeTone;
  size?: 'sm' | 'md';
}

const TONE_MAP: Record<BadgeTone, { classes: string; Icon: typeof CheckCircle2; srPrefix: string }> = {
  pass: {
    classes: 'bg-emerald-950/60 text-emerald-200 border-emerald-700/80',
    Icon: CheckCircle2,
    srPrefix: 'Verified: ',
  },
  fail: {
    classes: 'bg-red-950/60 text-red-200 border-red-700/80',
    Icon: XCircle,
    srPrefix: 'Failure: ',
  },
  warning: {
    classes: 'bg-amber-950/60 text-amber-200 border-amber-700/80',
    Icon: AlertTriangle,
    srPrefix: 'Warning: ',
  },
  pending: {
    classes: 'bg-slate-800/80 text-slate-200 border-slate-600/80',
    Icon: Clock,
    srPrefix: 'Pending: ',
  },
  info: {
    classes: 'bg-blue-950/60 text-blue-200 border-blue-700/80',
    Icon: HelpCircle,
    srPrefix: 'Status: ',
  },
  neutral: {
    classes: 'bg-slate-900 text-slate-300 border-slate-700',
    Icon: HelpCircle,
    srPrefix: '',
  },
};

export function inferBadgeTone(rawStatus: string): BadgeTone {
  const norm = (rawStatus || '').trim().toLowerCase();
  if (['pass', 'passed', 'verified', 'completed', 'active', 'accepted', 'available'].includes(norm)) {
    return 'pass';
  }
  if (['fail', 'failed', 'tampered', 'rejected', 'error'].includes(norm)) {
    return 'fail';
  }
  if (['missing', 'partial', 'passed_with_warnings', 'needs_corroboration', 'under_review'].includes(norm)) {
    return 'warning';
  }
  if (['pending', 'not verified', 'not_verified', 'in_progress', 'open', 'scheduled'].includes(norm)) {
    return 'pending';
  }
  return 'info';
}

export default function StatusBadge({ label, tone, size = 'sm' }: StatusBadgeProps) {
  const resolvedTone = tone ?? inferBadgeTone(label);
  const cfg = TONE_MAP[resolvedTone];
  const Icon = cfg.Icon;
  const padding = size === 'md' ? 'px-2.5 py-1 text-xs' : 'px-2 py-0.5 text-[11px]';

  return (
    <span
      role="status"
      className={`inline-flex items-center gap-1 rounded border font-mono font-medium uppercase tracking-wide whitespace-nowrap ${padding} ${cfg.classes}`}
    >
      <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span className="sr-only">{cfg.srPrefix}</span>
      <span>{label}</span>
    </span>
  );
}
