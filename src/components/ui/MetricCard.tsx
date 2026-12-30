import type { LucideIcon } from 'lucide-react';

interface MetricCardProps {
  label: string;
  value: string | number;
  subtitle?: string;
  icon?: LucideIcon;
  loading?: boolean;
  onClick?: () => void;
}

export default function MetricCard({
  label,
  value,
  subtitle,
  icon: Icon,
  loading = false,
  onClick,
}: MetricCardProps) {
  const content = (
    <>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        {Icon && <Icon className="h-4 w-4 text-blue-400/80 shrink-0" aria-hidden="true" />}
      </div>
      <div className="text-2xl sm:text-3xl font-semibold font-mono tabular-nums text-slate-50">
        {loading ? '—' : value}
      </div>
      {subtitle && (
        <div className="text-[11px] font-mono text-slate-400 truncate">{subtitle}</div>
      )}
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="eta-card w-full text-left p-4 sm:p-5 rounded-lg border border-slate-800 bg-[#111B2E] hover:border-blue-500/60 transition-colors flex flex-col justify-between gap-2.5 focus-visible:outline-2 focus-visible:outline-sky-400"
      >
        {content}
      </button>
    );
  }

  return (
    <div className="eta-card p-4 sm:p-5 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col justify-between gap-2.5">
      {content}
    </div>
  );
}
