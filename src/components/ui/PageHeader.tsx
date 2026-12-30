import type { ReactNode } from 'react';
import StatusBadge from './StatusBadge';

interface PageHeaderProps {
  phase?: string;
  title: string;
  description: string;
  statusLabel?: string;
  actions?: ReactNode;
}

export default function PageHeader({
  phase,
  title,
  description,
  statusLabel,
  actions,
}: PageHeaderProps) {
  return (
    <section className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-5 flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
      <div className="space-y-1.5 min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          {phase && (
            <span className="text-xs font-mono text-blue-400">{phase}</span>
          )}
          {statusLabel && <StatusBadge label={statusLabel} />}
        </div>
        <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-50">
          {title}
        </h1>
        <p className="text-xs sm:text-sm text-slate-400 max-w-3xl leading-relaxed">
          {description}
        </p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5 shrink-0">{actions}</div>}
    </section>
  );
}
