import type { ReactNode } from 'react';
import { AlertTriangle, Inbox, Loader2 } from 'lucide-react';

export function LoadingState({ message = 'Loading forensic data...' }: { message?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-8 flex items-center justify-center gap-3 text-sm text-slate-300"
    >
      <Loader2 className="h-4 w-4 animate-spin text-blue-400" aria-hidden="true" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-8 text-center space-y-2">
      <Inbox className="h-6 w-6 mx-auto text-slate-500" aria-hidden="true" />
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="text-xs text-slate-400 max-w-md mx-auto">{description}</p>
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="rounded-lg border border-red-800/80 bg-red-950/40 px-4 py-3 text-xs sm:text-sm text-red-200 flex items-center gap-2.5"
    >
      <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
      <span>{message}</span>
    </div>
  );
}

export function ChartContainer({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: ReactNode;
}) {
  return (
    <figure className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-4 space-y-3">
      <figcaption className="space-y-0.5">
        <div className="text-sm font-semibold text-slate-100">{title}</div>
        {subtitle && <div className="text-xs text-slate-400">{subtitle}</div>}
      </figcaption>
      <div className="rounded border border-slate-800 bg-white p-2 overflow-x-auto">
        {children}
      </div>
    </figure>
  );
}
