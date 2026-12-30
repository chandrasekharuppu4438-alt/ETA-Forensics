import { X } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

export interface NavItemDef<K extends string = string> {
  key: K;
  label: string;
  group: string;
  phase: string;
  icon: LucideIcon;
}

interface AppSidebarProps<K extends string> {
  items: NavItemDef<K>[];
  selectedKey: K;
  onSelect: (key: K) => void;
  appVersion: string;
  sqliteVersion: string;
  schemaVersion: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const GROUP_ORDER = [
  'Investigation Management',
  'Forensic Analysis',
  'AI Investigation',
  'Reporting',
  'Research & Evaluation',
  'System',
];

export default function AppSidebar<K extends string>({
  items,
  selectedKey,
  onSelect,
  appVersion,
  sqliteVersion,
  schemaVersion,
  mobileOpen,
  onCloseMobile,
}: AppSidebarProps<K>) {
  const grouped = GROUP_ORDER.map((group) => ({
    group,
    entries: items.filter((item) => item.group === group),
  })).filter((g) => g.entries.length > 0);

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        aria-label="Primary Sidebar"
        className={`eta-sidebar fixed inset-y-0 left-0 z-40 w-68 shrink-0 border-r border-slate-800 bg-[#0D1526] flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-2">
          <div>
            <div className="text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
              ETA-Forensics
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              Temporal Digital Forensics Workbench
            </p>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary modules">
          {grouped.map((section) => (
            <div key={section.group} className="space-y-1">
              <div className="px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {section.group}
              </div>
              {section.entries.map((mod) => {
                const Icon = mod.icon;
                const isSelected = selectedKey === mod.key;
                return (
                  <button
                    key={mod.key}
                    type="button"
                    aria-current={isSelected ? 'page' : undefined}
                    onClick={() => {
                      onSelect(mod.key);
                      onCloseMobile();
                    }}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-md text-left text-xs sm:text-sm transition-colors duration-150 ${
                      isSelected
                        ? 'bg-blue-600/20 text-blue-300 font-medium border border-blue-500/30'
                        : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className="w-4 h-4 shrink-0 opacity-85" aria-hidden="true" />
                      <span className="truncate">{mod.label}</span>
                    </span>
                    <span className="text-[10px] font-mono text-slate-500 shrink-0">
                      {mod.phase.replace('Phase ', 'P')}
                    </span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="px-5 py-3.5 border-t border-slate-800 text-xs text-slate-400 space-y-0.5">
          <div className="font-mono text-slate-300">{appVersion}</div>
          <div>
            SQLite {sqliteVersion} · Schema v{schemaVersion}
          </div>
        </div>
      </aside>
    </>
  );
}
