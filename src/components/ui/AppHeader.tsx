import { FolderOpen, LogOut, Menu, Moon, RefreshCw, Sun, User } from 'lucide-react';
import type { AuthenticatedUser } from '../../lib/firebase';

interface AppHeaderProps {
  groupLabel: string;
  pageTitle: string;
  activeCaseLabel?: string;
  currentUser?: AuthenticatedUser | null;
  onSignOut?: () => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onOpenMobileMenu: () => void;
  onRefresh: () => void;
  loading: boolean;
}

export default function AppHeader({
  groupLabel,
  pageTitle,
  activeCaseLabel,
  currentUser,
  onSignOut,
  theme,
  onToggleTheme,
  onOpenMobileMenu,
  onRefresh,
  loading,
}: AppHeaderProps) {
  return (
    <header className="eta-header sticky top-0 z-20 min-h-16 px-4 sm:px-6 lg:px-8 py-2.5 border-b border-slate-800 bg-[#0D1526]/95 backdrop-blur flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden rounded-md border border-slate-700 bg-slate-800/80 p-2 text-slate-200 hover:bg-slate-700"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>

        <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs sm:text-sm min-w-0">
          <span className="text-slate-400 whitespace-nowrap hidden sm:inline">ETA-Forensics</span>
          <span className="text-slate-600 hidden sm:inline" aria-hidden="true">/</span>
          <span className="text-slate-400 whitespace-nowrap hidden md:inline">{groupLabel}</span>
          <span className="text-slate-600 hidden md:inline" aria-hidden="true">/</span>
          <span className="text-slate-100 font-semibold truncate">{pageTitle}</span>
        </nav>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        {activeCaseLabel && (
          <div className="hidden xl:inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#111B2E] px-2.5 py-1.5 text-xs text-slate-300 max-w-xs truncate">
            <FolderOpen className="h-3.5 w-3.5 text-blue-400 shrink-0" aria-hidden="true" />
            <span className="truncate">{activeCaseLabel}</span>
          </div>
        )}

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-2 text-xs text-slate-200 hover:bg-slate-700"
        >
          {theme === 'dark' ? (
            <Sun className="h-3.5 w-3.5 text-amber-300" aria-hidden="true" />
          ) : (
            <Moon className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
          )}
          <span className="hidden sm:inline">{theme === 'dark' ? 'Light' : 'Dark'}</span>
        </button>

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white transition-colors duration-150 whitespace-nowrap"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span className="hidden sm:inline">Refresh Metrics</span>
        </button>

        {currentUser && (
          <div className="flex items-center gap-2 pl-2 border-l border-slate-800">
            <div className="hidden md:flex items-center gap-1.5 text-xs text-slate-300 max-w-[160px] truncate">
              {currentUser.photoURL ? (
                <img
                  src={currentUser.photoURL}
                  alt={currentUser.displayName}
                  className="h-5 w-5 rounded-full object-cover"
                />
              ) : (
                <User className="h-3.5 w-3.5 text-blue-400 shrink-0" aria-hidden="true" />
              )}
              <span className="truncate">{currentUser.displayName}</span>
            </div>
            {onSignOut && (
              <button
                type="button"
                onClick={onSignOut}
                title="Sign out"
                aria-label="Sign out"
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-2 text-xs text-slate-200 hover:bg-slate-700"
              >
                <LogOut className="h-3.5 w-3.5 text-slate-300" aria-hidden="true" />
                <span className="hidden sm:inline">Sign Out</span>
              </button>
            )}
          </div>
        )}
      </div>
    </header>
  );
}
