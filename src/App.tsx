import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Anchor,
  BarChart3,
  BookOpen,
  BrainCircuit,
  Clock,
  Cpu,
  Database,
  FileSearch,
  FileText,
  FlaskConical,
  FolderOpen,
  GanttChart,
  LayoutDashboard,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import AppHeader from './components/ui/AppHeader';
import AppSidebar, { type NavItemDef } from './components/ui/AppSidebar';
import MetricCard from './components/ui/MetricCard';
import PageHeader from './components/ui/PageHeader';
import StatusBadge from './components/ui/StatusBadge';
import { ErrorState, LoadingState } from './components/ui/StateBlocks';
import LoginPage from './components/LoginPage';
import {
  ensureFirebaseInitialized,
  signOutUser,
  subscribeToAuthState,
  type AuthenticatedUser,
} from './lib/firebase';

const ArtifactExtractionView = lazy(() => import('./components/ArtifactExtractionView'));
const EvidenceUploadView = lazy(() => import('./components/EvidenceUploadView'));
const ExperimentalValidationView = lazy(() => import('./components/ExperimentalValidationView'));
const ForensicKnowledgeView = lazy(() => import('./components/ForensicKnowledgeView'));
const ForensicReportWorkbench = lazy(() => import('./components/ForensicReportWorkbench'));
const ForensicTimelineView = lazy(() => import('./components/ForensicTimelineView'));
const InvestigationAIView = lazy(() => import('./components/InvestigationAIView'));
const InvestigationsView = lazy(() => import('./components/InvestigationsView'));
const MLAnalysisView = lazy(() => import('./components/MLAnalysisView'));
const NTFSAnalysisView = lazy(() => import('./components/NTFSAnalysisView'));
const TemporalAnalysisView = lazy(() => import('./components/TemporalAnalysisView'));
const TimeAnchorView = lazy(() => import('./components/TimeAnchorView'));

interface DashboardCounts {
  total_investigations: number;
  uploaded_evidence_files: number;
  verified_evidence_files?: number;
  integrity_failures?: number;
  extracted_forensic_events: number;
  identified_time_anchors: number;
  temporal_boundaries?: number;
  detected_anomalies: number;
  manipulation_indicators: number;
  indexed_rag_documents: number;
  generated_reports: number;
  audit_log_entries: number;
}

interface DatabaseMeta {
  path: string;
  sqlite_version: string;
  schema_version: number;
  schema_applied_at: string | null;
  tables: string[];
  table_count: number;
  foreign_keys_enabled: boolean;
  journal_mode: string;
}

interface AuditEntry {
  log_id: number;
  investigation_id: string | null;
  action: string;
  actor: string;
  module: string;
  details_json: string;
  created_at: string;
}

interface InvestigationSummary {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  case_type: string;
  investigation_status: string;
  status: string;
  evidence_count: number;
  created_at: string;
  updated_at: string;
}

interface RuntimeSettings {
  app_name: string;
  app_version: string;
  max_upload_mb: number;
  enforce_read_only_uploads: boolean;
  hash_algorithm: string;
  gemini_model: string;
  gemini_api_key_configured: boolean;
  allow_external_ai: boolean;
  navigation_pages: string[];
  case_types?: string[];
  evidence_categories?: Record<string, string>;
  extraction_modules?: Record<string, string>;
  anchor_types?: Record<string, string>;
}

interface SystemStatusResponse {
  counts: DashboardCounts;
  status_breakdown: Record<string, number>;
  database: DatabaseMeta;
  recent_investigations: InvestigationSummary[];
  recent_activity: AuditEntry[];
  settings: RuntimeSettings;
}

type NavItemKey =
  | 'Dashboard'
  | 'Investigations'
  | 'Evidence Upload'
  | 'Artifact Extraction'
  | 'Time Anchor Analysis'
  | 'Clock Offset Analysis'
  | 'NTFS Manipulation Detection'
  | 'ML Anomaly Detection'
  | 'Forensic Timeline'
  | 'AI Knowledge Assistant'
  | 'Investigation AI Assistant'
  | 'Investigation Reports'
  | 'Experimental Validation'
  | 'Benchmark Results'
  | 'Settings and Documentation';

const NAV_ITEMS: NavItemDef<NavItemKey>[] = [
  { key: 'Dashboard', label: 'Dashboard', group: 'Investigation Management', phase: 'Phase 1', icon: LayoutDashboard },
  { key: 'Investigations', label: 'Investigations', group: 'Investigation Management', phase: 'Phase 2', icon: FolderOpen },
  { key: 'Evidence Upload', label: 'Evidence Management', group: 'Investigation Management', phase: 'Phase 3', icon: Upload },
  { key: 'Artifact Extraction', label: 'Artifact Extraction', group: 'Forensic Analysis', phase: 'Phase 4', icon: FileSearch },
  { key: 'Time Anchor Analysis', label: 'Time Anchor Analysis', group: 'Forensic Analysis', phase: 'Phase 5', icon: Anchor },
  { key: 'Clock Offset Analysis', label: 'Clock Offset Analysis', group: 'Forensic Analysis', phase: 'Phase 6', icon: Clock },
  { key: 'NTFS Manipulation Detection', label: 'NTFS Analysis', group: 'Forensic Analysis', phase: 'Phase 7', icon: ShieldAlert },
  { key: 'ML Anomaly Detection', label: 'ML Anomaly Detection', group: 'Forensic Analysis', phase: 'Phase 8', icon: Cpu },
  { key: 'Forensic Timeline', label: 'Timeline Reconstruction', group: 'Forensic Analysis', phase: 'Phase 9', icon: GanttChart },
  { key: 'AI Knowledge Assistant', label: 'Forensic Knowledge Assistant', group: 'AI Investigation', phase: 'Phase 10', icon: BookOpen },
  { key: 'Investigation AI Assistant', label: 'Explainable AI Assistant', group: 'AI Investigation', phase: 'Phase 11', icon: BrainCircuit },
  { key: 'Investigation Reports', label: 'Investigation Reports', group: 'Reporting', phase: 'Phase 12', icon: FileText },
  { key: 'Experimental Validation', label: 'Experimental Validation', group: 'Research & Evaluation', phase: 'Phase 13', icon: FlaskConical },
  { key: 'Benchmark Results', label: 'Benchmark Results', group: 'Research & Evaluation', phase: 'Phase 13', icon: BarChart3 },
  { key: 'Settings and Documentation', label: 'Settings & Docs', group: 'System', phase: 'Phase 1', icon: Settings },
];

const PHASE_PLAN = [
  { phase: 'Phase 1', scope: 'Environment setup, architecture, config, SQLite schema, Streamlit shell', status: 'Completed' },
  { phase: 'Phase 2', scope: 'Database operations & investigation management (CRUD + audit)', status: 'Completed' },
  { phase: 'Phase 3', scope: 'Evidence upload, validation, read-only storage & SHA-256 hashing', status: 'Completed' },
  { phase: 'Phase 4', scope: 'Chrome SQLite, Windows EVTX & NTFS CSV artifact extractors', status: 'Completed' },
  { phase: 'Phase 5', scope: 'Time-anchor identification & external reference correlation (Vanini et al., 2024)', status: 'Completed' },
  { phase: 'Phase 6', scope: 'Windowed clock offset & temporal boundary analysis', status: 'Completed' },
  { phase: 'Phase 7', scope: 'NTFS timestamp manipulation detection (Oh, Lee & Hwang, 2024)', status: 'Completed' },
  { phase: 'Phase 8', scope: 'Isolation Forest temporal anomaly detection, explainability & cross-module correlation', status: 'Completed' },
  { phase: 'Phase 9', scope: 'Unified interactive digital forensic timeline, correlation & event reconstruction', status: 'Completed' },
  { phase: 'Phase 10', scope: 'Grounded RAG Digital Forensic Knowledge Assistant (local vector store, citations & Gemini)', status: 'Completed' },
  { phase: 'Phase 11', scope: 'Explainable AI-Assisted Digital Forensic Investigation & Evidence Interpretation', status: 'Completed' },
  { phase: 'Phase 12', scope: 'Automated ReportLab PDF, HTML & formula-safe CSV forensic reporting with SHA-256 verification', status: 'Completed' },
  { phase: 'Phase 13', scope: 'Reproducible synthetic datasets, experimental benchmarks & research visualizations', status: 'Completed' },
  { phase: 'Phase 14', scope: 'Professional UI/UX refinement, responsive design, accessibility & design system', status: 'Active' },
  { phase: 'Phase 15', scope: 'Final academic documentation and demonstration package', status: 'Pending' },
];

export default function App() {
  const [selectedNav, setSelectedNav] = useState<NavItemKey>('Dashboard');
  const [pendingCaseId, setPendingCaseId] = useState<string | null>(null);
  const [statusData, setStatusData] = useState<SystemStatusResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [theme, setTheme] = useState<'dark' | 'light'>('light');
  const [currentUser, setCurrentUser] = useState<AuthenticatedUser | null>(null);
  const [authReady, setAuthReady] = useState<boolean>(false);
  const [firebaseReady, setFirebaseReady] = useState<boolean>(false);

  useEffect(() => {
    let unsub = () => {};
    let cancelled = false;
    void ensureFirebaseInitialized().then((ready) => {
      if (cancelled) return;
      setFirebaseReady(ready);
      unsub = subscribeToAuthState((user) => {
        setCurrentUser(user);
        setAuthReady(true);
      });
    });
    return () => {
      cancelled = true;
      unsub();
    };
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch('/api/system/status');
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || 'Failed to query SQLite backend');
      }
      setStatusData(payload as SystemStatusResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Python SQLite backend');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const activeNav = useMemo(
    () => NAV_ITEMS.find((m) => m.key === selectedNav) ?? NAV_ITEMS[0],
    [selectedNav]
  );

  const activeCaseLabel = useMemo(() => {
    if (!statusData?.recent_investigations.length) return undefined;
    const match = pendingCaseId
      ? statusData.recent_investigations.find((i) => i.investigation_id === pendingCaseId)
      : statusData.recent_investigations[0];
    const target = match ?? statusData.recent_investigations[0];
    return `${target.investigation_id} — ${target.case_title}`;
  }, [statusData, pendingCaseId]);

  const integrityFailures = statusData?.counts.integrity_failures ?? 0;

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#0A1120] flex items-center justify-center p-6">
        <LoadingState message="Verifying investigator session..." />
      </div>
    );
  }

  if (!currentUser) {
    return (
      <LoginPage
        firebaseReady={firebaseReady}
        onAuthenticated={(user) => setCurrentUser(user)}
      />
    );
  }

  return (
    <div className="eta-shell min-h-screen flex bg-[#0A1120] text-slate-100">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <AppSidebar
        items={NAV_ITEMS}
        selectedKey={selectedNav}
        onSelect={setSelectedNav}
        appVersion={statusData ? statusData.settings.app_version : '0.12.0-phase12'}
        sqliteVersion={statusData ? statusData.database.sqlite_version : '3.x'}
        schemaVersion={statusData ? statusData.database.schema_version : 12}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <AppHeader
          groupLabel={activeNav.group}
          pageTitle={activeNav.label}
          activeCaseLabel={activeCaseLabel}
          currentUser={currentUser}
          onSignOut={() => {
            void signOutUser();
            setCurrentUser(null);
          }}
          theme={theme}
          onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onRefresh={() => void loadStatus()}
          loading={loading}
        />

        <main id="main-content" className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-7xl w-full mx-auto space-y-6">
          {error && <ErrorState message={`Unable to load live SQLite backend status: ${error}`} />}

          {selectedNav === 'Dashboard' && (
            <>
              <PageHeader
                phase="ETA-Forensics · Operational Overview"
                title="Digital Forensic Investigation Dashboard"
                description="Live database-backed telemetry across evidence custody, artifact extraction, time-anchor correlation, clock offset modeling, NTFS manipulation detection, ML anomaly scoring, timeline reconstruction, and reporting."
                statusLabel={integrityFailures > 0 ? 'FAIL' : 'Active'}
                actions={
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => setSelectedNav('Investigations')}
                      className="rounded-md border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700"
                    >
                      Manage Cases
                    </button>
                    <button
                      type="button"
                      onClick={() => setSelectedNav('Investigation Reports')}
                      className="rounded-md bg-blue-600 px-3 py-2 text-xs font-medium text-white hover:bg-blue-500"
                    >
                      Generate Report
                    </button>
                  </div>
                }
              />

              {integrityFailures > 0 && (
                <div
                  role="alert"
                  className="rounded-lg border border-red-700/80 bg-red-950/40 px-4 py-3 text-xs sm:text-sm text-red-200 flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-2.5">
                    <AlertTriangle className="h-4 w-4 text-red-400 shrink-0" aria-hidden="true" />
                    <span>
                      <strong>Evidence Integrity Alert:</strong> {integrityFailures} evidence file(s) report FAIL or MISSING status.
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedNav('Evidence Upload')}
                    className="rounded border border-red-600 px-2.5 py-1 text-xs font-medium text-red-100 hover:bg-red-900/50 shrink-0"
                  >
                    Inspect Evidence
                  </button>
                </div>
              )}

              <section aria-label="Live database metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                <MetricCard
                  label="Total Investigations"
                  value={statusData?.counts.total_investigations ?? 0}
                  subtitle="Table: investigations"
                  icon={FolderOpen}
                  loading={loading && !statusData}
                  onClick={() => setSelectedNav('Investigations')}
                />
                <MetricCard
                  label="Evidence Files (Verified)"
                  value={`${statusData?.counts.uploaded_evidence_files ?? 0} (${statusData?.counts.verified_evidence_files ?? 0} PASS)`}
                  subtitle="Table: evidence_files"
                  icon={ShieldCheck}
                  loading={loading && !statusData}
                  onClick={() => setSelectedNav('Evidence Upload')}
                />
                <MetricCard
                  label="Extracted Forensic Events"
                  value={statusData?.counts.extracted_forensic_events ?? 0}
                  subtitle="Table: forensic_events"
                  icon={FileSearch}
                  loading={loading && !statusData}
                  onClick={() => setSelectedNav('Artifact Extraction')}
                />
                <MetricCard
                  label="Identified Time Anchors"
                  value={statusData?.counts.identified_time_anchors ?? 0}
                  subtitle={`Temporal boundaries: ${statusData?.counts.temporal_boundaries ?? 0}`}
                  icon={Anchor}
                  loading={loading && !statusData}
                  onClick={() => setSelectedNav('Time Anchor Analysis')}
                />
                <MetricCard
                  label="NTFS Manipulation Indicators"
                  value={statusData?.counts.manipulation_indicators ?? 0}
                  subtitle="Table: ntfs_detection_findings"
                  icon={ShieldAlert}
                  loading={loading && !statusData}
                  onClick={() => setSelectedNav('NTFS Manipulation Detection')}
                />
                <MetricCard
                  label="ML & Temporal Anomalies"
                  value={statusData?.counts.detected_anomalies ?? 0}
                  subtitle={`Generated reports: ${statusData?.counts.generated_reports ?? 0}`}
                  icon={Cpu}
                  loading={loading && !statusData}
                  onClick={() => setSelectedNav('ML Anomaly Detection')}
                />
              </section>

              <section className="grid grid-cols-1 lg:grid-cols-5 gap-6">
                <div className="eta-card lg:col-span-3 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Recent Investigations</h2>
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {statusData?.recent_investigations.length ?? 0} records
                    </span>
                  </div>
                  <div className="p-5">
                    {statusData && statusData.recent_investigations.length > 0 ? (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead>
                            <tr className="border-b border-slate-800 text-slate-400">
                              <th className="py-2 pr-4 font-medium">Case ID</th>
                              <th className="py-2 pr-4 font-medium">Title</th>
                              <th className="py-2 pr-4 font-medium">Investigator</th>
                              <th className="py-2 pr-4 font-medium">Evidence</th>
                              <th className="py-2 font-medium">Status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {statusData.recent_investigations.map((inv) => (
                              <tr key={inv.investigation_id} className="hover:bg-slate-800/30">
                                <td className="py-2.5 pr-4 font-mono whitespace-nowrap">
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setPendingCaseId(inv.investigation_id);
                                      setSelectedNav('Investigations');
                                    }}
                                    className="text-blue-400 hover:text-blue-300 underline-offset-2 hover:underline"
                                  >
                                    {inv.investigation_id}
                                  </button>
                                </td>
                                <td className="py-2.5 pr-4 text-slate-200">{inv.case_title}</td>
                                <td className="py-2.5 pr-4 text-slate-400">{inv.investigator_name}</td>
                                <td className="py-2.5 pr-4 font-mono text-slate-300">{inv.evidence_count}</td>
                                <td className="py-2.5">
                                  <StatusBadge label={inv.investigation_status || inv.status} />
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="py-6 text-sm text-slate-400 space-y-3">
                        <p className="text-slate-200 font-medium">No investigations recorded yet.</p>
                        <p className="leading-relaxed">
                          Register your first digital forensic case to begin tracking evidence integrity and temporal analysis.
                        </p>
                        <button
                          type="button"
                          onClick={() => setSelectedNav('Investigations')}
                          className="px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white transition-colors"
                        >
                          Open Investigations
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                <div className="eta-card lg:col-span-2 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Audit &amp; Processing Activity</h2>
                    <Activity className="w-4 h-4 text-slate-500" aria-hidden="true" />
                  </div>
                  <div className="p-5">
                    {statusData && statusData.recent_activity.length > 0 ? (
                      <ul className="divide-y divide-slate-800/70 text-xs">
                        {statusData.recent_activity.slice(0, 8).map((entry) => (
                          <li key={entry.log_id} className="py-2.5 first:pt-0 last:pb-0 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-slate-200 truncate">{entry.action}</span>
                              <span className="text-slate-400 shrink-0">{entry.actor}</span>
                            </div>
                            <div className="text-slate-500 font-mono text-[11px] truncate">
                              {entry.module} · {entry.created_at}
                            </div>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-sm text-slate-400">No audit entries available.</p>
                    )}
                  </div>
                </div>
              </section>

              <section className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-100">Phased Development Roadmap</h2>
                  <span className="text-xs text-slate-400">Phases 1–13 Verified · Phase 14 Active</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-3 px-5 font-medium w-28">Phase</th>
                        <th className="py-3 px-5 font-medium">Deliverable Scope</th>
                        <th className="py-3 px-5 font-medium text-right w-36">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {PHASE_PLAN.map((item) => (
                        <tr key={item.phase} className="hover:bg-slate-800/30 transition-colors">
                          <td className="py-2.5 px-5 font-mono text-slate-200">{item.phase}</td>
                          <td className="py-2.5 px-5 text-slate-300">{item.scope}</td>
                          <td className="py-2.5 px-5 text-right">
                            <StatusBadge label={item.status} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}

          {selectedNav === 'Settings and Documentation' && (
            <>
              <PageHeader
                phase="Phase 1 · System Configuration"
                title="Settings and Documentation"
                description="Live Python configuration (config/settings.py) and initialized SQLite schema inventory (database/db.py)."
                statusLabel="Active"
              />

              <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Forensic Integrity &amp; Runtime Policy</h2>
                    <Database className="w-4 h-4 text-slate-500" aria-hidden="true" />
                  </div>
                  <dl className="divide-y divide-slate-800/70 text-xs">
                    {[
                      ['Database Path', statusData?.database.path ?? 'data/eta_forensics.db'],
                      ['SQLite Version', statusData?.database.sqlite_version ?? '—'],
                      ['Journal Mode / Foreign Keys', statusData ? `${statusData.database.journal_mode.toUpperCase()} / Enforced` : '—'],
                      ['Read-Only Evidence Mode', statusData?.settings.enforce_read_only_uploads ? 'Enabled' : 'Disabled'],
                      ['Hash Algorithm', statusData?.settings.hash_algorithm.toUpperCase() ?? 'SHA256'],
                      ['Max Upload Size', statusData ? `${statusData.settings.max_upload_mb} MB` : '—'],
                      ['External AI Opt-In', statusData?.settings.allow_external_ai ? 'Authorized' : 'Disabled by default'],
                      ['Gemini Model Alias', statusData?.settings.gemini_model ?? 'gemini-helium'],
                    ].map(([key, val]) => (
                      <div key={key} className="px-5 py-3 flex items-center justify-between gap-4">
                        <dt className="text-slate-400">{key}</dt>
                        <dd className="font-mono text-slate-200 text-right truncate max-w-[60%]">{val}</dd>
                      </div>
                    ))}
                  </dl>
                </div>

                <div className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Initialized SQLite Tables</h2>
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {statusData?.database.table_count ?? 0} tables
                    </span>
                  </div>
                  <div className="divide-y divide-slate-800/70 grid grid-cols-1 sm:grid-cols-2 text-xs font-mono text-slate-300 max-h-80 overflow-y-auto">
                    {(statusData?.database.tables ?? []).map((tbl) => (
                      <div key={tbl} className="px-5 py-2.5 truncate">
                        {tbl}
                      </div>
                    ))}
                  </div>
                </div>
              </section>
            </>
          )}

          <Suspense fallback={<LoadingState message={`Loading ${activeNav.label}...`} />}>
            {selectedNav === 'Investigations' && (
              <InvestigationsView
                caseTypes={
                  statusData?.settings.case_types ?? [
                    'General Digital Forensics',
                    'Timestamp Manipulation Investigation',
                    'Clock Skew & Timeline Reconstruction',
                    'Browser & User Activity Analysis',
                    'Incident Response & Intrusion',
                    'Insider Threat Investigation',
                    'Academic / Controlled Experiment',
                  ]
                }
                statusBreakdown={statusData?.status_breakdown ?? {}}
                initialSelectedId={pendingCaseId}
                onClearInitialSelected={() => setPendingCaseId(null)}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'Evidence Upload' && (
              <EvidenceUploadView
                evidenceCategories={
                  statusData?.settings.evidence_categories ?? {
                    chrome_history_sqlite: 'Chrome History (SQLite)',
                    chrome_cookies_sqlite: 'Chrome Cookies (SQLite)',
                    windows_evtx: 'Windows Event Log (EVTX)',
                    ntfs_mft_csv: 'NTFS $MFT (Parsed CSV)',
                    ntfs_usn_csv: 'NTFS $UsnJrnl (Parsed CSV)',
                    ntfs_logfile_csv: 'NTFS $LogFile (Parsed CSV)',
                    general_csv: 'General Forensic CSV',
                    json_evidence: 'JSON Evidence',
                    pdf_document: 'PDF Forensic Document',
                  }
                }
                onNavigateToInvestigations={() => setSelectedNav('Investigations')}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'Artifact Extraction' && (
              <ArtifactExtractionView
                extractionModules={
                  statusData?.settings.extraction_modules ?? {
                    auto: 'Auto-select Parser (by Evidence Category)',
                    chrome_parser: 'Chrome SQLite Parser (History / Downloads / Cookies)',
                    evtx_parser: 'Windows Event Log Parser (EVTX)',
                    mft_parser: 'NTFS $MFT CSV Parser (MFTECmd Compatible)',
                    usn_parser: 'NTFS $UsnJrnl CSV Parser',
                    logfile_parser: 'NTFS $LogFile CSV Parser',
                  }
                }
                onNavigateToEvidence={() => setSelectedNav('Evidence Upload')}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'Time Anchor Analysis' && (
              <TimeAnchorView
                anchorTypes={
                  statusData?.settings.anchor_types ?? {
                    system_clock_sync: 'System Clock Synchronization Event',
                    ntp_sync_record: 'NTP Synchronization Record',
                    windows_time_service: 'Windows Time Service Event',
                    external_server_timestamp: 'External Server Timestamp',
                    authenticated_service_log: 'Authenticated Application / Service Log',
                    network_derived_timestamp: 'Network-Derived Timestamp',
                    trusted_third_party_record: 'Trusted Third-Party Record',
                  }
                }
                onNavigateToExtraction={() => setSelectedNav('Artifact Extraction')}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'Clock Offset Analysis' && (
              <TemporalAnalysisView
                onNavigateToAnchors={() => setSelectedNav('Time Anchor Analysis')}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'NTFS Manipulation Detection' && (
              <NTFSAnalysisView
                onNavigateToExtraction={() => setSelectedNav('Artifact Extraction')}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'ML Anomaly Detection' && (
              <MLAnalysisView
                onNavigateToExtraction={() => setSelectedNav('Artifact Extraction')}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'Forensic Timeline' && (
              <ForensicTimelineView
                onNavigateToModule={(moduleKey) => setSelectedNav(moduleKey)}
                onDataMutated={loadStatus}
              />
            )}

            {selectedNav === 'AI Knowledge Assistant' && (
              <ForensicKnowledgeView onDataMutated={loadStatus} />
            )}

            {selectedNav === 'Investigation AI Assistant' && (
              <InvestigationAIView onDataMutated={loadStatus} />
            )}

            {selectedNav === 'Investigation Reports' && (
              <ForensicReportWorkbench onDataMutated={loadStatus} />
            )}

            {(selectedNav === 'Experimental Validation' || selectedNav === 'Benchmark Results') && (
              <ExperimentalValidationView
                initialSection={selectedNav === 'Benchmark Results' ? 'benchmarks' : 'validation'}
              />
            )}
          </Suspense>
        </main>
      </div>
    </div>
  );
}
