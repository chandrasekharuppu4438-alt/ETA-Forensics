import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Anchor,
  BookOpen,
  BrainCircuit,
  Clock,
  Cpu,
  Database,
  FileSearch,
  FileText,
  FolderOpen,
  GanttChart,
  LayoutDashboard,
  RefreshCw,
  Settings,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import ArtifactExtractionView from './components/ArtifactExtractionView';
import EvidenceUploadView from './components/EvidenceUploadView';
import ForensicKnowledgeView from './components/ForensicKnowledgeView';
import ForensicTimelineView from './components/ForensicTimelineView';
import InvestigationAIView from './components/InvestigationAIView';
import InvestigationsView from './components/InvestigationsView';
import MLAnalysisView from './components/MLAnalysisView';
import NTFSAnalysisView from './components/NTFSAnalysisView';
import TemporalAnalysisView from './components/TemporalAnalysisView';
import TimeAnchorView from './components/TimeAnchorView';

interface DashboardCounts {
  total_investigations: number;
  uploaded_evidence_files: number;
  extracted_forensic_events: number;
  identified_time_anchors: number;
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
  | 'Settings and Documentation';

interface ModuleMetadata {
  key: NavItemKey;
  phase: string;
  state: 'Active' | 'Scheduled';
  icon: typeof LayoutDashboard;
  tables: string[];
  summary: string;
  methodology: string;
}

const MODULES: ModuleMetadata[] = [
  {
    key: 'Dashboard',
    phase: 'Phase 1',
    state: 'Active',
    icon: LayoutDashboard,
    tables: ['investigations', 'evidence_files', 'forensic_events', 'time_anchors', 'ml_anomalies', 'ntfs_findings', 'audit_logs'],
    summary: 'Real-time operational overview computed directly from the SQLite forensic database.',
    methodology: 'Queries live relational row counts and recent audit records without hardcoded statistics.',
  },
  {
    key: 'Investigations',
    phase: 'Phase 2',
    state: 'Active',
    icon: FolderOpen,
    tables: ['investigations', 'evidence_files', 'audit_logs'],
    summary: 'Case creation, deterministic Investigation ID generation, investigator metadata, status lifecycle, and confirmed deletion.',
    methodology: 'Every creation, update, and confirmed deletion appends a structured record to audit_logs.',
  },
  {
    key: 'Evidence Upload',
    phase: 'Phase 3',
    state: 'Active',
    icon: Upload,
    tables: ['evidence_files', 'evidence_verifications', 'audit_logs'],
    summary: 'Read-only ingestion of Chrome SQLite, EVTX, MFTECmd/USN/LogFile CSV, JSON, and research PDF artifacts with SHA-256 verification.',
    methodology: 'Validates MIME/extension and file size, writes immutable evidence copies, and preserves SHA-256 digests.',
  },
  {
    key: 'Artifact Extraction',
    phase: 'Phase 4',
    state: 'Active',
    icon: FileSearch,
    tables: ['forensic_events', 'extraction_runs', 'evidence_files'],
    summary: 'Dedicated parsers for Chrome History/Downloads/Cookies, Windows Event Logs (EVTX), and NTFS ($MFT, $UsnJrnl, $LogFile CSV adapters).',
    methodology: 'Normalizes timestamps into UTC while strictly preserving original raw timestamps, $SI vs. $FN attributes, and before/after SHA-256 proofs.',
  },
  {
    key: 'Time Anchor Analysis',
    phase: 'Phase 5',
    state: 'Active',
    icon: Anchor,
    tables: ['time_anchors', 'clock_offset_estimates', 'anchor_correlations', 'forensic_events'],
    summary: 'Identifies candidate time anchors, validates external references with strict timezone checks, computes signed clock offsets, and correlates Phase 4 events.',
    methodology: 'Implements Vanini et al. (2024): Clock Offset = External Reference Time - System Timestamp, with uncertainty propagation and 7-point explainability.',
  },
  {
    key: 'Clock Offset Analysis',
    phase: 'Phase 6',
    state: 'Active',
    icon: Clock,
    tables: [
      'temporal_analysis_runs',
      'temporal_windows',
      'temporal_boundaries',
      'temporal_anomalies',
      'clock_model_segments',
      'time_anchors',
    ],
    summary: 'Computes fixed/sliding windowed clock offsets, WLS clock drift, interval-bounded temporal boundaries, rule-based temporal anomalies, and piecewise clock models.',
    methodology: 'Avoids applying a single global offset across clock jumps, withholds unsupported extrapolation, and attaches 8-part forensic explanations.',
  },
  {
    key: 'NTFS Manipulation Detection',
    phase: 'Phase 7',
    state: 'Active',
    icon: ShieldAlert,
    tables: [
      'ntfs_analysis_runs',
      'ntfs_detection_findings',
      'ntfs_record_correlations',
      'ntfs_rule_results',
      'ntfs_investigator_reviews',
      'forensic_events',
    ],
    summary: 'Explainable 10-rule NTFS timestamp manipulation detection and cross-artifact correlation across parsed $MFT, $UsnJrnl, and $LogFile CSV exports, Phase 5 anchors, and Phase 6 temporal boundaries.',
    methodology: 'Follows Oh, Lee & Hwang (2024) with 12-part structured explanations, identifier-prioritized correlation, legitimate behavior & NTFS tunneling controls, and auditable investigator review.',
  },
  {
    key: 'ML Anomaly Detection',
    phase: 'Phase 8',
    state: 'Active',
    icon: Cpu,
    tables: [
      'ml_analysis_runs',
      'ml_models',
      'temporal_anomaly_predictions',
      'ml_feature_snapshots',
      'ml_anomaly_explanations',
      'ml_forensic_correlations',
    ],
    summary: 'Unsupervised Isolation Forest temporal anomaly scoring across 27 engineered features with 8-part analytical explainability and cross-module forensic correlation.',
    methodology: 'Requires explicit investigator authorization to train, persists SHA-256-verified JSON models without pickle, and produces advisory isolation scores only — never standalone proof of tampering.',
  },
  {
    key: 'Forensic Timeline',
    phase: 'Phase 9',
    state: 'Active',
    icon: GanttChart,
    tables: [
      'timeline_snapshots',
      'timeline_events_cache',
      'forensic_events',
      'time_anchors',
      'temporal_boundaries',
      'clock_model_segments',
      'ntfs_detection_findings',
      'temporal_anomaly_predictions',
    ],
    summary: 'Unified interactive chronological forensic timeline across Phases 4–8 with 5 analytical modes, uncertainty intervals, 10-part event explainability, identifier-grounded correlation, and safe CSV export.',
    methodology: 'Preserves observed normalized UTC timestamps verbatim, separates estimated corrected timestamps and advisory findings, and never fabricates missing timestamps.',
  },
  {
    key: 'AI Knowledge Assistant',
    phase: 'Phase 10',
    state: 'Active',
    icon: BookOpen,
    tables: [
      'knowledge_categories',
      'knowledge_documents',
      'knowledge_chunks',
      'knowledge_index_runs',
      'knowledge_conversations',
      'knowledge_messages',
      'knowledge_retrieval_logs',
    ],
    summary: 'Grounded, source-cited RAG Digital Forensic Knowledge Assistant with local semantic embeddings, SHA-256-verified vector indexing, conflict detection, and strictly isolated Investigation Context Mode.',
    methodology: 'Defaults to local retrieval-only mode with zero external transmission; requires explicit investigator authorization before invoking server-side Gemini synthesis and verifies every inline citation against retrieved passages.',
  },
  {
    key: 'Investigation AI Assistant',
    phase: 'Phase 11',
    state: 'Active',
    icon: BrainCircuit,
    tables: [
      'ai_investigation_sessions',
      'ai_investigation_messages',
      'ai_investigation_explanations',
      'ai_evidence_relationships',
      'ai_investigation_summaries',
      'ai_recommendations',
    ],
    summary: 'Investigation-aware Explainable AI Assistant correlating Phases 1–10 evidence, temporal models, NTFS findings, Isolation Forest ML outputs, and Phase 10 RAG citations with human investigator review.',
    methodology: 'Reads Phases 1–10 via strict SQLite read-only mode, locks every session to a single investigation, defaults to local grounded synthesis, verifies all record IDs and citations, and never mutates original evidence or findings.',
  },
  {
    key: 'Investigation Reports',
    phase: 'Phase 12',
    state: 'Scheduled',
    icon: FileText,
    tables: ['reports', 'investigations', 'evidence_files', 'explanations'],
    summary: 'Generates structured ReportLab PDF investigation reports along with CSV and JSON evidence exports.',
    methodology: 'Includes evidence SHA-256 inventories, limitations, uncertainty disclosures, and clearly separates AI commentary from verified facts.',
  },
  {
    key: 'Settings and Documentation',
    phase: 'Phase 1',
    state: 'Active',
    icon: Settings,
    tables: ['schema_migrations', 'audit_logs'],
    summary: 'Active Python runtime settings, integrity policies, SQLite schema inspection, and local setup instructions.',
    methodology: 'Reflects live values loaded by config/settings.py and database/db.py.',
  },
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
  { phase: 'Phase 10', scope: 'Grounded RAG Digital Forensic Knowledge Assistant (local vector store, citations, privacy controls & Gemini)', status: 'Completed' },
  { phase: 'Phase 11', scope: 'Explainable AI-Assisted Digital Forensic Investigation & Evidence Interpretation (Phases 1–10 synthesis, gap explorer & review)', status: 'Completed' },
  { phase: 'Phase 12', scope: 'ReportLab PDF reporting, CSV & JSON forensic exports', status: 'Next' },
  { phase: 'Phase 13', scope: 'Synthetic datasets, experimental metrics & full QA testing', status: 'Pending' },
  { phase: 'Phase 14', scope: 'UI/UX refinement and end-to-end integration verification', status: 'Pending' },
  { phase: 'Phase 15', scope: 'Final academic documentation and demonstration package', status: 'Pending' },
];

export default function App() {
  const [selectedNav, setSelectedNav] = useState<NavItemKey>('Dashboard');
  const [pendingCaseId, setPendingCaseId] = useState<string | null>(null);
  const [statusData, setStatusData] = useState<SystemStatusResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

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

  const activeModule = MODULES.find((m) => m.key === selectedNav) ?? MODULES[0];

  return (
    <div className="min-h-screen flex bg-[#0A1120] text-slate-100">
      <aside className="w-64 shrink-0 border-r border-slate-800 bg-[#0D1526] flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800">
          <div className="text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
            ETA-Forensics
          </div>
          <p className="mt-1 text-xs text-slate-400 leading-relaxed">
            Temporal Digital Forensics Workbench
          </p>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-0.5" aria-label="Primary modules">
          {MODULES.map((mod) => {
            const Icon = mod.icon;
            const isSelected = selectedNav === mod.key;
            return (
              <button
                key={mod.key}
                type="button"
                onClick={() => setSelectedNav(mod.key)}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-md text-left text-sm transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-blue-500 ${
                  isSelected
                    ? 'bg-blue-600/15 text-blue-300 font-medium'
                    : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0 opacity-80" aria-hidden="true" />
                  <span className="truncate">{mod.key}</span>
                </span>
                <span className="text-[11px] font-mono text-slate-500 shrink-0">
                  {mod.phase.replace('Phase ', 'P')}
                </span>
              </button>
            );
          })}
        </nav>

        <div className="px-5 py-4 border-t border-slate-800 text-xs text-slate-400 space-y-1">
          <div className="font-mono text-slate-300">
            {statusData ? statusData.settings.app_version : 'Phase 1 Foundation'}
          </div>
          <div>
            SQLite {statusData ? statusData.database.sqlite_version : '3.x'} · Schema v
            {statusData ? statusData.database.schema_version : '1'}
          </div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-8 border-b border-slate-800 bg-[#0D1526]/80 flex items-center justify-between gap-8">
          <div className="flex items-center gap-2 text-sm min-w-0">
            <span className="text-slate-400 whitespace-nowrap shrink-0">ETA-Forensics</span>
            <span className="text-slate-600" aria-hidden="true">/</span>
            <span className="text-slate-100 font-medium truncate">{selectedNav}</span>
          </div>

          <button
            type="button"
            onClick={() => void loadStatus()}
            disabled={loading}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-blue-400"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh Live Metrics</span>
          </button>
        </header>

        <main className="flex-1 px-8 py-8 max-w-6xl w-full space-y-8">
          {error && (
            <div
              role="alert"
              className="p-4 rounded-lg border border-red-900/70 bg-red-950/30 text-sm text-red-200"
            >
              Unable to load live SQLite backend status: {error}
            </div>
          )}

          {selectedNav === 'Dashboard' && (
            <>
              <section className="space-y-2">
                <h1 className="text-2xl font-semibold tracking-tight text-slate-50 [text-wrap:balance]">
                  Forensic Investigation Dashboard
                </h1>
                <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
                  An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and
                  Temporal Anomaly Analysis in Digital Forensics. All counters below are queried
                  live from SQLite (<span className="font-mono text-slate-300">data/eta_forensics.db</span>).
                </p>
              </section>

              <section aria-label="Live database metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                {[
                  { label: 'Total Investigations', value: statusData?.counts.total_investigations ?? 0, table: 'investigations' },
                  { label: 'Uploaded Evidence Files', value: statusData?.counts.uploaded_evidence_files ?? 0, table: 'evidence_files' },
                  { label: 'Extracted Forensic Events', value: statusData?.counts.extracted_forensic_events ?? 0, table: 'forensic_events' },
                  { label: 'Identified Time Anchors', value: statusData?.counts.identified_time_anchors ?? 0, table: 'time_anchors' },
                  { label: 'Detected Anomalies', value: statusData?.counts.detected_anomalies ?? 0, table: 'ml_anomalies' },
                  { label: 'Manipulation Indicators', value: statusData?.counts.manipulation_indicators ?? 0, table: 'ntfs_findings' },
                ].map((metric) => (
                  <div
                    key={metric.label}
                    className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col justify-between gap-3"
                  >
                    <div className="text-xs font-medium text-slate-400">{metric.label}</div>
                    <div className="text-3xl font-semibold font-mono tabular-nums text-slate-50">
                      {loading && !statusData ? '—' : metric.value}
                    </div>
                    <div className="text-xs font-mono text-slate-500">
                      Source table: {metric.table}
                    </div>
                  </div>
                ))}
              </section>

              <section className="grid grid-cols-1 lg:grid-cols-5 gap-6">
                <div className="lg:col-span-3 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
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
                              <th className="py-2 font-medium">Status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {statusData.recent_investigations.map((inv) => (
                              <tr key={inv.investigation_id} className="hover:bg-slate-800/30">
                                <td className="py-2.5 pr-4 font-mono">
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setPendingCaseId(inv.investigation_id);
                                      setSelectedNav('Investigations');
                                    }}
                                    className="text-blue-300 hover:text-blue-200 underline-offset-2 hover:underline"
                                  >
                                    {inv.investigation_id}
                                  </button>
                                </td>
                                <td className="py-2.5 pr-4 text-slate-200">{inv.case_title}</td>
                                <td className="py-2.5 pr-4 text-slate-400">{inv.investigator_name}</td>
                                <td className="py-2.5 font-mono text-slate-300">
                                  {inv.investigation_status || inv.status}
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
                          The Phase 2 Investigation Management module is live. Register your first
                          digital forensic case to begin tracking metadata and audit trails.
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

                <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Audit & Processing Activity</h2>
                    <Activity className="w-4 h-4 text-slate-500" aria-hidden="true" />
                  </div>
                  <div className="p-5">
                    {statusData && statusData.recent_activity.length > 0 ? (
                      <ul className="divide-y divide-slate-800/70 text-xs">
                        {statusData.recent_activity.map((entry) => (
                          <li key={entry.log_id} className="py-2.5 first:pt-0 last:pb-0 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-slate-200">{entry.action}</span>
                              <span className="text-slate-500">{entry.actor}</span>
                            </div>
                            <div className="text-slate-400 font-mono text-[11px]">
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

              <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-100">Phased Development Roadmap</h2>
                  <span className="text-xs text-slate-400">Phase 11 of 15 Completed</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-3 px-5 font-medium w-28">Phase</th>
                        <th className="py-3 px-5 font-medium">Deliverable Scope</th>
                        <th className="py-3 px-5 font-medium text-right w-32">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {PHASE_PLAN.map((item) => (
                        <tr key={item.phase} className="hover:bg-slate-800/30 transition-colors">
                          <td className="py-2.5 px-5 font-mono text-slate-200">{item.phase}</td>
                          <td className="py-2.5 px-5 text-slate-300">{item.scope}</td>
                          <td
                            className={`py-2.5 px-5 text-right font-mono ${
                              item.status === 'Completed'
                                ? 'text-emerald-400'
                                : item.status === 'Next'
                                  ? 'text-blue-400'
                                  : 'text-slate-500'
                            }`}
                          >
                            {item.status}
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
              <section className="space-y-2">
                <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
                  Settings and Documentation
                </h1>
                <p className="text-sm text-slate-400 max-w-3xl">
                  Live Python configuration (<span className="font-mono text-slate-300">config/settings.py</span>) and
                  initialized SQLite schema inventory (<span className="font-mono text-slate-300">database/db.py</span>).
                </p>
              </section>

              <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Forensic Integrity & Runtime Policy</h2>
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

                <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Initialized SQLite Tables</h2>
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {statusData?.database.table_count ?? 0} tables
                    </span>
                  </div>
                  <div className="divide-y divide-slate-800/70 grid grid-cols-2 text-xs font-mono text-slate-300">
                    {(statusData?.database.tables ?? []).map((tbl) => (
                      <div key={tbl} className="px-5 py-2.5">
                        {tbl}
                      </div>
                    ))}
                  </div>
                </div>
              </section>

              <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">Local Python / Streamlit Execution</h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Install the Python 3.11+ dependencies in a virtual environment and launch the Streamlit
                  workbench directly against the shared SQLite database:
                </p>
                <pre className="p-4 rounded-md bg-[#0A1120] border border-slate-800 text-xs font-mono text-slate-200 overflow-x-auto">
{`python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 -m database --init
python3 -m unittest discover -s tests -v
streamlit run app.py`}
                </pre>
              </section>
            </>
          )}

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

          {selectedNav !== 'Dashboard' &&
            selectedNav !== 'Investigations' &&
            selectedNav !== 'Evidence Upload' &&
            selectedNav !== 'Artifact Extraction' &&
            selectedNav !== 'Time Anchor Analysis' &&
            selectedNav !== 'Clock Offset Analysis' &&
            selectedNav !== 'NTFS Manipulation Detection' &&
            selectedNav !== 'ML Anomaly Detection' &&
            selectedNav !== 'Forensic Timeline' &&
            selectedNav !== 'AI Knowledge Assistant' &&
            selectedNav !== 'Investigation AI Assistant' &&
            selectedNav !== 'Settings and Documentation' && (
            <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-5">
              <div className="space-y-1.5">
                <div className="text-xs font-mono text-blue-400">
                  {activeModule.phase} · {activeModule.state}
                </div>
                <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
                  {activeModule.key}
                </h1>
                <p className="text-sm text-slate-300 max-w-3xl leading-relaxed">
                  {activeModule.summary}
                </p>
              </div>

              <div className="pt-4 border-t border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-6 text-sm">
                <div className="space-y-1.5">
                  <h2 className="text-xs font-semibold text-slate-400">Forensic Methodology & Guardrails</h2>
                  <p className="text-slate-300 leading-relaxed">{activeModule.methodology}</p>
                </div>
                <div className="space-y-1.5">
                  <h2 className="text-xs font-semibold text-slate-400">Provisioned Phase 1 SQLite Tables</h2>
                  <p className="pt-1 font-mono text-xs text-slate-300 leading-relaxed">
                    {activeModule.tables.join(' · ')}
                  </p>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-800 text-xs text-slate-400">
                This module is intentionally unstubbed during Phase 1 so no fabricated outputs or synthetic
                statistics appear before its dedicated implementation phase.
              </div>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
