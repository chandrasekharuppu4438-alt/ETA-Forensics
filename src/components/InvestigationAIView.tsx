import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  BrainCircuit,
  CheckCircle2,
  Clock,
  Cpu,
  FileCheck2,
  FileText,
  Layers,
  Lock,
  MessageSquare,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  investigation_status: string;
}

interface SessionItem {
  session_id: string;
  investigation_id: string;
  title: string;
  external_ai_authorized: boolean;
  message_count: number;
  summary_text: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

interface KnowledgeCitation {
  citation_code: string;
  chunk_id?: string;
  document_id: string;
  document_title: string;
  author?: string;
  category_slug?: string;
  verification_status: string;
  access_scope: string;
  section_title?: string;
  similarity_score: number;
  excerpt: string;
}

interface EvidenceRef {
  ref_code: string;
  source_module: string;
  source_record_id: string;
  evidence_id?: string | null;
  timestamp?: string | null;
  evidence_distinction: string;
  source_provenance: string;
  summary: string;
}

interface ExplanationRecord {
  explanation_id: string;
  investigation_id: string;
  session_id?: string | null;
  message_id?: string | null;
  question_text: string;
  question_category: string;
  question_category_label?: string;
  generation_mode: string;
  model_used: string;
  insufficient_evidence: boolean;
  source_record_ids: string[];
  evidence_refs: EvidenceRef[];
  explanation_structure: Record<string, {
    title?: string;
    distinction?: string;
    confidence_band?: string;
    summary?: string;
    items?: string[];
    duplicate_suppressions?: string[];
  }>;
  knowledge_citations: KnowledgeCitation[];
  verification_report: {
    passed?: boolean;
    valid_rag_citations?: string[];
    invalid_rag_citations?: string[];
    valid_record_ids?: string[];
    invalid_record_ids?: string[];
    fallback_triggered?: boolean;
    reason?: string;
  };
  limitations: string[];
  review_status: string;
  review_status_label?: string;
  reviewer_name: string;
  reviewer_notes: string;
  reviewed_at?: string | null;
  review_history: Array<{
    previous_status: string;
    new_status: string;
    reviewer_name: string;
    reviewer_notes: string;
    reviewed_at: string;
  }>;
  created_at: string;
  updated_at: string;
}

interface ChatMessageItem {
  message_id: string;
  session_id: string;
  investigation_id: string;
  role: 'user' | 'assistant' | 'system';
  content: string;
  question_category: string;
  question_category_label?: string;
  explanation_id?: string | null;
  generation_mode: string;
  model_used: string;
  insufficient_evidence: boolean;
  source_record_ids: string[];
  knowledge_citations: KnowledgeCitation[];
  limitations: string[];
  privacy_flags?: {
    allow_external_ai?: boolean;
    authorize_external_ai_for_case?: boolean;
    external_ai_used?: boolean;
    privacy_notice?: string;
  };
  created_at: string;
}

interface CorrelatedRelationship {
  relationship_id?: string;
  relationship_type: string;
  correlation_basis: string;
  source_module_a: string;
  source_record_id_a: string;
  source_module_b: string;
  source_record_id_b: string;
  evidence_distinction: string;
  evidence_distinction_label?: string;
  independent_sources_count: number;
  duplicate_suppressed_count: number;
  summary: string;
  limitations: string;
}

interface GapItem {
  gap_code: string;
  category: string;
  priority: 'high' | 'medium' | 'low';
  title: string;
  rationale: string;
  suggested_action: string;
  supporting_record_ids: string[];
}

interface MLInterpretedItem {
  prediction_id: string;
  model_id: string;
  model_version: string;
  object_name: string;
  source_artifact: string;
  observed_timestamp_utc: string;
  anomaly_score: number | null;
  raw_decision_score: number | null;
  anomaly_rank: number | null;
  anomaly_classification: string;
  feature_coverage_ratio: number;
  missing_feature_count: number;
  score_meaning: string;
  top_unusual_features: Array<Record<string, unknown>>;
  baseline_comparisons: Array<Record<string, unknown>>;
  perturbation_highlights: Array<Record<string, unknown>>;
  related_ntfs_finding_ids: string[];
  related_anchor_ids: string[];
  correlation_status: string;
  correlation_summary: string;
  alternative_explanations: string[];
  limitations: string[];
  review_status: string;
}

interface DashboardPayload {
  investigation_id: string;
  investigation: {
    investigation_id: string;
    case_title: string;
    investigator_name: string;
    case_type: string;
    investigation_status: string;
  };
  context_overview: {
    counts: Record<string, number>;
    event_counts_by_artifact: Record<string, number>;
  };
  module_completion: Record<string, { label: string; completed: boolean; count?: number; findings?: number; events?: number; predictions?: number }>;
  temporal_interpretation: {
    has_anchors: boolean;
    has_temporal_analysis: boolean;
    anchor_count: number;
    latest_offset_estimate: Record<string, unknown> | null;
    latest_temporal_run: Record<string, unknown> | null;
    temporal_boundaries: Array<Record<string, unknown>>;
    clock_model_segments: Array<Record<string, unknown>>;
    temporal_anomalies: Array<Record<string, unknown>>;
    observed_vs_estimated_samples: Array<{
      timeline_event_id: string | null;
      forensic_event_id: string | null;
      source_artifact: string;
      object_name: string;
      observed_timestamp_utc: string | null;
      estimated_corrected_timestamp_utc: string | null;
      estimated_time_earliest_utc: string | null;
      estimated_time_latest_utc: string | null;
      clock_offset_seconds: number | null;
      uncertainty_seconds: number | null;
      timestamp_status: string;
      boundary_period_id: string | null;
    }>;
    summary_points: string[];
    caveats: string[];
  };
  ml_interpretation: {
    has_ml_results: boolean;
    active_model: Record<string, unknown> | null;
    total_predictions_loaded: number;
    high_anomaly_count: number;
    unusual_pattern_count: number;
    normal_pattern_count: number;
    insufficient_coverage_count: number;
    methodology_explanation: string;
    interpreted_predictions: MLInterpretedItem[];
    model_limitations: string[];
    alternative_explanations: string[];
  };
  correlation_report: {
    supporting_relationships: CorrelatedRelationship[];
    contradictions: CorrelatedRelationship[];
    duplicate_suppressions: CorrelatedRelationship[];
    independent_source_clusters: Array<{
      object_label: string;
      file_reference: string;
      independent_artifacts: string[];
      independent_artifact_count: number;
      ntfs_finding_ids: string[];
      ml_prediction_ids: string[];
    }>;
    distinction_counts: Record<string, number>;
    unsupported_conclusions: string[];
    alternative_explanations: string[];
  };
  evidence_gap_report: {
    gaps: GapItem[];
    artifact_coverage: Record<string, boolean>;
    high_priority_count: number;
    medium_priority_count: number;
    low_priority_count: number;
    forensic_caution: string;
  };
  live_summary: {
    overview: {
      case_title: string;
      investigator_name: string;
      investigation_status: string;
      auto_resolution_status: string;
      metrics: Record<string, number>;
    };
    completed_modules: string[];
    pending_modules: string[];
    summary_sections: Record<string, Record<string, unknown>>;
    source_record_ids: string[];
    limitations: string[];
  };
  sessions: SessionItem[];
  recent_explanations: ExplanationRecord[];
  explanation_review_counts: Record<string, number>;
  external_ai_configured?: boolean;
  external_ai_model?: string;
}

type WorkbenchTab =
  | 'dashboard'
  | 'chat'
  | 'explanation'
  | 'temporal'
  | 'ml'
  | 'gaps'
  | 'summary'
  | 'review';

interface InvestigationAIViewProps {
  onDataMutated?: () => void;
}

const QUICK_PROMPTS = [
  'Provide a complete investigation summary of all completed modules and key indicators.',
  'Analyze evidence SHA-256 integrity and chain-of-custody status in this case.',
  'Explain the time anchors, clock offset behavior, and temporal boundaries in this investigation.',
  'Interpret all NTFS $SI vs $FN, USN Journal, and $LogFile manipulation findings and alternative explanations.',
  'Explain the Phase 8 Isolation Forest ML anomalies and whether they correlate with NTFS rules.',
  'What evidence gaps or missing artifacts limit our conclusions, and what should we collect next?',
];

export default function InvestigationAIView({ onDataMutated }: InvestigationAIViewProps) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('dashboard');
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Chat state
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [sessionMessages, setSessionMessages] = useState<ChatMessageItem[]>([]);
  const [queryText, setQueryText] = useState<string>('');
  const [sending, setSending] = useState<boolean>(false);
  const [includeRag, setIncludeRag] = useState<boolean>(true);
  const [includePrivateDocs, setIncludePrivateDocs] = useState<boolean>(true);
  const [allowExternalAi, setAllowExternalAi] = useState<boolean>(false);
  const [authorizeCaseExternalAi, setAuthorizeCaseExternalAi] = useState<boolean>(false);

  // Explanation & Review state
  const [selectedExplanation, setSelectedExplanation] = useState<ExplanationRecord | null>(null);
  const [selectedRelationships, setSelectedRelationships] = useState<CorrelatedRelationship[]>([]);
  const [reviewStatus, setReviewStatus] = useState<string>('accepted');
  const [reviewerName, setReviewerName] = useState<string>('Lead Investigator');
  const [reviewerNotes, setReviewerNotes] = useState<string>('');
  const [submittingReview, setSubmittingReview] = useState<boolean>(false);

  // Persisted Summary / Gap actions
  const [persistedSummaryId, setPersistedSummaryId] = useState<string | null>(null);
  const [runningSummary, setRunningSummary] = useState<boolean>(false);
  const [runningGaps, setRunningGaps] = useState<boolean>(false);

  const loadInvestigations = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to list investigations');
      const list = (data.investigations || []) as InvestigationOption[];
      setInvestigations(list);
      setSelectedCaseId((prev) => {
        if (prev && list.some((i) => i.investigation_id === prev)) return prev;
        return list.length > 0 ? list[0].investigation_id : '';
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load investigations');
    }
  }, []);

  const loadDashboard = useCallback(async (caseId: string) => {
    if (!caseId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/investigation-ai/dashboard/${encodeURIComponent(caseId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load Investigation AI dashboard');
      const payload = data as DashboardPayload;
      setDashboard(payload);
      if (payload.recent_explanations.length > 0 && !selectedExplanation) {
        setSelectedExplanation(payload.recent_explanations[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard');
    } finally {
      setLoading(false);
    }
  }, [selectedExplanation]);

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    if (selectedCaseId) {
      setActiveSessionId(null);
      setSessionMessages([]);
      setSelectedExplanation(null);
      setSelectedRelationships([]);
      setPersistedSummaryId(null);
      setAuthorizeCaseExternalAi(false);
      void loadDashboard(selectedCaseId);
    }
  }, [selectedCaseId, loadDashboard]);

  const loadSession = async (sessionId: string) => {
    if (!selectedCaseId) return;
    setError(null);
    try {
      const res = await fetch(
        `/api/investigation-ai/sessions/${encodeURIComponent(sessionId)}?investigation_id=${encodeURIComponent(selectedCaseId)}`
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load session');
      setActiveSessionId(sessionId);
      setSessionMessages((data.messages || []) as ChatMessageItem[]);
      setActiveTab('chat');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load session');
    }
  };

  const handleClearSession = async (sessionId: string) => {
    if (!selectedCaseId) return;
    setError(null);
    try {
      const res = await fetch(
        `/api/investigation-ai/sessions/${encodeURIComponent(sessionId)}?investigation_id=${encodeURIComponent(selectedCaseId)}`,
        { method: 'DELETE' }
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to clear session');
      if (activeSessionId === sessionId) {
        setActiveSessionId(null);
        setSessionMessages([]);
      }
      setNotice(`Cleared AI investigation session ${sessionId}.`);
      await loadDashboard(selectedCaseId);
      onDataMutated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to clear session');
    }
  };

  const inspectExplanation = async (explanationId: string, openTab: WorkbenchTab = 'explanation') => {
    if (!selectedCaseId) return;
    setError(null);
    try {
      const res = await fetch(
        `/api/investigation-ai/explanations/${encodeURIComponent(explanationId)}?investigation_id=${encodeURIComponent(selectedCaseId)}`
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load explanation details');
      setSelectedExplanation(data.explanation as ExplanationRecord);
      setSelectedRelationships((data.relationships || []) as CorrelatedRelationship[]);
      setActiveTab(openTab);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load explanation');
    }
  };

  const handleSendQuery = async (customPrompt?: string) => {
    if (!selectedCaseId) return;
    const text = (customPrompt ?? queryText).trim();
    if (!text) return;
    setSending(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch('/api/investigation-ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedCaseId,
          session_id: activeSessionId || undefined,
          query: text,
          include_rag: includeRag,
          include_private_docs: includePrivateDocs,
          allow_external_ai: allowExternalAi,
          authorize_external_ai_for_case: allowExternalAi && authorizeCaseExternalAi,
          actor: reviewerName || 'Lead Investigator',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Investigation AI query failed');

      setQueryText('');
      setActiveSessionId(data.session_id);
      setSessionMessages((prev) => [
        ...prev,
        data.user_message as ChatMessageItem,
        data.assistant_message as ChatMessageItem,
      ]);
      setSelectedExplanation(data.explanation as ExplanationRecord);
      setActiveTab('chat');
      await loadDashboard(selectedCaseId);
      onDataMutated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Investigation AI query failed');
    } finally {
      setSending(false);
    }
  };

  const handlePersistSummary = async () => {
    if (!selectedCaseId) return;
    setRunningSummary(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(
        `/api/investigation-ai/summary/${encodeURIComponent(selectedCaseId)}?persist=true&actor=${encodeURIComponent(reviewerName || 'Lead Investigator')}`
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to generate summary');
      setPersistedSummaryId(data.summary?.summary_id || null);
      setNotice(`Persisted evidence-grounded summary ${data.summary?.summary_id}.`);
      await loadDashboard(selectedCaseId);
      onDataMutated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate summary');
    } finally {
      setRunningSummary(false);
    }
  };

  const handleRefreshRecommendations = async () => {
    if (!selectedCaseId) return;
    setRunningGaps(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(
        `/api/investigation-ai/recommendations/${encodeURIComponent(selectedCaseId)}?persist=true&actor=${encodeURIComponent(reviewerName || 'Lead Investigator')}`
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to analyze evidence gaps');
      setNotice(`Saved ${(data.recommendations || []).length} prioritized evidence-gap recommendation(s).`);
      await loadDashboard(selectedCaseId);
      onDataMutated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze evidence gaps');
    } finally {
      setRunningGaps(false);
    }
  };

  const handleSubmitReview = async () => {
    if (!selectedExplanation || !selectedCaseId) return;
    if (!reviewerNotes.trim()) {
      setError('Investigator review rationale notes are required.');
      return;
    }
    setSubmittingReview(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(
        `/api/investigation-ai/explanations/${encodeURIComponent(selectedExplanation.explanation_id)}/review`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            investigation_id: selectedCaseId,
            review_status: reviewStatus,
            reviewer_name: reviewerName.trim() || 'Lead Investigator',
            reviewer_notes: reviewerNotes.trim(),
          }),
        }
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to submit review');
      setSelectedExplanation(data.explanation as ExplanationRecord);
      setReviewerNotes('');
      setNotice(data.notice || 'Investigator review recorded.');
      await loadDashboard(selectedCaseId);
      onDataMutated?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit review');
    } finally {
      setSubmittingReview(false);
    }
  };

  const tabDefs: Array<{ key: WorkbenchTab; label: string; icon: typeof BrainCircuit }> = [
    { key: 'dashboard', label: 'A. Dashboard', icon: Layers },
    { key: 'chat', label: 'B. Investigation Chat', icon: MessageSquare },
    { key: 'explanation', label: 'C. Evidence Explanation', icon: FileCheck2 },
    { key: 'temporal', label: 'D. Temporal Interpretation', icon: Clock },
    { key: 'ml', label: 'E. ML Explanation', icon: Cpu },
    { key: 'gaps', label: 'F. Evidence Gaps', icon: AlertTriangle },
    { key: 'summary', label: 'G. Case Summary', icon: FileText },
    { key: 'review', label: 'H. Investigator Review', icon: ShieldCheck },
  ];

  const externalAuthorized = allowExternalAi && authorizeCaseExternalAi;

  return (
    <div className="space-y-6">
      {/* Header & Investigation Selector */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-mono text-blue-400">
            <BrainCircuit className="w-4 h-4" />
            <span>Phase 11 · Explainable Investigation AI Assistant</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Explainable AI-Assisted Forensic Investigation
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Strictly read-only, investigation-isolated forensic reasoning across Phases 1–10.
            All explanations cite verified record IDs and Phase 10 RAG references, preserve
            observed timestamps, and remain advisory pending human investigator review.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex flex-col gap-1">
            <label htmlFor="ai-case-select" className="text-[11px] font-medium text-slate-400">
              Locked Investigation Scope
            </label>
            <select
              id="ai-case-select"
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
              className="min-w-[260px] px-3 py-2 rounded-md border border-slate-700 bg-[#111B2E] text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            >
              {investigations.length === 0 && <option value="">No investigations available</option>}
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.investigation_id} — {inv.case_title}
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={() => selectedCaseId && void loadDashboard(selectedCaseId)}
            disabled={loading || !selectedCaseId}
            className="mt-4 inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 bg-[#111B2E] hover:bg-slate-800 text-xs text-slate-200 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Context</span>
          </button>
        </div>
      </section>

      {/* Privacy & Scope Banner */}
      <div className="px-4 py-3 rounded-lg border border-slate-800 bg-[#0D1526] flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2 text-slate-300">
          <Lock className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>
            <strong className="text-slate-100">Read-Only &amp; Isolated:</strong>{' '}
            {selectedCaseId ? `Locked to ${selectedCaseId}` : 'Select an investigation'} ·{' '}
            {externalAuthorized
              ? `External Gemini (${dashboard?.external_ai_model || 'gemini-helium'}) explicitly authorized for this case`
              : 'Local Grounded Mode (Zero external transmission of private case data)'}
          </span>
        </div>
        <span className="font-mono text-[11px] text-slate-400">
          Advisory Output Only · Never Legal Proof
        </span>
      </div>

      {error && (
        <div role="alert" className="p-3.5 rounded-lg border border-red-900/70 bg-red-950/30 text-xs text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-3.5 rounded-lg border border-emerald-900/70 bg-emerald-950/30 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Sub-navigation Tabs (A–H) */}
      <div className="border-b border-slate-800 flex flex-wrap gap-1">
        {tabDefs.map((t) => {
          const Icon = t.icon;
          const active = activeTab === t.key;
          return (
            <button
              key={t.key}
              type="button"
              onClick={() => setActiveTab(t.key)}
              className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition-colors ${
                active
                  ? 'border-blue-500 text-blue-300 bg-blue-600/10'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {!selectedCaseId ? (
        <div className="p-8 rounded-lg border border-slate-800 bg-[#111B2E] text-sm text-slate-400">
          Create an investigation in Phase 2 to activate the Phase 11 Explainable AI Assistant.
        </div>
      ) : !dashboard ? (
        <div className="p-8 rounded-lg border border-slate-800 bg-[#111B2E] text-sm text-slate-400">
          Loading read-only forensic context across Phases 1–10...
        </div>
      ) : (
        <>
          {/* ============================================================== */}
          {/* SECTION A: DASHBOARD                                           */}
          {/* ============================================================== */}
          {activeTab === 'dashboard' && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                {[
                  { label: 'Evidence Files', val: dashboard.context_overview.counts.evidence_files ?? 0 },
                  { label: 'Extracted Events', val: dashboard.context_overview.counts.forensic_events_total ?? 0 },
                  { label: 'Time Anchors', val: dashboard.context_overview.counts.time_anchors ?? 0 },
                  { label: 'NTFS Findings', val: dashboard.context_overview.counts.ntfs_findings ?? 0 },
                  { label: 'ML Predictions', val: dashboard.context_overview.counts.ml_predictions ?? 0 },
                  { label: 'Correlations', val: dashboard.correlation_report.supporting_relationships.length },
                  { label: 'Contradictions', val: dashboard.correlation_report.contradictions.length },
                  { label: 'Evidence Gaps', val: dashboard.evidence_gap_report.gaps.length },
                ].map((m) => (
                  <div key={m.label} className="p-4 rounded-lg border border-slate-800 bg-[#111B2E]">
                    <div className="text-[11px] text-slate-400">{m.label}</div>
                    <div className="mt-1 text-2xl font-mono font-semibold text-slate-50 tabular-nums">{m.val}</div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Module Completion Status */}
                <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">Pipeline Module Coverage (Phases 2–10)</h2>
                    <span className="text-xs font-mono text-slate-400">
                      {dashboard.live_summary.completed_modules.length} completed / {dashboard.live_summary.pending_modules.length} pending
                    </span>
                  </div>
                  <div className="divide-y divide-slate-800/70 text-xs">
                    {Object.entries(dashboard.module_completion).map(([k, mod]) => (
                      <div key={k} className="px-5 py-2.5 flex items-center justify-between gap-2">
                        <span className="text-slate-200">{mod.label}</span>
                        <span className={`font-mono ${mod.completed ? 'text-emerald-400' : 'text-amber-400'}`}>
                          {mod.completed ? 'Completed' : 'Pending'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Quick Guided Prompts */}
                <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-800">
                    <h2 className="text-sm font-semibold text-slate-100">Guided Forensic Investigation Questions</h2>
                  </div>
                  <div className="p-4 space-y-2">
                    {QUICK_PROMPTS.map((prompt) => (
                      <button
                        key={prompt}
                        type="button"
                        disabled={sending}
                        onClick={() => {
                          setActiveTab('chat');
                          void handleSendQuery(prompt);
                        }}
                        className="w-full text-left px-3.5 py-2.5 rounded-md border border-slate-800 bg-[#0D1526] hover:border-blue-600/60 hover:bg-blue-950/20 text-xs text-slate-200 transition-colors"
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Recent Explanations */}
              <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-100">Recent AI Explanations &amp; Review Status</h2>
                  <span className="text-xs font-mono text-slate-400">
                    Pending: {dashboard.explanation_review_counts.pending_review ?? 0} · Accepted:{' '}
                    {dashboard.explanation_review_counts.accepted ?? 0} · Rejected:{' '}
                    {dashboard.explanation_review_counts.rejected ?? 0}
                  </span>
                </div>
                {dashboard.recent_explanations.length === 0 ? (
                  <div className="p-5 text-xs text-slate-400">
                    No AI explanations generated yet for {selectedCaseId}. Ask a question in Investigation Chat to begin.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800/70 text-xs">
                    {dashboard.recent_explanations.slice(0, 8).map((ex) => (
                      <div key={ex.explanation_id} className="px-5 py-3 flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="font-medium text-slate-100 truncate">{ex.question_text}</div>
                          <div className="font-mono text-[11px] text-slate-400">
                            {ex.explanation_id} · {ex.question_category_label || ex.question_category} · {ex.generation_mode}
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900 font-mono text-[11px] text-slate-300">
                            {ex.review_status}
                          </span>
                          <button
                            type="button"
                            onClick={() => void inspectExplanation(ex.explanation_id, 'explanation')}
                            className="px-2.5 py-1 rounded bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 font-medium"
                          >
                            Inspect
                          </button>
                          <button
                            type="button"
                            onClick={() => void inspectExplanation(ex.explanation_id, 'review')}
                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                          >
                            Review
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION B: INVESTIGATION CHAT                                  */}
          {/* ============================================================== */}
          {activeTab === 'chat' && (
            <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
              {/* Session Sidebar */}
              <div className="lg:col-span-1 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                  <h2 className="text-xs font-semibold text-slate-200">Case Sessions</h2>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveSessionId(null);
                      setSessionMessages([]);
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-blue-600 hover:bg-blue-500 text-[11px] text-white"
                  >
                    <Plus className="w-3 h-3" /> New
                  </button>
                </div>
                <div className="divide-y divide-slate-800/70 max-h-[520px] overflow-y-auto text-xs">
                  {dashboard.sessions.length === 0 ? (
                    <div className="p-4 text-slate-400">No sessions yet for this case.</div>
                  ) : (
                    dashboard.sessions.map((s) => (
                      <div
                        key={s.session_id}
                        className={`p-3 flex items-start justify-between gap-2 ${
                          activeSessionId === s.session_id ? 'bg-blue-600/15' : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => void loadSession(s.session_id)}
                          className="text-left min-w-0 flex-1 space-y-0.5"
                        >
                          <div className="text-slate-100 font-medium truncate">{s.title}</div>
                          <div className="font-mono text-[10px] text-slate-400">
                            {s.session_id} · {s.message_count} msgs
                          </div>
                        </button>
                        <button
                          type="button"
                          title="Clear session"
                          onClick={() => void handleClearSession(s.session_id)}
                          className="p-1 text-slate-500 hover:text-red-400"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Chat Thread & Controls */}
              <div className="lg:col-span-3 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col overflow-hidden">
                <div className="px-5 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="font-mono text-slate-300">
                    {activeSessionId ? `Session: ${activeSessionId}` : `New Session (${selectedCaseId})`}
                  </div>
                  <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-300">
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={includeRag}
                        onChange={(e) => setIncludeRag(e.target.checked)}
                        className="rounded border-slate-600 bg-slate-900"
                      />
                      <span>Include Phase 10 RAG</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={includePrivateDocs}
                        onChange={(e) => setIncludePrivateDocs(e.target.checked)}
                        className="rounded border-slate-600 bg-slate-900"
                      />
                      <span>Authorized Case Docs</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={allowExternalAi}
                        onChange={(e) => {
                          setAllowExternalAi(e.target.checked);
                          if (!e.target.checked) setAuthorizeCaseExternalAi(false);
                        }}
                        className="rounded border-slate-600 bg-slate-900"
                      />
                      <span>Allow External Gemini</span>
                    </label>
                    {allowExternalAi && (
                      <label className="inline-flex items-center gap-1.5 cursor-pointer text-amber-300">
                        <input
                          type="checkbox"
                          checked={authorizeCaseExternalAi}
                          onChange={(e) => setAuthorizeCaseExternalAi(e.target.checked)}
                          className="rounded border-amber-500 bg-slate-900"
                        />
                        <span>Authorize for {selectedCaseId}</span>
                      </label>
                    )}
                  </div>
                </div>

                {/* Messages */}
                <div className="p-5 space-y-4 min-h-[360px] max-h-[540px] overflow-y-auto">
                  {sessionMessages.length === 0 ? (
                    <div className="py-10 text-center space-y-3">
                      <p className="text-sm text-slate-300">
                        Ask a forensic question grounded strictly in <span className="font-mono">{selectedCaseId}</span>.
                      </p>
                      <div className="flex flex-wrap justify-center gap-2">
                        {QUICK_PROMPTS.slice(0, 3).map((q) => (
                          <button
                            key={q}
                            type="button"
                            onClick={() => void handleSendQuery(q)}
                            className="px-3 py-1.5 rounded border border-slate-700 bg-[#0D1526] hover:border-blue-500 text-xs text-slate-300"
                          >
                            {q.slice(0, 62)}...
                          </button>
                        ))}
                      </div>
                    </div>
                  ) : (
                    sessionMessages.map((msg) => (
                      <div
                        key={msg.message_id}
                        className={`p-4 rounded-lg border text-xs space-y-2.5 ${
                          msg.role === 'user'
                            ? 'border-blue-800/60 bg-blue-950/25 ml-10'
                            : 'border-slate-800 bg-[#0D1526] mr-4'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                          <span className={msg.role === 'user' ? 'text-blue-300' : 'text-emerald-300'}>
                            {msg.role === 'user' ? 'INVESTIGATOR' : `AI ASSISTANT (${msg.generation_mode})`}
                          </span>
                          <span>
                            {msg.question_category_label || msg.question_category} · {msg.created_at}
                          </span>
                        </div>
                        <pre className="whitespace-pre-wrap font-sans text-xs text-slate-200 leading-relaxed">
                          {msg.content}
                        </pre>
                        {msg.role === 'assistant' && (
                          <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                            <div className="font-mono text-slate-400">
                              Records cited: {msg.source_record_ids.length} · RAG sources:{' '}
                              {msg.knowledge_citations.length}
                              {msg.insufficient_evidence ? ' · INSUFFICIENT EVIDENCE' : ''}
                            </div>
                            {msg.explanation_id && (
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  onClick={() => void inspectExplanation(msg.explanation_id!, 'explanation')}
                                  className="px-2.5 py-1 rounded bg-blue-600/20 hover:bg-blue-600/30 text-blue-300"
                                >
                                  Open 10-Part Explanation
                                </button>
                                <button
                                  type="button"
                                  onClick={() => void inspectExplanation(msg.explanation_id!, 'review')}
                                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                                >
                                  Review
                                </button>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>

                {/* Input Bar */}
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleSendQuery();
                  }}
                  className="p-4 border-t border-slate-800 bg-[#0D1526] flex items-center gap-3"
                >
                  <input
                    type="text"
                    value={queryText}
                    onChange={(e) => setQueryText(e.target.value)}
                    placeholder="Ask about timestamps, clock offsets, NTFS findings, ML scores, correlations, or missing evidence..."
                    disabled={sending}
                    className="flex-1 px-3.5 py-2.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                  />
                  <button
                    type="submit"
                    disabled={sending || !queryText.trim()}
                    className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white"
                  >
                    <Send className="w-3.5 h-3.5" />
                    <span>{sending ? 'Analyzing...' : 'Analyze'}</span>
                  </button>
                </form>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION C: EVIDENCE EXPLANATION PANEL (10-PART A–J)            */}
          {/* ============================================================== */}
          {activeTab === 'explanation' && (
            <div className="space-y-6">
              {!selectedExplanation ? (
                <div className="p-6 rounded-lg border border-slate-800 bg-[#111B2E] text-xs text-slate-400">
                  Select an explanation from the Dashboard or ask a question in Investigation Chat to inspect the full 10-part structured forensic reasoning.
                </div>
              ) : (
                <>
                  <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs text-blue-300">
                        {selectedExplanation.explanation_id} · {selectedExplanation.question_category_label || selectedExplanation.question_category}
                      </span>
                      <span className="font-mono text-xs text-emerald-300">
                        Guard: {selectedExplanation.verification_report?.passed ? 'VERIFIED' : 'FALLBACK'} · Review: {selectedExplanation.review_status}
                      </span>
                    </div>
                    <h2 className="text-base font-semibold text-slate-100">{selectedExplanation.question_text}</h2>
                    <p className="text-xs text-slate-400">
                      Mode: <span className="font-mono text-slate-200">{selectedExplanation.generation_mode}</span> ·
                      Model: <span className="font-mono text-slate-200">{selectedExplanation.model_used}</span> ·
                      Verification: {selectedExplanation.verification_report?.reason}
                    </p>
                  </div>

                  {/* 10 Structured Sections A–J */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {Object.entries(selectedExplanation.explanation_structure).map(([secKey, sec]) => (
                      <div key={secKey} className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <h3 className="text-xs font-semibold text-slate-100">{sec.title || secKey}</h3>
                          {sec.confidence_band && (
                            <span className="font-mono text-[11px] text-amber-300">
                              band: {sec.confidence_band}
                            </span>
                          )}
                        </div>
                        {sec.summary && (
                          <p className="text-xs text-slate-200 leading-relaxed">{sec.summary}</p>
                        )}
                        {sec.items && sec.items.length > 0 && (
                          <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                            {sec.items.map((line, i) => (
                              <li key={i} className="leading-relaxed">{line}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))}
                  </div>

                  {/* Cross-Artifact Correlations & Phase 10 RAG Citations */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-slate-100">
                        Cross-Artifact Relationships &amp; Contradictions (
                        {(selectedRelationships.length > 0
                          ? selectedRelationships
                          : [
                              ...dashboard.correlation_report.supporting_relationships,
                              ...dashboard.correlation_report.contradictions,
                            ]
                        ).length}
                        )
                      </div>
                      <div className="divide-y divide-slate-800/70 text-xs max-h-72 overflow-y-auto">
                        {(selectedRelationships.length > 0
                          ? selectedRelationships
                          : [
                              ...dashboard.correlation_report.supporting_relationships,
                              ...dashboard.correlation_report.contradictions,
                            ]
                        ).map((r, idx) => (
                          <div key={r.relationship_id || idx} className="p-3.5 space-y-1">
                            <div className="flex items-center justify-between font-mono text-[11px]">
                              <span className={r.relationship_type === 'contradictory' ? 'text-red-300' : 'text-emerald-300'}>
                                {r.relationship_type} ({r.correlation_basis})
                              </span>
                              <span className="text-slate-400">{r.source_record_id_a} ↔ {r.source_record_id_b}</span>
                            </div>
                            <p className="text-slate-200">{r.summary}</p>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-800 flex items-center gap-2 text-xs font-semibold text-slate-100">
                        <BookOpen className="w-3.5 h-3.5 text-blue-400" />
                        <span>Retrieved Phase 10 Knowledge Citations ({selectedExplanation.knowledge_citations.length})</span>
                      </div>
                      <div className="divide-y divide-slate-800/70 text-xs max-h-72 overflow-y-auto">
                        {selectedExplanation.knowledge_citations.length === 0 ? (
                          <div className="p-4 text-slate-400">No RAG citations attached to this explanation.</div>
                        ) : (
                          selectedExplanation.knowledge_citations.map((c) => (
                            <div key={`${c.citation_code}-${c.chunk_id}`} className="p-3.5 space-y-1">
                              <div className="flex items-center justify-between font-mono text-[11px]">
                                <span className="text-blue-300">[{c.citation_code}] {c.document_title}</span>
                                <span className="text-slate-400">sim={c.similarity_score.toFixed(3)}</span>
                              </div>
                              <p className="text-slate-300 leading-relaxed">{c.excerpt}</p>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION D: TEMPORAL INTERPRETATION                             */}
          {/* ============================================================== */}
          {activeTab === 'temporal' && (
            <div className="space-y-6">
              <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">
                  Observed vs. Estimated Corrected Timestamp Interpretation
                </h2>
                <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                  {dashboard.temporal_interpretation.summary_points.map((pt, i) => (
                    <li key={i}>{pt}</li>
                  ))}
                </ul>
                <div className="pt-2 border-t border-slate-800 space-y-1 text-[11px] text-amber-200/90">
                  {dashboard.temporal_interpretation.caveats.map((c, i) => (
                    <div key={i}>• {c}</div>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800 text-xs font-semibold text-slate-100">
                  Observed vs. Estimated UTC Comparison Samples ({dashboard.temporal_interpretation.observed_vs_estimated_samples.length})
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2.5 px-4">Record</th>
                        <th className="py-2.5 px-4">Artifact</th>
                        <th className="py-2.5 px-4">Observed UTC (Immutable)</th>
                        <th className="py-2.5 px-4">Estimated Corrected UTC</th>
                        <th className="py-2.5 px-4">Offset / Uncertainty</th>
                        <th className="py-2.5 px-4">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                      {dashboard.temporal_interpretation.observed_vs_estimated_samples.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-6 px-4 text-slate-400 font-sans">
                            No extracted events or timeline records available yet.
                          </td>
                        </tr>
                      ) : (
                        dashboard.temporal_interpretation.observed_vs_estimated_samples.map((row, idx) => (
                          <tr key={row.timeline_event_id || row.forensic_event_id || idx} className="hover:bg-slate-800/30">
                            <td className="py-2 px-4 text-blue-300">{row.forensic_event_id || row.timeline_event_id}</td>
                            <td className="py-2 px-4 text-slate-300">{row.source_artifact}</td>
                            <td className="py-2 px-4 text-slate-100">{row.observed_timestamp_utc || '—'}</td>
                            <td className="py-2 px-4 text-emerald-300">{row.estimated_corrected_timestamp_utc || 'Not estimated'}</td>
                            <td className="py-2 px-4 text-slate-300">
                              {row.clock_offset_seconds != null ? `${row.clock_offset_seconds}s` : '—'}
                              {row.uncertainty_seconds != null ? ` ±${row.uncertainty_seconds}s` : ''}
                            </td>
                            <td className="py-2 px-4 text-slate-400">{row.timestamp_status}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION E: ML EXPLANATION PANEL                                */}
          {/* ============================================================== */}
          {activeTab === 'ml' && (
            <div className="space-y-6">
              <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2.5">
                <h2 className="text-sm font-semibold text-slate-100">
                  Phase 8 Isolation Forest Interpretation (Advisory Statistical Indicators)
                </h2>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {dashboard.ml_interpretation.methodology_explanation}
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
                  <div className="p-3 rounded bg-[#0D1526] border border-slate-800">
                    <div className="text-[11px] text-slate-400">Scored Records</div>
                    <div className="text-lg font-mono text-slate-100">{dashboard.ml_interpretation.total_predictions_loaded}</div>
                  </div>
                  <div className="p-3 rounded bg-[#0D1526] border border-slate-800">
                    <div className="text-[11px] text-slate-400">High Anomaly</div>
                    <div className="text-lg font-mono text-red-300">{dashboard.ml_interpretation.high_anomaly_count}</div>
                  </div>
                  <div className="p-3 rounded bg-[#0D1526] border border-slate-800">
                    <div className="text-[11px] text-slate-400">Unusual Pattern</div>
                    <div className="text-lg font-mono text-amber-300">{dashboard.ml_interpretation.unusual_pattern_count}</div>
                  </div>
                  <div className="p-3 rounded bg-[#0D1526] border border-slate-800">
                    <div className="text-[11px] text-slate-400">Normal Pattern</div>
                    <div className="text-lg font-mono text-emerald-300">{dashboard.ml_interpretation.normal_pattern_count}</div>
                  </div>
                </div>
              </div>

              {!dashboard.ml_interpretation.has_ml_results ? (
                <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] text-xs text-slate-400">
                  No Phase 8 Isolation Forest predictions exist for this investigation yet.
                </div>
              ) : (
                <div className="space-y-4">
                  {dashboard.ml_interpretation.interpreted_predictions.map((p) => (
                    <div key={p.prediction_id} className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-blue-300">
                          {p.prediction_id} · {p.object_name} ({p.source_artifact})
                        </span>
                        <span className="font-mono text-amber-300">
                          {p.anomaly_classification} · score={p.anomaly_score ?? 'N/A'} · rank=#{p.anomaly_rank ?? '—'}
                        </span>
                      </div>
                      <p className="text-slate-300 leading-relaxed">{p.score_meaning}</p>
                      <div className="text-slate-400">
                        <strong className="text-slate-200">Correlation:</strong> {p.correlation_status} — {p.correlation_summary}
                      </div>
                      {p.top_unusual_features.length > 0 && (
                        <div className="pt-2 border-t border-slate-800/70">
                          <div className="text-[11px] font-semibold text-slate-400 mb-1">Top Contributing / Unusual Features</div>
                          <div className="flex flex-wrap gap-2 font-mono text-[11px]">
                            {p.top_unusual_features.slice(0, 4).map((f, idx) => (
                              <span key={idx} className="px-2 py-1 rounded bg-[#0D1526] border border-slate-800 text-slate-200">
                                {String(f.feature || f.name || 'feature')}: {String(f.value ?? f.z_score ?? f.delta ?? '')}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION F: EVIDENCE GAP EXPLORER                               */}
          {/* ============================================================== */}
          {activeTab === 'gaps' && (
            <div className="space-y-6">
              <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold text-slate-100">Evidence Coverage &amp; Gap Explorer</h2>
                  <p className="text-xs text-slate-400 max-w-2xl">
                    {dashboard.evidence_gap_report.forensic_caution}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={runningGaps}
                  onClick={() => void handleRefreshRecommendations()}
                  className="px-3.5 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white"
                >
                  {runningGaps ? 'Saving...' : 'Persist Gap Recommendations'}
                </button>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                {Object.entries(dashboard.evidence_gap_report.artifact_coverage).map(([k, present]) => (
                  <div key={k} className="p-3 rounded-lg border border-slate-800 bg-[#111B2E] flex items-center justify-between">
                    <span className="font-mono text-slate-300">{k}</span>
                    {present ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="w-4 h-4 text-amber-400" />
                    )}
                  </div>
                ))}
              </div>

              <div className="space-y-3">
                {dashboard.evidence_gap_report.gaps.map((g) => (
                  <div key={g.gap_code} className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100">{g.title}</span>
                      <span
                        className={`font-mono uppercase text-[11px] px-2 py-0.5 rounded border ${
                          g.priority === 'high'
                            ? 'border-red-800 bg-red-950/40 text-red-300'
                            : g.priority === 'medium'
                              ? 'border-amber-800 bg-amber-950/40 text-amber-300'
                              : 'border-slate-700 bg-slate-900 text-slate-300'
                        }`}
                      >
                        {g.priority} priority
                      </span>
                    </div>
                    <p className="text-slate-300">{g.rationale}</p>
                    <p className="text-blue-300">
                      <strong>Recommended Next Step:</strong> {g.suggested_action}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION G: INVESTIGATION SUMMARY                               */}
          {/* ============================================================== */}
          {activeTab === 'summary' && (
            <div className="space-y-6">
              <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Evidence-Grounded Investigation Summary — {dashboard.investigation.case_title}
                  </h2>
                  <p className="text-xs text-slate-400">
                    Case status: <span className="font-mono text-slate-200">{dashboard.investigation.investigation_status}</span> ·
                    Resolution policy: <span className="font-mono text-amber-300">Requires human investigator determination</span>
                    {persistedSummaryId ? ` · Saved as ${persistedSummaryId}` : ''}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={runningSummary}
                  onClick={() => void handlePersistSummary()}
                  className="px-3.5 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white"
                >
                  {runningSummary ? 'Generating...' : 'Generate & Save Snapshot'}
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2">
                  <h3 className="font-semibold text-emerald-300">
                    Completed Modules ({dashboard.live_summary.completed_modules.length})
                  </h3>
                  <ul className="list-disc pl-4 space-y-1 text-slate-300">
                    {dashboard.live_summary.completed_modules.map((m) => (
                      <li key={m}>{m}</li>
                    ))}
                  </ul>
                </div>
                <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2">
                  <h3 className="font-semibold text-amber-300">
                    Pending Modules ({dashboard.live_summary.pending_modules.length})
                  </h3>
                  {dashboard.live_summary.pending_modules.length === 0 ? (
                    <p className="text-slate-400">All Phases 2–10 modules have outputs recorded.</p>
                  ) : (
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {dashboard.live_summary.pending_modules.map((m) => (
                        <li key={m}>{m}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] space-y-3 text-xs">
                <h3 className="font-semibold text-slate-100">Disclosure &amp; Limitations</h3>
                <ul className="list-disc pl-4 space-y-1 text-slate-300">
                  {dashboard.live_summary.limitations.map((l, idx) => (
                    <li key={idx}>{l}</li>
                  ))}
                </ul>
                <div className="pt-2 border-t border-slate-800 font-mono text-[11px] text-slate-400">
                  Grounded source record IDs ({dashboard.live_summary.source_record_ids.length}):{' '}
                  {dashboard.live_summary.source_record_ids.slice(0, 14).join(', ') || 'None yet'}
                </div>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* SECTION H: INVESTIGATOR REVIEW                                 */}
          {/* ============================================================== */}
          {activeTab === 'review' && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-1 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-slate-100">
                  Select Explanation to Adjudicate
                </div>
                <div className="divide-y divide-slate-800/70 text-xs max-h-[480px] overflow-y-auto">
                  {dashboard.recent_explanations.length === 0 ? (
                    <div className="p-4 text-slate-400">No explanations available yet.</div>
                  ) : (
                    dashboard.recent_explanations.map((ex) => (
                      <button
                        key={ex.explanation_id}
                        type="button"
                        onClick={() => void inspectExplanation(ex.explanation_id, 'review')}
                        className={`w-full text-left p-3.5 space-y-1 ${
                          selectedExplanation?.explanation_id === ex.explanation_id
                            ? 'bg-blue-600/15'
                            : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <div className="text-slate-100 font-medium line-clamp-2">{ex.question_text}</div>
                        <div className="font-mono text-[10px] text-slate-400">
                          {ex.explanation_id} · {ex.review_status}
                        </div>
                      </button>
                    ))
                  )}
                </div>
              </div>

              <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-5 text-xs">
                {!selectedExplanation ? (
                  <p className="text-slate-400">Select an AI explanation on the left to record a human investigator review.</p>
                ) : (
                  <>
                    <div className="space-y-1">
                      <div className="font-mono text-blue-300">{selectedExplanation.explanation_id}</div>
                      <h2 className="text-sm font-semibold text-slate-100">{selectedExplanation.question_text}</h2>
                      <p className="text-slate-400">
                        Current Status: <span className="font-mono text-slate-200">{selectedExplanation.review_status}</span>.
                        Recording a review updates ONLY this Phase 11 AI explanation record; underlying Phase 1–10 findings remain immutable.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Review Determination</label>
                        <select
                          value={reviewStatus}
                          onChange={(e) => setReviewStatus(e.target.value)}
                          className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                        >
                          <option value="accepted">Accept Explanation</option>
                          <option value="rejected">Reject Explanation</option>
                          <option value="inconclusive">Mark Inconclusive</option>
                          <option value="pending_review">Return to Pending Review</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">Investigator Name</label>
                        <input
                          type="text"
                          value={reviewerName}
                          onChange={(e) => setReviewerName(e.target.value)}
                          className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        Investigator Rationale Notes (Required for Audit Trail)
                      </label>
                      <textarea
                        rows={4}
                        value={reviewerNotes}
                        onChange={(e) => setReviewerNotes(e.target.value)}
                        placeholder="Document why this AI explanation is accepted, rejected, or inconclusive based on independent verification of raw artifacts..."
                        className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                      />
                    </div>

                    <button
                      type="button"
                      disabled={submittingReview || !reviewerNotes.trim()}
                      onClick={() => void handleSubmitReview()}
                      className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white"
                    >
                      {submittingReview ? 'Recording...' : 'Record Audited Review'}
                    </button>

                    <div className="pt-4 border-t border-slate-800 space-y-2">
                      <h3 className="font-semibold text-slate-200">
                        Immutable Review History ({selectedExplanation.review_history.length})
                      </h3>
                      {selectedExplanation.review_history.length === 0 ? (
                        <p className="text-slate-400">No investigator reviews recorded yet.</p>
                      ) : (
                        <div className="space-y-2">
                          {selectedExplanation.review_history.map((h, i) => (
                            <div key={i} className="p-3 rounded bg-[#0D1526] border border-slate-800 space-y-1">
                              <div className="flex justify-between font-mono text-[11px] text-slate-400">
                                <span>
                                  {h.previous_status} → <strong className="text-slate-100">{h.new_status}</strong> by {h.reviewer_name}
                                </span>
                                <span>{h.reviewed_at}</span>
                              </div>
                              <p className="text-slate-300">{h.reviewer_notes}</p>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
