import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Database,
  FileSearch,
  GitMerge,
  HardDrive,
  Play,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigation_status?: string;
}

interface NTFSEvidenceItem {
  evidence_id: string;
  original_filename: string;
  evidence_category: string;
  artifact_type: string;
  verification_status: string;
  sha256_hash: string;
  uploaded_at: string;
}

interface NTFSRun {
  run_id: string;
  investigation_id: string;
  status: string;
  discrepancy_threshold_seconds: number;
  large_discrepancy_threshold_seconds: number;
  tunneling_window_seconds: number;
  repeated_metadata_threshold: number;
  correlation_tolerance_seconds: number;
  mft_records_analyzed: number;
  usn_records_analyzed: number;
  logfile_records_analyzed: number;
  findings_count: number;
  suspicious_count: number;
  strong_indicator_count: number;
  correlations_count: number;
  artifact_coverage: Record<string, unknown>;
  limitations: string;
  actor: string;
  started_at: string;
  completed_at: string;
}

interface RuleResultItem {
  rule_result_id: string;
  rule_id: string;
  rule_name: string;
  description: string;
  required_artifacts: string[];
  available_artifacts: string[];
  status: string;
  classification: string;
  classification_label: string;
  records_evaluated: number;
  findings_triggered: number;
  conditions_summary: string;
  limitations: string;
}

interface SIFNComparisonItem {
  entry_key: string;
  file_name: string;
  file_path: string;
  entry_number: string;
  sequence_number: string;
  evidence_id: string | null;
  si_timestamps: Record<string, string | null>;
  fn_timestamps: Record<string, string | null>;
  si_fn_differences_seconds: Record<string, number | null>;
  has_si: boolean;
  has_fn: boolean;
  is_likely_file_copy: boolean;
  is_likely_normal_edit: boolean;
  is_possible_tunneling: boolean;
  is_likely_rename_or_move: boolean;
  zero_subsecond_si_fields: string[];
  suspicious_discrepancy_flags: string[];
  chronological_inconsistencies: string[];
  outside_supported_clock_period: boolean;
  alternative_explanations: string[];
  limitations: string[];
}

interface USNRecordItem {
  event_id: string;
  evidence_id: string | null;
  usn_record_id: string;
  timestamp_utc: string;
  file_name: string;
  file_path: string;
  file_reference: string;
  sequence_number: string;
  reason_flags: string[];
  has_basic_info_change: boolean;
  is_metadata_only_change: boolean;
  context_classification: string;
  context_explanation: string;
}

interface LogFileRecordItem {
  event_id: string;
  evidence_id: string | null;
  lsn: string;
  transaction_id: string;
  timestamp_utc: string;
  file_name: string;
  file_reference: string;
  attribute_type: string;
  redo_operation: string;
  undo_operation: string;
  is_timestamp_modification_indicator: boolean;
  is_si_resident_update: boolean;
  pattern_summary: string;
}

interface NTFSFinding {
  finding_id: string;
  run_id: string;
  investigation_id: string;
  evidence_id: string | null;
  rule_id: string;
  rule_name: string;
  classification: string;
  classification_label: string;
  severity: string;
  severity_label: string;
  confidence_level: string;
  confidence_rationale: string;
  file_name: string;
  file_path: string;
  file_reference: string;
  sequence_number: string;
  summary: string;
  finding_fingerprint: string;
  supporting_artifacts: string[];
  supporting_record_ids: string[];
  supporting_event_ids: string[];
  supporting_anchor_ids: string[];
  supporting_boundary_ids: string[];
  timestamps_compared: Record<string, unknown>;
  calculated_difference_seconds: number | null;
  explanation: Record<string, unknown>;
  alternative_explanations: string[];
  limitations: string;
  review_status: string;
  review_status_label: string;
  reviewer_notes: string;
  created_at: string;
  updated_at: string;
}

interface NTFSCorrelation {
  correlation_id: string;
  run_id: string;
  file_name: string;
  file_reference: string;
  sequence_number: string;
  source_artifact_a: string;
  source_record_a: string;
  source_artifact_b: string;
  source_record_b: string;
  correlation_method: string;
  time_tolerance_seconds: number;
  time_delta_seconds: number | null;
  supporting_fields: Record<string, unknown>;
  confidence_level: string;
  confidence_explanation: string;
  limitations: string;
  independent_sources_count: number;
}

interface NTFSReviewRecord {
  review_id: number;
  finding_id: string;
  investigation_id: string;
  previous_status: string;
  new_status: string;
  new_status_label: string;
  reviewer: string;
  reason: string;
  reviewed_at: string;
}

interface NTFSSummaryResponse {
  investigation_id: string | null;
  has_analysis: boolean;
  run: NTFSRun | null;
  available_ntfs_evidence: NTFSEvidenceItem[];
  artifact_coverage: Record<string, unknown>;
  counts: {
    total_findings: number;
    by_classification: Record<string, number>;
    by_severity: Record<string, number>;
    by_review_status: Record<string, number>;
  };
  rule_results: RuleResultItem[];
  si_fn_comparisons: SIFNComparisonItem[];
  usn_records: USNRecordItem[];
  usn_reason_distribution: Record<string, number>;
  logfile_records: LogFileRecordItem[];
  limitations: string[];
}

interface NTFSFindingDetailResponse {
  finding: NTFSFinding;
  related_correlations: NTFSCorrelation[];
  reviews: NTFSReviewRecord[];
}

interface Props {
  onNavigateToExtraction?: () => void;
  onDataMutated?: () => Promise<void> | void;
}

type SectionTab = 'dashboard' | 'si_fn' | 'usn' | 'logfile' | 'findings' | 'review';

const EXPLANATION_SECTIONS: Array<[string, string]> = [
  ['1_what_was_detected', '1. What Was Detected'],
  ['2_supporting_ntfs_artifacts', '2. Supporting NTFS Artifacts'],
  ['3_exact_source_records', '3. Exact Source Records'],
  ['4_timestamps_compared', '4. Timestamps Compared'],
  ['5_calculated_difference', '5. Calculated Difference'],
  ['6_detection_rule_applied', '6. Detection Rule Applied'],
  ['7_why_pattern_is_suspicious', '7. Why Pattern Is Suspicious / Notable'],
  ['8_alternative_explanations', '8. Legitimate Alternative Explanations'],
  ['9_phase5_anchor_assessment', '9. Phase 5 Time-Anchor Assessment'],
  ['10_phase6_boundary_assessment', '10. Phase 6 Clock-Boundary Assessment'],
  ['11_additional_evidence_needed', '11. Additional Evidence Needed'],
  ['12_what_cannot_be_concluded', '12. What Cannot Be Concluded'],
];

function formatDelta(sec: number | null | undefined): string {
  if (sec === null || sec === undefined || Number.isNaN(sec)) return '—';
  const sign = sec >= 0 ? '+' : '-';
  const abs = Math.abs(sec);
  if (abs >= 86400) {
    return `${sign}${(abs / 86400).toFixed(2)}d (${sign}${abs.toFixed(1)}s)`;
  }
  if (abs >= 3600) {
    return `${sign}${(abs / 3600).toFixed(2)}h (${sign}${abs.toFixed(1)}s)`;
  }
  return `${sign}${abs.toFixed(2)}s`;
}

function severityTextColor(sev: string): string {
  switch (sev) {
    case 'critical':
      return 'text-red-400';
    case 'high':
      return 'text-amber-400';
    case 'medium':
      return 'text-yellow-300';
    case 'low':
      return 'text-sky-300';
    default:
      return 'text-slate-400';
  }
}

function classificationTextColor(cls: string): string {
  switch (cls) {
    case 'strong_cross_artifact_indicator':
      return 'text-red-300';
    case 'suspicious_timestamp_pattern':
      return 'text-amber-300';
    case 'informational_indicator':
      return 'text-sky-300';
    case 'insufficient_evidence':
      return 'text-slate-400';
    case 'analysis_error':
      return 'text-rose-400';
    default:
      return 'text-emerald-400';
  }
}

function reviewStatusTextColor(status: string): string {
  switch (status) {
    case 'accepted_indicator':
      return 'text-emerald-400';
    case 'rejected_indicator':
      return 'text-slate-400';
    case 'under_review':
      return 'text-blue-300';
    case 'inconclusive':
      return 'text-amber-300';
    default:
      return 'text-slate-300';
  }
}

export default function NTFSAnalysisView({ onNavigateToExtraction, onDataMutated }: Props) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [runs, setRuns] = useState<NTFSRun[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<SectionTab>('dashboard');

  const [summary, setSummary] = useState<NTFSSummaryResponse | null>(null);
  const [findings, setFindings] = useState<NTFSFinding[]>([]);
  const [correlations, setCorrelations] = useState<NTFSCorrelation[]>([]);

  const [selectedFindingId, setSelectedFindingId] = useState<string>('');
  const [findingDetail, setFindingDetail] = useState<NTFSFindingDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);

  const [loading, setLoading] = useState<boolean>(false);
  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Run threshold controls
  const [showThresholds, setShowThresholds] = useState<boolean>(false);
  const [discrepancyThreshold, setDiscrepancyThreshold] = useState<number>(300);
  const [largeDiscrepancyThreshold, setLargeDiscrepancyThreshold] = useState<number>(86400);
  const [tunnelingWindow, setTunnelingWindow] = useState<number>(15);
  const [repeatedMetadataThreshold, setRepeatedMetadataThreshold] = useState<number>(3);
  const [correlationTolerance, setCorrelationTolerance] = useState<number>(300);

  // Explorer filters
  const [mftSearch, setMftSearch] = useState<string>('');
  const [mftOnlyFlagged, setMftOnlyFlagged] = useState<boolean>(false);
  const [expandedMftKey, setExpandedMftKey] = useState<string | null>(null);

  const [usnSearch, setUsnSearch] = useState<string>('');
  const [usnOnlyBasicInfo, setUsnOnlyBasicInfo] = useState<boolean>(false);
  const [usnOnlyIsolated, setUsnOnlyIsolated] = useState<boolean>(false);

  const [logSearch, setLogSearch] = useState<string>('');
  const [logOnlyIndicators, setLogOnlyIndicators] = useState<boolean>(false);

  // Finding filters
  const [ruleFilter, setRuleFilter] = useState<string>('');
  const [clsFilter, setClsFilter] = useState<string>('');
  const [sevFilter, setSevFilter] = useState<string>('');
  const [revFilter, setRevFilter] = useState<string>('');
  const [findingSearch, setFindingSearch] = useState<string>('');

  // Investigator review form
  const [reviewStatusInput, setReviewStatusInput] = useState<string>('under_review');
  const [reviewerName, setReviewerName] = useState<string>('Lead Forensic Examiner');
  const [reviewReason, setReviewReason] = useState<string>('');
  const [submittingReview, setSubmittingReview] = useState<boolean>(false);

  const loadInvestigations = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations');
      const data = await res.json();
      const list = (data.investigations || []) as InvestigationOption[];
      setInvestigations(list);
      setSelectedInvId((prev) => prev || (list[0]?.investigation_id ?? ''));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load investigations');
    }
  }, []);

  const loadCaseNTFSData = useCallback(
    async (invId: string, runIdOverride?: string) => {
      if (!invId) return;
      setLoading(true);
      setError(null);
      try {
        const runsRes = await fetch(`/api/ntfs-analysis/runs?investigation_id=${encodeURIComponent(invId)}`);
        const runsData = await runsRes.json();
        const runList = (runsData.runs || []) as NTFSRun[];
        setRuns(runList);

        const effectiveRunId =
          runIdOverride !== undefined
            ? runIdOverride
            : runList.some((r) => r.run_id === selectedRunId)
              ? selectedRunId
              : (runList[0]?.run_id ?? '');

        if (effectiveRunId !== selectedRunId) {
          setSelectedRunId(effectiveRunId);
        }

        const qs = new URLSearchParams({ investigation_id: invId });
        if (effectiveRunId) qs.set('run_id', effectiveRunId);

        const findingQs = new URLSearchParams(qs);
        if (ruleFilter) findingQs.set('rule_id', ruleFilter);
        if (clsFilter) findingQs.set('classification', clsFilter);
        if (sevFilter) findingQs.set('severity', sevFilter);
        if (revFilter) findingQs.set('review_status', revFilter);
        if (findingSearch.trim()) findingQs.set('search', findingSearch.trim());

        const [sumRes, findRes, corrRes] = await Promise.all([
          fetch(`/api/ntfs-analysis/summary?${qs.toString()}`),
          fetch(`/api/ntfs-analysis/findings?${findingQs.toString()}`),
          fetch(`/api/ntfs-analysis/correlations?${qs.toString()}`),
        ]);

        const [sumJson, findJson, corrJson] = await Promise.all([
          sumRes.json(),
          findRes.json(),
          corrRes.json(),
        ]);

        if (!sumRes.ok) throw new Error(sumJson.error || 'Failed to load NTFS summary');
        setSummary(sumJson as NTFSSummaryResponse);
        const fList = (findJson.findings || []) as NTFSFinding[];
        setFindings(fList);
        setCorrelations((corrJson.correlations || []) as NTFSCorrelation[]);

        if (fList.length > 0) {
          setSelectedFindingId((prev) =>
            fList.some((f) => f.finding_id === prev) ? prev : fList[0].finding_id
          );
        } else {
          setSelectedFindingId('');
          setFindingDetail(null);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load NTFS analysis records');
      } finally {
        setLoading(false);
      }
    },
    [selectedRunId, ruleFilter, clsFilter, sevFilter, revFilter, findingSearch]
  );

  const loadFindingDetail = useCallback(
    async (findingId: string, invId: string) => {
      if (!findingId || !invId) {
        setFindingDetail(null);
        return;
      }
      setDetailLoading(true);
      try {
        const res = await fetch(
          `/api/ntfs-analysis/findings/${encodeURIComponent(findingId)}?investigation_id=${encodeURIComponent(invId)}`
        );
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || 'Failed to load finding detail');
        const detail = json as NTFSFindingDetailResponse;
        setFindingDetail(detail);
        setReviewStatusInput(detail.finding.review_status || 'under_review');
        setReviewReason(detail.finding.reviewer_notes || '');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load finding details');
      } finally {
        setDetailLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    if (selectedInvId) {
      void loadCaseNTFSData(selectedInvId);
    }
  }, [selectedInvId, loadCaseNTFSData]);

  useEffect(() => {
    if (selectedFindingId && selectedInvId) {
      void loadFindingDetail(selectedFindingId, selectedInvId);
    }
  }, [selectedFindingId, selectedInvId, loadFindingDetail]);

  const handleRunAnalysis = async () => {
    if (!selectedInvId) return;
    setRunning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch('/api/ntfs-analysis/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedInvId,
          discrepancy_threshold_seconds: discrepancyThreshold,
          large_discrepancy_threshold_seconds: largeDiscrepancyThreshold,
          tunneling_window_seconds: tunnelingWindow,
          repeated_metadata_threshold: repeatedMetadataThreshold,
          correlation_tolerance_seconds: correlationTolerance,
          actor: reviewerName.trim() || 'investigator',
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || 'NTFS analysis execution failed');
      }
      const newRun = json.run as NTFSRun;
      setNotice(
        `Completed NTFS run ${newRun.run_id}: ${newRun.mft_records_analyzed} MFT, ${newRun.usn_records_analyzed} USN, ${newRun.logfile_records_analyzed} LogFile record(s) analyzed; ${newRun.findings_count} finding(s) recorded.`
      );
      setSelectedRunId(newRun.run_id);
      await loadCaseNTFSData(selectedInvId, newRun.run_id);
      if (onDataMutated) await onDataMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute NTFS manipulation analysis');
    } finally {
      setRunning(false);
    }
  };

  const handleSubmitReview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFindingId || !selectedInvId) return;
    setSubmittingReview(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/ntfs-analysis/findings/${encodeURIComponent(selectedFindingId)}/review`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedInvId,
          review_status: reviewStatusInput,
          reason: reviewReason,
          reviewer: reviewerName.trim() || 'investigator',
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || 'Failed to record investigator review');
      }
      setNotice(`Recorded investigator review (${reviewStatusInput}) for ${selectedFindingId}.`);
      await loadFindingDetail(selectedFindingId, selectedInvId);
      await loadCaseNTFSData(selectedInvId, selectedRunId);
      if (onDataMutated) await onDataMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit review');
    } finally {
      setSubmittingReview(false);
    }
  };

  const filteredMft = useMemo(() => {
    const items = summary?.si_fn_comparisons || [];
    const q = mftSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (
        mftOnlyFlagged &&
        item.suspicious_discrepancy_flags.length === 0 &&
        item.chronological_inconsistencies.length === 0 &&
        item.zero_subsecond_si_fields.length === 0 &&
        !item.is_possible_tunneling
      ) {
        return false;
      }
      if (!q) return true;
      return (
        item.file_name.toLowerCase().includes(q) ||
        item.file_path.toLowerCase().includes(q) ||
        item.entry_number.toLowerCase().includes(q)
      );
    });
  }, [summary, mftSearch, mftOnlyFlagged]);

  const filteredUsn = useMemo(() => {
    const items = summary?.usn_records || [];
    const q = usnSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (usnOnlyBasicInfo && !item.has_basic_info_change) return false;
      if (usnOnlyIsolated && !item.is_metadata_only_change) return false;
      if (!q) return true;
      return (
        item.file_name.toLowerCase().includes(q) ||
        item.file_reference.toLowerCase().includes(q) ||
        item.usn_record_id.toLowerCase().includes(q) ||
        item.reason_flags.some((f) => f.toLowerCase().includes(q))
      );
    });
  }, [summary, usnSearch, usnOnlyBasicInfo, usnOnlyIsolated]);

  const filteredLog = useMemo(() => {
    const items = summary?.logfile_records || [];
    const q = logSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (logOnlyIndicators && !item.is_timestamp_modification_indicator && !item.is_si_resident_update) {
        return false;
      }
      if (!q) return true;
      return (
        item.lsn.toLowerCase().includes(q) ||
        item.transaction_id.toLowerCase().includes(q) ||
        item.file_reference.toLowerCase().includes(q) ||
        item.attribute_type.toLowerCase().includes(q) ||
        item.redo_operation.toLowerCase().includes(q)
      );
    });
  }, [summary, logSearch, logOnlyIndicators]);

  const usnReasonEntries = useMemo(() => {
    const dist = summary?.usn_reason_distribution || {};
    return Object.entries(dist).sort((a, b) => b[1] - a[1]);
  }, [summary]);

  const maxReasonCount = usnReasonEntries.length > 0 ? usnReasonEntries[0][1] : 1;

  const coverage = (summary?.artifact_coverage || {}) as Record<string, unknown>;
  const activeRun = summary?.run ?? null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="text-xs font-mono text-blue-400">
            Phase 7 · Oh, Lee &amp; Hwang (2024) · Parsed NTFS CSV &amp; Cross-Artifact Correlation
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            NTFS Timestamp Manipulation Detection
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Explainable 10-rule analysis across <span className="font-mono text-slate-300">$MFT</span> ($SI vs $FN),{' '}
            <span className="font-mono text-slate-300">$UsnJrnl</span>,{' '}
            <span className="font-mono text-slate-300">$LogFile</span> CSV exports, Phase 5 time anchors, and Phase 6
            temporal boundaries. Indicators require independent forensic corroboration and are never standalone proof.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setShowThresholds((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 bg-[#111B2E] hover:bg-slate-800/80 text-xs font-medium text-slate-200 transition-colors"
          >
            <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Thresholds</span>
          </button>
          <button
            type="button"
            onClick={() => void loadCaseNTFSData(selectedInvId)}
            disabled={loading || !selectedInvId}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 bg-[#111B2E] hover:bg-slate-800/80 disabled:opacity-50 text-xs font-medium text-slate-200 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => void handleRunAnalysis()}
            disabled={running || !selectedInvId}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{running ? 'Running NTFS Rules…' : 'Run NTFS Analysis'}</span>
          </button>
        </div>
      </section>

      {/* Case & Run Selector Bar */}
      <section className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-400">Active Investigation</span>
            <select
              value={selectedInvId}
              onChange={(e) => {
                setSelectedInvId(e.target.value);
                setSelectedRunId('');
              }}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
            >
              {investigations.length === 0 && <option value="">No investigations registered</option>}
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.investigation_id} — {inv.case_title}
                </option>
              ))}
            </select>
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-400">Analysis Run Snapshot</span>
            <select
              value={selectedRunId}
              onChange={(e) => {
                setSelectedRunId(e.target.value);
                void loadCaseNTFSData(selectedInvId, e.target.value);
              }}
              disabled={runs.length === 0}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500 disabled:opacity-50"
            >
              {runs.length === 0 && <option value="">No NTFS analysis runs yet</option>}
              {runs.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {r.run_id} · {r.completed_at} · {r.findings_count} finding(s)
                </option>
              ))}
            </select>
          </label>
        </div>

        {showThresholds && (
          <div className="pt-4 border-t border-slate-800 grid grid-cols-2 md:grid-cols-5 gap-3">
            <label className="block space-y-1">
              <span className="text-[11px] text-slate-400">SI/FN Discrepancy (s)</span>
              <input
                type="number"
                min={1}
                value={discrepancyThreshold}
                onChange={(e) => setDiscrepancyThreshold(Number(e.target.value) || 300)}
                className="w-full px-2.5 py-1.5 rounded bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-[11px] text-slate-400">Large Discrepancy (s)</span>
              <input
                type="number"
                min={60}
                value={largeDiscrepancyThreshold}
                onChange={(e) => setLargeDiscrepancyThreshold(Number(e.target.value) || 86400)}
                className="w-full px-2.5 py-1.5 rounded bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-[11px] text-slate-400">Tunneling Window (s)</span>
              <input
                type="number"
                min={0}
                value={tunnelingWindow}
                onChange={(e) => setTunnelingWindow(Number(e.target.value) || 15)}
                className="w-full px-2.5 py-1.5 rounded bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-[11px] text-slate-400">Metadata Burst Count</span>
              <input
                type="number"
                min={2}
                value={repeatedMetadataThreshold}
                onChange={(e) => setRepeatedMetadataThreshold(Number(e.target.value) || 3)}
                className="w-full px-2.5 py-1.5 rounded bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-[11px] text-slate-400">Correlation Tolerance (s)</span>
              <input
                type="number"
                min={0}
                value={correlationTolerance}
                onChange={(e) => setCorrelationTolerance(Number(e.target.value) || 300)}
                className="w-full px-2.5 py-1.5 rounded bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </label>
          </div>
        )}
      </section>

      {error && (
        <div role="alert" className="p-4 rounded-lg border border-red-900/70 bg-red-950/30 text-xs text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="p-4 rounded-lg border border-emerald-900/70 bg-emerald-950/25 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Navigation Tabs (Sections A–F) */}
      <div className="flex flex-wrap items-center gap-1 border-b border-slate-800 pb-2" role="tablist">
        {(
          [
            ['dashboard', 'A. Analysis Dashboard', HardDrive],
            ['si_fn', `B. $SI vs $FN (${summary?.si_fn_comparisons.length ?? 0})`, FileSearch],
            ['usn', `C. USN Explorer (${summary?.usn_records.length ?? 0})`, Database],
            ['logfile', `D. LogFile Explorer (${summary?.logfile_records.length ?? 0})`, Database],
            ['findings', `E. Findings & Correlations (${summary?.counts.total_findings ?? 0})`, GitMerge],
            ['review', 'F. Investigator Review', ClipboardCheck],
          ] as Array<[SectionTab, string, typeof HardDrive]>
        ).map(([tabKey, label, Icon]) => {
          const active = activeTab === tabKey;
          return (
            <button
              key={tabKey}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveTab(tabKey)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium transition-colors ${
                active
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/40'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{label}</span>
            </button>
          );
        })}
      </div>

      {/* SECTION A: ANALYSIS DASHBOARD */}
      {activeTab === 'dashboard' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              {
                label: 'Unique $MFT Entries',
                value: activeRun?.mft_records_analyzed ?? 0,
                sub: `${Number(coverage.mft_entries_with_both_si_fn ?? 0)} with both $SI & $FN`,
              },
              {
                label: 'Journal Records Analyzed',
                value: (activeRun?.usn_records_analyzed ?? 0) + (activeRun?.logfile_records_analyzed ?? 0),
                sub: `${activeRun?.usn_records_analyzed ?? 0} USN · ${activeRun?.logfile_records_analyzed ?? 0} LogFile`,
              },
              {
                label: 'Detection Findings',
                value: summary?.counts.total_findings ?? 0,
                sub: `${summary?.counts.by_classification.suspicious_timestamp_pattern ?? 0} suspicious · ${summary?.counts.by_classification.informational_indicator ?? 0} info`,
              },
              {
                label: 'Strong Cross-Artifact Indicators',
                value: summary?.counts.by_classification.strong_cross_artifact_indicator ?? 0,
                sub: `${activeRun?.correlations_count ?? 0} cross-artifact link(s)`,
              },
            ].map((kpi) => (
              <div key={kpi.label} className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-2">
                <div className="text-xs text-slate-400">{kpi.label}</div>
                <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">{kpi.value}</div>
                <div className="text-[11px] font-mono text-slate-500">{kpi.sub}</div>
              </div>
            ))}
          </div>

          {/* Artifact Coverage & Provenance */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Artifact Coverage &amp; Provenance</h2>
                <span className="text-[11px] font-mono text-slate-400">Parsed CSV Mode</span>
              </div>
              <dl className="divide-y divide-slate-800/70 text-xs">
                {[
                  ['$MFT Parsed CSV ($SI / $FN)', Boolean(coverage.has_mft_csv), `${Number(coverage.mft_unique_entries ?? 0)} unique entries`],
                  ['$UsnJrnl Parsed CSV', Boolean(coverage.has_usn_csv), `${Number(coverage.usn_unique_records ?? 0)} records`],
                  ['$LogFile Parsed CSV', Boolean(coverage.has_logfile_csv), `${Number(coverage.logfile_unique_records ?? 0)} records`],
                  ['Phase 5 External Time Anchors', Boolean(coverage.has_phase5_anchors), `${Number(coverage.phase5_valid_anchors ?? 0)} valid anchor(s)`],
                  ['Phase 6 Temporal Boundaries / Model', Boolean(coverage.has_phase6_temporal_model), `${Number(coverage.phase6_boundaries ?? 0)} boundary(ies) · ${Number(coverage.phase6_supported_segments ?? 0)} segment(s)`],
                  ['Raw Binary NTFS Cluster Parsing', false, 'Not performed (CSV exports only)'],
                ].map(([label, present, detail]) => (
                  <div key={String(label)} className="px-5 py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-slate-300">{String(label)}</dt>
                    <dd className="font-mono text-right">
                      <span className={present ? 'text-emerald-400' : 'text-slate-500'}>
                        {present ? 'Available' : 'Unavailable'}
                      </span>
                      <span className="text-slate-600 mx-1.5">·</span>
                      <span className="text-slate-400">{String(detail)}</span>
                    </dd>
                  </div>
                ))}
              </dl>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Registered NTFS Evidence Files</h2>
                {onNavigateToExtraction && (
                  <button
                    type="button"
                    onClick={onNavigateToExtraction}
                    className="text-xs text-blue-400 hover:text-blue-300"
                  >
                    Open Extraction
                  </button>
                )}
              </div>
              <div className="p-4">
                {summary && summary.available_ntfs_evidence.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="py-2 pr-3 font-medium">File</th>
                          <th className="py-2 pr-3 font-medium">Category</th>
                          <th className="py-2 font-medium text-right">SHA-256 Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {summary.available_ntfs_evidence.map((ev) => (
                          <tr key={ev.evidence_id}>
                            <td className="py-2 pr-3 text-slate-200 font-mono truncate max-w-[180px]">
                              {ev.original_filename}
                            </td>
                            <td className="py-2 pr-3 text-slate-400 font-mono">
                              {ev.evidence_category || ev.artifact_type}
                            </td>
                            <td className="py-2 text-right font-mono text-emerald-400">
                              {ev.verification_status}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-xs text-slate-400 leading-relaxed">
                    No parsed NTFS CSV evidence files (<span className="font-mono">ntfs_mft_csv</span>,{' '}
                    <span className="font-mono">ntfs_usn_csv</span>,{' '}
                    <span className="font-mono">ntfs_logfile_csv</span>) are registered for this case yet. Upload and
                    extract NTFS CSV artifacts in Phases 3–4, then click <strong>Run NTFS Analysis</strong>.
                  </p>
                )}
              </div>
            </div>
          </div>

          {/* 10-Rule Execution Matrix */}
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Rule Execution Summary (NTFS-001 to NTFS-010)</h2>
              <span className="text-xs font-mono text-slate-400">
                {summary?.rule_results.length ?? 0} rules tracked
              </span>
            </div>
            {summary && summary.rule_results.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-4 font-medium w-24">Rule ID</th>
                      <th className="py-2.5 px-4 font-medium">Rule Name</th>
                      <th className="py-2.5 px-4 font-medium">Status</th>
                      <th className="py-2.5 px-4 font-medium">Classification</th>
                      <th className="py-2.5 px-4 font-medium text-right">Evaluated</th>
                      <th className="py-2.5 px-4 font-medium text-right">Triggered</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {summary.rule_results.map((r) => (
                      <tr key={r.rule_result_id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-4 font-mono text-blue-300">{r.rule_id}</td>
                        <td className="py-2.5 px-4">
                          <div className="text-slate-200 font-medium">{r.rule_name}</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">{r.limitations}</div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-300">{r.status}</td>
                        <td className={`py-2.5 px-4 font-mono ${classificationTextColor(r.classification)}`}>
                          {r.classification_label}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                          {r.records_evaluated}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-100">
                          {r.findings_triggered}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-5 text-xs text-slate-400">
                Execute an NTFS analysis run above to populate rule evaluations across NTFS-001 through NTFS-010.
              </div>
            )}
          </div>

          {/* Limitations Disclosure */}
          {summary && summary.limitations.length > 0 && (
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-4 space-y-1.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
                <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Forensic Scope &amp; Methodological Limitations</span>
              </div>
              {summary.limitations.map((lim, idx) => (
                <p key={idx} className="text-xs text-slate-400 leading-relaxed">
                  {lim}
                </p>
              ))}
            </div>
          )}
        </div>
      )}

      {/* SECTION B: SI / FN COMPARISON */}
      {activeTab === 'si_fn' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              type="text"
              value={mftSearch}
              onChange={(e) => setMftSearch(e.target.value)}
              placeholder="Filter by file name, path, or MFT reference…"
              className="w-full sm:w-80 px-3 py-2 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={mftOnlyFlagged}
                onChange={(e) => setMftOnlyFlagged(e.target.checked)}
                className="rounded border-slate-600 bg-[#0A1120]"
              />
              <span>Show only entries with discrepancies / notes</span>
            </label>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            {filteredMft.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-3 w-8" />
                      <th className="py-2.5 px-3 font-medium">File &amp; MFT Ref</th>
                      <th className="py-2.5 px-3 font-medium">$SI Created</th>
                      <th className="py-2.5 px-3 font-medium">$FN Created</th>
                      <th className="py-2.5 px-3 font-medium text-right">Δ Created (SI−FN)</th>
                      <th className="py-2.5 px-3 font-medium text-right">Δ Modified (SI−FN)</th>
                      <th className="py-2.5 px-3 font-medium">Indicators / Context</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredMft.map((row) => {
                      const isExpanded = expandedMftKey === row.entry_key;
                      const createdDelta = row.si_fn_differences_seconds?.created;
                      const modDelta = row.si_fn_differences_seconds?.modified;
                      const benignNotes: string[] = [];
                      if (row.is_likely_file_copy) benignNotes.push('likely_file_copy');
                      if (row.is_likely_normal_edit) benignNotes.push('likely_normal_edit');
                      if (row.is_likely_rename_or_move) benignNotes.push('likely_rename_or_move');
                      return (
                        <tr key={row.entry_key} className="align-top">
                          <td className="py-2.5 px-3">
                            <button
                              type="button"
                              aria-label="Toggle timestamp details"
                              onClick={() => setExpandedMftKey(isExpanded ? null : row.entry_key)}
                              className="text-slate-400 hover:text-slate-100"
                            >
                              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            </button>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="font-mono text-slate-100">{row.file_name || '(unnamed)'}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              Ref {row.entry_number || '—'} · Seq {row.sequence_number || '—'}
                            </div>
                            {isExpanded && (
                              <div className="mt-3 pt-3 border-t border-slate-800 space-y-2 text-[11px]">
                                <div className="font-mono text-slate-400">Path: {row.file_path || '—'}</div>
                                <div className="grid grid-cols-2 gap-3 font-mono">
                                  <div>
                                    <div className="text-slate-400 mb-1">$STANDARD_INFORMATION</div>
                                    <div>C: {row.si_timestamps?.created || '—'}</div>
                                    <div>M: {row.si_timestamps?.modified || '—'}</div>
                                    <div>A: {row.si_timestamps?.accessed || '—'}</div>
                                    <div>E: {row.si_timestamps?.entry_modified || '—'}</div>
                                  </div>
                                  <div>
                                    <div className="text-slate-400 mb-1">$FILE_NAME</div>
                                    <div>C: {row.fn_timestamps?.created || '—'}</div>
                                    <div>M: {row.fn_timestamps?.modified || '—'}</div>
                                    <div>A: {row.fn_timestamps?.accessed || '—'}</div>
                                    <div>E: {row.fn_timestamps?.entry_modified || '—'}</div>
                                  </div>
                                </div>
                                {row.outside_supported_clock_period && (
                                  <div className="text-sky-300">
                                    Phase 6 Context: Outside supported clock-model period (extrapolation withheld).
                                  </div>
                                )}
                                {row.alternative_explanations.length > 0 && (
                                  <div className="text-slate-300">
                                    Alternatives: {row.alternative_explanations.join(' | ')}
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                            {row.si_timestamps?.created || '—'}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                            {row.fn_timestamps?.created || '—'}
                          </td>
                          <td
                            className={`py-2.5 px-3 font-mono tabular-nums text-right whitespace-nowrap ${
                              createdDelta !== null && createdDelta !== undefined && createdDelta < -300
                                ? 'text-amber-300'
                                : 'text-slate-300'
                            }`}
                          >
                            {formatDelta(createdDelta)}
                          </td>
                          <td
                            className={`py-2.5 px-3 font-mono tabular-nums text-right whitespace-nowrap ${
                              modDelta !== null && modDelta !== undefined && modDelta < -300
                                ? 'text-amber-300'
                                : 'text-slate-300'
                            }`}
                          >
                            {formatDelta(modDelta)}
                          </td>
                          <td className="py-2.5 px-3 text-[11px] font-mono text-slate-300 space-y-0.5">
                            {row.suspicious_discrepancy_flags.length > 0 && (
                              <div className="text-amber-300">{row.suspicious_discrepancy_flags.join(' · ')}</div>
                            )}
                            {row.chronological_inconsistencies.length > 0 && (
                              <div className="text-red-300">{row.chronological_inconsistencies.join(' · ')}</div>
                            )}
                            {row.zero_subsecond_si_fields.length > 0 && (
                              <div className="text-sky-300">zeroed_subsec: {row.zero_subsecond_si_fields.join(', ')}</div>
                            )}
                            {row.is_possible_tunneling && (
                              <div className="text-emerald-400">tunneling_candidate</div>
                            )}
                            {benignNotes.length > 0 && (
                              <div className="text-slate-400">{benignNotes.join(' · ')}</div>
                            )}
                            {!row.has_fn && <div className="text-slate-500">FN missing</div>}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-6 text-xs text-slate-400">
                No $MFT $SI/$FN comparison records match the current filter.
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION C: USN JOURNAL EXPLORER */}
      {activeTab === 'usn' && (
        <div className="space-y-4">
          <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">$UsnJrnl Reason Flag Distribution</h2>
              <span className="text-[11px] font-mono text-slate-400">
                Source: Parsed USN CSV · Raw binary journal parsing: No
              </span>
            </div>
            {usnReasonEntries.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-2">
                {usnReasonEntries.slice(0, 12).map(([flag, count]) => (
                  <div key={flag} className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className={flag === 'BASIC_INFO_CHANGE' ? 'text-amber-300' : 'text-slate-300'}>
                        {flag}
                      </span>
                      <span className="tabular-nums text-slate-400">{count}</span>
                    </div>
                    <div className="h-1.5 rounded bg-slate-800 overflow-hidden">
                      <div
                        className={flag === 'BASIC_INFO_CHANGE' ? 'h-full bg-amber-400/80' : 'h-full bg-blue-500/70'}
                        style={{ width: `${Math.max(4, Math.round((count / maxReasonCount) * 100))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-400">No $UsnJrnl CSV records available for this run.</p>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              type="text"
              value={usnSearch}
              onChange={(e) => setUsnSearch(e.target.value)}
              placeholder="Filter USN records by filename, ref, USN ID, or flag…"
              className="w-full sm:w-80 px-3 py-2 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <div className="flex items-center gap-4 text-xs text-slate-300">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={usnOnlyBasicInfo}
                  onChange={(e) => setUsnOnlyBasicInfo(e.target.checked)}
                />
                <span>BASIC_INFO_CHANGE</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={usnOnlyIsolated}
                  onChange={(e) => setUsnOnlyIsolated(e.target.checked)}
                />
                <span>Isolated metadata-only</span>
              </label>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            {filteredUsn.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-3 font-medium">USN</th>
                      <th className="py-2.5 px-3 font-medium">Timestamp (UTC)</th>
                      <th className="py-2.5 px-3 font-medium">File &amp; Reference</th>
                      <th className="py-2.5 px-3 font-medium">Reason Flags</th>
                      <th className="py-2.5 px-3 font-medium">Assessment</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredUsn.map((rec) => (
                      <tr key={rec.event_id} className="hover:bg-slate-800/30">
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-300">{rec.usn_record_id || '—'}</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                          {rec.timestamp_utc || '—'}
                        </td>
                        <td className="py-2 px-3 font-mono">
                          <div className="text-slate-100">{rec.file_name || '(unnamed)'}</div>
                          <div className="text-[11px] text-slate-500">
                            Ref {rec.file_reference || '—'} · Seq {rec.sequence_number || '—'}
                          </div>
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px] text-slate-300">
                          {rec.reason_flags.join(' | ') || '—'}
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px]">
                          {rec.is_metadata_only_change ? (
                            <div className="text-amber-300">{rec.context_classification || 'metadata_only_change'}</div>
                          ) : (
                            <span className="text-slate-400">{rec.context_classification || 'contextual'}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-6 text-xs text-slate-400">
                No $UsnJrnl records available or matching the active filter.
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION D: LOGFILE EXPLORER */}
      {activeTab === 'logfile' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              type="text"
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              placeholder="Filter LogFile by LSN, Transaction ID, attribute, or Redo op…"
              className="w-full sm:w-96 px-3 py-2 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
            />
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={logOnlyIndicators}
                onChange={(e) => setLogOnlyIndicators(e.target.checked)}
              />
              <span>Only $SI update indicators</span>
            </label>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span>$LogFile Transaction Records (Parsed CSV Export)</span>
              <span>raw_binary_logfile_parsed = false</span>
            </div>
            {filteredLog.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-3 font-medium">LSN</th>
                      <th className="py-2.5 px-3 font-medium">Tx ID</th>
                      <th className="py-2.5 px-3 font-medium">Timestamp (UTC)</th>
                      <th className="py-2.5 px-3 font-medium">File Ref</th>
                      <th className="py-2.5 px-3 font-medium">Target Attribute</th>
                      <th className="py-2.5 px-3 font-medium">Redo / Undo</th>
                      <th className="py-2.5 px-3 font-medium">Indicator</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredLog.map((rec) => (
                      <tr key={rec.event_id} className="hover:bg-slate-800/30">
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-200">{rec.lsn || '—'}</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-400">{rec.transaction_id || '—'}</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                          {rec.timestamp_utc || '—'}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-300">
                          {rec.file_reference || '—'} {rec.file_name ? `(${rec.file_name})` : ''}
                        </td>
                        <td className="py-2 px-3 font-mono text-slate-200">{rec.attribute_type || '—'}</td>
                        <td className="py-2 px-3 font-mono text-[11px] text-slate-300">
                          {rec.redo_operation || '—'} / {rec.undo_operation || '—'}
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px]">
                          {rec.is_si_resident_update ? (
                            <div className="text-amber-300">si_resident_update</div>
                          ) : rec.is_timestamp_modification_indicator ? (
                            <div className="text-sky-300">timestamp_update_indicator</div>
                          ) : (
                            <span className="text-slate-500">routine</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-6 text-xs text-slate-400">
                No $LogFile parsed CSV records are available for this run or filter.
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION E: CROSS-ARTIFACT FINDINGS & CORRELATIONS */}
      {activeTab === 'findings' && (
        <div className="space-y-6">
          {/* Filter Bar */}
          <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <select
              value={ruleFilter}
              onChange={(e) => setRuleFilter(e.target.value)}
              className="px-2.5 py-2 rounded bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-200"
            >
              <option value="">All Rules (NTFS-001..010)</option>
              {Array.from({ length: 10 }, (_, i) => `NTFS-0${String(i + 1).padStart(2, '0')}`).map((rid) => (
                <option key={rid} value={rid}>
                  {rid}
                </option>
              ))}
            </select>
            <select
              value={clsFilter}
              onChange={(e) => setClsFilter(e.target.value)}
              className="px-2.5 py-2 rounded bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Classifications</option>
              <option value="strong_cross_artifact_indicator">Strong Cross-Artifact Indicator</option>
              <option value="suspicious_timestamp_pattern">Suspicious Timestamp Pattern</option>
              <option value="informational_indicator">Informational Indicator</option>
              <option value="insufficient_evidence">Insufficient Evidence</option>
              <option value="no_anomaly_detected">No Anomaly Detected</option>
            </select>
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="px-2.5 py-2 rounded bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
            <select
              value={revFilter}
              onChange={(e) => setRevFilter(e.target.value)}
              className="px-2.5 py-2 rounded bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Review States</option>
              <option value="pending_review">Pending Review</option>
              <option value="under_review">Under Review</option>
              <option value="accepted_indicator">Accepted Indicator</option>
              <option value="rejected_indicator">Rejected Indicator</option>
              <option value="inconclusive">Inconclusive</option>
            </select>
            <input
              type="text"
              value={findingSearch}
              onChange={(e) => setFindingSearch(e.target.value)}
              placeholder="Search file or summary…"
              className="px-2.5 py-2 rounded bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Findings List */}
            <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Detection Findings</h2>
                <span className="text-xs font-mono text-slate-400 tabular-nums">{findings.length} shown</span>
              </div>
              <div className="divide-y divide-slate-800/70 max-h-[680px] overflow-y-auto">
                {findings.length === 0 ? (
                  <div className="p-5 text-xs text-slate-400">No findings match the current filter criteria.</div>
                ) : (
                  findings.map((f) => {
                    const selected = f.finding_id === selectedFindingId;
                    return (
                      <button
                        key={f.finding_id}
                        type="button"
                        onClick={() => setSelectedFindingId(f.finding_id)}
                        className={`w-full text-left p-4 space-y-1.5 transition-colors ${
                          selected ? 'bg-blue-600/15' : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs font-mono">
                          <span className="text-blue-300 font-semibold">{f.rule_id}</span>
                          <span className={severityTextColor(f.severity)}>{f.severity_label}</span>
                        </div>
                        <div className="text-xs font-medium text-slate-100 truncate">
                          {f.file_name || f.rule_name}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          <span className={classificationTextColor(f.classification)}>{f.classification_label}</span>
                          <span className="text-slate-600 mx-1.5">·</span>
                          <span>conf: {f.confidence_level}</span>
                          <span className="text-slate-600 mx-1.5">·</span>
                          <span className={reviewStatusTextColor(f.review_status)}>{f.review_status_label}</span>
                        </div>
                        <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed">{f.summary}</p>
                      </button>
                    );
                  })
                )}
              </div>
            </div>

            {/* 12-Part Structured Explanation Panel */}
            <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-slate-100 truncate">
                    12-Part Explainable Forensic Breakdown
                  </h2>
                  {findingDetail && (
                    <div className="text-[11px] font-mono text-slate-400">
                      {findingDetail.finding.finding_id} · {findingDetail.finding.rule_id} ·{' '}
                      {findingDetail.finding.file_name || 'Case-level'}
                    </div>
                  )}
                </div>
                {findingDetail && (
                  <button
                    type="button"
                    onClick={() => setActiveTab('review')}
                    className="px-3 py-1.5 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white shrink-0"
                  >
                    Review Indicator
                  </button>
                )}
              </div>

              <div className="p-5 max-h-[680px] overflow-y-auto space-y-4">
                {detailLoading && <div className="text-xs text-slate-400">Loading 12-part forensic explanation…</div>}
                {!detailLoading && !findingDetail && (
                  <div className="text-xs text-slate-400">
                    Select any finding on the left to inspect all 12 explainability sections, compared timestamps,
                    alternative explanations, and explicit non-conclusions.
                  </div>
                )}
                {!detailLoading && findingDetail && (
                  <>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pb-4 border-b border-slate-800 text-xs font-mono">
                      <div>
                        <div className="text-[11px] text-slate-500">Classification</div>
                        <div className={classificationTextColor(findingDetail.finding.classification)}>
                          {findingDetail.finding.classification_label}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">Severity</div>
                        <div className={severityTextColor(findingDetail.finding.severity)}>
                          {findingDetail.finding.severity_label}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">Difference</div>
                        <div className="text-slate-200 tabular-nums">
                          {formatDelta(findingDetail.finding.calculated_difference_seconds)}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">Review Status</div>
                        <div className={reviewStatusTextColor(findingDetail.finding.review_status)}>
                          {findingDetail.finding.review_status_label}
                        </div>
                      </div>
                    </div>

                    <div className="divide-y divide-slate-800/70">
                      {EXPLANATION_SECTIONS.map(([key, label]) => {
                        const rawVal = findingDetail.finding.explanation?.[key];
                        let rendered: string;
                        if (Array.isArray(rawVal)) {
                          rendered = rawVal.length > 0 ? rawVal.join(' • ') : 'None recorded.';
                        } else if (rawVal && typeof rawVal === 'object') {
                          rendered = JSON.stringify(rawVal, null, 2);
                        } else {
                          rendered = rawVal ? String(rawVal) : 'Not applicable / unavailable.';
                        }
                        const isObject = Boolean(rawVal && typeof rawVal === 'object' && !Array.isArray(rawVal));
                        return (
                          <div key={key} className="py-3 first:pt-0 space-y-1">
                            <div className="text-xs font-semibold text-slate-200">{label}</div>
                            {isObject ? (
                              <pre className="p-2.5 rounded bg-[#0A1120] border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">
                                {rendered}
                              </pre>
                            ) : (
                              <p
                                className={`text-xs leading-relaxed ${
                                  key === '12_what_cannot_be_concluded' ? 'text-amber-200/90' : 'text-slate-300'
                                }`}
                              >
                                {rendered}
                              </p>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Cross-Artifact Correlations Table */}
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">
                Identifier-Prioritized Cross-Artifact Record Correlations
              </h2>
              <span className="text-xs font-mono text-slate-400 tabular-nums">{correlations.length} link(s)</span>
            </div>
            {correlations.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-4 font-medium">File / Ref</th>
                      <th className="py-2.5 px-4 font-medium">Source A ↔ Source B</th>
                      <th className="py-2.5 px-4 font-medium">Matching Method</th>
                      <th className="py-2.5 px-4 font-medium text-right">Time Delta</th>
                      <th className="py-2.5 px-4 font-medium">Confidence &amp; Rationale</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {correlations.map((c) => (
                      <tr key={c.correlation_id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-4 font-mono">
                          <div className="text-slate-100">{c.file_name || '—'}</div>
                          <div className="text-[11px] text-slate-500">
                            Ref {c.file_reference || '—'} · Seq {c.sequence_number || '—'}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300">
                          <div>{c.source_artifact_a} ({c.source_record_a})</div>
                          <div className="text-slate-500">↔ {c.source_artifact_b} ({c.source_record_b})</div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-blue-300">{c.correlation_method}</td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                          {formatDelta(c.time_delta_seconds)}
                        </td>
                        <td className="py-2.5 px-4 text-xs">
                          <span className="font-mono text-emerald-400">{c.confidence_level}</span>
                          <span className="text-slate-600 mx-1.5">·</span>
                          <span className="text-slate-400">{c.confidence_explanation}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-5 text-xs text-slate-400">
                No cross-artifact correlations were established for this run (upload multiple artifacts such as $MFT +
                $UsnJrnl or $LogFile CSVs with matching file references to enable correlation).
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION F: INVESTIGATOR REVIEW */}
      {activeTab === 'review' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            {(
              [
                ['pending_review', 'Pending Review'],
                ['under_review', 'Under Review'],
                ['accepted_indicator', 'Accepted Indicator'],
                ['rejected_indicator', 'Rejected Indicator'],
                ['inconclusive', 'Inconclusive'],
              ] as const
            ).map(([key, label]) => (
              <div key={key} className="p-3.5 rounded-lg border border-slate-800 bg-[#111B2E]">
                <div className="text-[11px] text-slate-400">{label}</div>
                <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-100">
                  {summary?.counts.by_review_status?.[key] ?? 0}
                </div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldAlert className="w-4 h-4 text-blue-400" aria-hidden="true" />
                <span>Submit Auditable Review Decision</span>
              </div>

              {findings.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No NTFS detection findings are available in the current run to review.
                </p>
              ) : (
                <form onSubmit={handleSubmitReview} className="space-y-4">
                  <label className="block space-y-1.5">
                    <span className="text-xs text-slate-400">Target Finding</span>
                    <select
                      value={selectedFindingId}
                      onChange={(e) => setSelectedFindingId(e.target.value)}
                      className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100"
                    >
                      {findings.map((f) => (
                        <option key={f.finding_id} value={f.finding_id}>
                          {f.finding_id} · {f.rule_id} · {f.file_name || f.rule_name}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="block space-y-1.5">
                    <span className="text-xs text-slate-400">Review Disposition</span>
                    <select
                      value={reviewStatusInput}
                      onChange={(e) => setReviewStatusInput(e.target.value)}
                      className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                    >
                      <option value="under_review">Under Review</option>
                      <option value="accepted_indicator">Accept Indicator (requires reason)</option>
                      <option value="rejected_indicator">Reject Indicator / False Positive (requires reason)</option>
                      <option value="inconclusive">Mark Inconclusive</option>
                      <option value="pending_review">Reset to Pending Review</option>
                    </select>
                  </label>

                  <label className="block space-y-1.5">
                    <span className="text-xs text-slate-400">Investigator / Examiner Name</span>
                    <input
                      type="text"
                      value={reviewerName}
                      onChange={(e) => setReviewerName(e.target.value)}
                      required
                      className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                    />
                  </label>

                  <label className="block space-y-1.5">
                    <span className="text-xs text-slate-400">
                      Forensic Rationale / Verification Notes
                      {(reviewStatusInput === 'accepted_indicator' || reviewStatusInput === 'rejected_indicator') && (
                        <span className="text-amber-300 ml-1">(required)</span>
                      )}
                    </span>
                    <textarea
                      rows={4}
                      value={reviewReason}
                      onChange={(e) => setReviewReason(e.target.value)}
                      placeholder="Document corroborating artifacts, legitimate behavior verification, or reason for rejection…"
                      className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                    />
                  </label>

                  <button
                    type="submit"
                    disabled={submittingReview || !selectedFindingId}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white transition-colors"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{submittingReview ? 'Saving Review…' : 'Record Investigator Review'}</span>
                  </button>
                </form>
              )}
            </div>

            <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Immutable Review History</h2>
                <span className="text-xs font-mono text-slate-400">
                  {findingDetail?.reviews.length ?? 0} entry(ies)
                </span>
              </div>
              <div className="p-5 space-y-4">
                {findingDetail && (
                  <div className="pb-4 border-b border-slate-800 space-y-1 text-xs">
                    <div className="font-mono text-blue-300">
                      {findingDetail.finding.finding_id} · {findingDetail.finding.rule_id} ·{' '}
                      {findingDetail.finding.file_name || findingDetail.finding.rule_name}
                    </div>
                    <p className="text-slate-300 leading-relaxed">{findingDetail.finding.summary}</p>
                  </div>
                )}

                {findingDetail && findingDetail.reviews.length > 0 ? (
                  <ul className="divide-y divide-slate-800/70 text-xs">
                    {findingDetail.reviews.map((rev) => (
                      <li key={rev.review_id} className="py-3 first:pt-0 space-y-1">
                        <div className="flex items-center justify-between gap-2 font-mono">
                          <span className={reviewStatusTextColor(rev.new_status)}>
                            {rev.previous_status} → {rev.new_status_label}
                          </span>
                          <span className="text-slate-500 tabular-nums">{rev.reviewed_at}</span>
                        </div>
                        <div className="text-slate-400">Reviewer: {rev.reviewer}</div>
                        {rev.reason && <p className="text-slate-200 leading-relaxed">{rev.reason}</p>}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-400">
                    No investigator reviews have been recorded for this finding yet. Every review decision is appended
                    immutably to <span className="font-mono">ntfs_investigator_reviews</span> and{' '}
                    <span className="font-mono">audit_logs</span>.
                  </p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
