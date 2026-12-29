import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  GitBranch,
  Layers,
  Play,
  RefreshCw,
  SlidersHorizontal,
  TrendingUp,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigation_status?: string;
}

interface ExplanationDetails {
  what_was_observed?: string;
  supporting_events_and_anchors?: {
    event_ids?: string[];
    anchor_ids?: string[];
  };
  analysis_method?: string;
  thresholds_applied?: string;
  estimated_time_range?: string;
  remaining_uncertainty?: string;
  alternative_explanations?: string[];
  conclusions_and_non_conclusions?: string;
}

interface TemporalRun {
  run_id: string;
  investigation_id: string;
  window_duration_seconds: number;
  overlap_seconds: number;
  min_anchor_count: number;
  offset_change_threshold_seconds: number;
  uncertainty_threshold_seconds: number;
  drift_rate_threshold_sec_per_hour: number;
  window_count: number;
  supported_window_count: number;
  boundary_count: number;
  anomaly_count: number;
  segment_count: number;
  drift_classification: string;
  drift_classification_label: string;
  drift_rate_sec_per_hour: number | null;
  drift_rate_sec_per_day: number | null;
  drift_summary: DriftSummary;
  limitations: string;
  actor: string;
  started_at: string;
  completed_at: string;
}

interface DriftSummary {
  classification: string;
  classification_label: string;
  anchor_count: number;
  valid_anchor_count: number;
  span_hours: number;
  reference_epoch_utc: string | null;
  intercept_offset_seconds: number | null;
  drift_rate_sec_per_hour: number | null;
  drift_rate_sec_per_day: number | null;
  drift_rate_uncertainty_sec_per_hour: number | null;
  r_squared: number | null;
  residual_rms_seconds: number | null;
  best_step_change_seconds: number | null;
  best_step_residual_rms_seconds: number | null;
  confidence_level: string;
  supporting_anchor_ids: string[];
  outlier_anchor_ids: string[];
  explanation: string;
  limitations: string;
  method: string;
}

interface TemporalWindow {
  window_id: string;
  run_id: string;
  investigation_id: string;
  window_index: number;
  window_mode: string;
  window_start_utc: string;
  window_end_utc: string;
  window_duration_seconds: number;
  overlap_seconds: number;
  anchor_count: number;
  valid_anchor_count: number;
  mean_offset_seconds: number | null;
  median_offset_seconds: number | null;
  weighted_offset_seconds: number | null;
  standard_deviation_seconds: number | null;
  mad_seconds: number | null;
  uncertainty_seconds: number | null;
  offset_min_seconds: number | null;
  offset_max_seconds: number | null;
  confidence_level: string;
  coverage_status: string;
  measurement_basis: string;
  supporting_anchor_ids: string[];
  warnings: string[];
}

interface TemporalBoundary {
  boundary_id: string;
  run_id: string;
  investigation_id: string;
  boundary_type: string;
  boundary_type_label: string;
  boundary_start_utc: string;
  boundary_end_utc: string;
  earliest_possible_time: string;
  latest_possible_time: string;
  estimated_transition_time: string | null;
  transition_time_uncertainty: number | null;
  is_observed_system_event: boolean;
  previous_offset_seconds: number | null;
  next_offset_seconds: number | null;
  offset_change_seconds: number | null;
  uncertainty_seconds: number | null;
  confidence_level: string;
  detection_method: string;
  supporting_event_ids: string[];
  supporting_anchor_ids: string[];
  explanation: string;
  explanation_details: ExplanationDetails;
  limitations: string;
}

interface TemporalAnomaly {
  anomaly_id: string;
  run_id: string;
  investigation_id: string;
  anomaly_type: string;
  anomaly_type_label: string;
  severity: string;
  confidence_level: string;
  window_id: string | null;
  boundary_id: string | null;
  observed_start_utc: string;
  observed_end_utc: string;
  affected_event_ids: string[];
  supporting_anchor_ids: string[];
  observed_value: string;
  expected_value: string;
  threshold_used: string;
  uncertainty_seconds: number | null;
  explanation: string;
  explanation_details: ExplanationDetails;
  alternative_explanations: string[];
  limitations: string;
  review_status: string;
  review_notes: string;
  created_at: string;
}

interface ClockModelSegment {
  segment_id: string;
  run_id: string;
  investigation_id: string;
  segment_index: number;
  segment_start_utc: string;
  segment_end_utc: string;
  segment_type: string;
  segment_type_label: string;
  base_offset_seconds: number | null;
  drift_rate_sec_per_hour: number | null;
  drift_rate_sec_per_day: number | null;
  reference_epoch_utc: string | null;
  uncertainty_seconds: number | null;
  confidence_level: string;
  is_supported: boolean;
  extrapolation_warning: string;
  supporting_anchor_ids: string[];
  supporting_window_ids: string[];
  limitations: string;
}

interface CorrectedEventEstimate {
  event_id: string;
  source_artifact: string;
  event_type: string;
  object_name: string;
  observed_normalized_utc: string;
  estimated_corrected_utc: string | null;
  applied_offset_seconds: number | null;
  uncertainty_seconds: number | null;
  segment_id: string | null;
  segment_type: string;
  confidence_level: string;
  status: string;
  is_extrapolated: boolean;
  warning: string;
}

interface AnchorPlotPoint {
  anchor_id: string;
  anchor_type: string;
  reference_source: string;
  system_timestamp_utc: string;
  external_timestamp_utc: string;
  calculated_offset_seconds: number;
  uncertainty_seconds: number;
  confidence_level: string;
  detection_status: string;
}

interface TemporalSummaryResponse {
  has_run: boolean;
  investigation_id: string | null;
  run: TemporalRun | null;
  drift_summary: DriftSummary | null;
  counts: {
    total_windows: number;
    supported_windows: number;
    insufficient_windows: number;
    conflicting_windows: number;
    total_boundaries: number;
    observed_system_boundaries: number;
    algorithmic_boundaries: number;
    total_anomalies: number;
    unreviewed_anomalies: number;
    total_segments: number;
    supported_segments: number;
  };
  anomaly_breakdown: Array<{ anomaly_type: string; label: string; count: number }>;
  boundary_breakdown: Array<{ boundary_type: string; label: string; count: number }>;
  anchor_points: AnchorPlotPoint[];
}

interface TemporalAnalysisViewProps {
  onNavigateToAnchors: () => void;
  onDataMutated: () => Promise<void>;
}

type ActiveTab = 'windows' | 'drift' | 'boundaries' | 'anomalies' | 'model';

const REVIEW_STATUS_OPTIONS = [
  { value: 'unreviewed', label: 'Unreviewed' },
  { value: 'under_review', label: 'Under Review' },
  { value: 'acknowledged', label: 'Acknowledged' },
  { value: 'explained_benign', label: 'Explained (Benign)' },
  { value: 'escalated', label: 'Escalated' },
];

const WINDOW_PRESETS = [
  { label: '15 min (900s)', value: 900 },
  { label: '30 min (1800s)', value: 1800 },
  { label: '1 hour (3600s)', value: 3600 },
  { label: '6 hours (21600s)', value: 21600 },
  { label: '24 hours (86400s)', value: 86400 },
];

function fmtSigned(val: number | null | undefined, digits = 2, unit = 's'): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return '—';
  return `${val >= 0 ? '+' : ''}${val.toFixed(digits)}${unit}`;
}

function fmtUtcShort(iso: string | null | undefined): string {
  if (!iso) return '—';
  return iso.replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

function parseMs(iso: string): number {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : 0;
}

function severityColor(sev: string): string {
  switch (sev) {
    case 'high':
      return 'text-red-400';
    case 'medium':
      return 'text-amber-300';
    case 'low':
      return 'text-blue-300';
    default:
      return 'text-slate-400';
  }
}

function coverageColor(status: string): string {
  switch (status) {
    case 'sufficient_stable':
      return 'text-emerald-400';
    case 'sufficient_unstable':
      return 'text-amber-300';
    case 'conflicting':
      return 'text-red-400';
    default:
      return 'text-slate-400';
  }
}

function ExplanationPanel({
  details,
  limitations,
}: {
  details?: ExplanationDetails;
  limitations?: string;
}) {
  if (!details || Object.keys(details).length === 0) {
    return limitations ? (
      <div className="text-xs text-slate-400 leading-relaxed">{limitations}</div>
    ) : null;
  }
  const evIds = details.supporting_events_and_anchors?.event_ids ?? [];
  const anIds = details.supporting_events_and_anchors?.anchor_ids ?? [];
  const alts = details.alternative_explanations ?? [];

  return (
    <div className="mt-3 pt-3 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
      <div className="space-y-2">
        <div>
          <div className="text-slate-400 font-medium">1. What Was Observed</div>
          <p className="text-slate-200 leading-relaxed mt-0.5">{details.what_was_observed || '—'}</p>
        </div>
        <div>
          <div className="text-slate-400 font-medium">2. Supporting Events & Anchors</div>
          <p className="font-mono text-slate-300 mt-0.5 break-all">
            Anchors: {anIds.length > 0 ? anIds.join(', ') : 'None'} · Events:{' '}
            {evIds.length > 0 ? evIds.slice(0, 12).join(', ') : 'None'}
            {evIds.length > 12 ? ` (+${evIds.length - 12} more)` : ''}
          </p>
        </div>
        <div>
          <div className="text-slate-400 font-medium">3. Analysis Method</div>
          <p className="text-slate-300 mt-0.5">{details.analysis_method || '—'}</p>
        </div>
        <div>
          <div className="text-slate-400 font-medium">4. Thresholds Applied</div>
          <p className="font-mono text-slate-300 mt-0.5">{details.thresholds_applied || '—'}</p>
        </div>
      </div>

      <div className="space-y-2">
        <div>
          <div className="text-slate-400 font-medium">5. Estimated Time Range</div>
          <p className="font-mono text-slate-300 mt-0.5">{details.estimated_time_range || '—'}</p>
        </div>
        <div>
          <div className="text-slate-400 font-medium">6. Remaining Uncertainty</div>
          <p className="text-slate-300 mt-0.5">{details.remaining_uncertainty || '—'}</p>
        </div>
        <div>
          <div className="text-slate-400 font-medium">7. Alternative Benign Explanations</div>
          {alts.length > 0 ? (
            <ul className="list-disc list-inside text-slate-300 mt-0.5 space-y-0.5">
              {alts.map((alt) => (
                <li key={alt}>{alt}</li>
              ))}
            </ul>
          ) : (
            <p className="text-slate-400 mt-0.5">None listed.</p>
          )}
        </div>
        <div>
          <div className="text-slate-400 font-medium">8. What Can & Cannot Be Concluded</div>
          <p className="text-slate-200 leading-relaxed mt-0.5">
            {details.conclusions_and_non_conclusions || limitations || '—'}
          </p>
        </div>
      </div>
    </div>
  );
}

export default function TemporalAnalysisView({
  onNavigateToAnchors,
  onDataMutated,
}: TemporalAnalysisViewProps) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [runs, setRuns] = useState<TemporalRun[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>('');

  const [windowDuration, setWindowDuration] = useState<number>(3600);
  const [overlapSeconds, setOverlapSeconds] = useState<number>(0);
  const [minAnchorCount, setMinAnchorCount] = useState<number>(2);
  const [offsetChangeThreshold, setOffsetChangeThreshold] = useState<number>(15);
  const [uncertaintyThreshold, setUncertaintyThreshold] = useState<number>(10);
  const [driftRateThreshold, setDriftRateThreshold] = useState<number>(2);

  const [activeTab, setActiveTab] = useState<ActiveTab>('windows');
  const [summary, setSummary] = useState<TemporalSummaryResponse | null>(null);
  const [windows, setWindows] = useState<TemporalWindow[]>([]);
  const [boundaries, setBoundaries] = useState<TemporalBoundary[]>([]);
  const [anomalies, setAnomalies] = useState<TemporalAnomaly[]>([]);
  const [segments, setSegments] = useState<ClockModelSegment[]>([]);
  const [eventCorrections, setEventCorrections] = useState<{
    total_events_evaluated: number;
    supported_events_count: number;
    unsupported_events_count: number;
    event_estimates: CorrectedEventEstimate[];
    note: string;
  }>({
    total_events_evaluated: 0,
    supported_events_count: 0,
    unsupported_events_count: 0,
    event_estimates: [],
    note: '',
  });

  const [windowFilter, setWindowFilter] = useState<string>('all');
  const [boundaryFilter, setBoundaryFilter] = useState<string>('all');
  const [anomalyTypeFilter, setAnomalyTypeFilter] = useState<string>('all');
  const [anomalySeverityFilter, setAnomalySeverityFilter] = useState<string>('all');
  const [anomalyReviewFilter, setAnomalyReviewFilter] = useState<string>('all');

  const [expandedBoundaryIds, setExpandedBoundaryIds] = useState<Record<string, boolean>>({});
  const [expandedAnomalyIds, setExpandedAnomalyIds] = useState<Record<string, boolean>>({});
  const [selectedWindowId, setSelectedWindowId] = useState<string | null>(null);
  const [hoveredAnchorId, setHoveredAnchorId] = useState<string | null>(null);
  const [reviewDraftNotes, setReviewDraftNotes] = useState<Record<string, string>>({});
  const [savingReviewId, setSavingReviewId] = useState<string | null>(null);

  const [loading, setLoading] = useState<boolean>(false);
  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadInvestigations = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations');
      const data = await res.json();
      if (res.ok && Array.isArray(data.investigations)) {
        const list = data.investigations as InvestigationOption[];
        setInvestigations(list);
        setSelectedCaseId((prev) => {
          if (prev && list.some((i) => i.investigation_id === prev)) return prev;
          return list[0]?.investigation_id ?? '';
        });
      }
    } catch {
      // Handled by downstream error banner
    }
  }, []);

  const loadRunDetails = useCallback(
    async (caseId: string, runIdOverride?: string) => {
      if (!caseId) {
        setSummary(null);
        setWindows([]);
        setBoundaries([]);
        setAnomalies([]);
        setSegments([]);
        setRuns([]);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const runsRes = await fetch(
          `/api/temporal-analysis/runs?investigation_id=${encodeURIComponent(caseId)}`
        );
        const runsPayload = await runsRes.json();
        const runList: TemporalRun[] = Array.isArray(runsPayload.runs) ? runsPayload.runs : [];
        setRuns(runList);

        const targetRun =
          runIdOverride !== undefined
            ? runIdOverride
            : runList[0]?.run_id ?? '';
        setSelectedRunId(targetRun);

        const qs = new URLSearchParams({ investigation_id: caseId });
        if (targetRun) qs.set('run_id', targetRun);

        const [sumRes, winRes, bndRes, anmRes, modRes] = await Promise.all([
          fetch(`/api/temporal-analysis/summary?${qs.toString()}`),
          fetch(`/api/temporal-analysis/windows?${qs.toString()}`),
          fetch(`/api/temporal-analysis/boundaries?${qs.toString()}`),
          fetch(`/api/temporal-analysis/anomalies?${qs.toString()}`),
          fetch(`/api/temporal-analysis/clock-model?${qs.toString()}&event_limit=200`),
        ]);

        const [sumData, winData, bndData, anmData, modData] = await Promise.all([
          sumRes.json(),
          winRes.json(),
          bndRes.json(),
          anmRes.json(),
          modRes.json(),
        ]);

        if (!sumRes.ok) throw new Error(sumData.error || 'Failed to load temporal summary');
        setSummary(sumData as TemporalSummaryResponse);
        setWindows(Array.isArray(winData.windows) ? winData.windows : []);
        setBoundaries(Array.isArray(bndData.boundaries) ? bndData.boundaries : []);
        setAnomalies(Array.isArray(anmData.anomalies) ? anmData.anomalies : []);
        setSegments(Array.isArray(modData.segments) ? modData.segments : []);
        if (modData.event_corrections) {
          setEventCorrections(modData.event_corrections);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load temporal analysis data');
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    if (selectedCaseId) {
      void loadRunDetails(selectedCaseId);
    }
  }, [selectedCaseId, loadRunDetails]);

  const handleRunAnalysis = async () => {
    if (!selectedCaseId) {
      setError('Select an investigation before running temporal analysis.');
      return;
    }
    if (overlapSeconds >= windowDuration) {
      setError('Sliding overlap must be strictly less than window duration.');
      return;
    }
    setRunning(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await fetch('/api/temporal-analysis/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedCaseId,
          window_duration_seconds: windowDuration,
          overlap_seconds: overlapSeconds,
          min_anchor_count: minAnchorCount,
          offset_change_threshold_seconds: offsetChangeThreshold,
          uncertainty_threshold_seconds: uncertaintyThreshold,
          drift_rate_threshold_sec_per_hour: driftRateThreshold,
        }),
      });
      const payload = await res.json();
      if (!res.ok) {
        throw new Error(payload.error || 'Temporal analysis execution failed');
      }
      const newRunId = payload.run?.run_id as string | undefined;
      setFeedback(
        `Run ${newRunId || ''} completed: ${payload.run?.window_count ?? 0} windows (${payload.run?.supported_window_count ?? 0} supported), ${payload.run?.boundary_count ?? 0} boundaries, ${payload.run?.anomaly_count ?? 0} anomalies.`
      );
      await loadRunDetails(selectedCaseId, newRunId);
      await onDataMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute temporal analysis');
    } finally {
      setRunning(false);
    }
  };

  const handleUpdateReview = async (anomalyId: string, reviewStatus: string) => {
    setSavingReviewId(anomalyId);
    setError(null);
    try {
      const notes = reviewDraftNotes[anomalyId] ?? '';
      const res = await fetch(`/api/temporal-analysis/anomalies/${encodeURIComponent(anomalyId)}/review`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ review_status: reviewStatus, review_notes: notes }),
      });
      const payload = await res.json();
      if (!res.ok) {
        throw new Error(payload.error || 'Failed to update review status');
      }
      setAnomalies((prev) =>
        prev.map((a) => (a.anomaly_id === anomalyId ? (payload.anomaly as TemporalAnomaly) : a))
      );
      setFeedback(`Updated review status for ${anomalyId} to ${reviewStatus}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Review update failed');
    } finally {
      setSavingReviewId(null);
    }
  };

  const filteredWindows = useMemo(
    () =>
      windowFilter === 'all'
        ? windows
        : windows.filter((w) => w.coverage_status === windowFilter),
    [windows, windowFilter]
  );

  const filteredBoundaries = useMemo(
    () =>
      boundaryFilter === 'all'
        ? boundaries
        : boundaries.filter((b) => b.boundary_type === boundaryFilter),
    [boundaries, boundaryFilter]
  );

  const filteredAnomalies = useMemo(
    () =>
      anomalies.filter((a) => {
        if (anomalyTypeFilter !== 'all' && a.anomaly_type !== anomalyTypeFilter) return false;
        if (anomalySeverityFilter !== 'all' && a.severity !== anomalySeverityFilter) return false;
        if (anomalyReviewFilter !== 'all' && a.review_status !== anomalyReviewFilter) return false;
        return true;
      }),
    [anomalies, anomalyTypeFilter, anomalySeverityFilter, anomalyReviewFilter]
  );

  const anchorPoints = summary?.anchor_points ?? [];
  const drift = summary?.drift_summary ?? null;
  const activeRun = summary?.run ?? null;

  // Shared SVG geometry helpers for Windowed Offset Chart
  const windowChartGeometry = useMemo(() => {
    if (windows.length === 0) return null;
    const width = 920;
    const height = 270;
    const pad = { top: 24, right: 24, bottom: 38, left: 68 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const times = windows.flatMap((w) => [parseMs(w.window_start_utc), parseMs(w.window_end_utc)]);
    const minT = Math.min(...times);
    const maxT = Math.max(...times);
    const tSpan = Math.max(1000, maxT - minT);

    const measured = windows.filter(
      (w) => w.measurement_basis === 'measured' && w.weighted_offset_seconds !== null
    );
    const yVals: number[] = [0];
    for (const w of measured) {
      const val = w.weighted_offset_seconds ?? 0;
      const unc = w.uncertainty_seconds ?? 0;
      yVals.push(val + unc, val - unc);
    }
    const rawMinY = Math.min(...yVals);
    const rawMaxY = Math.max(...yVals);
    const yPad = Math.max(5, (rawMaxY - rawMinY) * 0.15);
    const minY = rawMinY - yPad;
    const maxY = rawMaxY + yPad;
    const ySpan = Math.max(1, maxY - minY);

    const xOf = (ms: number) => pad.left + ((ms - minT) / tSpan) * plotW;
    const yOf = (val: number) => pad.top + plotH - ((val - minY) / ySpan) * plotH;

    return { width, height, pad, plotW, plotH, minT, maxT, minY, maxY, xOf, yOf };
  }, [windows]);

  // Shared SVG geometry helpers for Clock Drift Anchor Chart
  const driftChartGeometry = useMemo(() => {
    if (anchorPoints.length === 0) return null;
    const width = 920;
    const height = 280;
    const pad = { top: 24, right: 24, bottom: 40, left: 68 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const tVals = anchorPoints.map((p) => parseMs(p.system_timestamp_utc));
    const minT = Math.min(...tVals);
    const maxT = Math.max(...tVals);
    const tSpan = Math.max(60_000, maxT - minT);

    const yVals: number[] = [0];
    for (const p of anchorPoints) {
      yVals.push(p.calculated_offset_seconds + p.uncertainty_seconds);
      yVals.push(p.calculated_offset_seconds - p.uncertainty_seconds);
    }
    const rawMinY = Math.min(...yVals);
    const rawMaxY = Math.max(...yVals);
    const yPad = Math.max(5, (rawMaxY - rawMinY) * 0.16);
    const minY = rawMinY - yPad;
    const maxY = rawMaxY + yPad;
    const ySpan = Math.max(1, maxY - minY);

    const xOf = (ms: number) => pad.left + ((ms - minT) / tSpan) * plotW;
    const yOf = (val: number) => pad.top + plotH - ((val - minY) / ySpan) * plotH;

    return { width, height, pad, plotW, plotH, minT, maxT, minY, maxY, xOf, yOf };
  }, [anchorPoints]);

  const selectedWindow = useMemo(
    () => windows.find((w) => w.window_id === selectedWindowId) ?? null,
    [windows, selectedWindowId]
  );

  const hoveredAnchor = useMemo(
    () => anchorPoints.find((a) => a.anchor_id === hoveredAnchorId) ?? null,
    [anchorPoints, hoveredAnchorId]
  );

  return (
    <div className="space-y-6">
      <section className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Windowed Clock Offset & Temporal Boundary Analysis
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Computes fixed and sliding windowed clock offsets, statistical clock drift, transition
            boundary intervals, explainable temporal anomalies, and piecewise clock models without
            ever overwriting observed Phase 4 timestamps.
          </p>
        </div>

        <button
          type="button"
          onClick={onNavigateToAnchors}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md border border-slate-700 bg-[#111B2E] hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors shrink-0"
        >
          <span>Manage Phase 5 Time Anchors</span>
        </button>
      </section>

      {error && (
        <div
          role="alert"
          className="p-4 rounded-lg border border-red-900/70 bg-red-950/30 text-sm text-red-200 flex items-start gap-2.5"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {feedback && (
        <div className="p-4 rounded-lg border border-emerald-900/60 bg-emerald-950/25 text-sm text-emerald-200 flex items-start gap-2.5">
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" aria-hidden="true" />
          <span>{feedback}</span>
        </div>
      )}

      {/* Section A: Analysis Configuration Bar */}
      <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <SlidersHorizontal className="w-4 h-4 text-blue-400" aria-hidden="true" />
            <span>Analysis Configuration & Execution</span>
          </div>
          <div className="text-xs font-mono text-slate-400">
            Convention: Clock Offset = Reference UTC − System UTC
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="space-y-1.5">
            <label htmlFor="p6-case-select" className="block text-xs font-medium text-slate-300">
              Investigation Case
            </label>
            <select
              id="p6-case-select"
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
            >
              {investigations.length === 0 ? (
                <option value="">No investigations available</option>
              ) : (
                investigations.map((inv) => (
                  <option key={inv.investigation_id} value={inv.investigation_id}>
                    {inv.investigation_id} — {inv.case_title}
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-run-select" className="block text-xs font-medium text-slate-300">
              Analysis Run History
            </label>
            <select
              id="p6-run-select"
              value={selectedRunId}
              onChange={(e) => void loadRunDetails(selectedCaseId, e.target.value)}
              disabled={runs.length === 0}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 disabled:opacity-50 focus:outline-none focus:border-blue-500"
            >
              {runs.length === 0 ? (
                <option value="">No runs executed yet</option>
              ) : (
                runs.map((r) => (
                  <option key={r.run_id} value={r.run_id}>
                    {r.run_id} ({r.window_duration_seconds}s / {r.drift_classification})
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-win-dur" className="block text-xs font-medium text-slate-300">
              Window Duration (seconds)
            </label>
            <div className="flex gap-2">
              <input
                id="p6-win-dur"
                type="number"
                min={60}
                max={2592000}
                step={60}
                value={windowDuration}
                onChange={(e) => setWindowDuration(Math.max(60, Number(e.target.value) || 3600))}
                className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
              />
              <select
                aria-label="Window duration preset"
                value={WINDOW_PRESETS.some((p) => p.value === windowDuration) ? windowDuration : ''}
                onChange={(e) => {
                  const v = Number(e.target.value);
                  if (v > 0) {
                    setWindowDuration(v);
                    if (overlapSeconds >= v) setOverlapSeconds(0);
                  }
                }}
                className="px-2 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-300 focus:outline-none focus:border-blue-500"
              >
                <option value="">Preset</option>
                {WINDOW_PRESETS.map((p) => (
                  <option key={p.value} value={p.value}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-overlap" className="block text-xs font-medium text-slate-300">
              Sliding Overlap (0 = Fixed)
            </label>
            <input
              id="p6-overlap"
              type="number"
              min={0}
              max={Math.max(0, windowDuration - 60)}
              step={60}
              value={overlapSeconds}
              onChange={(e) => setOverlapSeconds(Math.max(0, Number(e.target.value) || 0))}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-min-anchors" className="block text-xs font-medium text-slate-300">
              Minimum Anchors / Window
            </label>
            <input
              id="p6-min-anchors"
              type="number"
              min={1}
              max={50}
              value={minAnchorCount}
              onChange={(e) => setMinAnchorCount(Math.max(1, Number(e.target.value) || 1))}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-off-thresh" className="block text-xs font-medium text-slate-300">
              Offset-Change Threshold (s)
            </label>
            <input
              id="p6-off-thresh"
              type="number"
              min={1}
              max={86400}
              step={1}
              value={offsetChangeThreshold}
              onChange={(e) => setOffsetChangeThreshold(Math.max(1, Number(e.target.value) || 15))}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-unc-thresh" className="block text-xs font-medium text-slate-300">
              Uncertainty Threshold (s)
            </label>
            <input
              id="p6-unc-thresh"
              type="number"
              min={1}
              max={86400}
              step={1}
              value={uncertaintyThreshold}
              onChange={(e) => setUncertaintyThreshold(Math.max(1, Number(e.target.value) || 10))}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="p6-drift-thresh" className="block text-xs font-medium text-slate-300">
              Drift Rate Threshold (s/hr)
            </label>
            <input
              id="p6-drift-thresh"
              type="number"
              min={0.1}
              max={3600}
              step={0.5}
              value={driftRateThreshold}
              onChange={(e) => setDriftRateThreshold(Math.max(0.1, Number(e.target.value) || 2))}
              className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
          <div className="text-xs text-slate-400">
            Mode:{' '}
            <span className="font-mono text-slate-200">
              {overlapSeconds > 0
                ? `sliding (${windowDuration}s window, ${overlapSeconds}s overlap)`
                : `fixed (${windowDuration}s non-overlapping)`}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadRunDetails(selectedCaseId, selectedRunId || undefined)}
              disabled={loading || !selectedCaseId}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-xs font-medium text-slate-200 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>Reload</span>
            </button>
            <button
              type="button"
              onClick={() => void handleRunAnalysis()}
              disabled={running || !selectedCaseId}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white transition-colors"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{running ? 'Running Analysis...' : 'Run Temporal Analysis'}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Summary KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
          <div className="text-xs text-slate-400">Clock Behavior Classification</div>
          <div className="text-sm font-semibold text-slate-100 leading-snug">
            {drift?.classification_label || 'Not Run Yet'}
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums">
            {drift?.drift_rate_sec_per_hour !== null && drift?.drift_rate_sec_per_hour !== undefined
              ? `${fmtSigned(drift.drift_rate_sec_per_hour, 3, ' s/hr')}`
              : 'Rate withheld'}
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
          <div className="text-xs text-slate-400">Supported / Total Windows</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
            {summary?.counts.supported_windows ?? 0}
            <span className="text-sm text-slate-400"> / {summary?.counts.total_windows ?? 0}</span>
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums">
            {summary?.counts.insufficient_windows ?? 0} insufficient · {summary?.counts.conflicting_windows ?? 0} conflicting
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
          <div className="text-xs text-slate-400">Temporal Boundaries</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
            {summary?.counts.total_boundaries ?? 0}
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums">
            {summary?.counts.observed_system_boundaries ?? 0} observed OS · {summary?.counts.algorithmic_boundaries ?? 0} algorithmic
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
          <div className="text-xs text-slate-400">Temporal Anomalies</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
            {summary?.counts.total_anomalies ?? 0}
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums">
            {summary?.counts.unreviewed_anomalies ?? 0} awaiting review
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
          <div className="text-xs text-slate-400">Piecewise Clock Segments</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
            {summary?.counts.supported_segments ?? 0}
            <span className="text-sm text-slate-400"> / {summary?.counts.total_segments ?? 0}</span>
          </div>
          <div className="text-xs font-mono text-slate-400 tabular-nums">
            {eventCorrections.supported_events_count} / {eventCorrections.total_events_evaluated} events covered
          </div>
        </div>
      </section>

      {/* Sub-navigation Tabs */}
      <div className="border-b border-slate-800 flex flex-wrap gap-1">
        {(
          [
            { id: 'windows', label: 'Windowed Offsets', icon: Clock },
            { id: 'drift', label: 'Clock Drift', icon: TrendingUp },
            { id: 'boundaries', label: 'Temporal Boundaries', icon: GitBranch },
            { id: 'anomalies', label: 'Temporal Anomalies', icon: AlertTriangle },
            { id: 'model', label: 'Piecewise Clock Model', icon: Layers },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors ${
                active
                  ? 'border-blue-500 text-blue-300'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {!summary?.has_run && !loading && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-8 text-center space-y-3">
          <div className="text-sm font-medium text-slate-200">
            No Phase 6 temporal analysis run exists for {selectedCaseId || 'this case'} yet.
          </div>
          <p className="text-xs text-slate-400 max-w-xl mx-auto leading-relaxed">
            Configure your window duration, overlap, and thresholds above and click{' '}
            <span className="text-slate-200 font-medium">Run Temporal Analysis</span> to compute
            windowed clock offsets, drift diagnostics, transition boundaries, anomalies, and a
            non-destructive piecewise clock model from your Phase 5 time anchors.
          </p>
        </section>
      )}

      {/* TAB B: Windowed Offsets Dashboard */}
      {summary?.has_run && activeTab === 'windows' && (
        <div className="space-y-6">
          <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Windowed Clock Offset & Uncertainty Band Chart
                </h2>
                <p className="text-xs text-slate-400">
                  Solid bars represent measured weighted offsets (±propagated uncertainty band).
                  Muted dashed bands denote insufficient anchor coverage (estimates intentionally withheld).
                </p>
              </div>
              {selectedWindow && (
                <div className="text-xs font-mono text-slate-300">
                  Selected: {selectedWindow.window_id} · {selectedWindow.coverage_status} ·{' '}
                  {fmtSigned(selectedWindow.weighted_offset_seconds)} (±
                  {selectedWindow.uncertainty_seconds?.toFixed(2) ?? '—'}s)
                </div>
              )}
            </div>

            {windowChartGeometry ? (
              <div className="overflow-x-auto">
                <svg
                  viewBox={`0 0 ${windowChartGeometry.width} ${windowChartGeometry.height}`}
                  className="w-full min-w-[640px] h-auto"
                  role="img"
                  aria-label="Windowed clock offset and uncertainty band chart"
                >
                  {/* Grid & Y axis ticks */}
                  {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                    const val =
                      windowChartGeometry.minY +
                      frac * (windowChartGeometry.maxY - windowChartGeometry.minY);
                    const y = windowChartGeometry.yOf(val);
                    return (
                      <g key={frac}>
                        <line
                          x1={windowChartGeometry.pad.left}
                          x2={windowChartGeometry.width - windowChartGeometry.pad.right}
                          y1={y}
                          y2={y}
                          stroke="#1E293B"
                          strokeWidth={1}
                        />
                        <text
                          x={windowChartGeometry.pad.left - 8}
                          y={y + 4}
                          textAnchor="end"
                          fill="#94A3B8"
                          fontSize={10}
                          fontFamily="IBM Plex Mono, monospace"
                        >
                          {val >= 0 ? `+${val.toFixed(0)}s` : `${val.toFixed(0)}s`}
                        </text>
                      </g>
                    );
                  })}

                  {/* Zero offset reference line */}
                  <line
                    x1={windowChartGeometry.pad.left}
                    x2={windowChartGeometry.width - windowChartGeometry.pad.right}
                    y1={windowChartGeometry.yOf(0)}
                    y2={windowChartGeometry.yOf(0)}
                    stroke="#475569"
                    strokeDasharray="4 4"
                    strokeWidth={1.2}
                  />

                  {/* Windows */}
                  {windows.map((w) => {
                    const x0 = windowChartGeometry.xOf(parseMs(w.window_start_utc));
                    const x1 = Math.max(x0 + 4, windowChartGeometry.xOf(parseMs(w.window_end_utc)));
                    const isSelected = selectedWindowId === w.window_id;

                    if (w.measurement_basis !== 'measured' || w.weighted_offset_seconds === null) {
                      return (
                        <g
                          key={w.window_id}
                          onClick={() => setSelectedWindowId(w.window_id)}
                          className="cursor-pointer"
                        >
                          <rect
                            x={x0}
                            y={windowChartGeometry.pad.top}
                            width={x1 - x0}
                            height={windowChartGeometry.plotH}
                            fill="#0F172A"
                            fillOpacity={0.55}
                            stroke={isSelected ? '#60A5FA' : '#334155'}
                            strokeDasharray="3 3"
                            strokeWidth={isSelected ? 1.5 : 0.8}
                          />
                        </g>
                      );
                    }

                    const off = w.weighted_offset_seconds;
                    const unc = w.uncertainty_seconds ?? 0;
                    const yTop = windowChartGeometry.yOf(off + unc);
                    const yBot = windowChartGeometry.yOf(off - unc);
                    const yMid = windowChartGeometry.yOf(off);
                    const strokeColor =
                      w.coverage_status === 'conflicting'
                        ? '#F87171'
                        : w.coverage_status === 'sufficient_unstable'
                          ? '#FBBF24'
                          : '#38BDF8';
                    const fillColor =
                      w.coverage_status === 'conflicting'
                        ? '#EF4444'
                        : w.coverage_status === 'sufficient_unstable'
                          ? '#F59E0B'
                          : '#2563EB';

                    return (
                      <g
                        key={w.window_id}
                        onClick={() => setSelectedWindowId(w.window_id)}
                        className="cursor-pointer"
                      >
                        <rect
                          x={x0}
                          y={Math.min(yTop, yBot)}
                          width={x1 - x0}
                          height={Math.max(4, Math.abs(yBot - yTop))}
                          fill={fillColor}
                          fillOpacity={isSelected ? 0.36 : 0.2}
                          stroke={isSelected ? '#F8FAFC' : fillColor}
                          strokeOpacity={0.55}
                          strokeWidth={isSelected ? 1.5 : 0.8}
                        />
                        <line
                          x1={x0}
                          x2={x1}
                          y1={yMid}
                          y2={yMid}
                          stroke={strokeColor}
                          strokeWidth={2.5}
                        />
                      </g>
                    );
                  })}

                  {/* X-axis start/end labels */}
                  <text
                    x={windowChartGeometry.pad.left}
                    y={windowChartGeometry.height - 10}
                    fill="#94A3B8"
                    fontSize={10}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {fmtUtcShort(windows[0]?.window_start_utc)}
                  </text>
                  <text
                    x={windowChartGeometry.width - windowChartGeometry.pad.right}
                    y={windowChartGeometry.height - 10}
                    textAnchor="end"
                    fill="#94A3B8"
                    fontSize={10}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {fmtUtcShort(windows[windows.length - 1]?.window_end_utc)}
                  </text>
                </svg>
              </div>
            ) : (
              <p className="text-xs text-slate-400">No windows available to plot.</p>
            )}
          </section>

          <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-slate-100">
                Chronological Temporal Windows ({filteredWindows.length})
              </h2>
              <select
                aria-label="Filter windows by coverage status"
                value={windowFilter}
                onChange={(e) => setWindowFilter(e.target.value)}
                className="px-3 py-1.5 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
              >
                <option value="all">All Coverage States</option>
                <option value="sufficient_stable">Sufficient · Stable</option>
                <option value="sufficient_unstable">Sufficient · Unstable</option>
                <option value="conflicting">Conflicting</option>
                <option value="insufficient_anchors">Insufficient Anchors</option>
                <option value="insufficient_coverage">Insufficient Coverage</option>
              </select>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Window</th>
                    <th className="py-2.5 px-4 font-medium">UTC Range</th>
                    <th className="py-2.5 px-4 font-medium">Anchors</th>
                    <th className="py-2.5 px-4 font-medium">Weighted / Median</th>
                    <th className="py-2.5 px-4 font-medium">Dispersion (SD / MAD)</th>
                    <th className="py-2.5 px-4 font-medium">Uncertainty</th>
                    <th className="py-2.5 px-4 font-medium">Coverage & Basis</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredWindows.map((w) => (
                    <tr
                      key={w.window_id}
                      onClick={() => setSelectedWindowId(w.window_id)}
                      className={`hover:bg-slate-800/35 cursor-pointer ${
                        selectedWindowId === w.window_id ? 'bg-blue-950/25' : ''
                      }`}
                    >
                      <td className="py-2.5 px-4 font-mono text-slate-200">
                        <div>{w.window_id}</div>
                        <div className="text-[11px] text-slate-500">{w.window_mode}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 tabular-nums">
                        <div>{fmtUtcShort(w.window_start_utc)}</div>
                        <div className="text-[11px] text-slate-500">to {fmtUtcShort(w.window_end_utc)}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300">
                        {w.valid_anchor_count} / {w.anchor_count}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-100">
                        <div>{fmtSigned(w.weighted_offset_seconds)}</div>
                        <div className="text-[11px] text-slate-500">
                          med {fmtSigned(w.median_offset_seconds)}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300">
                        {w.standard_deviation_seconds !== null
                          ? `${w.standard_deviation_seconds.toFixed(2)}s / ${w.mad_seconds?.toFixed(2) ?? '0.00'}s`
                          : '—'}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300">
                        {w.uncertainty_seconds !== null ? `±${w.uncertainty_seconds.toFixed(2)}s` : '—'}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className={`font-mono ${coverageColor(w.coverage_status)}`}>
                          {w.coverage_status}
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono">
                          {w.measurement_basis} · conf: {w.confidence_level}
                        </div>
                        {w.warnings.length > 0 && (
                          <div className="text-[11px] text-slate-400 mt-1 max-w-xs">
                            {w.warnings[0]}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB C: Clock Drift Visualization */}
      {summary?.has_run && activeTab === 'drift' && (
        <div className="space-y-6">
          <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Offset-vs-Time Drift & Transition Chart
                </h2>
                <p className="text-xs text-slate-400">
                  Plots validated Phase 5 anchor offsets with ±uncertainty bars, WLS trend line where
                  statistically supported, and shaded algorithmic transition intervals.
                </p>
              </div>
              {hoveredAnchor && (
                <div className="text-xs font-mono text-blue-300">
                  {hoveredAnchor.anchor_id} · {fmtUtcShort(hoveredAnchor.system_timestamp_utc)} ·{' '}
                  {fmtSigned(hoveredAnchor.calculated_offset_seconds)} (±{hoveredAnchor.uncertainty_seconds}s)
                </div>
              )}
            </div>

            {driftChartGeometry ? (
              <div className="overflow-x-auto">
                <svg
                  viewBox={`0 0 ${driftChartGeometry.width} ${driftChartGeometry.height}`}
                  className="w-full min-w-[640px] h-auto"
                  role="img"
                  aria-label="Clock offset versus time drift chart"
                >
                  {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                    const val =
                      driftChartGeometry.minY +
                      frac * (driftChartGeometry.maxY - driftChartGeometry.minY);
                    const y = driftChartGeometry.yOf(val);
                    return (
                      <g key={frac}>
                        <line
                          x1={driftChartGeometry.pad.left}
                          x2={driftChartGeometry.width - driftChartGeometry.pad.right}
                          y1={y}
                          y2={y}
                          stroke="#1E293B"
                          strokeWidth={1}
                        />
                        <text
                          x={driftChartGeometry.pad.left - 8}
                          y={y + 4}
                          textAnchor="end"
                          fill="#94A3B8"
                          fontSize={10}
                          fontFamily="IBM Plex Mono, monospace"
                        >
                          {val >= 0 ? `+${val.toFixed(0)}s` : `${val.toFixed(0)}s`}
                        </text>
                      </g>
                    );
                  })}

                  {/* Zero line */}
                  <line
                    x1={driftChartGeometry.pad.left}
                    x2={driftChartGeometry.width - driftChartGeometry.pad.right}
                    y1={driftChartGeometry.yOf(0)}
                    y2={driftChartGeometry.yOf(0)}
                    stroke="#475569"
                    strokeDasharray="4 4"
                    strokeWidth={1.2}
                  />

                  {/* Shaded transition boundaries */}
                  {boundaries
                    .filter((b) =>
                      ['abrupt_offset_transition', 'uncertain_transition', 'system_time_change_event'].includes(
                        b.boundary_type
                      )
                    )
                    .map((b) => {
                      const x0 = driftChartGeometry.xOf(parseMs(b.earliest_possible_time));
                      const x1 = Math.max(x0 + 3, driftChartGeometry.xOf(parseMs(b.latest_possible_time)));
                      return (
                        <rect
                          key={b.boundary_id}
                          x={x0}
                          y={driftChartGeometry.pad.top}
                          width={x1 - x0}
                          height={driftChartGeometry.plotH}
                          fill={b.is_observed_system_event ? '#F59E0B' : '#EF4444'}
                          fillOpacity={0.14}
                          stroke={b.is_observed_system_event ? '#F59E0B' : '#F87171'}
                          strokeDasharray="3 3"
                          strokeWidth={1}
                        />
                      );
                    })}

                  {/* Fitted WLS drift trend line when stable or gradual drift */}
                  {drift &&
                    (drift.classification === 'gradual_clock_drift' ||
                      drift.classification === 'stable_clock_offset') &&
                    drift.intercept_offset_seconds !== null &&
                    drift.drift_rate_sec_per_hour !== null &&
                    drift.reference_epoch_utc && (
                      <line
                        x1={driftChartGeometry.xOf(driftChartGeometry.minT)}
                        y1={driftChartGeometry.yOf(
                          drift.intercept_offset_seconds +
                            drift.drift_rate_sec_per_hour *
                              ((driftChartGeometry.minT - parseMs(drift.reference_epoch_utc)) / 3_600_000)
                        )}
                        x2={driftChartGeometry.xOf(driftChartGeometry.maxT)}
                        y2={driftChartGeometry.yOf(
                          drift.intercept_offset_seconds +
                            drift.drift_rate_sec_per_hour *
                              ((driftChartGeometry.maxT - parseMs(drift.reference_epoch_utc)) / 3_600_000)
                        )}
                        stroke="#38BDF8"
                        strokeWidth={2}
                        strokeDasharray="6 3"
                      />
                    )}

                  {/* Anchor points with error bars */}
                  {anchorPoints.map((pt) => {
                    const cx = driftChartGeometry.xOf(parseMs(pt.system_timestamp_utc));
                    const cy = driftChartGeometry.yOf(pt.calculated_offset_seconds);
                    const yHi = driftChartGeometry.yOf(pt.calculated_offset_seconds + pt.uncertainty_seconds);
                    const yLo = driftChartGeometry.yOf(pt.calculated_offset_seconds - pt.uncertainty_seconds);
                    const isOutlier = drift?.outlier_anchor_ids?.includes(pt.anchor_id);
                    const color = isOutlier ? '#F87171' : '#60A5FA';
                    return (
                      <g
                        key={pt.anchor_id}
                        onMouseEnter={() => setHoveredAnchorId(pt.anchor_id)}
                        onMouseLeave={() => setHoveredAnchorId(null)}
                        className="cursor-pointer"
                      >
                        <line x1={cx} x2={cx} y1={yHi} y2={yLo} stroke={color} strokeWidth={1.5} />
                        <circle
                          cx={cx}
                          cy={cy}
                          r={hoveredAnchorId === pt.anchor_id ? 6 : 4.5}
                          fill={color}
                          stroke="#0A1120"
                          strokeWidth={1.5}
                        />
                      </g>
                    );
                  })}

                  <text
                    x={driftChartGeometry.pad.left}
                    y={driftChartGeometry.height - 10}
                    fill="#94A3B8"
                    fontSize={10}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {fmtUtcShort(anchorPoints[0]?.system_timestamp_utc)}
                  </text>
                  <text
                    x={driftChartGeometry.width - driftChartGeometry.pad.right}
                    y={driftChartGeometry.height - 10}
                    textAnchor="end"
                    fill="#94A3B8"
                    fontSize={10}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {fmtUtcShort(anchorPoints[anchorPoints.length - 1]?.system_timestamp_utc)}
                  </text>
                </svg>
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                No validated external-reference time anchors available to plot drift.
              </p>
            )}
          </section>

          {drift && (
            <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">Statistical Drift Diagnostics</h3>
              <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                <div className="p-3 rounded-md bg-[#0A1120] border border-slate-800">
                  <dt className="text-slate-400">Classification</dt>
                  <dd className="font-semibold text-slate-100 mt-1">{drift.classification_label}</dd>
                </div>
                <div className="p-3 rounded-md bg-[#0A1120] border border-slate-800">
                  <dt className="text-slate-400">Drift Rate (s/hr · s/day)</dt>
                  <dd className="font-mono tabular-nums text-slate-100 mt-1">
                    {fmtSigned(drift.drift_rate_sec_per_hour, 4, ' s/hr')} ·{' '}
                    {fmtSigned(drift.drift_rate_sec_per_day, 2, ' s/day')}
                  </dd>
                </div>
                <div className="p-3 rounded-md bg-[#0A1120] border border-slate-800">
                  <dt className="text-slate-400">Goodness of Fit (R² · RMS)</dt>
                  <dd className="font-mono tabular-nums text-slate-100 mt-1">
                    R²={drift.r_squared !== null ? drift.r_squared.toFixed(4) : '—'} · RMS=
                    {drift.residual_rms_seconds !== null ? `${drift.residual_rms_seconds.toFixed(2)}s` : '—'}
                  </dd>
                </div>
                <div className="p-3 rounded-md bg-[#0A1120] border border-slate-800">
                  <dt className="text-slate-400">Valid Anchors · Span</dt>
                  <dd className="font-mono tabular-nums text-slate-100 mt-1">
                    {drift.valid_anchor_count} anchors · {drift.span_hours.toFixed(2)}h · conf:{' '}
                    {drift.confidence_level}
                  </dd>
                </div>
              </dl>
              <div className="space-y-2 text-xs">
                <p className="text-slate-200 leading-relaxed">{drift.explanation}</p>
                <p className="text-slate-400 leading-relaxed">
                  <span className="font-medium text-slate-300">Limitations:</span> {drift.limitations}
                </p>
              </div>
            </section>
          )}
        </div>
      )}

      {/* TAB D: Temporal Boundary Explorer */}
      {summary?.has_run && activeTab === 'boundaries' && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Temporal Boundary Explorer ({filteredBoundaries.length})
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Distinguishes observed OS clock-change events from algorithmically bracketed transition intervals.
              </p>
            </div>
            <select
              aria-label="Filter temporal boundaries by type"
              value={boundaryFilter}
              onChange={(e) => setBoundaryFilter(e.target.value)}
              className="px-3 py-1.5 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
            >
              <option value="all">All Boundary Types</option>
              <option value="abrupt_offset_transition">Abrupt Offset Transition</option>
              <option value="system_time_change_event">Observed System Time-Change Event</option>
              <option value="clock_sync_event">Observed Clock Sync Event</option>
              <option value="gradual_drift_transition">Gradual Drift Transition</option>
              <option value="uncertain_transition">Uncertain Transition Interval</option>
              <option value="stable_period_start">Stable Period Start</option>
              <option value="stable_period_end">Stable Period End</option>
            </select>
          </div>

          <div className="divide-y divide-slate-800/80">
            {filteredBoundaries.length === 0 ? (
              <div className="p-6 text-xs text-slate-400">
                No temporal boundaries match the current filter.
              </div>
            ) : (
              filteredBoundaries.map((b) => {
                const isOpen = !!expandedBoundaryIds[b.boundary_id];
                return (
                  <div key={b.boundary_id} className="p-5 space-y-2.5">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2.5 text-xs">
                          <span className="font-mono text-slate-300">{b.boundary_id}</span>
                          <span className="font-semibold text-slate-100">{b.boundary_type_label}</span>
                          <span
                            className={`font-mono ${
                              b.is_observed_system_event ? 'text-amber-300' : 'text-blue-300'
                            }`}
                          >
                            {b.is_observed_system_event
                              ? 'Observed System Event'
                              : 'Algorithmic Interval Estimate'}
                          </span>
                          <span className="font-mono text-slate-400">conf: {b.confidence_level}</span>
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">{b.explanation}</p>
                      </div>

                      <button
                        type="button"
                        onClick={() =>
                          setExpandedBoundaryIds((prev) => ({
                            ...prev,
                            [b.boundary_id]: !prev[b.boundary_id],
                          }))
                        }
                        className="inline-flex items-center gap-1 text-xs text-blue-300 hover:text-blue-200 shrink-0"
                      >
                        {isOpen ? (
                          <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                        <span>{isOpen ? 'Hide 8-Part Explanation' : 'Inspect 8-Part Explanation'}</span>
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono bg-[#0A1120] border border-slate-800/80 rounded-md p-3">
                      <div>
                        <span className="text-slate-500 block">Earliest Possible UTC</span>
                        <span className="text-slate-200">{fmtUtcShort(b.earliest_possible_time)}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Latest Possible UTC</span>
                        <span className="text-slate-200">{fmtUtcShort(b.latest_possible_time)}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Est. Transition (±Unc)</span>
                        <span className="text-slate-200">
                          {fmtUtcShort(b.estimated_transition_time)}{' '}
                          {b.transition_time_uncertainty !== null
                            ? `(±${b.transition_time_uncertainty.toFixed(1)}s)`
                            : ''}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Offset Shift (Prev → Next)</span>
                        <span className="text-slate-200">
                          {fmtSigned(b.previous_offset_seconds)} → {fmtSigned(b.next_offset_seconds)}{' '}
                          {b.offset_change_seconds !== null
                            ? `(Δ ${fmtSigned(b.offset_change_seconds)})`
                            : ''}
                        </span>
                      </div>
                    </div>

                    {isOpen && (
                      <ExplanationPanel details={b.explanation_details} limitations={b.limitations} />
                    )}
                  </div>
                );
              })
            )}
          </div>
        </section>
      )}

      {/* TAB E: Temporal Anomaly Explorer */}
      {summary?.has_run && activeTab === 'anomalies' && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Temporal Anomaly Explorer ({filteredAnomalies.length})
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Deterministic, threshold-driven findings with benign alternative explanations. Never
                equates clock anomalies with deliberate tampering.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <select
                aria-label="Filter anomalies by type"
                value={anomalyTypeFilter}
                onChange={(e) => setAnomalyTypeFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
              >
                <option value="all">All 8 Anomaly Types</option>
                <option value="abrupt_clock_offset_change">Abrupt Clock Offset Change</option>
                <option value="gradual_clock_drift">Gradual Clock Drift</option>
                <option value="inconsistent_clock_offset">Inconsistent Clock Offset</option>
                <option value="conflicting_time_anchors">Conflicting Time Anchors</option>
                <option value="unexpected_timestamp_sequence">Unexpected Timestamp Sequence</option>
                <option value="timestamp_outside_supported_clock_period">
                  Timestamp Outside Supported Period
                </option>
                <option value="temporal_boundary_uncertainty">Temporal Boundary Uncertainty</option>
                <option value="insufficient_temporal_evidence">Insufficient Temporal Evidence</option>
              </select>

              <select
                aria-label="Filter anomalies by severity"
                value={anomalySeverityFilter}
                onChange={(e) => setAnomalySeverityFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
              >
                <option value="all">All Severities</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>

              <select
                aria-label="Filter anomalies by review status"
                value={anomalyReviewFilter}
                onChange={(e) => setAnomalyReviewFilter(e.target.value)}
                className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-200"
              >
                <option value="all">All Review States</option>
                {REVIEW_STATUS_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="divide-y divide-slate-800/80">
            {filteredAnomalies.length === 0 ? (
              <div className="p-6 text-xs text-slate-400">
                No temporal anomalies match the active filters.
              </div>
            ) : (
              filteredAnomalies.map((a) => {
                const isOpen = !!expandedAnomalyIds[a.anomaly_id];
                return (
                  <div key={a.anomaly_id} className="p-5 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2.5 text-xs">
                          <span className="font-mono text-slate-300">{a.anomaly_id}</span>
                          <span className="font-semibold text-slate-100">{a.anomaly_type_label}</span>
                          <span className={`font-mono uppercase ${severityColor(a.severity)}`}>
                            {a.severity}
                          </span>
                          <span className="font-mono text-slate-400">conf: {a.confidence_level}</span>
                          <span className="font-mono text-slate-400">review: {a.review_status}</span>
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">{a.explanation}</p>
                      </div>

                      <button
                        type="button"
                        onClick={() =>
                          setExpandedAnomalyIds((prev) => ({
                            ...prev,
                            [a.anomaly_id]: !prev[a.anomaly_id],
                          }))
                        }
                        className="inline-flex items-center gap-1 text-xs text-blue-300 hover:text-blue-200 shrink-0"
                      >
                        {isOpen ? (
                          <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                        <span>{isOpen ? 'Hide Details' : 'Inspect Explanation & Review'}</span>
                      </button>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono bg-[#0A1120] border border-slate-800/80 rounded-md p-3">
                      <div>
                        <span className="text-slate-500 block">Observed Measurement</span>
                        <span className="text-slate-200">{a.observed_value || '—'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Expected Baseline</span>
                        <span className="text-slate-300">{a.expected_value || '—'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">Threshold Applied</span>
                        <span className="text-slate-300">{a.threshold_used || '—'}</span>
                      </div>
                    </div>

                    {isOpen && (
                      <div className="space-y-4">
                        <ExplanationPanel details={a.explanation_details} limitations={a.limitations} />

                        <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-end gap-3">
                          <div className="flex-1 min-w-[220px] space-y-1">
                            <label
                              htmlFor={`notes-${a.anomaly_id}`}
                              className="block text-xs text-slate-400"
                            >
                              Investigator Review Notes
                            </label>
                            <input
                              id={`notes-${a.anomaly_id}`}
                              type="text"
                              value={reviewDraftNotes[a.anomaly_id] ?? a.review_notes ?? ''}
                              onChange={(e) =>
                                setReviewDraftNotes((prev) => ({
                                  ...prev,
                                  [a.anomaly_id]: e.target.value,
                                }))
                              }
                              placeholder="Document benign explanation or corroborating case notes..."
                              className="w-full px-3 py-1.5 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                            />
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {REVIEW_STATUS_OPTIONS.map((opt) => (
                              <button
                                key={opt.value}
                                type="button"
                                disabled={savingReviewId === a.anomaly_id}
                                onClick={() => void handleUpdateReview(a.anomaly_id, opt.value)}
                                className={`px-2.5 py-1.5 rounded-md text-xs border transition-colors ${
                                  a.review_status === opt.value
                                    ? 'border-blue-500 bg-blue-600/20 text-blue-200'
                                    : 'border-slate-700 bg-[#0A1120] text-slate-300 hover:bg-slate-800'
                                }`}
                              >
                                {opt.label}
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </section>
      )}

      {/* TAB F: Piecewise Clock Model */}
      {summary?.has_run && activeTab === 'model' && (
        <div className="space-y-6">
          <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800">
              <h2 className="text-sm font-semibold text-slate-100">
                Piecewise Clock Model Segments ({segments.length})
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Timeline partitioned at detected transition boundaries. Unsupported and conflicting
                segments explicitly withhold offset extrapolation.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Segment</th>
                    <th className="py-2.5 px-4 font-medium">UTC Interval</th>
                    <th className="py-2.5 px-4 font-medium">Behavior Type</th>
                    <th className="py-2.5 px-4 font-medium">Base Offset & Drift</th>
                    <th className="py-2.5 px-4 font-medium">Uncertainty</th>
                    <th className="py-2.5 px-4 font-medium">Support & Extrapolation Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {segments.map((s) => (
                    <tr key={s.segment_id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 px-4 font-mono text-slate-200">{s.segment_id}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 tabular-nums">
                        <div>{fmtUtcShort(s.segment_start_utc)}</div>
                        <div className="text-[11px] text-slate-500">
                          to {fmtUtcShort(s.segment_end_utc)}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 text-slate-200">{s.segment_type_label}</td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-200">
                        <div>{fmtSigned(s.base_offset_seconds)}</div>
                        {s.drift_rate_sec_per_hour !== null && s.drift_rate_sec_per_hour !== 0 && (
                          <div className="text-[11px] text-blue-300">
                            {fmtSigned(s.drift_rate_sec_per_hour, 4, ' s/hr')}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300">
                        {s.uncertainty_seconds !== null ? `±${s.uncertainty_seconds.toFixed(2)}s` : '—'}
                      </td>
                      <td className="py-2.5 px-4">
                        <div
                          className={`font-mono ${
                            s.is_supported ? 'text-emerald-400' : 'text-amber-300'
                          }`}
                        >
                          {s.is_supported ? 'Supported' : 'Unsupported (Withheld)'} · conf:{' '}
                          {s.confidence_level}
                        </div>
                        {s.extrapolation_warning && (
                          <div className="text-[11px] text-amber-200/80 mt-1 max-w-md">
                            {s.extrapolation_warning}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Observed Normalized UTC vs. Estimated Corrected UTC (Advisory)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  {eventCorrections.note ||
                    'Original Phase 4 observed timestamps are strictly preserved. Estimated values are advisory.'}
                </p>
              </div>
              <span className="text-xs font-mono text-slate-400 tabular-nums">
                {eventCorrections.supported_events_count} supported ·{' '}
                {eventCorrections.unsupported_events_count} unsupported
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Event ID</th>
                    <th className="py-2.5 px-4 font-medium">Artifact / Type</th>
                    <th className="py-2.5 px-4 font-medium">Observed Normalized UTC</th>
                    <th className="py-2.5 px-4 font-medium">Applied Offset</th>
                    <th className="py-2.5 px-4 font-medium">Estimated Corrected UTC</th>
                    <th className="py-2.5 px-4 font-medium">Segment Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {eventCorrections.event_estimates.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-6 px-4 text-slate-400 text-center">
                        No extracted Phase 4 forensic events available for comparison in this case.
                      </td>
                    </tr>
                  ) : (
                    eventCorrections.event_estimates.map((ev) => (
                      <tr key={ev.event_id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-4 font-mono text-slate-200">{ev.event_id}</td>
                        <td className="py-2.5 px-4 text-slate-300">
                          <div className="font-mono">{ev.source_artifact}</div>
                          <div className="text-[11px] text-slate-500">{ev.event_type}</div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-200 tabular-nums">
                          {fmtUtcShort(ev.observed_normalized_utc)}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-300 tabular-nums">
                          {ev.applied_offset_seconds !== null
                            ? `${fmtSigned(ev.applied_offset_seconds)} (±${ev.uncertainty_seconds?.toFixed(2) ?? '—'}s)`
                            : 'Withheld'}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums">
                          {ev.estimated_corrected_utc ? (
                            <span className="text-blue-300">
                              {fmtUtcShort(ev.estimated_corrected_utc)}
                            </span>
                          ) : (
                            <span className="text-amber-300">Extrapolation Withheld</span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">
                          {ev.segment_id ? `${ev.segment_id} (${ev.segment_type})` : 'Outside model'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {activeRun?.limitations && (
        <section className="rounded-lg border border-slate-800 bg-[#0D1526] px-5 py-4 text-xs text-slate-400 leading-relaxed">
          <span className="font-semibold text-slate-300">Run Limitations & Forensic Disclosure: </span>
          {activeRun.limitations}
        </section>
      )}
    </div>
  );
}
