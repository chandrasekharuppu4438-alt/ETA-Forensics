import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Anchor,
  CheckCircle2,
  Clock,
  FileUp,
  Info,
  Link2,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

interface InvestigationItem {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  investigation_status: string;
}

interface ForensicEventBrief {
  event_id: string;
  source_artifact: string;
  event_type: string;
  object_name: string;
  normalized_timestamp_utc: string;
  extraction_status: string;
}

interface AnchorExplanation {
  why_candidate?: string;
  supporting_evidence?: string[];
  reference_timestamp_used?: string;
  offset_calculation?: string;
  assumptions?: string[];
  remaining_uncertainty?: string;
  unreliability_factors?: string[];
}

interface TimeAnchorItem {
  anchor_id: string;
  investigation_id: string;
  evidence_id: string | null;
  forensic_event_id: string | null;
  anchor_type: string;
  anchor_type_label: string;
  anchor_scope: string;
  anchoring_classification: string;
  source_description: string;
  system_timestamp: string;
  system_timestamp_utc: string;
  reference_timestamp: string;
  external_timestamp_utc: string;
  reference_timezone: string;
  reference_source: string;
  source_reliability: string;
  anchor_reliability: string;
  matching_method: string;
  confidence_level: string;
  confidence_score: number;
  uncertainty_seconds: number;
  calculated_offset_seconds: number | null;
  clock_skew_seconds: number;
  estimated_corrected_timestamp: string | null;
  supporting_evidence: string[];
  limitations: string;
  explanation: AnchorExplanation;
  detection_status: string;
  evidence_reference: string;
  provenance: string;
  created_at: string;
}

interface OffsetSummary {
  anchor_count: number;
  valid_anchor_count: number;
  mean_offset_seconds: number | null;
  median_offset_seconds: number | null;
  min_offset_seconds: number | null;
  max_offset_seconds: number | null;
  std_dev_seconds: number | null;
  offset_variation_seconds: number | null;
  weighted_mean_offset_seconds: number | null;
  propagated_uncertainty_seconds: number | null;
  confidence_level: string;
  has_conflicts: boolean;
  outlier_anchor_ids: string[];
  supporting_anchor_ids: string[];
  limitations: string;
}

interface AnchorSummaryResponse {
  total_anchors: number;
  valid_reference_anchors: number;
  conflicting_anchors: number;
  unreliable_or_insufficient_anchors: number;
  total_correlations: number;
  by_anchor_type: Array<{ anchor_type: string; label: string; count: number }>;
  offset_summary: OffsetSummary;
  anchor_types: Record<string, string>;
}

interface CorrelationItem {
  correlation_id: string;
  investigation_id: string;
  anchor_id: string | null;
  forensic_event_id: string | null;
  classification: string;
  classification_label: string;
  reason: string;
  matching_tolerance_seconds: number;
  time_delta_seconds: number | null;
  observed_timestamp_utc: string;
  reference_timestamp_utc: string | null;
  applied_offset_seconds: number | null;
  estimated_corrected_timestamp_utc: string | null;
  confidence_level: string;
  uncertainty_seconds: number | null;
  supporting_event_ids: string[];
  limitations: string;
  created_at: string;
}

interface AnchorDetailResponse {
  anchor: TimeAnchorItem;
  linked_event: ForensicEventBrief | null;
  correlations: CorrelationItem[];
}

interface RejectedReferenceRecord {
  row_index: number;
  reason_code: string;
  reason: string;
  raw_preview?: Record<string, unknown>;
}

interface ImportResult {
  investigation_id: string;
  rows_scanned: number;
  imported_count: number;
  rejected_count: number;
  duplicate_count: number;
  consistency_warnings: string[];
  imported_anchors: TimeAnchorItem[];
  rejected_records: RejectedReferenceRecord[];
  offset_summary: OffsetSummary;
  correlations_count: number;
}

interface TimeAnchorViewProps {
  anchorTypes: Record<string, string>;
  onNavigateToExtraction: () => void;
  onDataMutated: () => Promise<void>;
}

type ActiveTab = 'inventory' | 'detail' | 'correlations' | 'import';

const CORRELATION_CLASSIFICATIONS: Record<string, string> = {
  matching_event: 'Matching Event',
  potential_anchoring_event: 'Potential Anchoring Event',
  non_anchoring_event: 'Non-Anchoring Event',
  insufficient_reference_evidence: 'Insufficient Reference Evidence',
  conflicting_references: 'Conflicting References',
  timezone_uncertainty: 'Timezone Uncertainty',
  unreliable_anchor: 'Unreliable Anchor',
};

const SAMPLE_CSV_TEMPLATE = `reference_timestamp,reference_timezone,reference_source,source_description,system_timestamp,system_timezone,source_reliability,uncertainty_seconds,anchor_type
2024-06-15T14:30:00Z,UTC,NIST NTP Stratum-1 Log,External NTP query receipt,2024-06-15T14:28:30Z,UTC,high,1.0,ntp_sync_record
2024-06-15T20:05:00+05:30,Asia/Kolkata,Cloud Gateway Auth Log,Authenticated HTTPS login receipt,2024-06-15T14:33:28Z,UTC,high,2.0,authenticated_service_log`;

const SAMPLE_JSON_TEMPLATE = JSON.stringify(
  [
    {
      reference_timestamp: '2024-06-15T14:30:00Z',
      reference_timezone: 'UTC',
      reference_source: 'External SMTP Relay Header',
      source_description: 'Trusted third-party mail relay receipt timestamp',
      system_timestamp: '2024-06-15T14:28:30Z',
      system_timezone: 'UTC',
      source_reliability: 'high',
      uncertainty_seconds: 1.5,
      anchor_type: 'trusted_third_party_record',
    },
  ],
  null,
  2,
);

function formatSignedOffset(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return 'N/A';
  }
  const sign = value > 0 ? '+' : value < 0 ? '−' : '';
  const abs = Math.abs(value);
  return `${sign}${abs.toFixed(2)}s`;
}

function interpretOffsetDirection(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return 'No verified external reference';
  }
  if (Math.abs(value) < 0.005) {
    return 'Aligned with reference (~0s)';
  }
  return value > 0 ? 'System clock behind reference' : 'System clock ahead of reference';
}

function statusTextClass(status: string): string {
  switch (status) {
    case 'verified':
    case 'validated':
    case 'high':
    case 'matching_event':
      return 'text-emerald-400';
    case 'candidate':
    case 'medium':
    case 'potential_anchoring_event':
      return 'text-blue-400';
    case 'conflicting':
    case 'conflicting_references':
    case 'rejected':
    case 'unreliable':
    case 'unreliable_anchor':
      return 'text-red-400';
    case 'insufficient_reference':
    case 'insufficient_reference_evidence':
    case 'timezone_uncertainty':
    case 'low':
    case 'insufficient':
      return 'text-amber-400';
    default:
      return 'text-slate-400';
  }
}

interface OffsetChartProps {
  anchors: TimeAnchorItem[];
  summary: OffsetSummary | null;
  selectedAnchorId: string | null;
  onSelectAnchor: (anchorId: string) => void;
}

function ClockOffsetChart({ anchors, summary, selectedAnchorId, onSelectAnchor }: OffsetChartProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const plottable = useMemo(
    () =>
      anchors.filter(
        (a) =>
          a.calculated_offset_seconds !== null &&
          a.calculated_offset_seconds !== undefined &&
          Number.isFinite(a.calculated_offset_seconds),
      ),
    [anchors],
  );

  if (plottable.length === 0) {
    return (
      <div className="p-6 rounded-lg border border-slate-800 bg-[#0D1526] text-xs text-slate-400 space-y-1.5">
        <div className="text-slate-200 font-medium">No plottable clock-offset anchors yet</div>
        <p className="leading-relaxed">
          Clock offset plotting requires at least one candidate or imported anchor paired with a validated
          external reference timestamp (<span className="font-mono text-slate-300">Offset = Reference − System</span>).
        </p>
      </div>
    );
  }

  const outlierSet = new Set(summary?.outlier_anchor_ids ?? []);
  const valuesWithBounds = plottable.flatMap((a) => {
    const off = a.calculated_offset_seconds ?? 0;
    const unc = Math.max(0, a.uncertainty_seconds || 0);
    return [off - unc, off + unc, 0];
  });
  if (summary?.mean_offset_seconds !== null && summary?.mean_offset_seconds !== undefined) {
    valuesWithBounds.push(summary.mean_offset_seconds);
  }
  if (summary?.median_offset_seconds !== null && summary?.median_offset_seconds !== undefined) {
    valuesWithBounds.push(summary.median_offset_seconds);
  }

  const rawMin = Math.min(...valuesWithBounds);
  const rawMax = Math.max(...valuesWithBounds);
  const span = Math.max(rawMax - rawMin, 10);
  const pad = span * 0.14;
  const domainMin = rawMin - pad;
  const domainMax = rawMax + pad;

  const width = 820;
  const rowHeight = 36;
  const topPad = 32;
  const bottomPad = 36;
  const leftPad = 148;
  const rightPad = 112;
  const plotW = width - leftPad - rightPad;
  const height = topPad + plottable.length * rowHeight + bottomPad;

  const scaleX = (val: number) => leftPad + ((val - domainMin) / (domainMax - domainMin)) * plotW;
  const zeroX = scaleX(0);
  const meanX =
    summary?.mean_offset_seconds !== null && summary?.mean_offset_seconds !== undefined
      ? scaleX(summary.mean_offset_seconds)
      : null;
  const medianX =
    summary?.median_offset_seconds !== null && summary?.median_offset_seconds !== undefined
      ? scaleX(summary.median_offset_seconds)
      : null;

  const tickCount = 5;
  const ticks = Array.from({ length: tickCount }, (_, i) => {
    const frac = i / (tickCount - 1);
    return domainMin + frac * (domainMax - domainMin);
  });

  const hoveredAnchor = plottable.find((a) => a.anchor_id === hoveredId) ?? null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-4 text-xs text-slate-400">
        <div className="flex flex-wrap items-center gap-5">
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
            <span>Positive (+): System behind reference</span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-sky-400" />
            <span>Negative (−): System ahead of reference</span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-red-400" />
            <span>Conflict / Outlier</span>
          </span>
        </div>
        <div className="font-mono text-[11px] text-slate-400">
          Whiskers = ±uncertainty (s) · Click any anchor to inspect explainability
        </div>
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0A1120] p-3">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full min-w-[680px] h-auto select-none"
          role="img"
          aria-label="Clock offset and uncertainty comparison across identified time anchors"
        >
          {/* Vertical grid & X ticks */}
          {ticks.map((t, idx) => {
            const x = scaleX(t);
            return (
              <g key={idx}>
                <line
                  x1={x}
                  y1={topPad - 6}
                  x2={x}
                  y2={height - bottomPad + 4}
                  stroke="#1E293B"
                  strokeWidth={1}
                />
                <text
                  x={x}
                  y={height - 12}
                  textAnchor="middle"
                  fill="#94A3B8"
                  fontSize="10"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {t > 0 ? `+${t.toFixed(1)}s` : `${t.toFixed(1)}s`}
                </text>
              </g>
            );
          })}

          {/* Zero-offset baseline */}
          <line
            x1={zeroX}
            y1={topPad - 10}
            x2={zeroX}
            y2={height - bottomPad + 6}
            stroke="#64748B"
            strokeWidth={1.5}
          />
          <text
            x={zeroX}
            y={16}
            textAnchor="middle"
            fill="#CBD5E1"
            fontSize="10"
            fontFamily="IBM Plex Mono, monospace"
          >
            0s baseline
          </text>

          {/* Mean & Median reference guides */}
          {meanX !== null && (
            <g>
              <line
                x1={meanX}
                y1={topPad - 6}
                x2={meanX}
                y2={height - bottomPad + 4}
                stroke="#3B82F6"
                strokeWidth={1.25}
                strokeDasharray="4 3"
              />
            </g>
          )}
          {medianX !== null && (
            <g>
              <line
                x1={medianX}
                y1={topPad - 6}
                x2={medianX}
                y2={height - bottomPad + 4}
                stroke="#F59E0B"
                strokeWidth={1.25}
                strokeDasharray="2 2"
              />
            </g>
          )}

          {/* Anchor rows */}
          {plottable.map((anchor, index) => {
            const y = topPad + index * rowHeight + rowHeight / 2;
            const offset = anchor.calculated_offset_seconds ?? 0;
            const unc = Math.max(0, anchor.uncertainty_seconds || 0);
            const cx = scaleX(offset);
            const lowX = scaleX(offset - unc);
            const highX = scaleX(offset + unc);
            const isOutlier =
              outlierSet.has(anchor.anchor_id) ||
              anchor.detection_status === 'conflicting' ||
              anchor.detection_status === 'unreliable';
            const isSelected = anchor.anchor_id === selectedAnchorId;
            const barColor = isOutlier ? '#F87171' : offset >= 0 ? '#34D399' : '#38BDF8';

            return (
              <g
                key={anchor.anchor_id}
                className="cursor-pointer"
                onMouseEnter={() => setHoveredId(anchor.anchor_id)}
                onMouseLeave={() => setHoveredId((prev) => (prev === anchor.anchor_id ? null : prev))}
                onClick={() => onSelectAnchor(anchor.anchor_id)}
              >
                <rect
                  x={4}
                  y={y - rowHeight / 2 + 2}
                  width={width - 8}
                  height={rowHeight - 4}
                  rx={4}
                  fill={isSelected ? 'rgba(37, 99, 235, 0.16)' : hoveredId === anchor.anchor_id ? 'rgba(30, 41, 59, 0.55)' : 'transparent'}
                />
                {/* Left label */}
                <text
                  x={12}
                  y={y + 3}
                  fill={isSelected ? '#93C5FD' : '#E2E8F0'}
                  fontSize="11"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {anchor.anchor_id}
                </text>
                {/* Connector bar from 0 to offset */}
                <line
                  x1={zeroX}
                  y1={y}
                  x2={cx}
                  y2={y}
                  stroke={barColor}
                  strokeWidth={3}
                  strokeOpacity={0.7}
                />
                {/* Uncertainty whisker */}
                {unc > 0 && (
                  <>
                    <line
                      x1={lowX}
                      y1={y}
                      x2={highX}
                      y2={y}
                      stroke="#E2E8F0"
                      strokeWidth={1.5}
                      strokeOpacity={0.85}
                    />
                    <line x1={lowX} y1={y - 5} x2={lowX} y2={y + 5} stroke="#E2E8F0" strokeWidth={1.25} />
                    <line x1={highX} y1={y - 5} x2={highX} y2={y + 5} stroke="#E2E8F0" strokeWidth={1.25} />
                  </>
                )}
                {/* Anchor point */}
                <circle
                  cx={cx}
                  cy={y}
                  r={isSelected ? 5.5 : 4.5}
                  fill={barColor}
                  stroke="#0A1120"
                  strokeWidth={1.5}
                />
                {/* Right numeric readout */}
                <text
                  x={width - 12}
                  y={y + 3}
                  textAnchor="end"
                  fill={isOutlier ? '#FCA5A5' : '#CBD5E1'}
                  fontSize="11"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {formatSignedOffset(offset)} ±{unc.toFixed(1)}s
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {hoveredAnchor && (
        <div className="px-4 py-2.5 rounded-md border border-slate-800 bg-[#0D1526] flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="space-y-0.5">
            <span className="font-mono text-blue-300">{hoveredAnchor.anchor_id}</span>
            <span className="text-slate-500 mx-2">·</span>
            <span className="text-slate-200">{hoveredAnchor.anchor_type_label}</span>
            <span className="text-slate-500 mx-2">·</span>
            <span className="text-slate-400">{hoveredAnchor.reference_source}</span>
          </div>
          <div className="font-mono text-slate-300 tabular-nums">
            Offset {formatSignedOffset(hoveredAnchor.calculated_offset_seconds)} (±{hoveredAnchor.uncertainty_seconds.toFixed(2)}s) ·{' '}
            {interpretOffsetDirection(hoveredAnchor.calculated_offset_seconds)}
          </div>
        </div>
      )}
    </div>
  );
}

export default function TimeAnchorView({
  anchorTypes,
  onNavigateToExtraction,
  onDataMutated,
}: TimeAnchorViewProps) {
  const [investigations, setInvestigations] = useState<InvestigationItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [caseEvents, setCaseEvents] = useState<ForensicEventBrief[]>([]);
  const [selectedEventIds, setSelectedEventIds] = useState<string[]>([]);
  const [showEventScope, setShowEventScope] = useState<boolean>(false);

  const [matchingTolerance, setMatchingTolerance] = useState<number>(300);
  const [conflictThreshold, setConflictThreshold] = useState<number>(15);

  const [activeTab, setActiveTab] = useState<ActiveTab>('inventory');
  const [anchors, setAnchors] = useState<TimeAnchorItem[]>([]);
  const [summary, setSummary] = useState<AnchorSummaryResponse | null>(null);
  const [correlations, setCorrelations] = useState<CorrelationItem[]>([]);
  const [correlationBreakdown, setCorrelationBreakdown] = useState<
    Array<{ classification: string; label: string; count: number }>
  >([]);

  // Inventory filters
  const [filterType, setFilterType] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');
  const [filterConfidence, setFilterConfidence] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [filterCorrelationClass, setFilterCorrelationClass] = useState<string>('all');

  // Detail state
  const [selectedAnchorId, setSelectedAnchorId] = useState<string | null>(null);
  const [anchorDetail, setAnchorDetail] = useState<AnchorDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);

  // Import state
  const [importFormat, setImportFormat] = useState<'auto' | 'csv' | 'json'>('auto');
  const [importFilename, setImportFilename] = useState<string>('external_references.csv');
  const [importText, setImportText] = useState<string>('');
  const [importing, setImporting] = useState<boolean>(false);
  const [importResult, setImportResult] = useState<ImportResult | null>(null);

  // General status
  const [loading, setLoading] = useState<boolean>(false);
  const [detecting, setDetecting] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const loadInvestigations = useCallback(async () => {
    try {
      const resp = await fetch('/api/investigations');
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to load investigations');
      const list = (data.investigations ?? []) as InvestigationItem[];
      setInvestigations(list);
      setSelectedCaseId((prev) => {
        if (prev && list.some((i) => i.investigation_id === prev)) return prev;
        return list.length > 0 ? list[0].investigation_id : '';
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to load investigations',
      });
    }
  }, []);

  const loadCaseEvents = useCallback(async (caseId: string) => {
    if (!caseId) {
      setCaseEvents([]);
      setSelectedEventIds([]);
      return;
    }
    try {
      const resp = await fetch(`/api/extraction/events?investigation_id=${encodeURIComponent(caseId)}&limit=200`);
      const data = await resp.json();
      if (resp.ok && Array.isArray(data.events)) {
        setCaseEvents(data.events as ForensicEventBrief[]);
      } else {
        setCaseEvents([]);
      }
    } catch {
      setCaseEvents([]);
    }
  }, []);

  const loadAnchorWorkspace = useCallback(async () => {
    if (!selectedCaseId) {
      setAnchors([]);
      setSummary(null);
      setCorrelations([]);
      setCorrelationBreakdown([]);
      return;
    }
    setLoading(true);
    try {
      const listParams = new URLSearchParams({ investigation_id: selectedCaseId });
      if (filterType !== 'all') listParams.set('anchor_type', filterType);
      if (filterStatus !== 'all') listParams.set('detection_status', filterStatus);
      if (filterConfidence !== 'all') listParams.set('confidence_level', filterConfidence);
      if (searchQuery.trim()) listParams.set('search', searchQuery.trim());

      const corrParams = new URLSearchParams({ investigation_id: selectedCaseId, limit: '300' });
      if (filterCorrelationClass !== 'all') corrParams.set('classification', filterCorrelationClass);

      const [anchorsResp, summaryResp, corrResp] = await Promise.all([
        fetch(`/api/anchors?${listParams.toString()}`),
        fetch(`/api/anchors/summary?investigation_id=${encodeURIComponent(selectedCaseId)}`),
        fetch(`/api/anchors/correlations?${corrParams.toString()}`),
      ]);

      const [anchorsData, summaryData, corrData] = await Promise.all([
        anchorsResp.json(),
        summaryResp.json(),
        corrResp.json(),
      ]);

      if (!anchorsResp.ok) throw new Error(anchorsData.error || 'Failed to load time anchors');
      if (!summaryResp.ok) throw new Error(summaryData.error || 'Failed to load anchor summary');
      if (!corrResp.ok) throw new Error(corrData.error || 'Failed to load correlations');

      setAnchors((anchorsData.anchors ?? []) as TimeAnchorItem[]);
      setSummary((summaryData.summary ?? null) as AnchorSummaryResponse | null);
      setCorrelations((corrData.correlations ?? []) as CorrelationItem[]);
      setCorrelationBreakdown(corrData.classification_breakdown ?? []);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to refresh time-anchor data',
      });
    } finally {
      setLoading(false);
    }
  }, [selectedCaseId, filterType, filterStatus, filterConfidence, searchQuery, filterCorrelationClass]);

  const loadAnchorDetail = useCallback(async (anchorId: string) => {
    setSelectedAnchorId(anchorId);
    setDetailLoading(true);
    setActiveTab('detail');
    try {
      const resp = await fetch(`/api/anchors/${encodeURIComponent(anchorId)}`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to load anchor details');
      setAnchorDetail(data as AnchorDetailResponse);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to load anchor details',
      });
      setAnchorDetail(null);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    setSelectedEventIds([]);
    setSelectedAnchorId(null);
    setAnchorDetail(null);
    setImportResult(null);
    if (selectedCaseId) {
      void loadCaseEvents(selectedCaseId);
    }
  }, [selectedCaseId, loadCaseEvents]);

  useEffect(() => {
    void loadAnchorWorkspace();
  }, [loadAnchorWorkspace]);

  const handleRunDetection = async () => {
    if (!selectedCaseId) return;
    setDetecting(true);
    setFeedback(null);
    try {
      const resp = await fetch('/api/anchors/detect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedCaseId,
          event_ids: selectedEventIds.length > 0 ? selectedEventIds : undefined,
          matching_tolerance_seconds: matchingTolerance,
          conflict_threshold_seconds: conflictThreshold,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Anchor detection failed');

      setFeedback({
        type: 'success',
        message: `Scanned ${data.events_scanned} forensic event(s): ${data.new_anchors_added} new candidate anchor(s) added, ${data.duplicates_skipped} duplicate(s) skipped, ${data.correlations_count} event correlation(s) computed.`,
      });
      await loadAnchorWorkspace();
      await onDataMutated();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'Time-anchor detection failed',
      });
    } finally {
      setDetecting(false);
    }
  };

  const handleFileUpload = async (file: File | null) => {
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) {
      setFeedback({ type: 'error', message: 'Reference file exceeds 4 MB safety limit.' });
      return;
    }
    const text = await file.text();
    setImportFilename(file.name);
    setImportText(text);
    const lower = file.name.toLowerCase();
    if (lower.endsWith('.csv')) setImportFormat('csv');
    else if (lower.endsWith('.json')) setImportFormat('json');
    else setImportFormat('auto');
  };

  const handleImportReferences = async () => {
    if (!selectedCaseId) return;
    if (!importText.trim()) {
      setFeedback({ type: 'error', message: 'Provide CSV or JSON external reference records before importing.' });
      return;
    }
    setImporting(true);
    setFeedback(null);
    setImportResult(null);
    try {
      const resp = await fetch('/api/anchors/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedCaseId,
          content: importText,
          filename: importFilename || 'references.json',
          format: importFormat,
          matching_tolerance_seconds: matchingTolerance,
          conflict_threshold_seconds: conflictThreshold,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Reference import failed');
      const result = data as ImportResult;
      setImportResult(result);
      setFeedback({
        type: result.imported_count > 0 ? 'success' : 'error',
        message: `Scanned ${result.rows_scanned} row(s): ${result.imported_count} external anchor(s) accepted, ${result.rejected_count} rejected (${result.duplicate_count} duplicate).`,
      });
      await loadAnchorWorkspace();
      await onDataMutated();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err instanceof Error ? err.message : 'External reference import failed',
      });
    } finally {
      setImporting(false);
    }
  };

  const toggleEventSelection = (eventId: string) => {
    setSelectedEventIds((prev) =>
      prev.includes(eventId) ? prev.filter((id) => id !== eventId) : [...prev, eventId],
    );
  };

  const offsetSummary = summary?.offset_summary ?? null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50 [text-wrap:balance]">
            Time-Anchor Identification &amp; External Reference Correlation
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Identifies candidate time anchors, validates investigator-supplied external references with strict
            timezone verification, computes signed clock offsets (<span className="font-mono text-slate-300">Reference − System</span>),
            and correlates extracted Phase 4 events while strictly preserving observed timestamps.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadAnchorWorkspace()}
          disabled={loading || !selectedCaseId}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium border border-slate-700 bg-[#111B2E] hover:bg-slate-800/80 disabled:opacity-50 text-slate-200 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh Anchors</span>
        </button>
      </section>

      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`p-4 rounded-lg border text-xs leading-relaxed flex items-start gap-2.5 ${
            feedback.type === 'error'
              ? 'border-red-900/70 bg-red-950/30 text-red-200'
              : 'border-emerald-900/70 bg-emerald-950/30 text-emerald-200'
          }`}
        >
          {feedback.type === 'error' ? (
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
          ) : (
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" aria-hidden="true" />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      {investigations.length === 0 ? (
        <section className="p-6 rounded-lg border border-slate-800 bg-[#111B2E] space-y-3 text-sm text-slate-400">
          <div className="text-slate-200 font-medium">No investigations available</div>
          <p>
            Register an investigation, upload forensic evidence, and run Phase 4 artifact extraction before
            performing time-anchor identification.
          </p>
          <button
            type="button"
            onClick={onNavigateToExtraction}
            className="px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white"
          >
            Go to Artifact Extraction
          </button>
        </section>
      ) : (
        <>
          {/* Case & Detection Control Bar */}
          <section className="p-5 rounded-lg border border-slate-800 bg-[#111B2E] space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-5 space-y-1.5">
                <label htmlFor="anchor-case-select" className="block text-xs font-medium text-slate-300">
                  Target Investigation
                </label>
                <select
                  id="anchor-case-select"
                  value={selectedCaseId}
                  onChange={(e) => setSelectedCaseId(e.target.value)}
                  className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                >
                  {investigations.map((inv) => (
                    <option key={inv.investigation_id} value={inv.investigation_id}>
                      {inv.investigation_id} — {inv.case_title}
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-2 space-y-1.5">
                <label htmlFor="matching-tolerance" className="block text-xs font-medium text-slate-300">
                  Match Tolerance (s)
                </label>
                <input
                  id="matching-tolerance"
                  type="number"
                  min={1}
                  max={86400}
                  value={matchingTolerance}
                  onChange={(e) => setMatchingTolerance(Math.max(1, Number(e.target.value) || 300))}
                  className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-sm font-mono tabular-nums text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="md:col-span-2 space-y-1.5">
                <label htmlFor="conflict-threshold" className="block text-xs font-medium text-slate-300">
                  Conflict Threshold (s)
                </label>
                <input
                  id="conflict-threshold"
                  type="number"
                  min={1}
                  max={86400}
                  value={conflictThreshold}
                  onChange={(e) => setConflictThreshold(Math.max(1, Number(e.target.value) || 15))}
                  className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-sm font-mono tabular-nums text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="md:col-span-3 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => void handleRunDetection()}
                  disabled={detecting || !selectedCaseId}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{detecting ? 'Detecting Anchors…' : 'Detect Time Anchors'}</span>
                </button>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="text-slate-400">
                Extracted events in case:{' '}
                <span className="font-mono text-slate-200 tabular-nums">{caseEvents.length}</span>
                {selectedEventIds.length > 0 && (
                  <span className="ml-2 text-blue-300 font-mono">
                    (Scoped to {selectedEventIds.length} selected event{selectedEventIds.length === 1 ? '' : 's'})
                  </span>
                )}
              </div>
              <div className="flex items-center gap-4">
                {caseEvents.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setShowEventScope((v) => !v)}
                    className="text-blue-400 hover:text-blue-300 underline-offset-2 hover:underline"
                  >
                    {showEventScope ? 'Hide Event Scope Selector' : 'Select Specific Events (Optional)'}
                  </button>
                )}
                {caseEvents.length === 0 && (
                  <button
                    type="button"
                    onClick={onNavigateToExtraction}
                    className="text-blue-400 hover:text-blue-300 underline-offset-2 hover:underline"
                  >
                    Extract Phase 4 Artifacts First
                  </button>
                )}
              </div>
            </div>

            {showEventScope && caseEvents.length > 0 && (
              <div className="p-3 rounded-md border border-slate-800 bg-[#0A1120] space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>Leave empty to scan all extracted events in {selectedCaseId}.</span>
                  {selectedEventIds.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setSelectedEventIds([])}
                      className="text-slate-300 hover:text-white"
                    >
                      Clear selection
                    </button>
                  )}
                </div>
                <div className="max-h-44 overflow-y-auto divide-y divide-slate-800/70 text-xs">
                  {caseEvents.map((ev) => {
                    const checked = selectedEventIds.includes(ev.event_id);
                    return (
                      <label
                        key={ev.event_id}
                        className="py-1.5 flex items-center justify-between gap-3 cursor-pointer hover:bg-slate-800/30 px-1.5"
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleEventSelection(ev.event_id)}
                            className="rounded border-slate-700 bg-slate-900 text-blue-600"
                          />
                          <span className="font-mono text-slate-200 shrink-0">{ev.event_id}</span>
                          <span className="text-slate-400 truncate">
                            {ev.source_artifact} · {ev.event_type} · {ev.object_name}
                          </span>
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 shrink-0">
                          {ev.normalized_timestamp_utc || 'No timestamp'}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          {/* KPI Summary Strip */}
          <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
              <div className="text-xs text-slate-400">Identified Time Anchors</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
                {summary?.total_anchors ?? 0}
              </div>
              <div className="text-[11px] font-mono text-slate-500">
                {summary?.valid_reference_anchors ?? 0} with verified external reference
              </div>
            </div>

            <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
              <div className="text-xs text-slate-400">Median Clock Offset</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
                {formatSignedOffset(offsetSummary?.median_offset_seconds)}
              </div>
              <div className="text-[11px] text-slate-400 truncate">
                {interpretOffsetDirection(offsetSummary?.median_offset_seconds)}
              </div>
            </div>

            <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
              <div className="text-xs text-slate-400">Propagated Uncertainty</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
                {offsetSummary?.propagated_uncertainty_seconds !== null &&
                offsetSummary?.propagated_uncertainty_seconds !== undefined
                  ? `±${offsetSummary.propagated_uncertainty_seconds.toFixed(2)}s`
                  : 'N/A'}
              </div>
              <div className={`text-[11px] font-mono ${statusTextClass(offsetSummary?.confidence_level ?? 'insufficient')}`}>
                Confidence: {(offsetSummary?.confidence_level ?? 'insufficient').toUpperCase()}
              </div>
            </div>

            <div className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5">
              <div className="text-xs text-slate-400">Conflicts &amp; Correlations</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
                {summary?.total_correlations ?? 0}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                <span className={(summary?.conflicting_anchors ?? 0) > 0 ? 'text-red-400' : 'text-slate-400'}>
                  {summary?.conflicting_anchors ?? 0} conflicting
                </span>
                {' · '}
                <span className={(summary?.unreliable_or_insufficient_anchors ?? 0) > 0 ? 'text-amber-400' : 'text-slate-400'}>
                  {summary?.unreliable_or_insufficient_anchors ?? 0} insufficient/unreliable
                </span>
              </div>
            </div>
          </section>

          {/* Primary Tab Navigation */}
          <nav className="border-b border-slate-800 flex flex-wrap gap-1" aria-label="Time anchor workspace tabs">
            {[
              { id: 'inventory' as ActiveTab, label: `Anchor Inventory & Offset Chart (${anchors.length})`, icon: Anchor },
              { id: 'detail' as ActiveTab, label: 'Explainability & Detail', icon: Info },
              { id: 'correlations' as ActiveTab, label: `Event Correlations (${correlations.length})`, icon: Link2 },
              { id: 'import' as ActiveTab, label: 'Import External References', icon: FileUp },
            ].map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors ${
                    isActive
                      ? 'border-blue-500 text-blue-300'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>

          {/* TAB 1: INVENTORY & OFFSET CHART */}
          {activeTab === 'inventory' && (
            <div className="space-y-6">
              {/* Interactive Clock Offset & Uncertainty Visualization */}
              <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-100">
                      Clock Offset &amp; Uncertainty Distribution
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Formula: Clock Offset = External Reference Timestamp − Observed System Timestamp (Vanini et al., 2024)
                    </p>
                  </div>
                  {offsetSummary?.has_conflicts && (
                    <span className="inline-flex items-center gap-1.5 text-xs font-mono text-red-400">
                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Conflicting anchor offsets detected</span>
                    </span>
                  )}
                </div>

                <div className="p-5 space-y-5">
                  <ClockOffsetChart
                    anchors={anchors}
                    summary={offsetSummary}
                    selectedAnchorId={selectedAnchorId}
                    onSelectAnchor={(id) => void loadAnchorDetail(id)}
                  />

                  {/* Aggregate Offset Statistics Strip */}
                  {offsetSummary && (
                    <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 pt-2 border-t border-slate-800 text-xs">
                      {[
                        ['Mean Offset', formatSignedOffset(offsetSummary.mean_offset_seconds)],
                        ['Median Offset', formatSignedOffset(offsetSummary.median_offset_seconds)],
                        ['Weighted Mean', formatSignedOffset(offsetSummary.weighted_mean_offset_seconds)],
                        ['Min Offset', formatSignedOffset(offsetSummary.min_offset_seconds)],
                        ['Max Offset', formatSignedOffset(offsetSummary.max_offset_seconds)],
                        [
                          'Variation / Span',
                          offsetSummary.offset_variation_seconds !== null
                            ? `${offsetSummary.offset_variation_seconds.toFixed(2)}s`
                            : 'N/A',
                        ],
                        [
                          'Std Dev',
                          offsetSummary.std_dev_seconds !== null
                            ? `${offsetSummary.std_dev_seconds.toFixed(2)}s`
                            : 'N/A',
                        ],
                      ].map(([label, val]) => (
                        <div key={label} className="p-2.5 rounded-md bg-[#0A1120] border border-slate-800/80">
                          <div className="text-[11px] text-slate-400">{label}</div>
                          <div className="mt-1 font-mono tabular-nums text-slate-100 font-medium">{val}</div>
                        </div>
                      ))}
                    </div>
                  )}

                  {offsetSummary?.limitations && (
                    <p className="text-xs text-slate-400 leading-relaxed">
                      <span className="font-medium text-slate-300">Forensic Boundary Disclosure:</span>{' '}
                      {offsetSummary.limitations}
                    </p>
                  )}
                </div>
              </section>

              {/* Filterable Anchor Inventory Table */}
              <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <h2 className="text-sm font-semibold text-slate-100">Time-Anchor Inventory</h2>
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {anchors.length} record{anchors.length === 1 ? '' : 's'}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" aria-hidden="true" />
                      <input
                        type="text"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        placeholder="Search ID, source, event…"
                        className="w-full pl-8 pr-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-blue-500"
                      />
                    </div>

                    <select
                      value={filterType}
                      onChange={(e) => setFilterType(e.target.value)}
                      aria-label="Filter by anchor type"
                      className="px-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-200 focus:outline-none focus:border-blue-500"
                    >
                      <option value="all">All Anchor Categories</option>
                      {Object.entries(anchorTypes).map(([key, label]) => (
                        <option key={key} value={key}>
                          {label}
                        </option>
                      ))}
                    </select>

                    <select
                      value={filterStatus}
                      onChange={(e) => setFilterStatus(e.target.value)}
                      aria-label="Filter by detection status"
                      className="px-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-200 focus:outline-none focus:border-blue-500"
                    >
                      <option value="all">All Statuses</option>
                      <option value="verified">Verified</option>
                      <option value="candidate">Candidate</option>
                      <option value="conflicting">Conflicting</option>
                      <option value="unreliable">Unreliable</option>
                      <option value="insufficient_reference">Insufficient Reference</option>
                    </select>

                    <select
                      value={filterConfidence}
                      onChange={(e) => setFilterConfidence(e.target.value)}
                      aria-label="Filter by confidence level"
                      className="px-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-200 focus:outline-none focus:border-blue-500"
                    >
                      <option value="all">All Confidence Levels</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                      <option value="insufficient">Insufficient</option>
                    </select>
                  </div>
                </div>

                {anchors.length === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-400 space-y-2">
                    <p className="text-slate-200 font-medium">No time anchors match the current filters.</p>
                    <p>
                      Click <span className="text-slate-200">Detect Time Anchors</span> to inspect extracted events or
                      use <span className="text-slate-200">Import External References</span> to register trusted
                      third-party timestamps.
                    </p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="py-3 px-4 font-medium">Anchor ID</th>
                          <th className="py-3 px-4 font-medium">Category</th>
                          <th className="py-3 px-4 font-medium">Observed System Time</th>
                          <th className="py-3 px-4 font-medium">External Reference Time</th>
                          <th className="py-3 px-4 font-medium text-right">Offset / Uncertainty</th>
                          <th className="py-3 px-4 font-medium">Confidence</th>
                          <th className="py-3 px-4 font-medium">Status</th>
                          <th className="py-3 px-4 font-medium text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {anchors.map((a) => (
                          <tr
                            key={a.anchor_id}
                            className={`hover:bg-slate-800/30 transition-colors ${
                              selectedAnchorId === a.anchor_id ? 'bg-blue-600/10' : ''
                            }`}
                          >
                            <td className="py-3 px-4 font-mono text-blue-300 whitespace-nowrap">{a.anchor_id}</td>
                            <td className="py-3 px-4 text-slate-200">
                              <div>{a.anchor_type_label}</div>
                              <div className="text-[11px] text-slate-500 truncate max-w-[200px]">
                                {a.reference_source || a.source_description}
                              </div>
                            </td>
                            <td className="py-3 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                              {a.system_timestamp_utc || 'Unmatched'}
                            </td>
                            <td className="py-3 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                              {a.external_timestamp_utc || 'Not available'}
                              {a.reference_timezone && a.external_timestamp_utc && (
                                <span className="block text-[10px] text-slate-500">TZ: {a.reference_timezone}</span>
                              )}
                            </td>
                            <td className="py-3 px-4 font-mono tabular-nums text-right whitespace-nowrap">
                              <div className="text-slate-100">{formatSignedOffset(a.calculated_offset_seconds)}</div>
                              <div className="text-[10px] text-slate-500">±{a.uncertainty_seconds.toFixed(2)}s</div>
                            </td>
                            <td className={`py-3 px-4 font-mono whitespace-nowrap ${statusTextClass(a.confidence_level)}`}>
                              {a.confidence_level.toUpperCase()} ({(a.confidence_score * 100).toFixed(0)}%)
                            </td>
                            <td className={`py-3 px-4 font-mono whitespace-nowrap ${statusTextClass(a.detection_status)}`}>
                              {a.detection_status}
                            </td>
                            <td className="py-3 px-4 text-right whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => void loadAnchorDetail(a.anchor_id)}
                                className="text-blue-400 hover:text-blue-300 underline-offset-2 hover:underline"
                              >
                                Inspect
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>
          )}

          {/* TAB 2: ANCHOR DETAIL & EXPLAINABILITY */}
          {activeTab === 'detail' && (
            <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-6">
              {detailLoading ? (
                <div className="py-8 text-center text-xs text-slate-400">Loading anchor explainability record…</div>
              ) : !anchorDetail ? (
                <div className="py-8 text-center text-xs text-slate-400 space-y-2">
                  <p className="text-slate-200 font-medium">No anchor selected</p>
                  <p>Select any row in the Anchor Inventory or click a point in the Clock-Offset chart to inspect its full explainability breakdown.</p>
                </div>
              ) : (
                <>
                  <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                    <div className="space-y-1">
                      <div className="text-xs font-mono text-blue-400">
                        {anchorDetail.anchor.anchor_id} · {anchorDetail.anchor.anchor_type_label} ·{' '}
                        <span className={statusTextClass(anchorDetail.anchor.detection_status)}>
                          {anchorDetail.anchor.detection_status}
                        </span>
                      </div>
                      <h2 className="text-lg font-semibold text-slate-50">
                        {anchorDetail.anchor.source_description || anchorDetail.anchor.reference_source}
                      </h2>
                      <p className="text-xs text-slate-400">
                        Matching method: <span className="font-mono text-slate-300">{anchorDetail.anchor.matching_method || 'N/A'}</span> ·
                        Source reliability: <span className="font-mono text-slate-300">{anchorDetail.anchor.source_reliability}</span> ·
                        Evidence ref: <span className="font-mono text-slate-300">{anchorDetail.anchor.evidence_reference || 'N/A'}</span>
                      </p>
                    </div>
                    <div className="text-right font-mono text-xs">
                      <div className={statusTextClass(anchorDetail.anchor.confidence_level)}>
                        Confidence: {anchorDetail.anchor.confidence_level.toUpperCase()} ({(anchorDetail.anchor.confidence_score * 100).toFixed(0)}%)
                      </div>
                      <div className="text-slate-400 mt-0.5">
                        Uncertainty: ±{anchorDetail.anchor.uncertainty_seconds.toFixed(2)}s
                      </div>
                    </div>
                  </div>

                  {/* Observed vs Reference vs Offset vs Estimated Corrected (strict separation) */}
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                    <div className="p-4 rounded-md border border-slate-800 bg-[#0A1120] space-y-1">
                      <div className="text-slate-400">Observed System Timestamp</div>
                      <div className="font-mono text-slate-100 break-all">
                        {anchorDetail.anchor.system_timestamp_utc || 'None'}
                      </div>
                      <div className="text-[11px] text-slate-500">Immutable observed record</div>
                    </div>

                    <div className="p-4 rounded-md border border-slate-800 bg-[#0A1120] space-y-1">
                      <div className="text-slate-400">External Reference Timestamp</div>
                      <div className="font-mono text-slate-100 break-all">
                        {anchorDetail.anchor.external_timestamp_utc || 'Not available'}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Source: {anchorDetail.anchor.reference_source || 'None'} ({anchorDetail.anchor.reference_timezone})
                      </div>
                    </div>

                    <div className="p-4 rounded-md border border-slate-800 bg-[#0A1120] space-y-1">
                      <div className="text-slate-400">Calculated Clock Offset</div>
                      <div className="font-mono text-base font-semibold text-slate-50 tabular-nums">
                        {formatSignedOffset(anchorDetail.anchor.calculated_offset_seconds)}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {interpretOffsetDirection(anchorDetail.anchor.calculated_offset_seconds)}
                      </div>
                    </div>

                    <div className="p-4 rounded-md border border-slate-800 bg-[#0A1120] space-y-1">
                      <div className="text-slate-400">Estimated Corrected Timestamp</div>
                      <div className="font-mono text-emerald-300 break-all">
                        {anchorDetail.anchor.estimated_corrected_timestamp || 'Not computed'}
                      </div>
                      <div className="text-[11px] text-slate-500">Advisory estimate; original unchanged</div>
                    </div>
                  </div>

                  {/* 7-Point Explainability Panel */}
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-blue-400" aria-hidden="true" />
                      <span>Forensic Explainability Breakdown</span>
                    </h3>
                    <dl className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
                      <div className="p-4 rounded-md border border-slate-800 bg-[#0D1526] space-y-1.5">
                        <dt className="font-medium text-slate-300">1. Why Selected as Candidate Anchor</dt>
                        <dd className="text-slate-400 leading-relaxed">
                          {anchorDetail.anchor.explanation?.why_candidate || 'No explanation recorded.'}
                        </dd>
                      </div>

                      <div className="p-4 rounded-md border border-slate-800 bg-[#0D1526] space-y-1.5">
                        <dt className="font-medium text-slate-300">2. Supporting Evidence &amp; Artifacts</dt>
                        <dd className="text-slate-400 leading-relaxed font-mono text-[11px]">
                          {(anchorDetail.anchor.explanation?.supporting_evidence ?? anchorDetail.anchor.supporting_evidence).length > 0
                            ? (anchorDetail.anchor.explanation?.supporting_evidence ?? anchorDetail.anchor.supporting_evidence).join(' · ')
                            : 'None recorded'}
                        </dd>
                      </div>

                      <div className="p-4 rounded-md border border-slate-800 bg-[#0D1526] space-y-1.5">
                        <dt className="font-medium text-slate-300">3. Reference Timestamp Used</dt>
                        <dd className="text-slate-400 leading-relaxed">
                          {anchorDetail.anchor.explanation?.reference_timestamp_used || 'No external reference timestamp available.'}
                        </dd>
                      </div>

                      <div className="p-4 rounded-md border border-slate-800 bg-[#0D1526] space-y-1.5">
                        <dt className="font-medium text-slate-300">4. Offset Calculation Formula</dt>
                        <dd className="text-slate-300 font-mono text-[11px] leading-relaxed">
                          {anchorDetail.anchor.explanation?.offset_calculation || 'Offset not computed.'}
                        </dd>
                      </div>

                      <div className="p-4 rounded-md border border-slate-800 bg-[#0D1526] space-y-1.5">
                        <dt className="font-medium text-slate-300">5. Assumptions Made</dt>
                        <dd className="text-slate-400 leading-relaxed">
                          <ul className="list-disc pl-4 space-y-1">
                            {(anchorDetail.anchor.explanation?.assumptions ?? []).map((item, idx) => (
                              <li key={idx}>{item}</li>
                            ))}
                          </ul>
                        </dd>
                      </div>

                      <div className="p-4 rounded-md border border-slate-800 bg-[#0D1526] space-y-1.5">
                        <dt className="font-medium text-slate-300">6. Remaining Uncertainty &amp; 7. Unreliability Factors</dt>
                        <dd className="text-slate-400 leading-relaxed space-y-2">
                          <p>{anchorDetail.anchor.explanation?.remaining_uncertainty || 'Not documented.'}</p>
                          {(anchorDetail.anchor.explanation?.unreliability_factors ?? []).length > 0 && (
                            <ul className="list-disc pl-4 space-y-1 text-amber-300/90">
                              {(anchorDetail.anchor.explanation?.unreliability_factors ?? []).map((item, idx) => (
                                <li key={idx}>{item}</li>
                              ))}
                            </ul>
                          )}
                        </dd>
                      </div>
                    </dl>
                  </div>

                  {/* Limitations & Linked Correlations */}
                  {anchorDetail.anchor.limitations && (
                    <div className="p-4 rounded-md border border-amber-900/50 bg-amber-950/20 text-xs text-amber-200 leading-relaxed">
                      <span className="font-semibold">Recorded Limitations:</span> {anchorDetail.anchor.limitations}
                    </div>
                  )}

                  {anchorDetail.correlations.length > 0 && (
                    <div className="space-y-2">
                      <h3 className="text-xs font-semibold text-slate-200">
                        Correlated Events Linked to {anchorDetail.anchor.anchor_id} ({anchorDetail.correlations.length})
                      </h3>
                      <div className="overflow-x-auto rounded-md border border-slate-800">
                        <table className="w-full text-left text-xs">
                          <thead>
                            <tr className="border-b border-slate-800 bg-[#0A1120] text-slate-400">
                              <th className="py-2.5 px-3 font-medium">Event ID</th>
                              <th className="py-2.5 px-3 font-medium">Classification</th>
                              <th className="py-2.5 px-3 font-medium">Observed UTC</th>
                              <th className="py-2.5 px-3 font-medium">Estimated Corrected UTC</th>
                              <th className="py-2.5 px-3 font-medium">Reason</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {anchorDetail.correlations.map((c) => (
                              <tr key={c.correlation_id}>
                                <td className="py-2 px-3 font-mono text-slate-200">{c.forensic_event_id || '—'}</td>
                                <td className={`py-2 px-3 font-mono ${statusTextClass(c.classification)}`}>
                                  {c.classification_label}
                                </td>
                                <td className="py-2 px-3 font-mono text-[11px] text-slate-300">{c.observed_timestamp_utc}</td>
                                <td className="py-2 px-3 font-mono text-[11px] text-emerald-300">
                                  {c.estimated_corrected_timestamp_utc || 'Not estimated'}
                                </td>
                                <td className="py-2 px-3 text-slate-400">{c.reason}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </>
              )}
            </section>
          )}

          {/* TAB 3: EVENT CORRELATIONS */}
          {activeTab === 'correlations' && (
            <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-100">
                      Phase 4 Forensic Event Correlations
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Observed Phase 4 timestamps remain immutable; estimated corrected timestamps are recorded separately.
                    </p>
                  </div>
                  <select
                    value={filterCorrelationClass}
                    onChange={(e) => setFilterCorrelationClass(e.target.value)}
                    aria-label="Filter by correlation classification"
                    className="px-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-200 focus:outline-none focus:border-blue-500"
                  >
                    <option value="all">All 7 Classifications</option>
                    {Object.entries(CORRELATION_CLASSIFICATIONS).map(([key, label]) => (
                      <option key={key} value={key}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>

                {correlationBreakdown.length > 0 && (
                  <div className="flex flex-wrap gap-x-5 gap-y-1.5 text-xs font-mono">
                    {correlationBreakdown.map((b) => (
                      <span key={b.classification} className={statusTextClass(b.classification)}>
                        {b.label}: {b.count}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {correlations.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  No event correlations recorded yet. Run <span className="text-slate-200">Detect Time Anchors</span> or import external references.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-3 px-4 font-medium">Event / Anchor</th>
                        <th className="py-3 px-4 font-medium">Classification</th>
                        <th className="py-3 px-4 font-medium">Observed UTC</th>
                        <th className="py-3 px-4 font-medium">Applied Offset</th>
                        <th className="py-3 px-4 font-medium">Estimated Corrected UTC</th>
                        <th className="py-3 px-4 font-medium">Explanation</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {correlations.map((c) => (
                        <tr key={c.correlation_id} className="hover:bg-slate-800/30">
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            <div className="text-slate-200">{c.forensic_event_id || '—'}</div>
                            {c.anchor_id && (
                              <button
                                type="button"
                                onClick={() => void loadAnchorDetail(c.anchor_id as string)}
                                className="text-[11px] text-blue-400 hover:underline"
                              >
                                {c.anchor_id}
                              </button>
                            )}
                          </td>
                          <td className={`py-3 px-4 font-mono whitespace-nowrap ${statusTextClass(c.classification)}`}>
                            {c.classification_label}
                          </td>
                          <td className="py-3 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                            {c.observed_timestamp_utc || 'N/A'}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                            {formatSignedOffset(c.applied_offset_seconds)}
                            {c.uncertainty_seconds !== null && (
                              <span className="block text-[10px] text-slate-500">
                                ±{c.uncertainty_seconds.toFixed(2)}s
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-4 font-mono text-[11px] text-emerald-300 whitespace-nowrap">
                            {c.estimated_corrected_timestamp_utc || 'Not estimated'}
                          </td>
                          <td className="py-3 px-4 text-slate-400 max-w-md leading-relaxed">
                            <div>{c.reason}</div>
                            {c.limitations && (
                              <div className="mt-1 text-[11px] text-slate-500">{c.limitations}</div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {/* TAB 4: IMPORT EXTERNAL REFERENCES */}
          {activeTab === 'import' && (
            <div className="space-y-6">
              <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-5">
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Import Investigator-Supplied External Reference Timestamps (CSV / JSON)
                  </h2>
                  <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
                    Every reference timestamp MUST include an explicit timezone offset or IANA timezone (e.g.,{' '}
                    <span className="font-mono text-slate-300">UTC</span>, <span className="font-mono text-slate-300">+05:30</span>,{' '}
                    <span className="font-mono text-slate-300">Asia/Kolkata</span>). Records missing timezone metadata,
                    duplicates, malformed timestamps, or uncorroborated local filesystem timestamps are automatically rejected.
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end text-xs">
                  <div className="space-y-1.5">
                    <label htmlFor="ref-file-upload" className="block font-medium text-slate-300">
                      Upload CSV or JSON File
                    </label>
                    <input
                      id="ref-file-upload"
                      type="file"
                      accept=".csv,.json,text/csv,application/json"
                      onChange={(e) => void handleFileUpload(e.target.files?.[0] ?? null)}
                      className="block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border file:border-slate-700 file:bg-[#0A1120] file:text-slate-200 hover:file:bg-slate-800"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="ref-format" className="block font-medium text-slate-300">
                      Payload Format
                    </label>
                    <select
                      id="ref-format"
                      value={importFormat}
                      onChange={(e) => setImportFormat(e.target.value as 'auto' | 'csv' | 'json')}
                      className="w-full px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-200 focus:outline-none focus:border-blue-500"
                    >
                      <option value="auto">Auto-detect (CSV / JSON)</option>
                      <option value="csv">CSV</option>
                      <option value="json">JSON</option>
                    </select>
                  </div>

                  <div className="flex flex-wrap gap-2 justify-end">
                    <button
                      type="button"
                      onClick={() => {
                        setImportFilename('template_references.csv');
                        setImportFormat('csv');
                        setImportText(SAMPLE_CSV_TEMPLATE);
                      }}
                      className="px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-300"
                    >
                      Insert CSV Schema Template
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setImportFilename('template_references.json');
                        setImportFormat('json');
                        setImportText(SAMPLE_JSON_TEMPLATE);
                      }}
                      className="px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-300"
                    >
                      Insert JSON Schema Template
                    </button>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="ref-payload-text" className="block text-xs font-medium text-slate-300">
                    Reference Payload ({importFilename})
                  </label>
                  <textarea
                    id="ref-payload-text"
                    rows={8}
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                    placeholder="Paste CSV or JSON external reference records here, or upload a file above…"
                    className="w-full p-3 rounded-md border border-slate-700 bg-[#0A1120] font-mono text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>

                <div className="flex items-center justify-between gap-4">
                  <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                    <span>All accepted anchors are audited in SQLite and immediately correlated with {selectedCaseId}.</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleImportReferences()}
                    disabled={importing || !selectedCaseId || !importText.trim()}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors"
                  >
                    <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{importing ? 'Validating & Importing…' : 'Validate & Import References'}</span>
                  </button>
                </div>
              </section>

              {/* Import Validation Report */}
              {importResult && (
                <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <h3 className="text-sm font-semibold text-slate-100">External Reference Validation Report</h3>
                    <div className="text-xs font-mono space-x-4">
                      <span className="text-emerald-400">Accepted: {importResult.imported_count}</span>
                      <span className="text-red-400">Rejected: {importResult.rejected_count}</span>
                      <span className="text-amber-400">Duplicates: {importResult.duplicate_count}</span>
                    </div>
                  </div>

                  {importResult.consistency_warnings.length > 0 && (
                    <div className="p-3.5 rounded-md border border-amber-900/60 bg-amber-950/20 text-xs text-amber-200 space-y-1">
                      <div className="font-semibold">Cross-Reference Consistency Warnings</div>
                      <ul className="list-disc pl-4 space-y-1">
                        {importResult.consistency_warnings.map((w, i) => (
                          <li key={i}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {importResult.rejected_records.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-red-300 flex items-center gap-1.5">
                        <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Rejected Records ({importResult.rejected_records.length})</span>
                      </div>
                      <div className="overflow-x-auto rounded-md border border-slate-800">
                        <table className="w-full text-left text-xs">
                          <thead>
                            <tr className="border-b border-slate-800 bg-[#0A1120] text-slate-400">
                              <th className="py-2 px-3 font-medium w-20">Row</th>
                              <th className="py-2 px-3 font-medium w-56">Rejection Code</th>
                              <th className="py-2 px-3 font-medium">Reason</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {importResult.rejected_records.map((rec, idx) => (
                              <tr key={idx}>
                                <td className="py-2 px-3 font-mono text-slate-300">#{rec.row_index}</td>
                                <td className="py-2 px-3 font-mono text-red-300">{rec.reason_code}</td>
                                <td className="py-2 px-3 text-slate-300">{rec.reason}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </section>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
