import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  ExternalLink,
  Filter,
  GitBranch,
  Info,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';

type TimelineMode = 'observed' | 'corrected' | 'comparative' | 'anomaly' | 'evidence_source';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  investigation_status: string;
  evidence_count?: number;
}

interface TimelineEventItem {
  timeline_event_id: string;
  investigation_id: string;
  source_type: string;
  source_artifact: string;
  source_evidence_id: string | null;
  source_record_id: string;
  forensic_event_id: string | null;
  event_type: string;
  event_category: string;
  event_category_label: string;
  object_name: string;
  object_path: string;
  file_reference: string;
  observed_timestamp_utc: string | null;
  estimated_corrected_timestamp_utc: string | null;
  estimated_time_earliest_utc: string | null;
  estimated_time_latest_utc: string | null;
  timestamp_status: string;
  timestamp_status_label: string;
  clock_offset_seconds: number | null;
  uncertainty_seconds: number | null;
  clock_model_segment_id: string | null;
  clock_model_confidence: string;
  boundary_period_id: string | null;
  anomaly_classification: string;
  ml_classification: string;
  ntfs_rule_ids: string[];
  severity: string;
  severity_label: string;
  severity_rank: number;
  review_status: string;
  is_anomaly: boolean;
  is_uncertain: boolean;
  supporting_anchor_ids: string[];
  supporting_ntfs_finding_ids: string[];
  supporting_ml_prediction_ids: string[];
  supporting_boundary_ids: string[];
  explanation_summary: string;
  uncertainty_details: Record<string, unknown>;
  source_provenance: Record<string, unknown>;
  group_id: string;
  group_type: string;
  group_type_label: string;
}

interface TimelineBoundary {
  boundary_id: string;
  boundary_type: string;
  boundary_start_utc: string | null;
  boundary_end_utc: string | null;
  earliest_possible_time: string | null;
  latest_possible_time: string | null;
  estimated_transition_time: string | null;
  transition_time_uncertainty: number | null;
  offset_change_seconds: number | null;
  confidence_level: string;
  is_observed_system_event: boolean;
  explanation: string;
}

interface TimelineSummaryResponse {
  investigation: {
    investigation_id: string;
    case_title: string;
    investigator_name: string;
    investigation_status: string;
    evidence_count: number;
    updated_at: string;
  };
  snapshot: {
    built_at: string;
    rebuilt: boolean;
    source_fingerprint: string;
    event_count: number;
    boundary_count: number;
    anomaly_count: number;
    correlation_group_count: number;
  };
  coverage: Record<string, number | boolean | Record<string, number>>;
  time_bounds: {
    observed_earliest_utc: string | null;
    observed_latest_utc: string | null;
    estimated_earliest_utc: string | null;
    estimated_latest_utc: string | null;
  };
  counts_by_category: Record<string, number>;
  counts_by_source_artifact: Record<string, number>;
  counts_by_severity: Record<string, number>;
  counts_by_timestamp_status: Record<string, number>;
  forensic_notice: string;
}

interface TimelineEventsResponse {
  investigation_id: string;
  mode: TimelineMode;
  mode_label: string;
  mode_description: string;
  has_supported_clock_model: boolean;
  sort: { sort_by: string; sort_dir: 'asc' | 'desc' };
  pagination: {
    page: number;
    page_size: number;
    total_items: number;
    total_pages: number;
    has_next: boolean;
    has_prev: boolean;
  };
  time_bounds: {
    observed_earliest_utc: string | null;
    observed_latest_utc: string | null;
    estimated_earliest_utc: string | null;
    estimated_latest_utc: string | null;
    missing_timestamp_count: number;
    supported_correction_count: number;
  };
  tracks: Array<{
    source_artifact: string;
    event_count: number;
    anomaly_count: number;
    uncertain_count: number;
  }>;
  boundaries: TimelineBoundary[];
  events: TimelineEventItem[];
}

interface TimelineSourcesResponse {
  evidence_files: Array<{
    evidence_id: string;
    original_filename: string;
    evidence_category: string;
    verification_status: string;
  }>;
  source_artifacts: Array<{ value: string; count: number }>;
  event_categories: Array<{ value: string; label: string; count: number }>;
  anomaly_classifications: Array<{ value: string; count: number }>;
  ml_classifications: Array<{ value: string; label: string; count: number }>;
  review_statuses: Array<{ value: string; count: number }>;
  severities: Array<{ value: string; label: string }>;
  ntfs_rules: Array<{ value: string; label: string }>;
}

interface RelatedEventLink {
  timeline_event_id: string;
  source_type: string;
  source_artifact: string;
  source_evidence_id: string | null;
  source_record_id: string;
  event_category: string;
  event_type: string;
  object_name: string;
  object_path: string;
  observed_timestamp_utc: string | null;
  estimated_corrected_timestamp_utc: string | null;
  severity: string;
  anomaly_classification: string;
  relationship_type: string;
  relationship_types: string[];
  confidence: string;
  time_delta_seconds: number | null;
  shared_identifiers: Record<string, unknown>;
  reason: string;
}

interface TimelineEventDetailResponse {
  event: TimelineEventItem;
  clock_segment: Record<string, unknown> | null;
  supporting_anchors: Array<Record<string, unknown>>;
  related_ntfs_findings: Array<Record<string, unknown>>;
  related_ml_predictions: Array<Record<string, unknown>>;
  related_boundaries: Array<Record<string, unknown>>;
  related_events_count: number;
  explanation: {
    '1_what_happened': string;
    '2_evidence_source': string;
    '3_observed_timestamp': string;
    '4_corrected_timestamp_availability': string;
    '5_supporting_clock_model': string;
    '6_temporal_uncertainty': string;
    '7_supporting_anchors': string;
    '8_related_ntfs_findings': string;
    '9_related_ml_predictions': string;
    '10_what_cannot_be_concluded': string;
    evidentiary_distinctions: Record<string, string>;
  };
}

interface ForensicTimelineViewProps {
  onNavigateToModule: (
    moduleKey:
      | 'Evidence Upload'
      | 'Artifact Extraction'
      | 'Time Anchor Analysis'
      | 'Clock Offset Analysis'
      | 'NTFS Manipulation Detection'
      | 'ML Anomaly Detection'
  ) => void;
  onDataMutated?: () => Promise<void> | void;
}

const MODE_OPTIONS: Array<{ id: TimelineMode; label: string; short: string }> = [
  { id: 'observed', label: 'Observed Timeline', short: 'Observed UTC' },
  { id: 'corrected', label: 'Estimated Corrected Timeline', short: 'Estimated Corrected' },
  { id: 'comparative', label: 'Comparative Timeline', short: 'Observed vs. Estimated' },
  { id: 'anomaly', label: 'Anomaly-Focused Timeline', short: 'Anomalies Only' },
  { id: 'evidence_source', label: 'Evidence-Source Timeline', short: 'By Artifact Track' },
];

function parseIsoMs(ts: string | null | undefined): number | null {
  if (!ts) return null;
  const parsed = Date.parse(ts);
  return Number.isFinite(parsed) ? parsed : null;
}

function formatShortUtc(ms: number): string {
  try {
    const iso = new Date(ms).toISOString();
    return `${iso.slice(0, 10)} ${iso.slice(11, 19)}Z`;
  } catch {
    return '—';
  }
}

function severityTextClass(severity: string): string {
  switch (severity) {
    case 'critical':
      return 'text-rose-400';
    case 'high':
      return 'text-red-400';
    case 'medium':
      return 'text-amber-400';
    case 'low':
      return 'text-sky-400';
    default:
      return 'text-slate-400';
  }
}

function markerColor(ev: TimelineEventItem): string {
  if (ev.severity === 'critical' || ev.severity === 'high') return '#F43F5E';
  if (ev.severity === 'medium' || ev.is_anomaly) return '#F59E0B';
  if (ev.event_category === 'time_anchor') return '#10B981';
  if (ev.event_category === 'clock_boundary') return '#A855F7';
  if (ev.event_category === 'browser_activity') return '#38BDF8';
  return '#60A5FA';
}

export default function ForensicTimelineView({
  onNavigateToModule,
  onDataMutated,
}: ForensicTimelineViewProps) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [loadingInit, setLoadingInit] = useState<boolean>(true);
  const [loadingEvents, setLoadingEvents] = useState<boolean>(false);
  const [exportingCsv, setExportingCsv] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [summary, setSummary] = useState<TimelineSummaryResponse | null>(null);
  const [sources, setSources] = useState<TimelineSourcesResponse | null>(null);
  const [eventsData, setEventsData] = useState<TimelineEventsResponse | null>(null);

  // Mode, filters, sort, pagination
  const [mode, setMode] = useState<TimelineMode>('observed');
  const [dateFrom, setDateFrom] = useState<string>('');
  const [dateTo, setDateTo] = useState<string>('');
  const [timeFrom, setTimeFrom] = useState<string>('');
  const [timeTo, setTimeTo] = useState<string>('');
  const [sourceArtifact, setSourceArtifact] = useState<string>('');
  const [eventCategory, setEventCategory] = useState<string>('');
  const [evidenceId, setEvidenceId] = useState<string>('');
  const [severity, setSeverity] = useState<string>('');
  const [anomalyClassification, setAnomalyClassification] = useState<string>('');
  const [ntfsRuleId, setNtfsRuleId] = useState<string>('');
  const [mlClassification, setMlClassification] = useState<string>('');
  const [reviewStatus, setReviewStatus] = useState<string>('');
  const [searchText, setSearchText] = useState<string>('');
  const [sortBy, setSortBy] = useState<string>('observed_timestamp_utc');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(50);
  const [showFilters, setShowFilters] = useState<boolean>(true);

  // Timeline SVG viewport zoom/pan (fractional 0..1 window)
  const [viewStartFrac, setViewStartFrac] = useState<number>(0);
  const [viewEndFrac, setViewEndFrac] = useState<number>(1);

  // Selected event detail & correlation explorer
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [eventDetail, setEventDetail] = useState<TimelineEventDetailResponse | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<RelatedEventLink[]>([]);
  const [loadingDetail, setLoadingDetail] = useState<boolean>(false);
  const [detailTab, setDetailTab] = useState<'explanation' | 'related'>('explanation');

  // Load investigations list
  useEffect(() => {
    let active = true;
    async function loadInvestigations() {
      setLoadingInit(true);
      setError(null);
      try {
        const res = await fetch('/api/investigations');
        const body = await res.json();
        if (!res.ok) throw new Error(body.error || 'Failed to load investigations');
        const list = Array.isArray(body.investigations)
          ? (body.investigations as InvestigationOption[])
          : [];
        if (!active) return;
        setInvestigations(list);
        if (list.length > 0) {
          setSelectedInvId((prev) => prev || list[0].investigation_id);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load investigations');
      } finally {
        if (active) setLoadingInit(false);
      }
    }
    void loadInvestigations();
    return () => {
      active = false;
    };
  }, []);

  const buildFilterQueryParams = useCallback(
    (includePagination: boolean, forceRefresh = false) => {
      const qs = new URLSearchParams();
      qs.set('investigation_id', selectedInvId);
      qs.set('mode', mode);
      if (dateFrom.trim()) qs.set('date_from', dateFrom.trim());
      if (dateTo.trim()) qs.set('date_to', dateTo.trim());
      if (timeFrom.trim()) qs.set('time_from', timeFrom.trim());
      if (timeTo.trim()) qs.set('time_to', timeTo.trim());
      if (sourceArtifact) qs.set('source_artifact', sourceArtifact);
      if (eventCategory) qs.set('event_category', eventCategory);
      if (evidenceId) qs.set('evidence_id', evidenceId);
      if (severity) qs.set('severity', severity);
      if (anomalyClassification) qs.set('anomaly_classification', anomalyClassification);
      if (ntfsRuleId) qs.set('ntfs_rule_id', ntfsRuleId);
      if (mlClassification) qs.set('ml_classification', mlClassification);
      if (reviewStatus) qs.set('review_status', reviewStatus);
      if (searchText.trim()) qs.set('search', searchText.trim());
      if (sortBy) qs.set('sort_by', sortBy);
      qs.set('sort_dir', sortDir);
      if (includePagination) {
        qs.set('page', String(page));
        qs.set('page_size', String(pageSize));
      }
      if (forceRefresh) {
        qs.set('force_refresh', 'true');
      }
      return qs;
    },
    [
      selectedInvId,
      mode,
      dateFrom,
      dateTo,
      timeFrom,
      timeTo,
      sourceArtifact,
      eventCategory,
      evidenceId,
      severity,
      anomalyClassification,
      ntfsRuleId,
      mlClassification,
      reviewStatus,
      searchText,
      sortBy,
      sortDir,
      page,
      pageSize,
    ]
  );

  const loadSummaryAndSources = useCallback(
    async (invId: string, forceRefresh = false) => {
      if (!invId) return;
      try {
        const refreshSuffix = forceRefresh ? '&force_refresh=true' : '';
        const [sumRes, srcRes] = await Promise.all([
          fetch(`/api/timeline/summary?investigation_id=${encodeURIComponent(invId)}${refreshSuffix}`),
          fetch(`/api/timeline/sources?investigation_id=${encodeURIComponent(invId)}`),
        ]);
        const [sumBody, srcBody] = await Promise.all([sumRes.json(), srcRes.json()]);
        if (!sumRes.ok) throw new Error(sumBody.error || 'Failed to load timeline summary');
        if (!srcRes.ok) throw new Error(srcBody.error || 'Failed to load timeline sources');
        setSummary(sumBody as TimelineSummaryResponse);
        setSources(srcBody as TimelineSourcesResponse);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load timeline summary');
      }
    },
    []
  );

  const loadEvents = useCallback(
    async (forceRefresh = false) => {
      if (!selectedInvId) return;
      setLoadingEvents(true);
      setError(null);
      try {
        const qs = buildFilterQueryParams(true, forceRefresh);
        const res = await fetch(`/api/timeline/events?${qs.toString()}`);
        const body = await res.json();
        if (!res.ok) throw new Error(body.error || 'Failed to load timeline events');
        setEventsData(body as TimelineEventsResponse);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to query timeline events');
      } finally {
        setLoadingEvents(false);
      }
    },
    [selectedInvId, buildFilterQueryParams]
  );

  // Load summary + sources when investigation changes
  useEffect(() => {
    if (!selectedInvId) return;
    setSelectedEventId(null);
    setEventDetail(null);
    setRelatedEvents([]);
    setPage(1);
    setViewStartFrac(0);
    setViewEndFrac(1);
    void loadSummaryAndSources(selectedInvId, false);
  }, [selectedInvId, loadSummaryAndSources]);

  // Reload events whenever filters/mode/sort/page change
  useEffect(() => {
    if (!selectedInvId) return;
    void loadEvents(false);
  }, [selectedInvId, loadEvents]);

  // Load selected event detail + related events
  const inspectEvent = useCallback(
    async (timelineEventId: string) => {
      if (!selectedInvId || !timelineEventId) return;
      setSelectedEventId(timelineEventId);
      setLoadingDetail(true);
      try {
        const invParam = `investigation_id=${encodeURIComponent(selectedInvId)}`;
        const [detRes, relRes] = await Promise.all([
          fetch(`/api/timeline/events/${encodeURIComponent(timelineEventId)}?${invParam}`),
          fetch(`/api/timeline/related/${encodeURIComponent(timelineEventId)}?${invParam}&limit=50`),
        ]);
        const [detBody, relBody] = await Promise.all([detRes.json(), relRes.json()]);
        if (!detRes.ok) throw new Error(detBody.error || 'Failed to load event detail');
        if (!relRes.ok) throw new Error(relBody.error || 'Failed to load related events');
        setEventDetail(detBody as TimelineEventDetailResponse);
        setRelatedEvents(
          Array.isArray(relBody.related_events) ? (relBody.related_events as RelatedEventLink[]) : []
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load timeline event details');
      } finally {
        setLoadingDetail(false);
      }
    },
    [selectedInvId]
  );

  const handleRefreshAll = async () => {
    if (!selectedInvId) return;
    await loadSummaryAndSources(selectedInvId, true);
    await loadEvents(true);
    if (selectedEventId) {
      await inspectEvent(selectedEventId);
    }
    if (onDataMutated) {
      await onDataMutated();
    }
  };

  const handleExportCsv = async () => {
    if (!selectedInvId) return;
    setExportingCsv(true);
    setError(null);
    try {
      const qs = buildFilterQueryParams(false, false);
      const res = await fetch(`/api/timeline/export?${qs.toString()}`);
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({ error: 'CSV export failed' }));
        throw new Error(errBody.error || 'CSV export failed');
      }
      const csvText = await res.text();
      const cd = res.headers.get('Content-Disposition') || '';
      const match = cd.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : `eta_timeline_${selectedInvId}_${mode}.csv`;
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      if (onDataMutated) {
        await onDataMutated();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export timeline CSV');
    } finally {
      setExportingCsv(false);
    }
  };

  const handleClearFilters = () => {
    setDateFrom('');
    setDateTo('');
    setTimeFrom('');
    setTimeTo('');
    setSourceArtifact('');
    setEventCategory('');
    setEvidenceId('');
    setSeverity('');
    setAnomalyClassification('');
    setNtfsRuleId('');
    setMlClassification('');
    setReviewStatus('');
    setSearchText('');
    setPage(1);
    setViewStartFrac(0);
    setViewEndFrac(1);
  };

  const handleModeSwitch = (nextMode: TimelineMode) => {
    setMode(nextMode);
    setPage(1);
    setSortBy(
      nextMode === 'corrected' ? 'estimated_corrected_timestamp_utc' : 'observed_timestamp_utc'
    );
    setViewStartFrac(0);
    setViewEndFrac(1);
  };

  const handleSortToggle = (column: string) => {
    setPage(1);
    if (sortBy === column) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(column);
      setSortDir('asc');
    }
  };

  // Zoom / Pan controls
  const handleZoomIn = () => {
    const span = viewEndFrac - viewStartFrac;
    if (span <= 0.02) return;
    const center = (viewStartFrac + viewEndFrac) / 2;
    const half = Math.max(0.01, span * 0.25);
    setViewStartFrac(Math.max(0, center - half));
    setViewEndFrac(Math.min(1, center + half));
  };

  const handleZoomOut = () => {
    const span = viewEndFrac - viewStartFrac;
    const center = (viewStartFrac + viewEndFrac) / 2;
    const half = Math.min(0.5, span);
    const nextStart = Math.max(0, center - half);
    const nextEnd = Math.min(1, center + half);
    setViewStartFrac(nextStart);
    setViewEndFrac(nextEnd);
  };

  const handlePan = (dir: -1 | 1) => {
    const span = viewEndFrac - viewStartFrac;
    const step = span * 0.25 * dir;
    let nextStart = viewStartFrac + step;
    let nextEnd = viewEndFrac + step;
    if (nextStart < 0) {
      nextStart = 0;
      nextEnd = span;
    }
    if (nextEnd > 1) {
      nextEnd = 1;
      nextStart = Math.max(0, 1 - span);
    }
    setViewStartFrac(nextStart);
    setViewEndFrac(nextEnd);
  };

  // Compute SVG timeline geometry from current page events
  const timelineGeometry = useMemo(() => {
    const allEvents = eventsData?.events ?? [];
    const placed: Array<{
      ev: TimelineEventItem;
      primaryMs: number;
      obsMs: number | null;
      estMs: number | null;
      earliestMs: number | null;
      latestMs: number | null;
    }> = [];
    const unplaced: TimelineEventItem[] = [];

    for (const ev of allEvents) {
      const obsMs = parseIsoMs(ev.observed_timestamp_utc);
      const estMs = parseIsoMs(ev.estimated_corrected_timestamp_utc);
      const earliestMs = parseIsoMs(ev.estimated_time_earliest_utc);
      const latestMs = parseIsoMs(ev.estimated_time_latest_utc);
      const primaryMs =
        mode === 'corrected' ? (estMs ?? obsMs) : (obsMs ?? estMs);
      if (primaryMs === null) {
        unplaced.push(ev);
      } else {
        placed.push({ ev, primaryMs, obsMs, estMs, earliestMs, latestMs });
      }
    }

    const timestamps: number[] = [];
    for (const item of placed) {
      timestamps.push(item.primaryMs);
      if (mode === 'comparative') {
        if (item.obsMs !== null) timestamps.push(item.obsMs);
        if (item.estMs !== null) timestamps.push(item.estMs);
      }
      if (item.earliestMs !== null) timestamps.push(item.earliestMs);
      if (item.latestMs !== null) timestamps.push(item.latestMs);
    }

    const boundaries = eventsData?.boundaries ?? [];
    for (const b of boundaries) {
      const b1 = parseIsoMs(b.earliest_possible_time || b.boundary_start_utc);
      const b2 = parseIsoMs(b.latest_possible_time || b.boundary_end_utc);
      if (b1 !== null && timestamps.length > 0) {
        const minCur = Math.min(...timestamps);
        const maxCur = Math.max(...timestamps);
        if (b1 >= minCur - 86400000 && b1 <= maxCur + 86400000) {
          timestamps.push(b1);
          if (b2 !== null) timestamps.push(b2);
        }
      }
    }

    const rawMin = timestamps.length > 0 ? Math.min(...timestamps) : 0;
    const rawMax = timestamps.length > 0 ? Math.max(...timestamps) : 1;
    const baseSpan = Math.max(rawMax - rawMin, 60000);
    const paddedMin = rawMin - baseSpan * 0.04;
    const paddedMax = rawMax + baseSpan * 0.04;
    const fullSpan = paddedMax - paddedMin;

    const winMin = paddedMin + fullSpan * viewStartFrac;
    const winMax = paddedMin + fullSpan * viewEndFrac;
    const winSpan = Math.max(winMax - winMin, 1000);

    const tracks: string[] =
      mode === 'comparative'
        ? ['Observed UTC (Preserved)', 'Estimated Corrected UTC (Advisory)']
        : Array.from(new Set(placed.map((p) => p.ev.source_artifact)));

    return { placed, unplaced, winMin, winMax, winSpan, tracks, boundaries };
  }, [eventsData, mode, viewStartFrac, viewEndFrac]);

  if (loadingInit) {
    return (
      <div className="p-8 rounded-lg border border-slate-800 bg-[#111B2E] text-sm text-slate-400">
        Loading investigations for Phase 9 Forensic Timeline...
      </div>
    );
  }

  if (investigations.length === 0) {
    return (
      <div className="p-8 rounded-lg border border-slate-800 bg-[#111B2E] space-y-4">
        <h1 className="text-xl font-semibold text-slate-100">Unified Digital Forensic Timeline</h1>
        <p className="text-sm text-slate-400 max-w-2xl leading-relaxed">
          No forensic investigations exist yet. Create an investigation, upload evidence artifacts,
          and extract Phase 4–8 records to reconstruct a unified chronological timeline.
        </p>
        <button
          type="button"
          onClick={() => onNavigateToModule('Evidence Upload')}
          className="px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white"
        >
          Go to Evidence Upload
        </button>
      </div>
    );
  }

  const svgWidth = 960;
  const leftPad = 178;
  const rightPad = 24;
  const plotWidth = svgWidth - leftPad - rightPad;
  const laneHeight = 40;
  const topAxisPad = 28;
  const bottomPad = 26;
  const trackCount = Math.max(1, timelineGeometry.tracks.length);
  const svgHeight = topAxisPad + trackCount * laneHeight + bottomPad;

  const toX = (ms: number): number =>
    leftPad + ((ms - timelineGeometry.winMin) / timelineGeometry.winSpan) * plotWidth;

  const coverage = summary?.coverage ?? {};
  const zoomPercent = Math.round(100 / Math.max(0.01, viewEndFrac - viewStartFrac));

  return (
    <div className="space-y-6">
      {/* A. Investigation Header */}
      <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="text-xs font-mono text-blue-400">
              Phase 9 · Unified Chronological Reconstruction
            </div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
              Interactive Digital Forensic Timeline
            </h1>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Combines Phase 4 normalized events, Phase 5 time anchors, Phase 6 clock-model segments
              and temporal boundaries, Phase 7 NTFS manipulation indicators, and Phase 8 Isolation
              Forest scores without ever altering observed timestamps.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Select investigation"
              value={selectedInvId}
              onChange={(e) => setSelectedInvId(e.target.value)}
              className="px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
            >
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.investigation_id} — {inv.case_title}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => void handleRefreshAll()}
              disabled={loadingEvents}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-xs text-slate-200 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingEvents ? 'animate-spin' : ''}`} />
              <span>Rebuild</span>
            </button>

            <button
              type="button"
              onClick={() => void handleExportCsv()}
              disabled={exportingCsv || !selectedInvId}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{exportingCsv ? 'Exporting...' : 'Export Filtered CSV'}</span>
            </button>
          </div>
        </div>

        {/* Coverage & Case Metadata Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 pt-3 border-t border-slate-800">
          {[
            { label: 'Evidence Files', value: summary?.investigation.evidence_count ?? 0, sub: 'Phase 3' },
            { label: 'Timeline Events', value: summary?.snapshot.event_count ?? 0, sub: 'Unified' },
            { label: 'Phase 4 Events', value: Number(coverage.phase4_events_count ?? 0), sub: 'Observed UTC' },
            { label: 'Time Anchors', value: Number(coverage.phase5_anchors_count ?? 0), sub: 'Phase 5' },
            { label: 'Clock Boundaries', value: Number(coverage.phase6_boundaries_count ?? 0), sub: 'Phase 6' },
            { label: 'NTFS Indicators', value: Number(coverage.phase7_ntfs_findings_count ?? 0), sub: 'Phase 7' },
            { label: 'ML Predictions', value: Number(coverage.phase8_ml_predictions_count ?? 0), sub: 'Phase 8' },
          ].map((stat) => (
            <div
              key={stat.label}
              className="px-3 py-2.5 rounded-md border border-slate-800 bg-[#0A1120]"
            >
              <div className="text-[11px] text-slate-400 truncate">{stat.label}</div>
              <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-100">
                {stat.value}
              </div>
              <div className="text-[10px] font-mono text-slate-500">{stat.sub}</div>
            </div>
          ))}
        </div>

        {summary && (
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span>
              Case: <span className="text-slate-200">{summary.investigation.case_title}</span> ·
              Investigator: <span className="text-slate-200">{summary.investigation.investigator_name}</span>
            </span>
            <span>
              Snapshot built: <span className="text-slate-300">{summary.snapshot.built_at}</span> ·
              Correlation groups: <span className="text-slate-300">{summary.snapshot.correlation_group_count}</span>
            </span>
          </div>
        )}
      </section>

      {error && (
        <div
          role="alert"
          className="p-4 rounded-lg border border-red-900/70 bg-red-950/30 text-xs text-red-200 flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* B. Timeline Mode Switcher & Filter Toolbar */}
      <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Timeline viewing modes">
            {MODE_OPTIONS.map((opt) => {
              const active = mode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => handleModeSwitch(opt.id)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                    active
                      ? 'bg-blue-600 text-white'
                      : 'bg-[#0A1120] border border-slate-800 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => setShowFilters((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-300 hover:bg-slate-800"
          >
            <Filter className="w-3.5 h-3.5" />
            <span>{showFilters ? 'Hide Filters' : 'Show Filters'}</span>
          </button>
        </div>

        {/* Mode Forensic Interpretation Banner */}
        <div className="p-3 rounded-md border border-slate-800 bg-[#0A1120] text-xs text-slate-300 flex items-start gap-2.5">
          <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div>
              {eventsData?.mode_description ||
                'Observed timestamps are preserved verbatim and separated from estimated clock-model outputs.'}
            </div>
            {(mode === 'corrected' || mode === 'comparative') &&
              eventsData &&
              !eventsData.has_supported_clock_model && (
                <div className="text-amber-300 font-medium">
                  Notice: No supported Phase 6 piecewise clock model exists for this investigation yet.
                  Estimated corrected timestamps are intentionally withheld (run Phase 5 & Phase 6
                  first).
                </div>
              )}
          </div>
        </div>

        {/* Multi-Dimensional Filter Grid */}
        {showFilters && (
          <div className="pt-3 border-t border-slate-800 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Search (ID, file, path, summary)</span>
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                  <input
                    type="text"
                    value={searchText}
                    onChange={(e) => {
                      setSearchText(e.target.value);
                      setPage(1);
                    }}
                    placeholder="Filter text..."
                    className="w-full pl-8 pr-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                  />
                </div>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Source Artifact</span>
                <select
                  value={sourceArtifact}
                  onChange={(e) => {
                    setSourceArtifact(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All source artifacts</option>
                  {(sources?.source_artifacts ?? []).map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.value} ({item.count})
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Event Category</span>
                <select
                  value={eventCategory}
                  onChange={(e) => {
                    setEventCategory(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All categories</option>
                  {(sources?.event_categories ?? []).map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.label} ({item.count})
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Evidence File</span>
                <select
                  value={evidenceId}
                  onChange={(e) => {
                    setEvidenceId(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All evidence files</option>
                  {(sources?.evidence_files ?? []).map((ev) => (
                    <option key={ev.evidence_id} value={ev.evidence_id}>
                      {ev.evidence_id} · {ev.original_filename}
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Date From (YYYY-MM-DD)</span>
                <input
                  type="date"
                  value={dateFrom}
                  onChange={(e) => {
                    setDateFrom(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs font-mono text-slate-100"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Date To (YYYY-MM-DD)</span>
                <input
                  type="date"
                  value={dateTo}
                  onChange={(e) => {
                    setDateTo(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs font-mono text-slate-100"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Time-of-Day From (UTC HH:MM)</span>
                <input
                  type="time"
                  value={timeFrom}
                  onChange={(e) => {
                    setTimeFrom(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs font-mono text-slate-100"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Time-of-Day To (UTC HH:MM)</span>
                <input
                  type="time"
                  value={timeTo}
                  onChange={(e) => {
                    setTimeTo(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs font-mono text-slate-100"
                />
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Severity</span>
                <select
                  value={severity}
                  onChange={(e) => {
                    setSeverity(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All severities</option>
                  {(sources?.severities ?? []).map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">NTFS Rule ID (Phase 7)</span>
                <select
                  value={ntfsRuleId}
                  onChange={(e) => {
                    setNtfsRuleId(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All NTFS rules</option>
                  {(sources?.ntfs_rules ?? []).map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">ML Classification (Phase 8)</span>
                <select
                  value={mlClassification}
                  onChange={(e) => {
                    setMlClassification(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All ML classifications</option>
                  {(sources?.ml_classifications ?? []).map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.label} ({item.count})
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="text-slate-400">Review Status</span>
                <select
                  value={reviewStatus}
                  onChange={(e) => {
                    setReviewStatus(e.target.value);
                    setPage(1);
                  }}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                >
                  <option value="">All review statuses</option>
                  {(sources?.review_statuses ?? []).map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.value} ({item.count})
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex items-center gap-3 text-xs">
                <label className="inline-flex items-center gap-2 text-slate-400">
                  <span>Anomaly class:</span>
                  <select
                    value={anomalyClassification}
                    onChange={(e) => {
                      setAnomalyClassification(e.target.value);
                      setPage(1);
                    }}
                    className="px-2 py-1 rounded border border-slate-700 bg-[#0A1120] text-xs text-slate-100"
                  >
                    <option value="">Any</option>
                    {(sources?.anomaly_classifications ?? []).map((item) => (
                      <option key={item.value} value={item.value}>
                        {item.value} ({item.count})
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <button
                type="button"
                onClick={handleClearFilters}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-xs text-slate-300"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Clear Filters</span>
              </button>
            </div>
          </div>
        )}
      </section>

      {/* C. Interactive Multi-Track Horizontal Timeline Canvas */}
      <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-blue-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              Chronological Multi-Track Canvas ({eventsData?.mode_label || 'Observed Timeline'})
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="font-mono text-slate-400 mr-2 tabular-nums">
              Zoom {zoomPercent}%
            </span>
            <button
              type="button"
              onClick={() => handlePan(-1)}
              title="Pan left"
              className="p-1.5 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-200"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleZoomIn}
              title="Zoom in"
              className="p-1.5 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-200"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleZoomOut}
              title="Zoom out"
              className="p-1.5 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-200"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handlePan(1)}
              title="Pan right"
              className="p-1.5 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-200"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setViewStartFrac(0);
                setViewEndFrac(1);
              }}
              className="px-2.5 py-1 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-300"
            >
              Reset View
            </button>
          </div>
        </div>

        <div className="p-4 overflow-x-auto bg-[#0A1120]">
          {timelineGeometry.placed.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-400">
              No timestamped events match the current filters on this page.
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${svgWidth} ${svgHeight}`}
              className="w-full min-w-[760px] h-auto select-none"
              role="img"
              aria-label="Interactive digital forensic timeline"
            >
              {/* Grid ticks */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const tickMs = timelineGeometry.winMin + timelineGeometry.winSpan * frac;
                const x = leftPad + plotWidth * frac;
                return (
                  <g key={frac}>
                    <line
                      x1={x}
                      y1={topAxisPad - 4}
                      x2={x}
                      y2={svgHeight - bottomPad}
                      stroke="#1E293B"
                      strokeDasharray="3 3"
                    />
                    <text
                      x={x}
                      y={16}
                      textAnchor={frac === 0 ? 'start' : frac === 1 ? 'end' : 'middle'}
                      fill="#94A3B8"
                      fontSize="10"
                      fontFamily="monospace"
                    >
                      {formatShortUtc(tickMs)}
                    </text>
                  </g>
                );
              })}

              {/* Phase 6 Temporal Boundary overlays */}
              {timelineGeometry.boundaries.map((b) => {
                const startMs = parseIsoMs(b.earliest_possible_time || b.boundary_start_utc);
                const endMs = parseIsoMs(b.latest_possible_time || b.boundary_end_utc);
                if (startMs === null) return null;
                const x1 = toX(startMs);
                const x2 = endMs !== null ? toX(endMs) : x1;
                if (x2 < leftPad || x1 > svgWidth - rightPad) return null;
                const clampedX1 = Math.max(leftPad, x1);
                const clampedX2 = Math.min(svgWidth - rightPad, Math.max(clampedX1 + 2, x2));
                const color = b.is_observed_system_event ? '#A855F7' : '#F59E0B';
                return (
                  <g key={b.boundary_id}>
                    <rect
                      x={clampedX1}
                      y={topAxisPad}
                      width={Math.max(2, clampedX2 - clampedX1)}
                      height={trackCount * laneHeight}
                      fill={color}
                      fillOpacity={b.is_observed_system_event ? 0.12 : 0.08}
                    />
                    <line
                      x1={clampedX1}
                      y1={topAxisPad}
                      x2={clampedX1}
                      y2={topAxisPad + trackCount * laneHeight}
                      stroke={color}
                      strokeWidth={1.5}
                      strokeDasharray={b.is_observed_system_event ? '' : '4 3'}
                    />
                    <text
                      x={clampedX1 + 3}
                      y={svgHeight - 8}
                      fill={color}
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {b.is_observed_system_event ? 'OBS CLK' : 'TRANSITION'} {b.boundary_id}
                    </text>
                  </g>
                );
              })}

              {/* Horizontal Track Lanes */}
              {timelineGeometry.tracks.map((trackName, idx) => {
                const yTop = topAxisPad + idx * laneHeight;
                const yMid = yTop + laneHeight / 2;
                return (
                  <g key={trackName}>
                    <rect
                      x={leftPad}
                      y={yTop}
                      width={plotWidth}
                      height={laneHeight}
                      fill={idx % 2 === 0 ? '#0F172A' : '#0B1324'}
                      fillOpacity={0.7}
                    />
                    <line
                      x1={0}
                      y1={yTop + laneHeight}
                      x2={svgWidth - rightPad}
                      y2={yTop + laneHeight}
                      stroke="#1E293B"
                    />
                    <text
                      x={8}
                      y={yMid + 4}
                      fill="#CBD5E1"
                      fontSize="11"
                      fontFamily="monospace"
                    >
                      {trackName.length > 22 ? `${trackName.slice(0, 21)}…` : trackName}
                    </text>
                  </g>
                );
              })}

              {/* Comparative shift arrows */}
              {mode === 'comparative' &&
                timelineGeometry.placed.map(({ ev, obsMs, estMs }) => {
                  if (obsMs === null || estMs === null) return null;
                  const xObs = toX(obsMs);
                  const xEst = toX(estMs);
                  if (
                    Math.max(xObs, xEst) < leftPad ||
                    Math.min(xObs, xEst) > svgWidth - rightPad
                  ) {
                    return null;
                  }
                  const yObs = topAxisPad + laneHeight * 0.5;
                  const yEst = topAxisPad + laneHeight * 1.5;
                  return (
                    <line
                      key={`shift-${ev.timeline_event_id}`}
                      x1={Math.max(leftPad, Math.min(svgWidth - rightPad, xObs))}
                      y1={yObs}
                      x2={Math.max(leftPad, Math.min(svgWidth - rightPad, xEst))}
                      y2={yEst}
                      stroke="#38BDF8"
                      strokeOpacity={0.45}
                      strokeDasharray="2 2"
                    />
                  );
                })}

              {/* Event markers & uncertainty intervals */}
              {timelineGeometry.placed.map(({ ev, primaryMs, obsMs, estMs, earliestMs, latestMs }) => {
                const isSelected = selectedEventId === ev.timeline_event_id;
                const fill = markerColor(ev);

                if (mode === 'comparative') {
                  const yObs = topAxisPad + laneHeight * 0.5;
                  const yEst = topAxisPad + laneHeight * 1.5;
                  const xObs = obsMs !== null ? toX(obsMs) : null;
                  const xEst = estMs !== null ? toX(estMs) : null;
                  return (
                    <g
                      key={ev.timeline_event_id}
                      onClick={() => void inspectEvent(ev.timeline_event_id)}
                      className="cursor-pointer"
                    >
                      {xObs !== null && xObs >= leftPad && xObs <= svgWidth - rightPad && (
                        <circle
                          cx={xObs}
                          cy={yObs}
                          r={isSelected ? 7 : 5}
                          fill={fill}
                          stroke={isSelected ? '#FFFFFF' : '#0A1120'}
                          strokeWidth={isSelected ? 2 : 1}
                        >
                          <title>
                            {`${ev.timeline_event_id} · Observed: ${ev.observed_timestamp_utc} · ${ev.object_name || ev.event_type}`}
                          </title>
                        </circle>
                      )}
                      {earliestMs !== null && latestMs !== null && xEst !== null && (
                        <line
                          x1={Math.max(leftPad, toX(earliestMs))}
                          y1={yEst}
                          x2={Math.min(svgWidth - rightPad, toX(latestMs))}
                          y2={yEst}
                          stroke="#F59E0B"
                          strokeWidth={3}
                          strokeOpacity={0.55}
                        />
                      )}
                      {xEst !== null && xEst >= leftPad && xEst <= svgWidth - rightPad && (
                        <rect
                          x={xEst - (isSelected ? 5 : 4)}
                          y={yEst - (isSelected ? 5 : 4)}
                          width={isSelected ? 10 : 8}
                          height={isSelected ? 10 : 8}
                          transform={`rotate(45 ${xEst} ${yEst})`}
                          fill="#F59E0B"
                          stroke={isSelected ? '#FFFFFF' : '#0A1120'}
                          strokeWidth={isSelected ? 2 : 1}
                        >
                          <title>
                            {`${ev.timeline_event_id} · Estimated Corrected: ${ev.estimated_corrected_timestamp_utc} (±${ev.uncertainty_seconds ?? '?'}s)`}
                          </title>
                        </rect>
                      )}
                    </g>
                  );
                }

                const laneIdx = Math.max(0, timelineGeometry.tracks.indexOf(ev.source_artifact));
                const yMid = topAxisPad + laneIdx * laneHeight + laneHeight / 2;
                const x = toX(primaryMs);
                if (x < leftPad - 6 || x > svgWidth - rightPad + 6) return null;

                const showInterval =
                  earliestMs !== null &&
                  latestMs !== null &&
                  latestMs > earliestMs &&
                  (mode === 'corrected' || ev.is_uncertain);

                return (
                  <g
                    key={ev.timeline_event_id}
                    onClick={() => void inspectEvent(ev.timeline_event_id)}
                    className="cursor-pointer"
                  >
                    {showInterval && earliestMs !== null && latestMs !== null && (
                      <line
                        x1={Math.max(leftPad, toX(earliestMs))}
                        y1={yMid}
                        x2={Math.min(svgWidth - rightPad, toX(latestMs))}
                        y2={yMid}
                        stroke={fill}
                        strokeWidth={4}
                        strokeOpacity={0.35}
                      />
                    )}
                    {ev.is_anomaly ? (
                      <rect
                        x={x - (isSelected ? 6 : 4.5)}
                        y={yMid - (isSelected ? 6 : 4.5)}
                        width={isSelected ? 12 : 9}
                        height={isSelected ? 12 : 9}
                        transform={`rotate(45 ${x} ${yMid})`}
                        fill={fill}
                        stroke={isSelected ? '#FFFFFF' : '#0A1120'}
                        strokeWidth={isSelected ? 2 : 1}
                      >
                        <title>
                          {`${ev.timeline_event_id} · ${ev.observed_timestamp_utc || 'No Observed TS'} · ${ev.object_name || ev.event_type} [${ev.severity}]`}
                        </title>
                      </rect>
                    ) : (
                      <circle
                        cx={x}
                        cy={yMid}
                        r={isSelected ? 6.5 : 4.5}
                        fill={fill}
                        stroke={isSelected ? '#FFFFFF' : '#0A1120'}
                        strokeWidth={isSelected ? 2 : 1}
                      >
                        <title>
                          {`${ev.timeline_event_id} · ${ev.observed_timestamp_utc || 'No Observed TS'} · ${ev.object_name || ev.event_type}`}
                        </title>
                      </circle>
                    )}
                  </g>
                );
              })}
            </svg>
          )}

          {/* Legend */}
          <div className="mt-3 pt-2.5 border-t border-slate-800/80 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] font-mono text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-sky-400 inline-block" /> Observed Event
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 inline-block" /> Time Anchor
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rotate-45 bg-amber-400 inline-block" /> Medium Anomaly / Estimated
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rotate-45 bg-rose-500 inline-block" /> High / Critical Indicator
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-4 h-1 bg-amber-400/60 inline-block" /> Uncertainty Interval
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-3 h-3 border-l-2 border-purple-400 inline-block" /> Phase 6 Clock Boundary
            </span>
          </div>
        </div>

        {/* Unplaced / Missing Timestamp Tray (strictly never fabricated on axis) */}
        {(timelineGeometry.unplaced.length > 0 ||
          (eventsData?.time_bounds.missing_timestamp_count ?? 0) > 0) && (
          <div className="px-5 py-3 border-t border-slate-800 bg-amber-950/20 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                {eventsData?.time_bounds.missing_timestamp_count ?? timelineGeometry.unplaced.length}{' '}
                filtered record(s) have missing or unparseable timestamps and are intentionally
                excluded from the time axis (inspectable below without fabricated times).
              </span>
            </span>
            <div className="flex flex-wrap gap-1.5">
              {timelineGeometry.unplaced.slice(0, 5).map((ev) => (
                <button
                  key={ev.timeline_event_id}
                  type="button"
                  onClick={() => void inspectEvent(ev.timeline_event_id)}
                  className="px-2 py-0.5 rounded border border-amber-700/60 bg-[#0A1120] font-mono text-[11px] text-amber-200 hover:bg-amber-950/50"
                >
                  {ev.timeline_event_id}
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* D. Paginated Chronological Table */}
      <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm font-semibold text-slate-100">
            Timeline Event Ledger{' '}
            <span className="ml-2 text-xs font-mono font-normal text-slate-400 tabular-nums">
              {eventsData?.pagination.total_items ?? 0} matching events
            </span>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <label className="inline-flex items-center gap-1.5 text-slate-400">
              <span>Per page:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setPage(1);
                }}
                className="px-2 py-1 rounded border border-slate-700 bg-[#0A1120] font-mono text-slate-100"
              >
                {[25, 50, 100, 200].map((sz) => (
                  <option key={sz} value={sz}>
                    {sz}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0D1526] text-slate-400">
                {[
                  { key: 'observed_timestamp_utc', label: 'Observed UTC (Preserved)' },
                  { key: 'estimated_corrected_timestamp_utc', label: 'Estimated Corrected UTC' },
                  { key: 'source_artifact', label: 'Source Artifact' },
                  { key: 'event_category', label: 'Category / Type' },
                  { key: 'object_name', label: 'Object / File' },
                  { key: 'severity_rank', label: 'Severity / Flags' },
                ].map((col) => (
                  <th key={col.key} className="py-2.5 px-4 font-medium whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => handleSortToggle(col.key)}
                      className="inline-flex items-center gap-1 hover:text-slate-100"
                    >
                      <span>{col.label}</span>
                      {sortBy === col.key &&
                        (sortDir === 'asc' ? (
                          <ArrowUp className="w-3 h-3 text-blue-400" />
                        ) : (
                          <ArrowDown className="w-3 h-3 text-blue-400" />
                        ))}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(eventsData?.events ?? []).map((ev) => {
                const isSelected = selectedEventId === ev.timeline_event_id;
                return (
                  <tr
                    key={ev.timeline_event_id}
                    onClick={() => void inspectEvent(ev.timeline_event_id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-blue-600/15' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                      <div>{ev.observed_timestamp_utc || '— (Missing/Invalid)'}</div>
                      <div className="text-[10px] text-slate-500">{ev.timeline_event_id}</div>
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums whitespace-nowrap">
                      {ev.estimated_corrected_timestamp_utc ? (
                        <div>
                          <div className="text-amber-300">{ev.estimated_corrected_timestamp_utc}</div>
                          <div className="text-[10px] text-slate-400">
                            {ev.clock_offset_seconds !== null
                              ? `${ev.clock_offset_seconds >= 0 ? '+' : ''}${ev.clock_offset_seconds.toFixed(2)}s`
                              : ''}
                            {ev.uncertainty_seconds !== null
                              ? ` (±${ev.uncertainty_seconds.toFixed(2)}s)`
                              : ''}
                          </div>
                        </div>
                      ) : (
                        <span className="text-slate-500 text-[11px]">{ev.timestamp_status_label}</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                      <div>{ev.source_artifact}</div>
                      <div className="text-[10px] text-slate-500">
                        {ev.source_evidence_id || ev.source_type}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-slate-300">
                      <div className="font-medium">{ev.event_category_label}</div>
                      <div className="text-[11px] font-mono text-slate-400 truncate max-w-[200px]">
                        {ev.event_type}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-slate-200 max-w-[240px]">
                      <div className="truncate font-mono">{ev.object_name || ev.source_record_id}</div>
                      {ev.object_path && (
                        <div className="truncate text-[10px] font-mono text-slate-500">
                          {ev.object_path}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <div className={`font-mono font-medium ${severityTextClass(ev.severity)}`}>
                        {ev.severity_label}
                      </div>
                      <div className="text-[10px] font-mono text-slate-400">
                        {ev.ntfs_rule_ids.length > 0 && `NTFS:${ev.ntfs_rule_ids.join(',')} `}
                        {ev.ml_classification !== 'not_evaluated' &&
                          ev.ml_classification !== 'normal_pattern' &&
                          `ML:${ev.ml_classification}`}
                      </div>
                    </td>
                  </tr>
                );
              })}

              {!loadingEvents && (eventsData?.events.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center text-slate-400">
                    No timeline events match the selected filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Footer */}
        {eventsData && (
          <div className="px-5 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span className="font-mono tabular-nums">
              Page {eventsData.pagination.page} of {eventsData.pagination.total_pages} ·{' '}
              {eventsData.pagination.total_items} total events
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!eventsData.pagination.has_prev || loadingEvents}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-3 py-1.5 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-200 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={!eventsData.pagination.has_next || loadingEvents}
                onClick={() => setPage((p) => p + 1)}
                className="px-3 py-1.5 rounded border border-slate-700 bg-[#0A1120] hover:bg-slate-800 text-slate-200 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </section>

      {/* E. Event Detail, 10-Part Explainability & Event Correlation Explorer */}
      {selectedEventId && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-blue-400">
                Forensic Event Reconstruction Inspector · {selectedEventId}
              </div>
              <h2 className="text-base font-semibold text-slate-100 mt-0.5">
                {eventDetail?.event.object_name || eventDetail?.event.event_type || 'Loading event...'}
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setDetailTab('explanation')}
                className={`px-3 py-1.5 rounded-md text-xs font-medium ${
                  detailTab === 'explanation'
                    ? 'bg-blue-600 text-white'
                    : 'bg-[#0A1120] border border-slate-700 text-slate-300'
                }`}
              >
                10-Part Forensic Explanation
              </button>
              <button
                type="button"
                onClick={() => setDetailTab('related')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium ${
                  detailTab === 'related'
                    ? 'bg-blue-600 text-white'
                    : 'bg-[#0A1120] border border-slate-700 text-slate-300'
                }`}
              >
                <GitBranch className="w-3.5 h-3.5" />
                <span>Correlated Events ({relatedEvents.length})</span>
              </button>
            </div>
          </div>

          {loadingDetail || !eventDetail ? (
            <div className="p-6 text-xs text-slate-400">Loading event reconstruction details...</div>
          ) : (
            <div className="p-5 space-y-5">
              {/* Key Metadata Grid */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                <div className="p-3.5 rounded-md border border-slate-800 bg-[#0A1120] space-y-1.5">
                  <div className="text-slate-400 font-medium flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-sky-400" /> Observed vs. Estimated Time
                  </div>
                  <div className="font-mono text-slate-100">
                    Observed UTC:{' '}
                    <span className="text-sky-300">
                      {eventDetail.event.observed_timestamp_utc || 'Missing / Invalid'}
                    </span>
                  </div>
                  <div className="font-mono text-slate-100">
                    Estimated UTC:{' '}
                    <span className="text-amber-300">
                      {eventDetail.event.estimated_corrected_timestamp_utc || 'Withheld / Unsupported'}
                    </span>
                  </div>
                  <div className="font-mono text-slate-400 text-[11px]">
                    Interval:{' '}
                    {eventDetail.event.estimated_time_earliest_utc &&
                    eventDetail.event.estimated_time_latest_utc
                      ? `${eventDetail.event.estimated_time_earliest_utc} → ${eventDetail.event.estimated_time_latest_utc}`
                      : 'None'}
                  </div>
                  <div className="font-mono text-slate-400 text-[11px]">
                    Offset:{' '}
                    {eventDetail.event.clock_offset_seconds !== null
                      ? `${eventDetail.event.clock_offset_seconds >= 0 ? '+' : ''}${eventDetail.event.clock_offset_seconds.toFixed(3)}s`
                      : 'n/a'}{' '}
                    · Uncertainty:{' '}
                    {eventDetail.event.uncertainty_seconds !== null
                      ? `±${eventDetail.event.uncertainty_seconds.toFixed(3)}s`
                      : 'n/a'}
                  </div>
                </div>

                <div className="p-3.5 rounded-md border border-slate-800 bg-[#0A1120] space-y-1.5">
                  <div className="text-slate-400 font-medium">Artifact Provenance</div>
                  <div className="font-mono text-slate-200">
                    Source: {eventDetail.event.source_artifact} ({eventDetail.event.event_category_label})
                  </div>
                  <div className="font-mono text-slate-300 text-[11px]">
                    Evidence ID: {eventDetail.event.source_evidence_id || 'Analysis Layer'}
                  </div>
                  <div className="font-mono text-slate-300 text-[11px]">
                    Source Record: {eventDetail.event.source_record_id}
                  </div>
                  <div className="font-mono text-slate-400 text-[11px]">
                    Group: {eventDetail.event.group_type_label} ({eventDetail.event.group_id})
                  </div>
                </div>

                <div className="p-3.5 rounded-md border border-slate-800 bg-[#0A1120] space-y-2">
                  <div className="text-slate-400 font-medium">Cross-Module Navigation</div>
                  <div className="flex flex-wrap gap-1.5">
                    {(
                      [
                        ['Evidence Upload', 'Evidence'],
                        ['Time Anchor Analysis', `Anchors (${eventDetail.supporting_anchors.length})`],
                        ['Clock Offset Analysis', 'Clock Model'],
                        ['NTFS Manipulation Detection', `NTFS (${eventDetail.related_ntfs_findings.length})`],
                        ['ML Anomaly Detection', `ML (${eventDetail.related_ml_predictions.length})`],
                      ] as const
                    ).map(([navKey, label]) => (
                      <button
                        key={navKey}
                        type="button"
                        onClick={() => onNavigateToModule(navKey)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-700 hover:bg-slate-800 font-mono text-[11px] text-blue-300"
                      >
                        <span>{label}</span>
                        <ExternalLink className="w-3 h-3" />
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {detailTab === 'explanation' ? (
                <div className="space-y-4">
                  {/* Evidentiary Distinctions Matrix */}
                  <div className="rounded-md border border-slate-800 bg-[#0A1120] p-4 space-y-2">
                    <div className="text-xs font-semibold text-slate-200">
                      Evidentiary Boundaries (Observed vs. Estimated vs. Advisory vs. Confirmed)
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-[11px]">
                      {Object.entries(eventDetail.explanation.evidentiary_distinctions).map(
                        ([key, val]) => (
                          <div
                            key={key}
                            className="p-2.5 rounded border border-slate-800/80 bg-[#111B2E]"
                          >
                            <div className="font-mono text-slate-400 uppercase text-[10px]">
                              {key.replace(/_/g, ' ')}
                            </div>
                            <div className="mt-1 text-slate-200 leading-relaxed">{val}</div>
                          </div>
                        )
                      )}
                    </div>
                  </div>

                  {/* 10-Part Structured Forensic Explanation */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    {(
                      [
                        ['1. What happened according to the available record?', eventDetail.explanation['1_what_happened']],
                        ['2. Which evidence source contains the event?', eventDetail.explanation['2_evidence_source']],
                        ['3. What is the observed timestamp?', eventDetail.explanation['3_observed_timestamp']],
                        ['4. Is a corrected timestamp available?', eventDetail.explanation['4_corrected_timestamp_availability']],
                        ['5. Which clock model supports the correction?', eventDetail.explanation['5_supporting_clock_model']],
                        ['6. What uncertainty exists?', eventDetail.explanation['6_temporal_uncertainty']],
                        ['7. Which anchors support the temporal interpretation?', eventDetail.explanation['7_supporting_anchors']],
                        ['8. Which NTFS findings are related?', eventDetail.explanation['8_related_ntfs_findings']],
                        ['9. Which ML predictions are related?', eventDetail.explanation['9_related_ml_predictions']],
                        ['10. What cannot be concluded?', eventDetail.explanation['10_what_cannot_be_concluded']],
                      ] as const
                    ).map(([title, body]) => (
                      <div
                        key={title}
                        className="p-3.5 rounded-md border border-slate-800 bg-[#0A1120] space-y-1.5"
                      >
                        <div className="font-medium text-blue-300">{title}</div>
                        <p className="text-slate-300 leading-relaxed">{body}</p>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                /* Correlated Events Explorer */
                <div className="space-y-3">
                  <p className="text-xs text-slate-400">
                    Correlations prioritize concrete forensic identifiers (forensic event ID, NTFS
                    file reference, Phase 5/6/7/8 links, and shared evidence provenance). Unrelated
                    records are never correlated solely by timestamp proximity.
                  </p>
                  {relatedEvents.length === 0 ? (
                    <div className="p-6 rounded-md border border-slate-800 bg-[#0A1120] text-xs text-slate-400 text-center">
                      No identifier-grounded related events found for this record.
                    </div>
                  ) : (
                    <div className="overflow-x-auto rounded-md border border-slate-800">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 bg-[#0D1526] text-slate-400">
                            <th className="py-2 px-3 font-medium">Related Event</th>
                            <th className="py-2 px-3 font-medium">Relationship</th>
                            <th className="py-2 px-3 font-medium">Delta</th>
                            <th className="py-2 px-3 font-medium">Explanation Reason</th>
                            <th className="py-2 px-3 font-medium text-right">Inspect</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 bg-[#0A1120]">
                          {relatedEvents.map((rel) => (
                            <tr key={rel.timeline_event_id} className="hover:bg-slate-800/30">
                              <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                                <div className="text-slate-200">{rel.timeline_event_id}</div>
                                <div className="text-[10px] text-slate-500">
                                  {rel.source_artifact} · {rel.observed_timestamp_utc || 'No TS'}
                                </div>
                              </td>
                              <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                                <div className="text-blue-300">{rel.relationship_type}</div>
                                <div className="text-[10px] text-slate-400">
                                  Confidence: {rel.confidence}
                                </div>
                              </td>
                              <td className="py-2.5 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                                {rel.time_delta_seconds !== null
                                  ? `${rel.time_delta_seconds >= 0 ? '+' : ''}${rel.time_delta_seconds.toFixed(2)}s`
                                  : 'n/a'}
                              </td>
                              <td className="py-2.5 px-3 text-slate-300 leading-relaxed">
                                {rel.reason}
                              </td>
                              <td className="py-2.5 px-3 text-right">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setDetailTab('explanation');
                                    void inspectEvent(rel.timeline_event_id);
                                  }}
                                  className="px-2.5 py-1 rounded border border-slate-700 hover:bg-slate-800 font-mono text-[11px] text-blue-300"
                                >
                                  Open
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
