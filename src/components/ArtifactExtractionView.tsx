import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FileSearch,
  History,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigation_status: string;
}

interface EvidenceItem {
  evidence_id: string;
  investigation_id: string;
  original_filename: string;
  evidence_category: string;
  category_label: string;
  file_size_bytes: number;
  sha256_hash: string;
  is_read_only: boolean;
  verification_status: string;
  parser_status: string;
  uploaded_at: string;
}

interface ExtractionRun {
  run_id: string;
  investigation_id: string;
  evidence_id: string;
  parser_name: string;
  status: 'completed' | 'completed_with_warnings' | 'failed';
  events_extracted: number;
  records_scanned: number;
  warnings_count: number;
  errors_count: number;
  warnings: string[];
  errors: string[];
  sha256_before: string;
  sha256_after: string;
  integrity_preserved: boolean;
  actor: string;
  started_at: string;
  completed_at: string;
}

interface ForensicEventItem {
  event_id: string;
  investigation_id: string;
  evidence_id: string;
  extraction_run_id: string | null;
  source_artifact: string;
  event_type: string;
  object_name: string;
  object_path: string;
  original_timestamp: string;
  normalized_timestamp_utc: string;
  timezone_assumption: string;
  timestamp_type: string;
  extraction_method: string;
  source_record_id: string;
  extraction_status: string;
  evidence_reference: string;
  extracted_at: string;
  metadata: Record<string, unknown>;
}

interface ExtractionSummary {
  total_events: number;
  total_runs: number;
  successful_runs: number;
  failed_runs: number;
  timestamp_errors: number;
  naive_timezone_warnings: number;
  by_source_artifact: { source_artifact: string; count: number }[];
  by_event_type: { event_type: string; count: number }[];
}

interface ExtractionRunResponse {
  run: ExtractionRun;
  evidence: EvidenceItem;
  events_preview: ForensicEventItem[];
  parser_metadata: Record<string, unknown>;
}

interface Props {
  extractionModules: Record<string, string>;
  onNavigateToEvidence: () => void;
  onDataMutated: () => Promise<void> | void;
}

const SOURCE_ARTIFACT_OPTIONS = [
  { value: 'all', label: 'All Artifacts' },
  { value: 'chrome_history', label: 'Chrome History (URLs & Visits)' },
  { value: 'chrome_downloads', label: 'Chrome Downloads' },
  { value: 'chrome_cookies', label: 'Chrome Cookies (Metadata)' },
  { value: 'windows_evtx', label: 'Windows Event Log (EVTX)' },
  { value: 'ntfs_mft_csv', label: 'NTFS $MFT (Parsed CSV)' },
  { value: 'ntfs_usn_csv', label: 'NTFS $UsnJrnl (Parsed CSV)' },
  { value: 'ntfs_logfile_csv', label: 'NTFS $LogFile (Parsed CSV)' },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function ArtifactExtractionView({
  extractionModules,
  onNavigateToEvidence,
  onDataMutated,
}: Props) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [evidenceList, setEvidenceList] = useState<EvidenceItem[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string>('');
  const [parserChoice, setParserChoice] = useState<string>('auto');
  const [actor, setActor] = useState<string>('investigator');

  const [summary, setSummary] = useState<ExtractionSummary | null>(null);
  const [runs, setRuns] = useState<ExtractionRun[]>([]);
  const [events, setEvents] = useState<ForensicEventItem[]>([]);
  const [eventsTotal, setEventsTotal] = useState<number>(0);

  const [filterArtifact, setFilterArtifact] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'runner' | 'events' | 'history'>('runner');
  const [selectedEvent, setSelectedEvent] = useState<ForensicEventItem | null>(null);

  const [loading, setLoading] = useState<boolean>(true);
  const [extracting, setExtracting] = useState<boolean>(false);
  const [progressPct, setProgressPct] = useState<number>(0);
  const [lastOutcome, setLastOutcome] = useState<ExtractionRunResponse | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadInvestigations = useCallback(async () => {
    const res = await fetch('/api/investigations');
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load investigations');
    const list = (data.investigations || []) as InvestigationOption[];
    setInvestigations(list);
    setSelectedCaseId((prev) => {
      if (prev && list.some((i) => i.investigation_id === prev)) return prev;
      return list[0]?.investigation_id || '';
    });
  }, []);

  const loadCaseEvidence = useCallback(async (caseId: string) => {
    if (!caseId) {
      setEvidenceList([]);
      setSelectedEvidenceId('');
      return;
    }
    const res = await fetch(`/api/evidence?investigation_id=${encodeURIComponent(caseId)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load evidence list');
    const list = (data.evidence || []) as EvidenceItem[];
    setEvidenceList(list);
    setSelectedEvidenceId((prev) => {
      if (prev && list.some((e) => e.evidence_id === prev)) return prev;
      return list[0]?.evidence_id || '';
    });
  }, []);

  const loadSummaryAndRuns = useCallback(async (caseId?: string) => {
    const qs = caseId ? `?investigation_id=${encodeURIComponent(caseId)}` : '';
    const [sumRes, runRes] = await Promise.all([
      fetch(`/api/extraction/summary${qs}`),
      fetch(`/api/extraction/runs${qs}`),
    ]);
    const sumData = await sumRes.json();
    const runData = await runRes.json();
    if (!sumRes.ok) throw new Error(sumData.error || 'Failed to load extraction summary');
    if (!runRes.ok) throw new Error(runData.error || 'Failed to load extraction history');
    setSummary(sumData.summary as ExtractionSummary);
    setRuns((runData.runs || []) as ExtractionRun[]);
  }, []);

  const loadEvents = useCallback(async () => {
    const params = new URLSearchParams();
    if (selectedCaseId) params.set('investigation_id', selectedCaseId);
    if (filterArtifact !== 'all') params.set('source_artifact', filterArtifact);
    if (filterStatus !== 'all') params.set('extraction_status', filterStatus);
    if (searchTerm.trim()) params.set('search', searchTerm.trim());
    params.set('limit', '200');

    const res = await fetch(`/api/extraction/events?${params.toString()}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load forensic events');
    setEvents((data.events || []) as ForensicEventItem[]);
    setEventsTotal(Number(data.total_count || 0));
  }, [selectedCaseId, filterArtifact, filterStatus, searchTerm]);

  const refreshAll = useCallback(async () => {
    setLoading(true);
    setErrorBanner(null);
    try {
      await loadInvestigations();
      await loadSummaryAndRuns();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Unable to load extraction workbench');
    } finally {
      setLoading(false);
    }
  }, [loadInvestigations, loadSummaryAndRuns]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!selectedCaseId) {
      setEvidenceList([]);
      setSelectedEvidenceId('');
      return;
    }
    void loadCaseEvidence(selectedCaseId).catch((err) =>
      setErrorBanner(err instanceof Error ? err.message : 'Failed to load evidence')
    );
    void loadSummaryAndRuns(selectedCaseId).catch(() => {});
  }, [selectedCaseId, loadCaseEvidence, loadSummaryAndRuns]);

  useEffect(() => {
    if (activeTab === 'events' || selectedCaseId) {
      void loadEvents().catch(() => {});
    }
  }, [activeTab, selectedCaseId, filterArtifact, filterStatus, searchTerm, loadEvents]);

  const selectedEvidence = useMemo(
    () => evidenceList.find((e) => e.evidence_id === selectedEvidenceId) ?? null,
    [evidenceList, selectedEvidenceId]
  );

  const handleStartExtraction = async () => {
    if (!selectedCaseId || !selectedEvidenceId) {
      setErrorBanner('Select both an investigation and an uploaded evidence file before starting extraction.');
      return;
    }
    setExtracting(true);
    setErrorBanner(null);
    setProgressPct(25);
    try {
      const progressTimer = window.setInterval(() => {
        setProgressPct((prev) => (prev < 85 ? prev + 15 : prev));
      }, 250);

      const res = await fetch('/api/extraction/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedCaseId,
          evidence_id: selectedEvidenceId,
          parser_choice: parserChoice,
          actor: actor.trim() || 'investigator',
        }),
      });
      window.clearInterval(progressTimer);
      setProgressPct(100);

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Artifact extraction failed');
      }
      setLastOutcome(data as ExtractionRunResponse);
      await Promise.all([
        loadCaseEvidence(selectedCaseId),
        loadSummaryAndRuns(selectedCaseId),
        loadEvents(),
        Promise.resolve(onDataMutated()),
      ]);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Artifact extraction failed');
    } finally {
      setExtracting(false);
      window.setTimeout(() => setProgressPct(0), 600);
    }
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Automated Forensic Artifact Extraction
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Parse uploaded Chrome SQLite, Windows Event Log (EVTX), and NTFS ($MFT, $UsnJrnl, $LogFile CSV)
            artifacts read-only into normalized UTC events while preserving original timestamps and verifying
            SHA-256 integrity before and after extraction.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void refreshAll()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium border border-slate-700 bg-[#111B2E] hover:bg-slate-800 text-slate-200 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Sync SQLite</span>
        </button>
      </section>

      {errorBanner && (
        <div
          role="alert"
          className="p-4 rounded-lg border border-red-900/70 bg-red-950/30 text-sm text-red-200 flex items-start gap-3"
        >
          <XCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
          <span>{errorBanner}</span>
        </div>
      )}

      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Normalized Events', value: summary?.total_events ?? 0, sub: 'forensic_events' },
          { label: 'Extraction Runs', value: summary?.total_runs ?? 0, sub: 'extraction_runs' },
          { label: 'Successful Runs', value: summary?.successful_runs ?? 0, sub: 'completed / warnings' },
          {
            label: 'Timestamp Errors',
            value: summary?.timestamp_errors ?? 0,
            sub: 'preserved unparsed rows',
          },
        ].map((card) => (
          <div
            key={card.label}
            className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col justify-between gap-2"
          >
            <div className="text-xs font-medium text-slate-400">{card.label}</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
              {card.value}
            </div>
            <div className="text-[11px] font-mono text-slate-500">{card.sub}</div>
          </div>
        ))}
      </section>

      <div className="border-b border-slate-800 flex items-center gap-6 text-sm">
        {[
          { key: 'runner', label: 'Run Extraction', icon: FileSearch },
          { key: 'events', label: `Normalized Events (${eventsTotal})`, icon: Database },
          { key: 'history', label: `Extraction History (${runs.length})`, icon: History },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.key;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => setActiveTab(tab.key as 'runner' | 'events' | 'history')}
              className={`pb-3 inline-flex items-center gap-2 border-b-2 transition-colors ${
                active
                  ? 'border-blue-500 text-blue-300 font-medium'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-4 h-4" aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {activeTab === 'runner' && (
        <section className="space-y-6">
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Artifact Extraction Pipeline</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Original files stay read-only (<span className="font-mono">0o444</span>). Re-running extraction
                  updates normalized events for the selected evidence while keeping complete run history.
                </p>
              </div>
              {evidenceList.length === 0 && (
                <button
                  type="button"
                  onClick={onNavigateToEvidence}
                  className="px-3.5 py-2 rounded-md text-xs font-medium border border-slate-700 bg-slate-800/70 hover:bg-slate-800 text-slate-200"
                >
                  Upload Evidence First
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="ext-case" className="block text-xs font-medium text-slate-300">
                  1. Investigation
                </label>
                <select
                  id="ext-case"
                  value={selectedCaseId}
                  onChange={(e) => setSelectedCaseId(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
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
                <label htmlFor="ext-evidence" className="block text-xs font-medium text-slate-300">
                  2. Uploaded Evidence File
                </label>
                <select
                  id="ext-evidence"
                  value={selectedEvidenceId}
                  onChange={(e) => setSelectedEvidenceId(e.target.value)}
                  disabled={evidenceList.length === 0}
                  className="w-full rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none disabled:opacity-60"
                >
                  {evidenceList.length === 0 ? (
                    <option value="">No evidence uploaded for this case</option>
                  ) : (
                    evidenceList.map((ev) => (
                      <option key={ev.evidence_id} value={ev.evidence_id}>
                        {ev.evidence_id} — {ev.original_filename} ({ev.category_label})
                      </option>
                    ))
                  )}
                </select>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="ext-parser" className="block text-xs font-medium text-slate-300">
                  3. Extraction Module
                </label>
                <select
                  id="ext-parser"
                  value={parserChoice}
                  onChange={(e) => setParserChoice(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                >
                  {Object.entries(extractionModules).map(([key, label]) => (
                    <option key={key} value={key}>
                      {label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="ext-actor" className="block text-xs font-medium text-slate-300">
                  4. Investigator / Operator
                </label>
                <input
                  id="ext-actor"
                  type="text"
                  value={actor}
                  onChange={(e) => setActor(e.target.value)}
                  placeholder="investigator"
                  className="w-full rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>

            {selectedEvidence && (
              <div className="rounded-md border border-slate-800 bg-[#0A1120] p-4 grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
                <div>
                  <div className="text-slate-500">Category</div>
                  <div className="font-mono text-slate-200 mt-0.5">{selectedEvidence.category_label}</div>
                </div>
                <div>
                  <div className="text-slate-500">Size & Protection</div>
                  <div className="font-mono text-slate-200 mt-0.5 tabular-nums">
                    {formatBytes(selectedEvidence.file_size_bytes)} ·{' '}
                    {selectedEvidence.is_read_only ? 'Read-Only' : 'Writable'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Parser Status</div>
                  <div className="font-mono text-blue-300 mt-0.5">{selectedEvidence.parser_status}</div>
                </div>
                <div>
                  <div className="text-slate-500">Registered SHA-256</div>
                  <div className="font-mono text-slate-300 mt-0.5 truncate" title={selectedEvidence.sha256_hash}>
                    {selectedEvidence.sha256_hash.slice(0, 20)}…
                  </div>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
              <div className="text-xs text-slate-400">
                CSV inputs (<span className="font-mono">$MFT</span>, <span className="font-mono">$UsnJrnl</span>,{' '}
                <span className="font-mono">$LogFile</span>) are tagged explicitly as derived CSV exports, never
                raw NTFS binary streams.
              </div>
              <button
                type="button"
                onClick={() => void handleStartExtraction()}
                disabled={extracting || !selectedCaseId || !selectedEvidenceId}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{extracting ? 'Extracting Artifacts…' : 'Start Extraction'}</span>
              </button>
            </div>

            {progressPct > 0 && (
              <div className="space-y-1.5">
                <div className="flex justify-between text-xs font-mono text-slate-400">
                  <span>Verifying SHA-256 · Parsing Read-Only · Normalizing UTC</span>
                  <span className="tabular-nums">{progressPct}%</span>
                </div>
                <div className="w-full h-1.5 rounded bg-slate-800 overflow-hidden">
                  <div
                    className="h-full bg-blue-500 transition-all duration-200"
                    style={{ width: `${progressPct}%` }}
                  />
                </div>
              </div>
            )}
          </div>

          {lastOutcome && (
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
                <div className="flex items-center gap-2.5">
                  {lastOutcome.run.status === 'failed' ? (
                    <XCircle className="w-5 h-5 text-red-400" aria-hidden="true" />
                  ) : lastOutcome.run.status === 'completed_with_warnings' ? (
                    <AlertTriangle className="w-5 h-5 text-amber-400" aria-hidden="true" />
                  ) : (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                  )}
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">
                      Run {lastOutcome.run.run_id} · {lastOutcome.run.parser_name}
                    </h3>
                    <p className="text-xs text-slate-400 font-mono">
                      Status: {lastOutcome.run.status} · Scanned {lastOutcome.run.records_scanned} · Extracted{' '}
                      {lastOutcome.run.events_extracted} · Warnings {lastOutcome.run.warnings_count} · Errors{' '}
                      {lastOutcome.run.errors_count}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-xs font-mono">
                  <ShieldCheck
                    className={`w-4 h-4 ${
                      lastOutcome.run.integrity_preserved ? 'text-emerald-400' : 'text-red-400'
                    }`}
                    aria-hidden="true"
                  />
                  <span
                    className={
                      lastOutcome.run.integrity_preserved ? 'text-emerald-400' : 'text-red-400'
                    }
                  >
                    {lastOutcome.run.integrity_preserved
                      ? 'SHA-256 Unchanged Before & After'
                      : 'SHA-256 Integrity Failure'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono bg-[#0A1120] border border-slate-800 rounded-md p-4">
                <div>
                  <div className="text-slate-500 mb-1">SHA-256 Before Extraction</div>
                  <div className="text-slate-200 break-all">{lastOutcome.run.sha256_before}</div>
                </div>
                <div>
                  <div className="text-slate-500 mb-1">SHA-256 After Extraction</div>
                  <div className="text-slate-200 break-all">{lastOutcome.run.sha256_after}</div>
                </div>
              </div>

              {lastOutcome.run.errors.length > 0 && (
                <div className="rounded-md border border-red-900/70 bg-red-950/30 p-4 space-y-1.5">
                  <div className="text-xs font-semibold text-red-300">Parser Errors</div>
                  <ul className="list-disc pl-5 text-xs text-red-200 space-y-1">
                    {lastOutcome.run.errors.map((err, i) => (
                      <li key={i}>{err}</li>
                    ))}
                  </ul>
                </div>
              )}

              {lastOutcome.run.warnings.length > 0 && (
                <div className="rounded-md border border-amber-900/60 bg-amber-950/25 p-4 space-y-1.5">
                  <div className="text-xs font-semibold text-amber-300">
                    Parser & Normalization Warnings ({lastOutcome.run.warnings_count})
                  </div>
                  <ul className="list-disc pl-5 text-xs text-amber-200/90 space-y-1 max-h-40 overflow-y-auto">
                    {lastOutcome.run.warnings.slice(0, 30).map((warn, i) => (
                      <li key={i}>{warn}</li>
                    ))}
                  </ul>
                </div>
              )}

              {lastOutcome.events_preview.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold text-slate-300">
                      Extracted Events Preview ({lastOutcome.events_preview.length} shown)
                    </h4>
                    <button
                      type="button"
                      onClick={() => setActiveTab('events')}
                      className="text-xs text-blue-400 hover:text-blue-300"
                    >
                      Open Full Event Explorer →
                    </button>
                  </div>
                  <div className="overflow-x-auto border border-slate-800 rounded-md">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-[#0D1526] text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="py-2.5 px-3 font-medium">Event ID</th>
                          <th className="py-2.5 px-3 font-medium">Type</th>
                          <th className="py-2.5 px-3 font-medium">Object</th>
                          <th className="py-2.5 px-3 font-medium">Original Timestamp</th>
                          <th className="py-2.5 px-3 font-medium">Normalized UTC</th>
                          <th className="py-2.5 px-3 font-medium">Timestamp Type</th>
                          <th className="py-2.5 px-3 font-medium">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {lastOutcome.events_preview.slice(0, 15).map((ev) => (
                          <tr key={ev.event_id} className="hover:bg-slate-800/30">
                            <td className="py-2 px-3 font-mono text-slate-300 whitespace-nowrap">
                              {ev.event_id}
                            </td>
                            <td className="py-2 px-3 font-mono text-blue-300 whitespace-nowrap">
                              {ev.event_type}
                            </td>
                            <td className="py-2 px-3 text-slate-200 max-w-[200px] truncate" title={ev.object_path}>
                              {ev.object_name}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                              {ev.original_timestamp || '—'}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                              {ev.normalized_timestamp_utc || '—'}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-400 whitespace-nowrap">
                              {ev.timestamp_type}
                            </td>
                            <td
                              className={`py-2 px-3 font-mono whitespace-nowrap ${
                                ev.extraction_status === 'parsed'
                                  ? 'text-emerald-400'
                                  : ev.extraction_status === 'timestamp_error'
                                    ? 'text-red-400'
                                    : 'text-amber-400'
                              }`}
                            >
                              {ev.extraction_status}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {activeTab === 'events' && (
        <section className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-4 grid grid-cols-1 md:grid-cols-4 gap-3">
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search object, path, event ID…"
                className="w-full rounded-md border border-slate-700 bg-[#0A1120] pl-8 pr-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <select
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            >
              <option value="">All Investigations</option>
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.investigation_id} — {inv.case_title}
                </option>
              ))}
            </select>

            <select
              value={filterArtifact}
              onChange={(e) => setFilterArtifact(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            >
              {SOURCE_ARTIFACT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            >
              <option value="all">All Statuses</option>
              <option value="parsed">parsed</option>
              <option value="warning_naive_timezone">warning_naive_timezone</option>
              <option value="timestamp_error">timestamp_error</option>
            </select>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200">Unified Normalized Forensic Events</span>
              <span className="font-mono text-slate-400 tabular-nums">
                Showing {events.length} of {eventsTotal} records
              </span>
            </div>

            {events.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-400">
                No normalized forensic events match the current filter criteria.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#0D1526] text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Event ID</th>
                      <th className="py-2.5 px-3 font-medium">Artifact</th>
                      <th className="py-2.5 px-3 font-medium">Event Type</th>
                      <th className="py-2.5 px-3 font-medium">Object</th>
                      <th className="py-2.5 px-3 font-medium">Original Timestamp</th>
                      <th className="py-2.5 px-3 font-medium">Normalized UTC</th>
                      <th className="py-2.5 px-3 font-medium">Timestamp Type</th>
                      <th className="py-2.5 px-3 font-medium">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {events.map((ev) => {
                      const isSelected = selectedEvent?.event_id === ev.event_id;
                      return (
                        <tr
                          key={ev.event_id}
                          onClick={() => setSelectedEvent(isSelected ? null : ev)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-blue-950/40' : 'hover:bg-slate-800/30'
                          }`}
                        >
                          <td className="py-2.5 px-4 font-mono text-blue-300 whitespace-nowrap">
                            {ev.event_id}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                            {ev.source_artifact}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-200 whitespace-nowrap">
                            {ev.event_type}
                          </td>
                          <td className="py-2.5 px-3 text-slate-200 max-w-[220px] truncate" title={ev.object_path}>
                            {ev.object_name}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">
                            {ev.original_timestamp || '—'}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-100 whitespace-nowrap tabular-nums">
                            {ev.normalized_timestamp_utc || '—'}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">
                            {ev.timestamp_type}
                          </td>
                          <td
                            className={`py-2.5 px-3 font-mono whitespace-nowrap ${
                              ev.extraction_status === 'parsed'
                                ? 'text-emerald-400'
                                : ev.extraction_status === 'timestamp_error'
                                  ? 'text-red-400'
                                  : 'text-amber-400'
                            }`}
                          >
                            {ev.extraction_status}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {selectedEvent && (
            <div className="rounded-lg border border-slate-700 bg-[#111B2E] p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-slate-100 font-mono">
                    {selectedEvent.event_id} · {selectedEvent.event_type}
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Reference: <span className="font-mono">{selectedEvent.evidence_reference}</span> · Method:{' '}
                    <span className="font-mono">{selectedEvent.extraction_method}</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedEvent(null)}
                  className="text-xs text-slate-400 hover:text-slate-200"
                >
                  Close
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-slate-500">Object Path:</span>{' '}
                  <span className="font-mono text-slate-200 break-all">{selectedEvent.object_path}</span>
                </div>
                <div>
                  <span className="text-slate-500">Timezone Assumption:</span>{' '}
                  <span className="font-mono text-slate-200">{selectedEvent.timezone_assumption}</span>
                </div>
                <div>
                  <span className="text-slate-500">Original Timestamp:</span>{' '}
                  <span className="font-mono text-slate-200">{selectedEvent.original_timestamp}</span>
                </div>
                <div>
                  <span className="text-slate-500">Normalized UTC:</span>{' '}
                  <span className="font-mono text-slate-200">
                    {selectedEvent.normalized_timestamp_utc || 'Unparseable (preserved)'}
                  </span>
                </div>
              </div>
              <div>
                <div className="text-xs font-medium text-slate-400 mb-1.5">Artifact Metadata (JSON)</div>
                <pre className="p-3.5 rounded-md bg-[#0A1120] border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-64">
                  {JSON.stringify(selectedEvent.metadata, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </section>
      )}

      {activeTab === 'history' && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">Artifact Extraction Run History</span>
            <span className="font-mono text-slate-400 tabular-nums">{runs.length} recorded runs</span>
          </div>
          {runs.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              No extraction runs have been executed yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0D1526] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Run ID</th>
                    <th className="py-2.5 px-3 font-medium">Case / Evidence</th>
                    <th className="py-2.5 px-3 font-medium">Parser</th>
                    <th className="py-2.5 px-3 font-medium">Status</th>
                    <th className="py-2.5 px-3 font-medium text-right">Scanned</th>
                    <th className="py-2.5 px-3 font-medium text-right">Extracted</th>
                    <th className="py-2.5 px-3 font-medium text-right">Warn / Err</th>
                    <th className="py-2.5 px-3 font-medium">SHA-256 Proof</th>
                    <th className="py-2.5 px-4 font-medium">Completed UTC</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {runs.map((r) => (
                    <tr key={r.run_id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 px-4 font-mono text-slate-200 whitespace-nowrap">{r.run_id}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                        {r.investigation_id} / {r.evidence_id}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-blue-300 whitespace-nowrap">{r.parser_name}</td>
                      <td
                        className={`py-2.5 px-3 font-mono whitespace-nowrap ${
                          r.status === 'completed'
                            ? 'text-emerald-400'
                            : r.status === 'failed'
                              ? 'text-red-400'
                              : 'text-amber-400'
                        }`}
                      >
                        {r.status}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-300">
                        {r.records_scanned}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-100">
                        {r.events_extracted}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-400">
                        {r.warnings_count} / {r.errors_count}
                      </td>
                      <td
                        className={`py-2.5 px-3 font-mono whitespace-nowrap ${
                          r.integrity_preserved ? 'text-emerald-400' : 'text-red-400'
                        }`}
                      >
                        {r.integrity_preserved ? 'Preserved' : 'MISMATCH'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                        {r.completed_at}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
