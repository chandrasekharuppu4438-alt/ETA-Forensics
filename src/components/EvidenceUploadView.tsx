import { ChangeEvent, FormEvent, useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  CheckCircle2,
  Download,
  Lock,
  Search,
  ShieldCheck,
  Upload,
  XCircle,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  investigation_status: string;
}

interface EvidenceRecord {
  evidence_id: string;
  investigation_id: string;
  original_filename: string;
  stored_filename: string;
  storage_path: string;
  evidence_category: string;
  category_label: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  is_read_only: boolean;
  validation_status: string;
  verification_status: string;
  parser_status: string;
  uploaded_at: string;
  last_verified_at: string | null;
  last_verified_hash: string | null;
  verification_count: number;
  is_duplicate: boolean;
  duplicate_of_evidence_id: string | null;
  notes: string;
  metadata: Record<string, unknown>;
}

interface VerificationHistoryItem {
  verification_id: number;
  evidence_id: string;
  investigation_id: string;
  expected_sha256: string;
  computed_sha256: string;
  status: string;
  verified_at: string;
  verified_by: string;
  notes: string;
}

interface VerificationOutcome {
  status: string;
  original_sha256: string;
  current_sha256: string;
  verified_at: string;
  file_size_bytes: number;
  is_read_only: boolean;
  notes: string;
}

interface EvidenceSummary {
  total_evidence: number;
  verified_evidence: number;
  integrity_failures: number;
  duplicate_uploads: number;
  total_bytes: number;
  by_category: Array<{ category: string; label: string; count: number }>;
  by_investigation: Array<{ investigation_id: string; case_title: string; count: number }>;
  recent_uploads: EvidenceRecord[];
}

interface UploadBatchItem {
  filename: string;
  size: number;
  state: 'queued' | 'uploading' | 'registered' | 'duplicate' | 'error';
  message: string;
  evidenceId?: string;
  sha256?: string;
}

interface EvidenceUploadViewProps {
  evidenceCategories: Record<string, string>;
  onNavigateToInvestigations: () => void;
  onDataMutated: () => Promise<void>;
}

type SubView = 'dashboard' | 'upload' | 'inventory' | 'detail';

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function statusColor(status: string): string {
  const s = status.toLowerCase();
  if (s === 'verified' || s === 'pass') return 'text-emerald-400';
  if (s === 'failed' || s === 'fail' || s === 'missing') return 'text-red-400';
  return 'text-amber-400';
}

export default function EvidenceUploadView({
  evidenceCategories,
  onNavigateToInvestigations,
  onDataMutated,
}: EvidenceUploadViewProps) {
  const [subView, setSubView] = useState<SubView>('dashboard');
  const [summary, setSummary] = useState<EvidenceSummary | null>(null);
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [evidenceList, setEvidenceList] = useState<EvidenceRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);

  // Upload state
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [declaredCategory, setDeclaredCategory] = useState('auto');
  const [actorName, setActorName] = useState('investigator');
  const [custodyNotes, setCustodyNotes] = useState('');
  const [allowDuplicate, setAllowDuplicate] = useState(false);
  const [queuedFiles, setQueuedFiles] = useState<File[]>([]);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [batchResults, setBatchResults] = useState<UploadBatchItem[]>([]);

  // Inventory filter & sort state
  const [searchTerm, setSearchTerm] = useState('');
  const [filterCase, setFilterCase] = useState('all');
  const [filterCategory, setFilterCategory] = useState('all');
  const [filterStatus, setFilterStatus] = useState('all');
  const [sortBy, setSortBy] = useState('uploaded_at');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  // Detail & verification state
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [detailRecord, setDetailRecord] = useState<EvidenceRecord | null>(null);
  const [verificationHistory, setVerificationHistory] = useState<VerificationHistoryItem[]>([]);
  const [lastOutcome, setLastOutcome] = useState<VerificationOutcome | null>(null);
  const [verifierName, setVerifierName] = useState('investigator');
  const [verifying, setVerifying] = useState(false);

  const loadBaseData = useCallback(async () => {
    setLoading(true);
    try {
      const [sumRes, invRes] = await Promise.all([
        fetch('/api/evidence/summary'),
        fetch('/api/investigations'),
      ]);
      const sumData = await sumRes.json();
      const invData = await invRes.json();
      if (sumRes.ok) {
        setSummary(sumData.summary as EvidenceSummary);
      }
      if (invRes.ok) {
        const cases = (invData.investigations || []) as InvestigationOption[];
        setInvestigations(cases);
        setSelectedCaseId((prev) => {
          if (prev && cases.some((c) => c.investigation_id === prev)) return prev;
          return cases[0]?.investigation_id || '';
        });
        if (cases[0]?.investigator_name) {
          setActorName((prev) => (prev === 'investigator' ? cases[0].investigator_name : prev));
        }
      }
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to load evidence dashboard.',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  const loadInventory = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (searchTerm.trim()) params.set('search', searchTerm.trim());
      if (filterCase !== 'all') params.set('investigation_id', filterCase);
      if (filterCategory !== 'all') params.set('category', filterCategory);
      if (filterStatus !== 'all') params.set('status', filterStatus);
      params.set('sort_by', sortBy);
      params.set('sort_dir', sortDir);

      const res = await fetch(`/api/evidence?${params.toString()}`);
      const data = await res.json();
      if (res.ok) {
        setEvidenceList(data.evidence || []);
      }
    } catch {
      // Errors handled via feedback on explicit interactions
    }
  }, [searchTerm, filterCase, filterCategory, filterStatus, sortBy, sortDir]);

  const loadDetail = useCallback(async (evidenceId: string) => {
    try {
      const res = await fetch(`/api/evidence/${encodeURIComponent(evidenceId)}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to load evidence details');
      }
      setDetailRecord(data.evidence as EvidenceRecord);
      setVerificationHistory((data.verification_history || []) as VerificationHistoryItem[]);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to fetch evidence details.',
      });
    }
  }, []);

  useEffect(() => {
    void loadBaseData();
  }, [loadBaseData]);

  useEffect(() => {
    void loadInventory();
  }, [loadInventory]);

  useEffect(() => {
    if (subView === 'detail' && selectedEvidenceId) {
      void loadDetail(selectedEvidenceId);
    }
  }, [subView, selectedEvidenceId, loadDetail]);

  const openDetail = (evidenceId: string) => {
    setFeedback(null);
    setLastOutcome(null);
    setSelectedEvidenceId(evidenceId);
    setSubView('detail');
  };

  const handleFilePick = (e: ChangeEvent<HTMLInputElement>) => {
    const picked = e.target.files ? Array.from(e.target.files) : [];
    setQueuedFiles(picked);
    setBatchResults(
      picked.map((f) => ({
        filename: f.name,
        size: f.size,
        state: 'queued',
        message: 'Ready for validation and SHA-256 hashing',
      }))
    );
    setUploadProgress(0);
  };

  const handleUploadSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (!selectedCaseId) {
      setFeedback({ kind: 'error', message: 'Select an existing investigation before uploading evidence.' });
      return;
    }
    if (queuedFiles.length === 0) {
      setFeedback({ kind: 'error', message: 'Select one or more forensic evidence files to upload.' });
      return;
    }

    setUploading(true);
    let okCount = 0;
    let failCount = 0;
    const total = queuedFiles.length;

    const results: UploadBatchItem[] = queuedFiles.map((f) => ({
      filename: f.name,
      size: f.size,
      state: 'queued',
      message: 'Pending',
    }));
    setBatchResults([...results]);

    for (let i = 0; i < total; i++) {
      const file = queuedFiles[i];
      results[i] = { ...results[i], state: 'uploading', message: 'Validating content & computing SHA-256...' };
      setBatchResults([...results]);

      try {
        const buffer = await file.arrayBuffer();
        const res = await fetch('/api/evidence/upload', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Investigation-Id': encodeURIComponent(selectedCaseId),
            'X-Original-Filename': encodeURIComponent(file.name),
            'X-Evidence-Category': encodeURIComponent(declaredCategory),
            'X-Actor': encodeURIComponent(actorName.trim() || 'investigator'),
            'X-Notes': encodeURIComponent(custodyNotes.trim()),
            'X-Allow-Duplicate': String(allowDuplicate),
          },
          body: buffer,
        });
        const data = await res.json();
        if (res.ok && data.evidence) {
          const rec = data.evidence as EvidenceRecord;
          okCount++;
          results[i] = {
            filename: file.name,
            size: file.size,
            state: 'registered',
            message: `Registered as ${rec.evidence_id} (${rec.category_label})`,
            evidenceId: rec.evidence_id,
            sha256: rec.sha256_hash,
          };
        } else if (res.status === 409) {
          failCount++;
          results[i] = {
            filename: file.name,
            size: file.size,
            state: 'duplicate',
            message: data.error || 'Duplicate SHA-256 already registered in this investigation.',
          };
        } else {
          failCount++;
          results[i] = {
            filename: file.name,
            size: file.size,
            state: 'error',
            message: data.error || 'Validation failed.',
          };
        }
      } catch (err) {
        failCount++;
        results[i] = {
          filename: file.name,
          size: file.size,
          state: 'error',
          message: err instanceof Error ? err.message : 'Network error during upload.',
        };
      }

      setUploadProgress(Math.round(((i + 1) / total) * 100));
      setBatchResults([...results]);
    }

    setUploading(false);
    await Promise.all([loadBaseData(), loadInventory(), onDataMutated()]);
    setFeedback({
      kind: okCount > 0 && failCount === 0 ? 'success' : okCount > 0 ? 'success' : 'error',
      message: `Upload batch finished: ${okCount} registered read-only with SHA-256, ${failCount} rejected.`,
    });
  };

  const handleVerifyIntegrity = async () => {
    if (!detailRecord) return;
    setVerifying(true);
    setFeedback(null);
    try {
      const res = await fetch(`/api/evidence/${encodeURIComponent(detailRecord.evidence_id)}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: verifierName.trim() || 'investigator' }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Verification failed');
      }
      setDetailRecord(data.evidence as EvidenceRecord);
      setLastOutcome(data.verification as VerificationOutcome);
      setVerificationHistory((data.verification_history || []) as VerificationHistoryItem[]);
      await Promise.all([loadBaseData(), loadInventory(), onDataMutated()]);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to verify evidence integrity.',
      });
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Evidence Upload & Integrity Management
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Read-only forensic artifact ingestion, content validation, SHA-256 hashing, non-destructive
            integrity verification, and audit logging.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 rounded-lg bg-[#111B2E] border border-slate-800">
          {(
            [
              ['dashboard', 'Overview'],
              ['upload', 'Upload Evidence'],
              ['inventory', 'Inventory'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => {
                setFeedback(null);
                setSubView(key);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                subView === key ? 'bg-blue-600 text-white' : 'text-slate-300 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
          {selectedEvidenceId && (
            <button
              type="button"
              onClick={() => {
                setFeedback(null);
                setSubView('detail');
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                subView === 'detail' ? 'bg-blue-600 text-white' : 'text-slate-300 hover:text-white'
              }`}
            >
              Verify & Detail
            </button>
          )}
        </div>
      </section>

      <section aria-label="Evidence metrics" className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Total Evidence Files', value: summary?.total_evidence ?? 0, sub: formatBytes(summary?.total_bytes ?? 0) },
          { label: 'Verified Evidence', value: summary?.verified_evidence ?? 0, sub: 'SHA-256 baseline matched' },
          { label: 'Integrity Failures', value: summary?.integrity_failures ?? 0, sub: 'Mismatch or missing on disk' },
          { label: 'Registered Cases Linked', value: summary?.by_investigation.length ?? 0, sub: 'Foreign-key bound' },
        ].map((tile) => (
          <div
            key={tile.label}
            className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1.5"
          >
            <div className="text-xs text-slate-400">{tile.label}</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
              {loading && !summary ? '—' : tile.value}
            </div>
            <div className="text-[11px] text-slate-500">{tile.sub}</div>
          </div>
        ))}
      </section>

      {feedback && (
        <div
          role={feedback.kind === 'error' ? 'alert' : 'status'}
          className={`px-4 py-3 rounded-lg border text-sm ${
            feedback.kind === 'error'
              ? 'border-red-900/70 bg-red-950/30 text-red-200'
              : 'border-emerald-900/70 bg-emerald-950/30 text-emerald-200'
          }`}
        >
          {feedback.message}
        </div>
      )}

      {subView === 'dashboard' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Evidence by Category</h2>
                <span className="text-xs font-mono text-slate-400">
                  {summary?.by_category.length ?? 0} active types
                </span>
              </div>
              <div className="p-5">
                {summary && summary.by_category.length > 0 ? (
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-4 font-medium">Category</th>
                        <th className="py-2 text-right font-medium">Files</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {summary.by_category.map((row) => (
                        <tr key={row.category}>
                          <td className="py-2.5 pr-4 text-slate-200">{row.label}</td>
                          <td className="py-2.5 text-right font-mono tabular-nums text-slate-300">
                            {row.count}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <p className="text-xs text-slate-400">No evidence artifacts registered yet.</p>
                )}
              </div>
            </section>

            <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Evidence by Investigation</h2>
                <button
                  type="button"
                  onClick={() => setSubView('upload')}
                  className="text-xs font-medium text-blue-400 hover:text-blue-300"
                >
                  Upload Files
                </button>
              </div>
              <div className="p-5">
                {summary && summary.by_investigation.length > 0 ? (
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-4 font-medium">Investigation ID</th>
                        <th className="py-2 pr-4 font-medium">Case Title</th>
                        <th className="py-2 text-right font-medium">Files</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {summary.by_investigation.map((row) => (
                        <tr key={row.investigation_id}>
                          <td className="py-2.5 pr-4 font-mono text-blue-300">{row.investigation_id}</td>
                          <td className="py-2.5 pr-4 text-slate-200 truncate max-w-[200px]">{row.case_title}</td>
                          <td className="py-2.5 text-right font-mono tabular-nums text-slate-300">
                            {row.count}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <p className="text-xs text-slate-400">
                    Upload evidence under an existing investigation to populate case inventories.
                  </p>
                )}
              </div>
            </section>
          </div>

          <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Recent Uploads</h2>
              <button
                type="button"
                onClick={() => setSubView('inventory')}
                className="text-xs font-medium text-blue-400 hover:text-blue-300"
              >
                Open Full Inventory
              </button>
            </div>
            <div className="overflow-x-auto">
              {summary && summary.recent_uploads.length > 0 ? (
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-4 font-medium">Evidence ID</th>
                      <th className="py-2.5 px-4 font-medium">Case ID</th>
                      <th className="py-2.5 px-4 font-medium">Filename</th>
                      <th className="py-2.5 px-4 font-medium">Category</th>
                      <th className="py-2.5 px-4 font-medium">SHA-256</th>
                      <th className="py-2.5 px-4 font-medium">Status</th>
                      <th className="py-2.5 px-4 font-medium text-right">Verify</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {summary.recent_uploads.map((ev) => (
                      <tr key={ev.evidence_id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-4 font-mono text-blue-300 whitespace-nowrap">{ev.evidence_id}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">{ev.investigation_id}</td>
                        <td className="py-2.5 px-4 text-slate-100 max-w-[180px] truncate">{ev.original_filename}</td>
                        <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">{ev.category_label}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                          {ev.sha256_hash.slice(0, 16)}...
                        </td>
                        <td className={`py-2.5 px-4 font-mono uppercase ${statusColor(ev.verification_status)}`}>
                          {ev.verification_status}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => openDetail(ev.evidence_id)}
                            className="text-blue-400 hover:text-blue-300 font-medium"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="p-8 text-center space-y-3">
                  <p className="text-sm font-medium text-slate-200">No evidence files uploaded yet</p>
                  <p className="text-xs text-slate-400 max-w-lg mx-auto">
                    Upload Chrome SQLite databases, Windows EVTX logs, MFTECmd-parsed NTFS CSV exports,
                    JSON artifacts, or forensic PDFs under a registered investigation.
                  </p>
                  <button
                    type="button"
                    onClick={() => setSubView('upload')}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white"
                  >
                    <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Upload First Evidence File</span>
                  </button>
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {subView === 'upload' && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 max-w-3xl space-y-6">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-100">Upload & Validate Forensic Evidence</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Supports single or multiple uploads: Chrome History/Cookies SQLite, Windows EVTX,
              NTFS $MFT/$UsnJrnl/$LogFile parsed CSV, general CSV, JSON, and PDF. Parsed NTFS CSV exports
              are derived tool outputs and are never equated with raw NTFS binary journal files.
            </p>
          </div>

          {investigations.length === 0 ? (
            <div className="p-5 rounded-md border border-amber-900/60 bg-amber-950/20 space-y-3 text-sm text-amber-200">
              <p className="font-medium">Investigation association required</p>
              <p className="text-xs text-amber-300/80">
                Every evidence file must belong to a registered investigation. Create an investigation
                in Module 2 before uploading evidence.
              </p>
              <button
                type="button"
                onClick={onNavigateToInvestigations}
                className="px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white"
              >
                Go to Investigations
              </button>
            </div>
          ) : (
            <form onSubmit={handleUploadSubmit} className="space-y-5">
              <div className="space-y-1.5">
                <label htmlFor="ev-case" className="block text-xs font-medium text-slate-300">
                  Associated Investigation *
                </label>
                <select
                  id="ev-case"
                  required
                  value={selectedCaseId}
                  onChange={(e) => setSelectedCaseId(e.target.value)}
                  className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                >
                  {investigations.map((inv) => (
                    <option key={inv.investigation_id} value={inv.investigation_id}>
                      {inv.investigation_id} — {inv.case_title} ({inv.investigator_name})
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="ev-category" className="block text-xs font-medium text-slate-300">
                    Evidence Category
                  </label>
                  <select
                    id="ev-category"
                    value={declaredCategory}
                    onChange={(e) => setDeclaredCategory(e.target.value)}
                    className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                  >
                    <option value="auto">Auto-detect from file signature & structure</option>
                    {Object.entries(evidenceCategories).map(([key, label]) => (
                      <option key={key} value={key}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="ev-actor" className="block text-xs font-medium text-slate-300">
                    Custodian / Investigator Name
                  </label>
                  <input
                    id="ev-actor"
                    type="text"
                    maxLength={120}
                    value={actorName}
                    onChange={(e) => setActorName(e.target.value)}
                    className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label htmlFor="ev-notes" className="block text-xs font-medium text-slate-300">
                  Acquisition / Chain-of-Custody Notes (optional)
                </label>
                <input
                  id="ev-notes"
                  type="text"
                  maxLength={1000}
                  value={custodyNotes}
                  onChange={(e) => setCustodyNotes(e.target.value)}
                  placeholder="e.g., Extracted from read-only forensic image using MFTECmd"
                  className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="ev-files" className="block text-xs font-medium text-slate-300">
                  Evidence Files (Single or Multiple) *
                </label>
                <input
                  id="ev-files"
                  type="file"
                  multiple
                  onChange={handleFilePick}
                  className="w-full px-3 py-2.5 rounded-md bg-[#0A1120] border border-slate-800 text-xs text-slate-300 file:mr-4 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-medium file:bg-blue-600 file:text-white hover:file:bg-blue-500"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowDuplicate}
                  onChange={(e) => setAllowDuplicate(e.target.checked)}
                  className="rounded border-slate-700 bg-[#0A1120]"
                />
                <span>Allow registering duplicate SHA-256 copy within the same investigation</span>
              </label>

              {uploading && (
                <div className="space-y-1.5">
                  <div className="flex justify-between text-xs font-mono text-slate-400">
                    <span>Validating & hashing evidence batch...</span>
                    <span>{uploadProgress}%</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-blue-500 transition-all duration-150"
                      style={{ width: `${uploadProgress}%` }}
                    />
                  </div>
                </div>
              )}

              {batchResults.length > 0 && (
                <div className="rounded-md border border-slate-800 bg-[#0A1120] divide-y divide-slate-800/70 text-xs">
                  {batchResults.map((item, idx) => (
                    <div key={`${item.filename}-${idx}`} className="p-3 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-slate-200 truncate">{item.filename}</span>
                        <span
                          className={`font-mono uppercase text-[11px] shrink-0 ${
                            item.state === 'registered'
                              ? 'text-emerald-400'
                              : item.state === 'error'
                                ? 'text-red-400'
                                : item.state === 'duplicate'
                                  ? 'text-amber-400'
                                  : 'text-blue-400'
                          }`}
                        >
                          {item.state}
                        </span>
                      </div>
                      <div className="text-slate-400">
                        {formatBytes(item.size)} · {item.message}
                      </div>
                      {item.sha256 && (
                        <div className="font-mono text-[11px] text-slate-500 break-all">
                          SHA-256: {item.sha256}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              <div className="flex items-center gap-3 pt-1">
                <button
                  type="submit"
                  disabled={uploading || queuedFiles.length === 0}
                  className="inline-flex items-center gap-2 px-5 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors"
                >
                  <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{uploading ? 'Processing...' : 'Validate, Hash & Register'}</span>
                </button>
              </div>
            </form>
          )}
        </section>
      )}

      {subView === 'inventory' && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
          <div className="p-5 border-b border-slate-800 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="md:col-span-2 relative">
                <Search
                  className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder="Search Evidence ID, filename, SHA-256, case ID..."
                  aria-label="Search evidence inventory"
                  className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>

              <select
                value={filterCase}
                onChange={(e) => setFilterCase(e.target.value)}
                aria-label="Filter by investigation"
                className="px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
              >
                <option value="all">All Investigations</option>
                {investigations.map((inv) => (
                  <option key={inv.investigation_id} value={inv.investigation_id}>
                    {inv.investigation_id}
                  </option>
                ))}
              </select>

              <select
                value={filterCategory}
                onChange={(e) => setFilterCategory(e.target.value)}
                aria-label="Filter by category"
                className="px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
              >
                <option value="all">All Categories</option>
                {Object.entries(evidenceCategories).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <select
                value={filterStatus}
                onChange={(e) => setFilterStatus(e.target.value)}
                aria-label="Filter by verification status"
                className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-800 text-slate-200 focus:outline-none focus:border-blue-500"
              >
                <option value="all">All Verification Statuses</option>
                <option value="verified">Verified</option>
                <option value="failed">Failed</option>
                <option value="missing">Missing</option>
                <option value="pending">Pending</option>
              </select>

              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                aria-label="Sort by field"
                className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-800 text-slate-200 focus:outline-none focus:border-blue-500"
              >
                <option value="uploaded_at">Sort: Uploaded Date</option>
                <option value="filename">Sort: Filename</option>
                <option value="file_size">Sort: File Size</option>
                <option value="category">Sort: Category</option>
                <option value="status">Sort: Status</option>
              </select>

              <button
                type="button"
                onClick={() => setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'))}
                className="px-2.5 py-1.5 rounded-md border border-slate-700 text-slate-300 hover:text-white font-mono"
              >
                {sortDir === 'desc' ? 'DESC' : 'ASC'}
              </button>

              <span className="ml-auto font-mono text-slate-400 tabular-nums">
                {evidenceList.length} evidence records
              </span>
            </div>
          </div>

          <div className="overflow-x-auto">
            {evidenceList.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No evidence files match your current filters.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-3 px-4 font-medium">Evidence ID</th>
                    <th className="py-3 px-4 font-medium">Investigation ID</th>
                    <th className="py-3 px-4 font-medium">Filename</th>
                    <th className="py-3 px-4 font-medium">Category</th>
                    <th className="py-3 px-4 font-medium text-right">File Size</th>
                    <th className="py-3 px-4 font-medium">SHA-256</th>
                    <th className="py-3 px-4 font-medium">Uploaded (UTC)</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {evidenceList.map((ev) => (
                    <tr key={ev.evidence_id} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-3 px-4 font-mono text-blue-300 whitespace-nowrap">{ev.evidence_id}</td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">{ev.investigation_id}</td>
                      <td className="py-3 px-4 text-slate-100 max-w-[160px] truncate">{ev.original_filename}</td>
                      <td className="py-3 px-4 text-slate-300 whitespace-nowrap">{ev.category_label}</td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                        {formatBytes(ev.file_size_bytes)}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap" title={ev.sha256_hash}>
                        {ev.sha256_hash.slice(0, 16)}...
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {ev.uploaded_at.slice(0, 19).replace('T', ' ')}
                      </td>
                      <td className={`py-3 px-4 font-mono uppercase whitespace-nowrap ${statusColor(ev.verification_status)}`}>
                        {ev.verification_status}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => openDetail(ev.evidence_id)}
                          className="text-blue-400 hover:text-blue-300 font-medium"
                        >
                          Verify / Detail
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>
      )}

      {subView === 'detail' && (
        <div className="space-y-6">
          <button
            type="button"
            onClick={() => setSubView('inventory')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to Evidence Inventory</span>
          </button>

          {!detailRecord ? (
            <div className="p-8 rounded-lg border border-slate-800 bg-[#111B2E] text-sm text-slate-400">
              Loading evidence details...
            </div>
          ) : (
            <>
              <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="text-xs font-mono text-blue-400">
                      {detailRecord.evidence_id} · {detailRecord.investigation_id} · {detailRecord.category_label}
                    </div>
                    <h2 className="text-xl font-semibold text-slate-50">{detailRecord.original_filename}</h2>
                  </div>
                  <div className={`text-sm font-mono font-semibold uppercase ${statusColor(detailRecord.verification_status)}`}>
                    {detailRecord.verification_status}
                  </div>
                </div>

                <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-3 pt-4 border-t border-slate-800 text-xs">
                  <div>
                    <dt className="text-slate-400">Registered SHA-256 Baseline</dt>
                    <dd className="mt-0.5 font-mono text-slate-100 break-all">{detailRecord.sha256_hash}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Last Verified SHA-256</dt>
                    <dd className="mt-0.5 font-mono text-slate-200 break-all">
                      {detailRecord.last_verified_hash || '—'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">File Size / MIME Type</dt>
                    <dd className="mt-0.5 font-mono text-slate-200">
                      {formatBytes(detailRecord.file_size_bytes)} ({detailRecord.file_size_bytes.toLocaleString()} bytes) · {detailRecord.mime_type}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Forensic Storage Protection</dt>
                    <dd className="mt-0.5 font-mono text-slate-200 inline-flex items-center gap-1.5">
                      <Lock className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      <span>{detailRecord.is_read_only ? 'Read-Only Enforced (0444)' : 'Permission Check Needed'}</span>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Uploaded (UTC)</dt>
                    <dd className="mt-0.5 font-mono text-slate-300">{detailRecord.uploaded_at}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Stored Filename</dt>
                    <dd className="mt-0.5 font-mono text-slate-300 break-all">{detailRecord.stored_filename}</dd>
                  </div>
                </dl>

                {typeof detailRecord.metadata?.provenance_caveat === 'string' && (
                  <div className="p-3.5 rounded-md border border-slate-700 bg-[#0A1120] text-xs text-slate-300">
                    {detailRecord.metadata.provenance_caveat}
                  </div>
                )}

                <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center gap-3">
                  <input
                    type="text"
                    value={verifierName}
                    onChange={(e) => setVerifierName(e.target.value)}
                    placeholder="Verifier name"
                    aria-label="Verifier name"
                    className="px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-xs text-slate-100 w-48 focus:outline-none focus:border-blue-500"
                  />
                  <button
                    type="button"
                    onClick={() => void handleVerifyIntegrity()}
                    disabled={verifying}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white transition-colors"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{verifying ? 'Verifying...' : 'Verify SHA-256 Integrity'}</span>
                  </button>
                  <a
                    href={`/api/evidence/${encodeURIComponent(detailRecord.evidence_id)}/download`}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium border border-slate-700 text-slate-200 hover:border-slate-500 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Download Read-Only Copy</span>
                  </a>
                </div>

                {lastOutcome && (
                  <div
                    role="status"
                    className={`p-4 rounded-md border text-xs space-y-2 ${
                      lastOutcome.status === 'PASS'
                        ? 'border-emerald-900/70 bg-emerald-950/30 text-emerald-100'
                        : 'border-red-900/70 bg-red-950/30 text-red-100'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-semibold">
                      {lastOutcome.status === 'PASS' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <XCircle className="w-4 h-4 text-red-400" aria-hidden="true" />
                      )}
                      <span>
                        Integrity Check {lastOutcome.status} · {lastOutcome.verified_at}
                      </span>
                    </div>
                    <div className="font-mono break-all">Original SHA-256: {lastOutcome.original_sha256}</div>
                    <div className="font-mono break-all">
                      Current SHA-256: {lastOutcome.current_sha256 || '(file missing)'}
                    </div>
                    <div className="opacity-90">{lastOutcome.notes}</div>
                  </div>
                )}
              </section>

              <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">SHA-256 Verification History</h3>
                  <span className="text-xs font-mono text-slate-400 tabular-nums">
                    {verificationHistory.length} checks
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2.5 px-4 font-medium">Verified At (UTC)</th>
                        <th className="py-2.5 px-4 font-medium">Result</th>
                        <th className="py-2.5 px-4 font-medium">Expected SHA-256</th>
                        <th className="py-2.5 px-4 font-medium">Computed SHA-256</th>
                        <th className="py-2.5 px-4 font-medium">Verified By</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {verificationHistory.map((h) => (
                        <tr key={h.verification_id}>
                          <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">{h.verified_at}</td>
                          <td className={`py-2.5 px-4 font-mono font-semibold ${statusColor(h.status)}`}>{h.status}</td>
                          <td className="py-2.5 px-4 font-mono text-slate-300">{h.expected_sha256.slice(0, 16)}...</td>
                          <td className="py-2.5 px-4 font-mono text-slate-300">
                            {h.computed_sha256 ? `${h.computed_sha256.slice(0, 16)}...` : '(missing)'}
                          </td>
                          <td className="py-2.5 px-4 text-slate-300">{h.verified_by}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}
        </div>
      )}
    </div>
  );
}
