import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileCheck2,
  FileCode2,
  FileSpreadsheet,
  FileText,
  History,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  investigation_status: string;
}

interface SectionStatusItem {
  section_key: string;
  section_title: string;
  availability_status: string;
  record_count: number;
  warnings: string[];
}

interface ValidationResult {
  validation_status: string;
  selected_sections: string[];
  available_sections: string[];
  missing_sections: string[];
  warnings: string[];
  section_status: Record<string, SectionStatusItem>;
  evidence_integrity_summary: {
    total: number;
    pass: number;
    fail: number;
    missing: number;
    not_verified: number;
  };
}

interface ReportExportItem {
  export_id: string;
  export_format: 'pdf' | 'html' | 'csv';
  csv_section: string;
  safe_filename: string;
  file_size_bytes: number;
  sha256_hash: string;
  mime_type: string;
  created_at: string;
}

interface ForensicReportItem {
  report_id: string;
  investigation_id: string;
  version_number: number;
  report_title: string;
  report_status: string;
  primary_format: string;
  selected_sections: string[];
  missing_sections: string[];
  warnings: string[];
  sha256_hash: string;
  review_status: string;
  generated_by: string;
  generated_at: string;
  exports?: ReportExportItem[];
}

interface ReportReviewItem {
  review_id: string;
  review_status: string;
  reviewer_name: string;
  rationale: string;
  accepted_findings: string[];
  rejected_findings: string[];
  inconclusive_findings: string[];
  reviewed_at: string;
}

interface ReportDetailsPayload {
  report: ForensicReportItem;
  sections: Array<{
    section_record_id: string;
    section_key: string;
    section_title: string;
    section_order: number;
    availability_status: string;
    record_count: number;
    warnings: string[];
  }>;
  exports: ReportExportItem[];
  integrity_history: Array<{
    integrity_id: string;
    export_format: string;
    expected_sha256: string;
    observed_sha256: string;
    verification_status: string;
    tamper_detected: number;
    verified_by: string;
    verified_at: string;
  }>;
  reviews: ReportReviewItem[];
}

interface Props {
  onDataMutated?: () => void;
}

const ALL_SECTIONS: Array<{ key: string; label: string }> = [
  { key: 'cover_page', label: '1. Cover Page' },
  { key: 'executive_summary', label: '2. Executive Summary' },
  { key: 'investigation_details', label: '3. Investigation Details' },
  { key: 'evidence_inventory', label: '4. Evidence Inventory & Chain of Custody' },
  { key: 'artifact_extraction', label: '5. Artifact Extraction Results' },
  { key: 'time_anchor_analysis', label: '6. Time Anchor Analysis' },
  { key: 'clock_offset_analysis', label: '7. Clock Offset & Temporal Boundaries' },
  { key: 'ntfs_timestamp_analysis', label: '8. NTFS Timestamp Analysis' },
  { key: 'ml_anomaly_analysis', label: '9. Machine Learning Anomaly Analysis' },
  { key: 'timeline_reconstruction', label: '10. Timeline & Event Reconstruction' },
  { key: 'rag_knowledge_references', label: '11. RAG Knowledge References' },
  { key: 'explainable_ai_findings', label: '12. Explainable AI Findings' },
  { key: 'evidence_gaps_recommendations', label: '13. Evidence Gaps & Recommendations' },
  { key: 'limitations_disclaimers', label: '14. Limitations & Disclaimers' },
  { key: 'investigator_review', label: '15. Investigator Review' },
  { key: 'appendices', label: '16. Appendices' },
];

const CSV_SECTIONS: Array<{ key: string; label: string }> = [
  { key: 'evidence_inventory', label: 'Evidence Inventory' },
  { key: 'timeline_events', label: 'Timeline Events' },
  { key: 'time_anchors', label: 'Time Anchors' },
  { key: 'clock_offsets', label: 'Clock Offsets' },
  { key: 'ntfs_findings', label: 'NTFS Findings' },
  { key: 'ml_anomalies', label: 'ML Anomalies' },
  { key: 'investigator_reviews', label: 'Investigator Reviews' },
];

export default function ForensicReportWorkbench({ onDataMutated }: Props) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [reportTitle, setReportTitle] = useState<string>('');
  const [generatedBy, setGeneratedBy] = useState<string>('Lead Investigator');
  const [selectedSections, setSelectedSections] = useState<string[]>(
    ALL_SECTIONS.map((s) => s.key)
  );
  const [selectedFormats, setSelectedFormats] = useState<Array<'pdf' | 'html' | 'csv'>>([
    'pdf',
    'html',
    'csv',
  ]);

  const [validation, setValidation] = useState<ValidationResult | null>(null);
  const [previewHtml, setPreviewHtml] = useState<string>('');
  const [reports, setReports] = useState<ForensicReportItem[]>([]);
  const [selectedReportId, setSelectedReportId] = useState<string>('');
  const [reportDetails, setReportDetails] = useState<ReportDetailsPayload | null>(null);
  const [verifyResult, setVerifyResult] = useState<{
    overall_status: string;
    tamper_detected: boolean;
    verified_at: string;
  } | null>(null);

  const [reviewStatus, setReviewStatus] = useState<string>('accepted');
  const [reviewerName, setReviewerName] = useState<string>('Lead Investigator');
  const [reviewRationale, setReviewRationale] = useState<string>('');
  const [acceptedInput, setAcceptedInput] = useState<string>('');
  const [rejectedInput, setRejectedInput] = useState<string>('');
  const [inconclusiveInput, setInconclusiveInput] = useState<string>('');

  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string>('');
  const [successMsg, setSuccessMsg] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'configure' | 'preview' | 'history' | 'review'>('configure');

  const loadInvestigations = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations');
      const data = await res.json();
      if (res.ok && Array.isArray(data.investigations)) {
        setInvestigations(data.investigations);
        if (data.investigations.length > 0 && !selectedInvId) {
          setSelectedInvId(data.investigations[0].investigation_id);
        }
      }
    } catch {
      setErrorMsg('Failed to load investigations.');
    }
  }, [selectedInvId]);

  const loadReportHistory = useCallback(async (invId: string) => {
    if (!invId) return;
    try {
      const res = await fetch(`/api/forensic-reports/${encodeURIComponent(invId)}`);
      const data = await res.json();
      if (res.ok && Array.isArray(data.reports)) {
        setReports(data.reports);
        if (data.reports.length > 0) {
          setSelectedReportId((prev) =>
            data.reports.some((r: ForensicReportItem) => r.report_id === prev)
              ? prev
              : data.reports[0].report_id
          );
        } else {
          setSelectedReportId('');
          setReportDetails(null);
        }
      }
    } catch {
      setErrorMsg('Failed to load report history.');
    }
  }, []);

  const loadReportDetails = useCallback(async (repId: string, invId: string) => {
    if (!repId) {
      setReportDetails(null);
      return;
    }
    try {
      const res = await fetch(
        `/api/forensic-reports/details/${encodeURIComponent(repId)}?investigation_id=${encodeURIComponent(invId)}`
      );
      const data = await res.json();
      if (res.ok) {
        setReportDetails(data);
      }
    } catch {
      // keep previous details
    }
  }, []);

  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    if (selectedInvId) {
      setValidation(null);
      setPreviewHtml('');
      setVerifyResult(null);
      loadReportHistory(selectedInvId);
    }
  }, [selectedInvId, loadReportHistory]);

  useEffect(() => {
    if (selectedReportId && selectedInvId) {
      loadReportDetails(selectedReportId, selectedInvId);
    }
  }, [selectedReportId, selectedInvId, loadReportDetails]);

  const handleValidate = async () => {
    if (!selectedInvId) return;
    setLoading(true);
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const res = await fetch(`/api/forensic-reports/validate/${encodeURIComponent(selectedInvId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ selected_sections: selectedSections }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Validation failed.');
      setValidation(data.validation);
      setSuccessMsg(`Validation complete: ${data.validation.validation_status}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Validation failed.');
    } finally {
      setLoading(false);
    }
  };

  const handlePreview = async () => {
    if (!selectedInvId) return;
    setLoading(true);
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const res = await fetch(`/api/forensic-reports/preview/${encodeURIComponent(selectedInvId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          report_title: reportTitle.trim() || undefined,
          selected_sections: selectedSections,
          generated_by: generatedBy,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Preview generation failed.');
      setPreviewHtml(data.html_preview || '');
      if (data.report_document?.validation) {
        setValidation(data.report_document.validation);
      }
      setActiveTab('preview');
      setSuccessMsg('Preview rendered from live verified Phase 1–11 data.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Preview failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGenerate = async () => {
    if (!selectedInvId) return;
    setLoading(true);
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const res = await fetch(`/api/forensic-reports/generate/${encodeURIComponent(selectedInvId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          report_title: reportTitle.trim() || undefined,
          selected_sections: selectedSections,
          export_formats: selectedFormats,
          generated_by: generatedBy,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Report generation failed.');
      await loadReportHistory(selectedInvId);
      if (data.report?.report_id) {
        setSelectedReportId(data.report.report_id);
        setReportDetails(data);
      }
      setActiveTab('history');
      setSuccessMsg(
        `Generated ${data.report?.report_id} (v${data.report?.version_number}) with SHA-256 integrity hash.`
      );
      onDataMutated?.();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Report generation failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyIntegrity = async (repId: string) => {
    if (!repId || !selectedInvId) return;
    setLoading(true);
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const res = await fetch(
        `/api/forensic-reports/verify/${encodeURIComponent(repId)}?investigation_id=${encodeURIComponent(selectedInvId)}`
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Verification failed.');
      setVerifyResult({
        overall_status: data.overall_status,
        tamper_detected: Boolean(data.tamper_detected),
        verified_at: data.verified_at,
      });
      await loadReportHistory(selectedInvId);
      await loadReportDetails(repId, selectedInvId);
      setSuccessMsg(`Integrity check for ${repId}: ${data.overall_status}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmitReview = async () => {
    if (!selectedReportId || !selectedInvId) return;
    setLoading(true);
    setErrorMsg('');
    setSuccessMsg('');
    try {
      const splitLines = (raw: string) =>
        raw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      const res = await fetch(`/api/forensic-reports/review/${encodeURIComponent(selectedReportId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedInvId,
          review_status: reviewStatus,
          reviewer_name: reviewerName,
          rationale: reviewRationale,
          accepted_findings: splitLines(acceptedInput),
          rejected_findings: splitLines(rejectedInput),
          inconclusive_findings: splitLines(inconclusiveInput),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to submit review.');
      await loadReportHistory(selectedInvId);
      await loadReportDetails(selectedReportId, selectedInvId);
      setSuccessMsg(`Recorded investigator review (${data.review_status}) for ${selectedReportId}.`);
      onDataMutated?.();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to submit review.');
    } finally {
      setLoading(false);
    }
  };

  const toggleSection = (key: string) => {
    setSelectedSections((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const toggleFormat = (fmt: 'pdf' | 'html' | 'csv') => {
    setSelectedFormats((prev) => {
      if (prev.includes(fmt)) {
        return prev.length > 1 ? prev.filter((f) => f !== fmt) : prev;
      }
      return [...prev, fmt];
    });
  };

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <div className="text-xs font-mono text-blue-400">Phase 12 · Automated Forensic Report Generation</div>
          <h1 className="text-xl font-semibold text-slate-50 mt-0.5">
            Investigation Reports &amp; Integrity Workbench
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Generates reproducible PDF, HTML, and formula-safe CSV forensic reports from verified Phase 1–11 records with SHA-256 verification and human investigator review.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedInvId}
            onChange={(e) => setSelectedInvId(e.target.value)}
            className="rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-xs text-slate-100"
          >
            {investigations.length === 0 && <option value="">No investigations available</option>}
            {investigations.map((inv) => (
              <option key={inv.investigation_id} value={inv.investigation_id}>
                {inv.investigation_id} — {inv.case_title}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => selectedInvId && loadReportHistory(selectedInvId)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-2 text-xs text-slate-200 hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="rounded-md border border-red-800/80 bg-red-950/50 px-4 py-3 text-xs text-red-200 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {successMsg && (
        <div className="rounded-md border border-emerald-800/80 bg-emerald-950/40 px-4 py-3 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{successMsg}</span>
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
        {(
          [
            { id: 'configure', label: 'Configure & Validate', icon: FileText },
            { id: 'preview', label: 'Report Preview', icon: Eye },
            { id: 'history', label: `Report History (${reports.length})`, icon: History },
            { id: 'review', label: 'Investigator Review', icon: UserCheck },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                active
                  ? 'bg-blue-600 text-white'
                  : 'bg-[#111B2E] text-slate-300 border border-slate-800 hover:bg-slate-800'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === 'configure' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Report Configuration &amp; Sections</h2>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedSections(ALL_SECTIONS.map((s) => s.key))}
                  className="text-xs text-blue-400 hover:underline"
                >
                  Select All
                </button>
                <span className="text-slate-600">|</span>
                <button
                  type="button"
                  onClick={() => setSelectedSections(['cover_page', 'limitations_disclaimers'])}
                  className="text-xs text-slate-400 hover:underline"
                >
                  Minimal
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Custom Report Title (Optional)</label>
                <input
                  type="text"
                  value={reportTitle}
                  onChange={(e) => setReportTitle(e.target.value)}
                  placeholder="Digital Forensic Investigation Report"
                  className="w-full rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Generated By</label>
                <input
                  type="text"
                  value={generatedBy}
                  onChange={(e) => setGeneratedBy(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-[#0A1120] px-3 py-2 text-xs text-slate-100"
                />
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-400 mb-2">Export Formats</div>
              <div className="flex flex-wrap gap-3">
                {(['pdf', 'html', 'csv'] as const).map((fmt) => (
                  <label
                    key={fmt}
                    className="inline-flex items-center gap-2 rounded-md border border-slate-700 bg-[#0A1120] px-3 py-1.5 text-xs text-slate-200 cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={selectedFormats.includes(fmt)}
                      onChange={() => toggleFormat(fmt)}
                    />
                    <span className="uppercase font-mono">{fmt}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2">
              {ALL_SECTIONS.map((sec) => {
                const st = validation?.section_status?.[sec.key];
                return (
                  <label
                    key={sec.key}
                    className="flex items-center justify-between gap-2 rounded-md border border-slate-800 bg-[#0A1120] px-3 py-2 text-xs text-slate-200 cursor-pointer"
                  >
                    <span className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={selectedSections.includes(sec.key)}
                        onChange={() => toggleSection(sec.key)}
                      />
                      <span>{sec.label}</span>
                    </span>
                    {st && (
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-mono uppercase ${
                          st.availability_status === 'available'
                            ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                            : st.availability_status === 'partial'
                              ? 'bg-amber-950 text-amber-300 border border-amber-800'
                              : 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {st.availability_status} ({st.record_count})
                      </span>
                    )}
                  </label>
                );
              })}
            </div>

            <div className="flex flex-wrap gap-3 pt-2">
              <button
                type="button"
                disabled={loading || !selectedInvId}
                onClick={handleValidate}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50"
              >
                <FileCheck2 className="h-3.5 w-3.5" />
                Validate Data
              </button>
              <button
                type="button"
                disabled={loading || !selectedInvId}
                onClick={handlePreview}
                className="inline-flex items-center gap-1.5 rounded-md border border-blue-700 bg-blue-950/60 px-4 py-2 text-xs font-medium text-blue-200 hover:bg-blue-900/60 disabled:opacity-50"
              >
                <Eye className="h-3.5 w-3.5" />
                Generate Preview
              </button>
              <button
                type="button"
                disabled={loading || !selectedInvId}
                onClick={handleGenerate}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <FileText className="h-3.5 w-3.5" />
                {loading ? 'Working...' : 'Confirm & Generate Report'}
              </button>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-100">Validation Summary</h2>
            {!validation ? (
              <p className="text-xs text-slate-400">
                Click <strong>Validate Data</strong> or <strong>Generate Preview</strong> to inspect Phase 1–11 data availability and integrity warnings.
              </p>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="rounded border border-slate-800 bg-[#0A1120] p-3 space-y-1">
                  <div className="text-slate-400">Validation Status</div>
                  <div className="font-mono text-slate-100 uppercase">{validation.validation_status}</div>
                </div>
                <div className="rounded border border-slate-800 bg-[#0A1120] p-3 space-y-1">
                  <div className="text-slate-400">Evidence Integrity</div>
                  <div className="font-mono text-slate-200">
                    PASS: {validation.evidence_integrity_summary.pass} · FAIL: {validation.evidence_integrity_summary.fail} · MISSING: {validation.evidence_integrity_summary.missing} · NOT VERIFIED: {validation.evidence_integrity_summary.not_verified}
                  </div>
                </div>
                {validation.missing_sections.length > 0 && (
                  <div className="rounded border border-amber-800/70 bg-amber-950/30 p-3">
                    <div className="font-semibold text-amber-300 mb-1">Missing Sections ({validation.missing_sections.length})</div>
                    <ul className="list-disc pl-4 space-y-0.5 text-amber-200/90">
                      {validation.missing_sections.map((m) => (
                        <li key={m}>{m}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {validation.warnings.length > 0 && (
                  <div className="rounded border border-slate-700 bg-[#0A1120] p-3">
                    <div className="font-semibold text-slate-300 mb-1">Warnings</div>
                    <ul className="list-disc pl-4 space-y-0.5 text-slate-400">
                      {validation.warnings.map((w, idx) => (
                        <li key={idx}>{w}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'preview' && (
        <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">HTML Forensic Report Preview</h2>
            <button
              type="button"
              onClick={handlePreview}
              disabled={loading || !selectedInvId}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Reload Preview
            </button>
          </div>
          {!previewHtml ? (
            <div className="py-12 text-center text-xs text-slate-400">
              No preview generated yet. Click <strong>Generate Preview</strong> in the Configure tab.
            </div>
          ) : (
            <iframe
              title="Forensic Report Preview"
              srcDoc={previewHtml}
              sandbox=""
              className="w-full h-[680px] rounded border border-slate-700 bg-white"
            />
          )}
        </div>
      )}

      {activeTab === 'history' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-4 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">Report Versions</h2>
            {reports.length === 0 ? (
              <p className="text-xs text-slate-400">No reports generated for this investigation yet.</p>
            ) : (
              <div className="space-y-2">
                {reports.map((rep) => {
                  const active = rep.report_id === selectedReportId;
                  return (
                    <button
                      key={rep.report_id}
                      type="button"
                      onClick={() => setSelectedReportId(rep.report_id)}
                      className={`w-full text-left rounded-md border p-3 text-xs transition ${
                        active
                          ? 'border-blue-500 bg-blue-950/40'
                          : 'border-slate-800 bg-[#0A1120] hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-slate-100">
                        <span>{rep.report_id}</span>
                        <span className="text-blue-400">v{rep.version_number}</span>
                      </div>
                      <div className="text-slate-300 mt-1 truncate">{rep.report_title}</div>
                      <div className="flex items-center justify-between text-[11px] text-slate-400 mt-1.5">
                        <span>Status: {rep.report_status}</span>
                        <span>Review: {rep.review_status}</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
            {!reportDetails ? (
              <div className="py-12 text-center text-xs text-slate-400">
                Select a generated report version to inspect details, download exports, or verify SHA-256 integrity.
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
                  <div>
                    <div className="text-xs font-mono text-blue-400">
                      {reportDetails.report.report_id} · Version {reportDetails.report.version_number}
                    </div>
                    <h2 className="text-base font-semibold text-slate-100 mt-0.5">
                      {reportDetails.report.report_title}
                    </h2>
                    <div className="text-xs text-slate-400 mt-1 font-mono break-all">
                      SHA-256: {reportDetails.report.sha256_hash}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => handleVerifyIntegrity(reportDetails.report.report_id)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-emerald-700 bg-emerald-950/50 px-3 py-2 text-xs font-medium text-emerald-200 hover:bg-emerald-900/50"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Verify SHA-256 Integrity
                  </button>
                </div>

                {verifyResult && (
                  <div
                    className={`rounded-md border p-3 text-xs flex items-center gap-2 ${
                      verifyResult.tamper_detected
                        ? 'border-red-700 bg-red-950/50 text-red-200'
                        : 'border-emerald-700 bg-emerald-950/40 text-emerald-200'
                    }`}
                  >
                    {verifyResult.tamper_detected ? (
                      <ShieldAlert className="h-4 w-4 text-red-400" />
                    ) : (
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    )}
                    <span>
                      Integrity Status: <strong>{verifyResult.overall_status}</strong> (Checked at {verifyResult.verified_at})
                    </span>
                  </div>
                )}

                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300">Download Exports</div>
                  <div className="flex flex-wrap gap-2">
                    <a
                      href={`/api/forensic-reports/download/${encodeURIComponent(reportDetails.report.report_id)}/pdf?investigation_id=${encodeURIComponent(selectedInvId)}`}
                      className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-[#0A1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                    >
                      <Download className="h-3.5 w-3.5 text-red-400" />
                      Download PDF
                    </a>
                    <a
                      href={`/api/forensic-reports/download/${encodeURIComponent(reportDetails.report.report_id)}/html?investigation_id=${encodeURIComponent(selectedInvId)}`}
                      className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-[#0A1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                    >
                      <FileCode2 className="h-3.5 w-3.5 text-blue-400" />
                      Download HTML
                    </a>
                    {CSV_SECTIONS.map((csv) => (
                      <a
                        key={csv.key}
                        href={`/api/forensic-reports/download/${encodeURIComponent(reportDetails.report.report_id)}/csv/${csv.key}?investigation_id=${encodeURIComponent(selectedInvId)}`}
                        className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-[#0A1120] px-2.5 py-1.5 text-[11px] text-slate-300 hover:bg-slate-800"
                      >
                        <FileSpreadsheet className="h-3 w-3 text-emerald-400" />
                        CSV: {csv.label}
                      </a>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="text-xs font-semibold text-slate-300">
                    Recorded Sections ({reportDetails.sections.length})
                  </div>
                  <div className="max-h-52 overflow-y-auto rounded border border-slate-800 bg-[#0A1120] divide-y divide-slate-800">
                    {reportDetails.sections.map((s) => (
                      <div key={s.section_record_id} className="flex items-center justify-between px-3 py-2 text-xs">
                        <span className="text-slate-200">{s.section_title}</span>
                        <span className="font-mono text-[11px] text-slate-400">
                          {s.availability_status} · {s.record_count} rec
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {activeTab === 'review' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-100">Submit Investigator Review</h2>
            {!selectedReportId ? (
              <p className="text-xs text-slate-400">Generate or select a report first to record a review.</p>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="font-mono text-blue-400">Target Report: {selectedReportId}</div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-400 mb-1">Review Decision</label>
                    <select
                      value={reviewStatus}
                      onChange={(e) => setReviewStatus(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#0A1120] px-3 py-2 text-slate-100"
                    >
                      <option value="accepted">Accepted</option>
                      <option value="rejected">Rejected</option>
                      <option value="inconclusive">Inconclusive</option>
                      <option value="needs_corroboration">Needs Corroboration</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Reviewer Name</label>
                    <input
                      type="text"
                      value={reviewerName}
                      onChange={(e) => setReviewerName(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#0A1120] px-3 py-2 text-slate-100"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Rationale</label>
                  <textarea
                    rows={3}
                    value={reviewRationale}
                    onChange={(e) => setReviewRationale(e.target.value)}
                    placeholder="Document corroboration basis, limitations, and final investigator assessment..."
                    className="w-full rounded border border-slate-700 bg-[#0A1120] px-3 py-2 text-slate-100"
                  />
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <div>
                    <label className="block text-slate-400 mb-1">Accepted Findings (comma-sep)</label>
                    <input
                      type="text"
                      value={acceptedInput}
                      onChange={(e) => setAcceptedInput(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#0A1120] px-2.5 py-1.5 text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Rejected Findings</label>
                    <input
                      type="text"
                      value={rejectedInput}
                      onChange={(e) => setRejectedInput(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#0A1120] px-2.5 py-1.5 text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Inconclusive Findings</label>
                    <input
                      type="text"
                      value={inconclusiveInput}
                      onChange={(e) => setInconclusiveInput(e.target.value)}
                      className="w-full rounded border border-slate-700 bg-[#0A1120] px-2.5 py-1.5 text-slate-100"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  disabled={loading}
                  onClick={handleSubmitReview}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  <UserCheck className="h-3.5 w-3.5" />
                  Record Investigator Review
                </button>
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">Recorded Review History</h2>
            {!reportDetails || reportDetails.reviews.length === 0 ? (
              <p className="text-xs text-slate-400">
                No investigator review recorded yet. Automated reports are never auto-approved.
              </p>
            ) : (
              <div className="space-y-3">
                {reportDetails.reviews.map((rv) => (
                  <div key={rv.review_id} className="rounded border border-slate-800 bg-[#0A1120] p-3 text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-100 uppercase">{rv.review_status}</span>
                      <span className="font-mono text-slate-400">{rv.reviewed_at}</span>
                    </div>
                    <div className="text-slate-300">Reviewer: {rv.reviewer_name}</div>
                    {rv.rationale && <div className="text-slate-400">{rv.rationale}</div>}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
