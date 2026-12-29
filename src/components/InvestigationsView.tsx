import { FormEvent, useCallback, useEffect, useState } from 'react';
import { ArrowLeft, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';

export interface InvestigationRecord {
  investigation_id: string;
  case_title: string;
  investigator_name: string;
  investigator_id: string;
  case_description: string;
  case_type: string;
  investigation_status: string;
  created_at: string;
  updated_at: string;
  evidence_count: number;
}

export interface AuditLogItem {
  log_id: number;
  investigation_id: string | null;
  action: string;
  description: string;
  actor: string;
  module: string;
  timestamp: string;
}

export interface EvidenceRegistryItem {
  evidence_id: string;
  investigation_id: string;
  filename: string;
  evidence_type: string;
  file_size: number;
  sha256_hash: string;
  uploaded_at: string;
  verification_status: string;
}

interface InvestigationsViewProps {
  caseTypes: string[];
  statusBreakdown: Record<string, number>;
  initialSelectedId: string | null;
  onClearInitialSelected: () => void;
  onDataMutated: () => Promise<void>;
}

const STATUS_OPTIONS = [
  { value: 'open', label: 'Open' },
  { value: 'in_progress', label: 'In Progress' },
  { value: 'under_review', label: 'Under Review' },
  { value: 'completed', label: 'Completed' },
  { value: 'archived', label: 'Archived' },
];

const STATUS_TEXT_COLOR: Record<string, string> = {
  open: 'text-blue-400',
  in_progress: 'text-amber-400',
  under_review: 'text-sky-300',
  completed: 'text-emerald-400',
  archived: 'text-slate-400',
};

function formatStatusLabel(value: string): string {
  const found = STATUS_OPTIONS.find((item) => item.value === value);
  return found ? found.label : value;
}

type SubView = 'list' | 'create' | 'detail';

export default function InvestigationsView({
  caseTypes,
  statusBreakdown,
  initialSelectedId,
  onClearInitialSelected,
  onDataMutated,
}: InvestigationsViewProps) {
  const [subView, setSubView] = useState<SubView>(initialSelectedId ? 'detail' : 'list');
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [listLoading, setListLoading] = useState<boolean>(true);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(null);

  // Filters
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [caseTypeFilter, setCaseTypeFilter] = useState('all');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');

  // Create Form State
  const [draftId, setDraftId] = useState('');
  const [newTitle, setNewTitle] = useState('');
  const [newInvestigator, setNewInvestigator] = useState('');
  const [newCaseType, setNewCaseType] = useState(caseTypes[0] || 'General Digital Forensics');
  const [newStatus, setNewStatus] = useState('open');
  const [newDescription, setNewDescription] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Detail State
  const [selectedId, setSelectedId] = useState<string | null>(initialSelectedId);
  const [detailCase, setDetailCase] = useState<InvestigationRecord | null>(null);
  const [detailAudits, setDetailAudits] = useState<AuditLogItem[]>([]);
  const [detailEvidence, setDetailEvidence] = useState<EvidenceRegistryItem[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);

  // Edit Form State
  const [editTitle, setEditTitle] = useState('');
  const [editInvestigator, setEditInvestigator] = useState('');
  const [editCaseType, setEditCaseType] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [targetStatus, setTargetStatus] = useState('open');
  const [statusReason, setStatusReason] = useState('');
  const [deleteConfirmId, setDeleteConfirmId] = useState('');

  const fetchInvestigations = useCallback(async () => {
    setListLoading(true);
    try {
      const params = new URLSearchParams();
      if (searchTerm.trim()) params.set('search', searchTerm.trim());
      if (statusFilter !== 'all') params.set('status', statusFilter);
      if (caseTypeFilter !== 'all') params.set('case_type', caseTypeFilter);
      if (dateFrom) params.set('date_from', dateFrom);
      if (dateTo) params.set('date_to', dateTo);

      const res = await fetch(`/api/investigations?${params.toString()}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to load investigations');
      }
      setInvestigations(data.investigations || []);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to load investigations.',
      });
    } finally {
      setListLoading(false);
    }
  }, [searchTerm, statusFilter, caseTypeFilter, dateFrom, dateTo]);

  const fetchGeneratedId = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations/generate-id');
      const data = await res.json();
      if (res.ok && data.investigation_id) {
        setDraftId(data.investigation_id);
      }
    } catch {
      // Leave current draft ID if transient error occurs
    }
  }, []);

  const fetchDetail = useCallback(async (id: string) => {
    setDetailLoading(true);
    try {
      const res = await fetch(`/api/investigations/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Investigation not found');
      }
      const inv = data.investigation as InvestigationRecord;
      setDetailCase(inv);
      setDetailAudits(data.audit_logs || []);
      setDetailEvidence(data.evidence_files || []);
      setEditTitle(inv.case_title);
      setEditInvestigator(inv.investigator_name);
      setEditCaseType(inv.case_type);
      setEditDescription(inv.case_description);
      setTargetStatus(inv.investigation_status);
      setStatusReason('');
      setDeleteConfirmId('');
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to load investigation details.',
      });
      setDetailCase(null);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchInvestigations();
  }, [fetchInvestigations]);

  useEffect(() => {
    if (subView === 'create' && !draftId) {
      void fetchGeneratedId();
    }
  }, [subView, draftId, fetchGeneratedId]);

  useEffect(() => {
    if (initialSelectedId) {
      setSelectedId(initialSelectedId);
      setSubView('detail');
      onClearInitialSelected();
    }
  }, [initialSelectedId, onClearInitialSelected]);

  useEffect(() => {
    if (subView === 'detail' && selectedId) {
      void fetchDetail(selectedId);
    }
  }, [subView, selectedId, fetchDetail]);

  const openDetail = (id: string) => {
    setFeedback(null);
    setSelectedId(id);
    setSubView('detail');
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (!newTitle.trim() || !newInvestigator.trim()) {
      setFeedback({ kind: 'error', message: 'Case title and investigator name are required.' });
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/investigations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: draftId || undefined,
          case_title: newTitle.trim(),
          investigator_name: newInvestigator.trim(),
          case_type: newCaseType,
          investigation_status: newStatus,
          case_description: newDescription.trim(),
          actor: newInvestigator.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to create investigation');
      }
      const created = data.investigation as InvestigationRecord;
      setNewTitle('');
      setNewInvestigator('');
      setNewDescription('');
      setNewStatus('open');
      setDraftId('');
      await Promise.all([fetchInvestigations(), onDataMutated()]);
      setFeedback({
        kind: 'success',
        message: `Investigation ${created.investigation_id} created and recorded in audit history.`,
      });
      setSelectedId(created.investigation_id);
      setSubView('detail');
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to save investigation.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdateDetails = async (e: FormEvent) => {
    e.preventDefault();
    if (!detailCase) return;
    setFeedback(null);
    setSubmitting(true);
    try {
      const res = await fetch(`/api/investigations/${encodeURIComponent(detailCase.investigation_id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_title: editTitle.trim(),
          investigator_name: editInvestigator.trim(),
          case_type: editCaseType,
          case_description: editDescription.trim(),
          actor: editInvestigator.trim() || detailCase.investigator_name,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update investigation');
      }
      await Promise.all([
        fetchDetail(detailCase.investigation_id),
        fetchInvestigations(),
        onDataMutated(),
      ]);
      setFeedback({
        kind: 'success',
        message: `Investigation ${detailCase.investigation_id} updated and logged.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to update investigation.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleStatusUpdate = async (e: FormEvent) => {
    e.preventDefault();
    if (!detailCase) return;
    setFeedback(null);
    setSubmitting(true);
    try {
      const res = await fetch(
        `/api/investigations/${encodeURIComponent(detailCase.investigation_id)}/status`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            investigation_status: targetStatus,
            reason: statusReason.trim(),
            actor: detailCase.investigator_name,
          }),
        }
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update status');
      }
      await Promise.all([
        fetchDetail(detailCase.investigation_id),
        fetchInvestigations(),
        onDataMutated(),
      ]);
      setFeedback({
        kind: 'success',
        message: `Status updated to ${formatStatusLabel(targetStatus)}.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to change status.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (e: FormEvent) => {
    e.preventDefault();
    if (!detailCase) return;
    setFeedback(null);
    setSubmitting(true);
    try {
      const res = await fetch(`/api/investigations/${encodeURIComponent(detailCase.investigation_id)}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          confirm_id: deleteConfirmId.trim(),
          actor: detailCase.investigator_name,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to delete investigation');
      }
      const removedId = detailCase.investigation_id;
      setDetailCase(null);
      setSelectedId(null);
      setSubView('list');
      await Promise.all([fetchInvestigations(), onDataMutated()]);
      setFeedback({
        kind: 'success',
        message: `Investigation ${removedId} permanently deleted and recorded in system audit logs.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to delete investigation.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const totalCount = Object.values(statusBreakdown).reduce((acc, n) => acc + n, 0);

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Investigation Management
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Create, search, filter, inspect, update, and audit forensic investigations backed by SQLite.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 rounded-lg bg-[#111B2E] border border-slate-800">
          <button
            type="button"
            onClick={() => {
              setFeedback(null);
              setSubView('list');
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              subView === 'list'
                ? 'bg-blue-600 text-white'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            All Investigations
          </button>
          <button
            type="button"
            onClick={() => {
              setFeedback(null);
              setSubView('create');
              if (!draftId) void fetchGeneratedId();
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              subView === 'create'
                ? 'bg-blue-600 text-white'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>New Investigation</span>
          </button>
          {selectedId && (
            <button
              type="button"
              onClick={() => {
                setFeedback(null);
                setSubView('detail');
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                subView === 'detail'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              Case Detail
            </button>
          )}
        </div>
      </section>

      <section aria-label="Investigation status breakdown" className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        {[
          { label: 'Total Cases', value: totalCount },
          { label: 'Open', value: statusBreakdown.open ?? 0 },
          { label: 'In Progress', value: statusBreakdown.in_progress ?? 0 },
          { label: 'Under Review', value: statusBreakdown.under_review ?? 0 },
          { label: 'Completed', value: statusBreakdown.completed ?? 0 },
        ].map((stat) => (
          <div
            key={stat.label}
            className="px-4 py-3.5 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1"
          >
            <div className="text-xs text-slate-400">{stat.label}</div>
            <div className="text-2xl font-semibold font-mono tabular-nums text-slate-50">
              {stat.value}
            </div>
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

      {subView === 'list' && (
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
                  placeholder="Search ID, title, investigator, description..."
                  aria-label="Search investigations"
                  className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>

              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by status"
                className="px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
              >
                <option value="all">All Statuses</option>
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>

              <select
                value={caseTypeFilter}
                onChange={(e) => setCaseTypeFilter(e.target.value)}
                aria-label="Filter by case type"
                className="px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
              >
                <option value="all">All Case Types</option>
                {caseTypes.map((ct) => (
                  <option key={ct} value={ct}>
                    {ct}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <label className="flex items-center gap-2 text-slate-400">
                <span>Created From</span>
                <input
                  type="date"
                  value={dateFrom}
                  onChange={(e) => setDateFrom(e.target.value)}
                  className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-800 text-slate-200 font-mono focus:outline-none focus:border-blue-500"
                />
              </label>
              <label className="flex items-center gap-2 text-slate-400">
                <span>Created To</span>
                <input
                  type="date"
                  value={dateTo}
                  onChange={(e) => setDateTo(e.target.value)}
                  className="px-2.5 py-1.5 rounded-md bg-[#0A1120] border border-slate-800 text-slate-200 font-mono focus:outline-none focus:border-blue-500"
                />
              </label>
              {(searchTerm || statusFilter !== 'all' || caseTypeFilter !== 'all' || dateFrom || dateTo) && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchTerm('');
                    setStatusFilter('all');
                    setCaseTypeFilter('all');
                    setDateFrom('');
                    setDateTo('');
                  }}
                  className="px-3 py-1.5 rounded-md border border-slate-700 text-slate-300 hover:text-white hover:border-slate-500 transition-colors"
                >
                  Reset Filters
                </button>
              )}
              <span className="ml-auto font-mono text-slate-400 tabular-nums">
                {investigations.length} matching records
              </span>
            </div>
          </div>

          <div className="overflow-x-auto">
            {listLoading ? (
              <div className="p-8 text-sm text-slate-400">Loading investigations from SQLite...</div>
            ) : investigations.length === 0 ? (
              <div className="p-10 text-center space-y-3">
                <p className="text-sm font-medium text-slate-200">No investigations found</p>
                <p className="text-xs text-slate-400 max-w-md mx-auto">
                  {totalCount === 0
                    ? 'Register your first forensic investigation to begin case tracking and audit logging.'
                    : 'Adjust your search keywords, status, case type, or creation date filters.'}
                </p>
                {totalCount === 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setSubView('create');
                      void fetchGeneratedId();
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white transition-colors"
                  >
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Create First Investigation</span>
                  </button>
                )}
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-3 px-4 font-medium">Investigation ID</th>
                    <th className="py-3 px-4 font-medium">Case Title</th>
                    <th className="py-3 px-4 font-medium">Investigator</th>
                    <th className="py-3 px-4 font-medium">Case Type</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 font-medium text-right">Evidence</th>
                    <th className="py-3 px-4 font-medium">Created (UTC)</th>
                    <th className="py-3 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {investigations.map((inv) => (
                    <tr key={inv.investigation_id} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-3 px-4 font-mono text-blue-300 whitespace-nowrap">
                        {inv.investigation_id}
                      </td>
                      <td className="py-3 px-4 text-slate-100 font-medium max-w-xs truncate">
                        {inv.case_title}
                      </td>
                      <td className="py-3 px-4 text-slate-300 whitespace-nowrap">
                        {inv.investigator_name}
                      </td>
                      <td className="py-3 px-4 text-slate-400 max-w-[180px] truncate">
                        {inv.case_type}
                      </td>
                      <td
                        className={`py-3 px-4 font-mono whitespace-nowrap ${
                          STATUS_TEXT_COLOR[inv.investigation_status] ?? 'text-slate-300'
                        }`}
                      >
                        {formatStatusLabel(inv.investigation_status)}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-300">
                        {inv.evidence_count}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {inv.created_at.slice(0, 19).replace('T', ' ')}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => openDetail(inv.investigation_id)}
                          className="text-blue-400 hover:text-blue-300 font-medium"
                        >
                          Open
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

      {subView === 'create' && (
        <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 max-w-3xl">
          <h2 className="text-base font-semibold text-slate-100">Create New Investigation</h2>
          <p className="mt-1 text-xs text-slate-400">
            All new investigations receive a collision-checked unique ID and an automatic creation entry
            in the audit log.
          </p>

          <form onSubmit={handleCreate} className="mt-6 space-y-5">
            <div className="space-y-1.5">
              <label htmlFor="draft-id" className="block text-xs font-medium text-slate-300">
                Investigation ID
              </label>
              <div className="flex items-center gap-2">
                <input
                  id="draft-id"
                  type="text"
                  value={draftId}
                  readOnly
                  className="flex-1 px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm font-mono text-blue-300"
                />
                <button
                  type="button"
                  onClick={() => void fetchGeneratedId()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 text-xs text-slate-200 hover:border-slate-500 whitespace-nowrap shrink-0"
                >
                  <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Regenerate ID</span>
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="case-title" className="block text-xs font-medium text-slate-300">
                Case Title *
              </label>
              <input
                id="case-title"
                type="text"
                required
                maxLength={200}
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g., Endpoint Clock Skew and NTFS $SI/$FN Examination"
                className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="investigator-name" className="block text-xs font-medium text-slate-300">
                  Investigator Name *
                </label>
                <input
                  id="investigator-name"
                  type="text"
                  required
                  maxLength={120}
                  value={newInvestigator}
                  onChange={(e) => setNewInvestigator(e.target.value)}
                  placeholder="Lead Forensic Analyst"
                  className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="case-type" className="block text-xs font-medium text-slate-300">
                  Case Type *
                </label>
                <select
                  id="case-type"
                  value={newCaseType}
                  onChange={(e) => setNewCaseType(e.target.value)}
                  className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                >
                  {caseTypes.map((ct) => (
                    <option key={ct} value={ct}>
                      {ct}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="initial-status" className="block text-xs font-medium text-slate-300">
                Initial Investigation Status *
              </label>
              <select
                id="initial-status"
                value={newStatus}
                onChange={(e) => setNewStatus(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
              >
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="case-description" className="block text-xs font-medium text-slate-300">
                Case Description
              </label>
              <textarea
                id="case-description"
                rows={4}
                maxLength={4000}
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
                placeholder="Document acquisition context, host system timezone notes, and primary temporal questions..."
                className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>

            <div className="flex items-center gap-3 pt-2">
              <button
                type="submit"
                disabled={submitting}
                className="px-5 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white transition-colors"
              >
                {submitting ? 'Saving...' : 'Save Investigation'}
              </button>
              <button
                type="button"
                onClick={() => setSubView('list')}
                className="px-4 py-2 rounded-md text-xs font-medium border border-slate-700 text-slate-300 hover:text-white"
              >
                Cancel
              </button>
            </div>
          </form>
        </section>
      )}

      {subView === 'detail' && (
        <div className="space-y-6">
          <button
            type="button"
            onClick={() => setSubView('list')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to All Investigations</span>
          </button>

          {detailLoading || !detailCase ? (
            <div className="p-8 rounded-lg border border-slate-800 bg-[#111B2E] text-sm text-slate-400">
              {detailLoading ? 'Loading investigation details...' : 'Select an investigation to view details.'}
            </div>
          ) : (
            <>
              <section className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="text-xs font-mono text-blue-400">
                      {detailCase.investigation_id} · {detailCase.case_type}
                    </div>
                    <h2 className="text-xl font-semibold text-slate-50">{detailCase.case_title}</h2>
                  </div>
                  <div
                    className={`text-sm font-mono font-medium ${
                      STATUS_TEXT_COLOR[detailCase.investigation_status] ?? 'text-slate-200'
                    }`}
                  >
                    {formatStatusLabel(detailCase.investigation_status)}
                  </div>
                </div>

                <div className="text-xs text-slate-400 flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span>Investigator: {detailCase.investigator_name}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">Created: {detailCase.created_at}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">Updated: {detailCase.updated_at}</span>
                </div>

                <p className="text-sm text-slate-300 leading-relaxed pt-2 border-t border-slate-800">
                  {detailCase.case_description || 'No case description recorded.'}
                </p>
              </section>

              <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <form
                  onSubmit={handleUpdateDetails}
                  className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-4"
                >
                  <h3 className="text-sm font-semibold text-slate-100">Update Investigation Information</h3>

                  <div className="space-y-1.5">
                    <label htmlFor="edit-title" className="block text-xs text-slate-400">
                      Case Title *
                    </label>
                    <input
                      id="edit-title"
                      type="text"
                      required
                      maxLength={200}
                      value={editTitle}
                      onChange={(e) => setEditTitle(e.target.value)}
                      className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <label htmlFor="edit-investigator" className="block text-xs text-slate-400">
                        Investigator Name *
                      </label>
                      <input
                        id="edit-investigator"
                        type="text"
                        required
                        maxLength={120}
                        value={editInvestigator}
                        onChange={(e) => setEditInvestigator(e.target.value)}
                        className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="edit-type" className="block text-xs text-slate-400">
                        Case Type
                      </label>
                      <select
                        id="edit-type"
                        value={editCaseType}
                        onChange={(e) => setEditCaseType(e.target.value)}
                        className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                      >
                        {caseTypes.map((ct) => (
                          <option key={ct} value={ct}>
                            {ct}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="edit-desc" className="block text-xs text-slate-400">
                      Case Description
                    </label>
                    <textarea
                      id="edit-desc"
                      rows={3}
                      maxLength={4000}
                      value={editDescription}
                      onChange={(e) => setEditDescription(e.target.value)}
                      className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="px-4 py-2 rounded-md text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white transition-colors"
                  >
                    Save Changes
                  </button>
                </form>

                <div className="space-y-6">
                  <form
                    onSubmit={handleStatusUpdate}
                    className="rounded-lg border border-slate-800 bg-[#111B2E] p-6 space-y-4"
                  >
                    <h3 className="text-sm font-semibold text-slate-100">Update Investigation Status</h3>
                    <div className="space-y-1.5">
                      <label htmlFor="target-status" className="block text-xs text-slate-400">
                        Investigation Status
                      </label>
                      <select
                        id="target-status"
                        value={targetStatus}
                        onChange={(e) => setTargetStatus(e.target.value)}
                        className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 focus:outline-none focus:border-blue-500"
                      >
                        {STATUS_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="space-y-1.5">
                      <label htmlFor="status-reason" className="block text-xs text-slate-400">
                        Transition Note (recorded in audit trail)
                      </label>
                      <input
                        id="status-reason"
                        type="text"
                        maxLength={300}
                        value={statusReason}
                        onChange={(e) => setStatusReason(e.target.value)}
                        placeholder="Optional reason for status transition"
                        className="w-full px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={submitting}
                      className="px-4 py-2 rounded-md text-xs font-medium border border-blue-500/60 text-blue-300 hover:bg-blue-600/15 transition-colors"
                    >
                      Update Status
                    </button>
                  </form>

                  <form
                    onSubmit={handleDelete}
                    className="rounded-lg border border-red-900/50 bg-[#111B2E] p-6 space-y-3"
                  >
                    <h3 className="text-sm font-semibold text-red-300">Delete Investigation</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Enter the exact Investigation ID{' '}
                      <span className="font-mono text-slate-200">{detailCase.investigation_id}</span>{' '}
                      to permanently delete this case.
                    </p>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={deleteConfirmId}
                        onChange={(e) => setDeleteConfirmId(e.target.value)}
                        placeholder={detailCase.investigation_id}
                        aria-label="Confirm investigation ID for deletion"
                        className="flex-1 px-3 py-2 rounded-md bg-[#0A1120] border border-slate-800 text-xs font-mono text-slate-100 focus:outline-none focus:border-red-500"
                      />
                      <button
                        type="submit"
                        disabled={submitting || deleteConfirmId.trim().toUpperCase() !== detailCase.investigation_id}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium bg-red-600/80 hover:bg-red-600 disabled:opacity-40 text-white whitespace-nowrap shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </button>
                    </div>
                  </form>
                </div>
              </section>

              <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">
                    Evidence Registry Foundation (Phase 3 Ready)
                  </h3>
                  <span className="text-xs font-mono text-slate-400 tabular-nums">
                    {detailEvidence.length} registered
                  </span>
                </div>
                <div className="p-5">
                  {detailEvidence.length === 0 ? (
                    <p className="text-xs text-slate-400">
                      No evidence files registered yet. The relational foreign-key schema is ready;
                      read-only evidence upload and SHA-256 verification will be implemented in Phase 3.
                    </p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 text-slate-400">
                            <th className="py-2 pr-4 font-medium">Evidence ID</th>
                            <th className="py-2 pr-4 font-medium">Filename</th>
                            <th className="py-2 pr-4 font-medium">Type</th>
                            <th className="py-2 pr-4 font-medium text-right">Size (bytes)</th>
                            <th className="py-2 pr-4 font-medium">SHA-256</th>
                            <th className="py-2 font-medium">Verification</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {detailEvidence.map((ev) => (
                            <tr key={ev.evidence_id}>
                              <td className="py-2.5 pr-4 font-mono text-blue-300">{ev.evidence_id}</td>
                              <td className="py-2.5 pr-4 text-slate-200">{ev.filename}</td>
                              <td className="py-2.5 pr-4 font-mono text-slate-400">{ev.evidence_type}</td>
                              <td className="py-2.5 pr-4 font-mono tabular-nums text-right text-slate-300">
                                {ev.file_size}
                              </td>
                              <td className="py-2.5 pr-4 font-mono text-slate-400">
                                {ev.sha256_hash.slice(0, 16)}...
                              </td>
                              <td className="py-2.5 font-mono text-slate-300">{ev.verification_status}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </section>

              <section className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">Investigation Audit History</h3>
                  <span className="text-xs font-mono text-slate-400 tabular-nums">
                    {detailAudits.length} entries
                  </span>
                </div>
                <div className="overflow-x-auto">
                  {detailAudits.length === 0 ? (
                    <div className="p-5 text-xs text-slate-400">No audit logs recorded yet.</div>
                  ) : (
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="py-2.5 px-5 font-medium">Timestamp (UTC)</th>
                          <th className="py-2.5 px-5 font-medium">Action</th>
                          <th className="py-2.5 px-5 font-medium">Description</th>
                          <th className="py-2.5 px-5 font-medium">Actor</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {detailAudits.map((entry) => (
                          <tr key={entry.log_id}>
                            <td className="py-2.5 px-5 font-mono text-slate-400 whitespace-nowrap">
                              {entry.timestamp}
                            </td>
                            <td className="py-2.5 px-5 font-mono text-blue-300 whitespace-nowrap">
                              {entry.action}
                            </td>
                            <td className="py-2.5 px-5 text-slate-200">{entry.description}</td>
                            <td className="py-2.5 px-5 text-slate-400 whitespace-nowrap">{entry.actor}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </section>
            </>
          )}
        </div>
      )}
    </div>
  );
}
