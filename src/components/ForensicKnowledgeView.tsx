import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Database,
  FileText,
  Filter,
  FolderLock,
  Layers,
  Lock,
  MessageSquare,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';

interface ForensicKnowledgeViewProps {
  onDataMutated?: () => void;
}

interface KnowledgeCategory {
  category_id: string;
  slug: string;
  display_name: string;
  description: string;
  is_system_default: boolean;
  document_count: number;
}

interface KnowledgeDocument {
  document_id: string;
  title: string;
  original_filename: string;
  file_format: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  category_slug: string;
  document_type: string;
  reliability_tier: number;
  author: string | null;
  publisher: string | null;
  publication_date: string | null;
  source_url: string | null;
  document_version: string | null;
  verification_status: string;
  access_scope: string;
  investigation_id: string | null;
  page_count: number | null;
  chunk_count: number;
  index_status: string;
  uploaded_by: string;
  notes: string | null;
  uploaded_at: string;
  updated_at: string;
}

interface KnowledgeChunk {
  chunk_id: string;
  document_id: string;
  chunk_index: number;
  section_title: string;
  page_number: number | null;
  source_location: string;
  content_hash: string;
  chunk_text: string;
  char_count: number;
  token_estimate: number;
}

interface StructuredCitation {
  source_ref: string;
  source_kind: string;
  document_id: string;
  chunk_id: string;
  document_title: string;
  section_title: string;
  page_number: number | null;
  source_location: string;
  author: string | null;
  publisher: string | null;
  publication_date: string | null;
  source_url: string | null;
  verification_status: string;
  reliability_tier: number;
  similarity_score: number;
  supporting_passage: string;
  cited_in_answer: boolean;
  verified_in_retrieval: boolean;
}

interface RetrievedPassage {
  source_ref: string;
  source_kind: string;
  chunk_id: string;
  document_id: string;
  document_title: string;
  section_title: string;
  page_number: number | null;
  source_location: string;
  chunk_text: string;
  semantic_score: number;
  lexical_score: number;
  combined_score: number;
  reliability_tier: number;
  verification_status: string;
  document_type: string;
  category_slug: string;
  access_scope: string;
  investigation_id: string | null;
  prompt_injection_flagged: boolean;
}

interface SourceConflict {
  conflict_id: string;
  topic: string;
  source_a_ref: string;
  source_a_title: string;
  source_a_excerpt: string;
  source_b_ref: string;
  source_b_title: string;
  source_b_excerpt: string;
  description: string;
}

interface KnowledgeMessage {
  message_id: string;
  conversation_id: string;
  role: 'user' | 'assistant' | 'system';
  content: string;
  generation_mode: string | null;
  model_name: string | null;
  external_ai_used: boolean;
  insufficient_context: boolean;
  citations: StructuredCitation[];
  retrieval_summary: Record<string, unknown>;
  warnings: string[];
  created_at: string;
}

interface KnowledgeConversation {
  conversation_id: string;
  title: string;
  mode: 'general' | 'investigation';
  investigation_id: string | null;
  created_by: string;
  external_ai_authorized: boolean;
  message_count: number;
  created_at: string;
  updated_at: string;
  messages?: KnowledgeMessage[];
}

interface IndexStatusResponse {
  embedding: {
    model_name: string;
    model_version: string;
    backend: string;
    dimension: number;
    is_local: boolean;
  };
  vector_store: {
    exists: boolean;
    integrity_valid: boolean;
    model_compatible: boolean;
    vector_count: number;
    document_count: number;
    index_sha256: string;
    status: string;
    vector_backend?: string;
    updated_at?: string;
    error?: string;
  };
  counts: {
    total_documents: number;
    indexed_documents: number;
    pending_documents: number;
    failed_documents: number;
    verified_documents: number;
    public_documents: number;
    private_documents: number;
    total_chunks: number;
    total_conversations: number;
    total_categories: number;
  };
  default_similarity_threshold: number;
  default_chunk_size: number;
  default_chunk_overlap: number;
  external_ai_configured?: boolean;
  external_ai_model?: string;
  recent_runs: Array<{
    run_id: string;
    run_type: string;
    status: string;
    documents_processed: number;
    chunks_indexed: number;
    index_sha256: string;
    started_at: string;
    notes: string;
  }>;
}

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigation_status: string;
}

interface LastTurnAudit {
  passages: RetrievedPassage[];
  investigation_context_passages: RetrievedPassage[];
  citations: StructuredCitation[];
  conflicts: SourceConflict[];
  directly_supported: string[];
  reasonable_interpretations: string[];
  unsupported_information: string[];
  all_citations_verified: boolean;
  unverified_referenced_ids: string[];
  duplicates_suppressed: number;
  elapsed_ms: number;
  threshold_used: number;
  privacy_notice: string;
}

type WorkspaceTab = 'assistant' | 'library' | 'index';
type InspectorTab = 'citations' | 'chunks' | 'claims';

const DOCUMENT_TYPES: Record<string, string> = {
  forensic_procedure: 'Forensic Standard / Procedure (Tier 1)',
  official_os_filesystem_doc: 'Official OS / Filesystem Doc (Tier 1)',
  official_tool_doc: 'Official Forensic Tool Doc (Tier 2)',
  peer_reviewed_research: 'Peer-Reviewed Research Paper (Tier 2)',
  academic_publication: 'Academic Publication / Textbook (Tier 2)',
  technical_specification: 'Technical Specification / RFC (Tier 3)',
  technical_documentation: 'Technical Documentation (Tier 3)',
  uploaded_reference: 'Uploaded Technical Reference (Tier 4)',
};

const VERIFICATION_STATUSES: Record<string, string> = {
  verified_authoritative: 'Verified Authoritative',
  pending_review: 'Pending Review',
  unverified: 'Unverified',
  deprecated: 'Deprecated',
  rejected: 'Rejected',
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function ForensicKnowledgeView({ onDataMutated }: ForensicKnowledgeViewProps) {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('assistant');
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('citations');

  // Data state
  const [indexStatus, setIndexStatus] = useState<IndexStatusResponse | null>(null);
  const [categories, setCategories] = useState<KnowledgeCategory[]>([]);
  const [documents, setDocuments] = useState<KnowledgeDocument[]>([]);
  const [conversations, setConversations] = useState<KnowledgeConversation[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);

  // Active chat state
  const [chatMode, setChatMode] = useState<'general' | 'investigation'>('general');
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string>('');
  const [activeConversationId, setActiveConversationId] = useState<string | null>(null);
  const [messages, setMessages] = useState<KnowledgeMessage[]>([]);
  const [questionInput, setQuestionInput] = useState<string>('');
  const [sending, setSending] = useState<boolean>(false);

  // Privacy & retrieval controls
  const [includePrivateDocs, setIncludePrivateDocs] = useState<boolean>(false);
  const [allowExternalAi, setAllowExternalAi] = useState<boolean>(false);
  const [authorizeExternalAiForCase, setAuthorizeExternalAiForCase] = useState<boolean>(false);
  const [filterCategory, setFilterCategory] = useState<string>('');
  const [filterDocType, setFilterDocType] = useState<string>('');
  const [filterVerification, setFilterVerification] = useState<string>('');
  const [topK, setTopK] = useState<number>(5);
  const [threshold, setThreshold] = useState<number>(0.18);

  // Retrieval & Citation inspection
  const [lastTurnAudit, setLastTurnAudit] = useState<LastTurnAudit | null>(null);
  const [inspectedSource, setInspectedSource] = useState<Record<string, unknown> | null>(null);
  const [loadingSource, setLoadingSource] = useState<boolean>(false);

  // Library filters & upload state
  const [libSearch, setLibSearch] = useState<string>('');
  const [libCategory, setLibCategory] = useState<string>('');
  const [libScope, setLibScope] = useState<string>('all');
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadTitle, setUploadTitle] = useState<string>('');
  const [uploadCategory, setUploadCategory] = useState<string>('digital_forensics_fundamentals');
  const [uploadDocType, setUploadDocType] = useState<string>('uploaded_reference');
  const [uploadAuthor, setUploadAuthor] = useState<string>('');
  const [uploadPublisher, setUploadPublisher] = useState<string>('');
  const [uploadPubDate, setUploadPubDate] = useState<string>('');
  const [uploadSourceUrl, setUploadSourceUrl] = useState<string>('');
  const [uploadVersion, setUploadVersion] = useState<string>('');
  const [uploadVerification, setUploadVerification] = useState<string>('unverified');
  const [uploadScope, setUploadScope] = useState<'public_knowledge' | 'investigation_private'>('public_knowledge');
  const [uploadInvId, setUploadInvId] = useState<string>('');
  const [uploadNotes, setUploadNotes] = useState<string>('');
  const [autoIndexUpload, setAutoIndexUpload] = useState<boolean>(true);
  const [uploading, setUploading] = useState<boolean>(false);

  // Document detail modal/drawer state
  const [selectedDocDetail, setSelectedDocDetail] = useState<{
    document: KnowledgeDocument;
    integrity: Record<string, unknown>;
    chunks: KnowledgeChunk[];
  } | null>(null);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);

  // Index & category form state
  const [indexing, setIndexing] = useState<boolean>(false);
  const [newCatName, setNewCatName] = useState<string>('');
  const [newCatDesc, setNewCatDesc] = useState<string>('');

  // Feedback banners
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadAllMetadata = useCallback(async () => {
    try {
      const [statusRes, catRes, convRes, invRes] = await Promise.all([
        fetch('/api/knowledge/index/status'),
        fetch('/api/knowledge/categories'),
        fetch('/api/knowledge/conversations?limit=50'),
        fetch('/api/investigations'),
      ]);
      if (statusRes.ok) {
        setIndexStatus((await statusRes.json()) as IndexStatusResponse);
      }
      if (catRes.ok) {
        const cData = await catRes.json();
        setCategories((cData.categories || []) as KnowledgeCategory[]);
      }
      if (convRes.ok) {
        const cvData = await convRes.json();
        setConversations((cvData.conversations || []) as KnowledgeConversation[]);
      }
      if (invRes.ok) {
        const iData = await invRes.json();
        const list = (iData.investigations || []) as InvestigationOption[];
        setInvestigations(list);
        if (!selectedInvestigationId && list.length > 0) {
          setSelectedInvestigationId(list[0].investigation_id);
        }
        if (!uploadInvId && list.length > 0) {
          setUploadInvId(list[0].investigation_id);
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load RAG knowledge metadata.');
    }
  }, [selectedInvestigationId, uploadInvId]);

  const loadDocuments = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (libCategory) params.set('category_slug', libCategory);
      if (libSearch.trim()) params.set('search', libSearch.trim());
      if (libScope === 'public_knowledge' || libScope === 'investigation_private') {
        params.set('access_scope', libScope);
      } else if (libScope === 'all' && selectedInvestigationId) {
        params.set('investigation_id', selectedInvestigationId);
      }
      const res = await fetch(`/api/knowledge/documents?${params.toString()}`);
      const data = await res.json();
      if (res.ok) {
        setDocuments((data.documents || []) as KnowledgeDocument[]);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load knowledge documents.');
    }
  }, [libCategory, libScope, libSearch, selectedInvestigationId]);

  useEffect(() => {
    void loadAllMetadata();
  }, [loadAllMetadata]);

  useEffect(() => {
    void loadDocuments();
  }, [loadDocuments]);

  const openConversation = useCallback(async (conversationId: string) => {
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/knowledge/conversations/${encodeURIComponent(conversationId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to load conversation');
      const conv = data.conversation as KnowledgeConversation;
      setActiveConversationId(conv.conversation_id);
      setChatMode(conv.mode);
      if (conv.investigation_id) {
        setSelectedInvestigationId(conv.investigation_id);
      }
      const loadedMessages = conv.messages || [];
      setMessages(loadedMessages);
      const lastAssistant = [...loadedMessages].reverse().find((m) => m.role === 'assistant');
      if (lastAssistant) {
        setLastTurnAudit({
          passages: [],
          investigation_context_passages: [],
          citations: lastAssistant.citations || [],
          conflicts: [],
          directly_supported: [],
          reasonable_interpretations: [],
          unsupported_information: [],
          all_citations_verified: Boolean(lastAssistant.retrieval_summary?.all_citations_verified ?? true),
          unverified_referenced_ids: Array.isArray(lastAssistant.retrieval_summary?.unverified_referenced_ids)
            ? (lastAssistant.retrieval_summary.unverified_referenced_ids as string[])
            : [],
          duplicates_suppressed: Number(lastAssistant.retrieval_summary?.duplicates_suppressed ?? 0),
          elapsed_ms: Number(lastAssistant.retrieval_summary?.elapsed_ms ?? 0),
          threshold_used: Number(lastAssistant.retrieval_summary?.threshold_used ?? 0.18),
          privacy_notice: String(lastAssistant.retrieval_summary?.privacy_notice ?? ''),
        });
      } else {
        setLastTurnAudit(null);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load conversation.');
    }
  }, []);

  const handleStartNewConversation = (nextMode: 'general' | 'investigation') => {
    setActiveConversationId(null);
    setMessages([]);
    setLastTurnAudit(null);
    setInspectedSource(null);
    setChatMode(nextMode);
    if (nextMode === 'general') {
      setIncludePrivateDocs(false);
      setAuthorizeExternalAiForCase(false);
    }
  };

  const handleSendQuestion = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = questionInput.trim();
    if (!q || sending) return;
    if (chatMode === 'investigation' && !selectedInvestigationId) {
      setErrorMsg('Select an investigation before querying in Investigation Context Mode.');
      return;
    }

    setSending(true);
    setErrorMsg(null);
    setStatusMsg(null);

    try {
      const res = await fetch('/api/knowledge/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query: q,
          mode: chatMode,
          investigation_id: chatMode === 'investigation' ? selectedInvestigationId : undefined,
          conversation_id: activeConversationId || undefined,
          top_k: topK,
          similarity_threshold: threshold,
          category_slug: filterCategory || undefined,
          document_type: filterDocType || undefined,
          verification_status: filterVerification || undefined,
          include_private_docs: chatMode === 'investigation' && includePrivateDocs,
          allow_external_ai: allowExternalAi,
          authorize_external_ai_for_case: chatMode === 'investigation' && authorizeExternalAiForCase,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to execute RAG query.');
      }

      setQuestionInput('');
      setActiveConversationId(data.conversation_id as string);

      const userMsg: KnowledgeMessage = {
        message_id: data.user_message_id,
        conversation_id: data.conversation_id,
        role: 'user',
        content: q,
        generation_mode: null,
        model_name: null,
        external_ai_used: false,
        insufficient_context: false,
        citations: [],
        retrieval_summary: {},
        warnings: [],
        created_at: data.created_at,
      };
      const assistantMsg: KnowledgeMessage = {
        message_id: data.assistant_message_id,
        conversation_id: data.conversation_id,
        role: 'assistant',
        content: data.answer.answer_text,
        generation_mode: data.answer.generation_mode,
        model_name: data.answer.model_name,
        external_ai_used: Boolean(data.answer.external_ai_used),
        insufficient_context: Boolean(data.insufficient_context),
        citations: (data.answer.citations || []) as StructuredCitation[],
        retrieval_summary: {
          privacy_notice: data.answer.privacy_notice,
          all_citations_verified: data.answer.citation_validation?.all_citations_verified ?? true,
        },
        warnings: (data.answer.warnings || []) as string[],
        created_at: data.created_at,
      };

      setMessages((prev) => [...prev, userMsg, assistantMsg]);
      setLastTurnAudit({
        passages: (data.retrieval?.passages || []) as RetrievedPassage[],
        investigation_context_passages: (data.retrieval?.investigation_context_passages || []) as RetrievedPassage[],
        citations: (data.answer?.citations || []) as StructuredCitation[],
        conflicts: (data.context_summary?.conflicts || []) as SourceConflict[],
        directly_supported: (data.answer?.citation_validation?.directly_supported_statements || []) as string[],
        reasonable_interpretations: (data.answer?.citation_validation?.reasonable_interpretations || []) as string[],
        unsupported_information: (data.answer?.citation_validation?.unsupported_information || []) as string[],
        all_citations_verified: Boolean(data.answer?.citation_validation?.all_citations_verified ?? true),
        unverified_referenced_ids: (data.answer?.citation_validation?.unverified_referenced_ids || []) as string[],
        duplicates_suppressed: Number(data.retrieval?.duplicates_suppressed ?? 0),
        elapsed_ms: Number(data.retrieval?.elapsed_ms ?? 0),
        threshold_used: Number(data.retrieval?.threshold_used ?? threshold),
        privacy_notice: String(data.answer?.privacy_notice ?? ''),
      });

      void loadAllMetadata();
      onDataMutated?.();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Query failed.');
    } finally {
      setSending(false);
    }
  };

  const handleInspectSource = async (sourceId: string) => {
    if (!sourceId || sourceId.startsWith('CASE-')) return;
    setLoadingSource(true);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/knowledge/sources/${encodeURIComponent(sourceId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to inspect source.');
      setInspectedSource(data as Record<string, unknown>);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to inspect source chunk.');
    } finally {
      setLoadingSource(false);
    }
  };

  const handleUploadDocument = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile || uploading) return;
    if (uploadScope === 'investigation_private' && !uploadInvId) {
      setErrorMsg('Select an investigation for private investigation documentation.');
      return;
    }

    setUploading(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const buf = await uploadFile.arrayBuffer();
      const headers: Record<string, string> = {
        'Content-Type': 'application/octet-stream',
        'X-Original-Filename': encodeURIComponent(uploadFile.name),
        'X-Category-Slug': encodeURIComponent(uploadCategory),
        'X-Document-Type': encodeURIComponent(uploadDocType),
        'X-Verification-Status': encodeURIComponent(uploadVerification),
        'X-Access-Scope': encodeURIComponent(uploadScope),
        'X-Auto-Index': autoIndexUpload ? 'true' : 'false',
      };
      if (uploadTitle.trim()) headers['X-Doc-Title'] = encodeURIComponent(uploadTitle.trim());
      if (uploadAuthor.trim()) headers['X-Author'] = encodeURIComponent(uploadAuthor.trim());
      if (uploadPublisher.trim()) headers['X-Publisher'] = encodeURIComponent(uploadPublisher.trim());
      if (uploadPubDate.trim()) headers['X-Publication-Date'] = encodeURIComponent(uploadPubDate.trim());
      if (uploadSourceUrl.trim()) headers['X-Source-Url'] = encodeURIComponent(uploadSourceUrl.trim());
      if (uploadVersion.trim()) headers['X-Document-Version'] = encodeURIComponent(uploadVersion.trim());
      if (uploadNotes.trim()) headers['X-Notes'] = encodeURIComponent(uploadNotes.trim());
      if (uploadScope === 'investigation_private' && uploadInvId) {
        headers['X-Investigation-Id'] = encodeURIComponent(uploadInvId);
      }

      const res = await fetch('/api/knowledge/documents/upload', {
        method: 'POST',
        headers,
        body: buf,
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Document upload failed.');
      }

      const doc = data.document as KnowledgeDocument;
      setStatusMsg(
        `Registered '${doc.title}' (${doc.document_id}, SHA-256 ${doc.sha256_hash.slice(0, 12)}..., ${doc.chunk_count} chunks indexed).`
      );
      setUploadFile(null);
      setUploadTitle('');
      setUploadAuthor('');
      setUploadPublisher('');
      setUploadPubDate('');
      setUploadSourceUrl('');
      setUploadVersion('');
      setUploadNotes('');
      if (fileInputRef.current) fileInputRef.current.value = '';

      await Promise.all([loadAllMetadata(), loadDocuments()]);
      onDataMutated?.();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to upload document.');
    } finally {
      setUploading(false);
    }
  };

  const handleTriggerIndex = async (rebuild: boolean) => {
    setIndexing(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch('/api/knowledge/index', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rebuild }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Indexing failed.');
      setStatusMsg(
        `${rebuild ? 'Full index rebuild' : 'Incremental index'} completed (${data.index_run.documents_processed} docs, ${data.index_run.chunks_indexed} chunks).`
      );
      await Promise.all([loadAllMetadata(), loadDocuments()]);
      onDataMutated?.();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Indexing failed.');
    } finally {
      setIndexing(false);
    }
  };

  const handleOpenDocDetail = async (docId: string) => {
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/knowledge/documents/${encodeURIComponent(docId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to load document details.');
      setSelectedDocDetail(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load document details.');
    }
  };

  const handleToggleVerification = async (doc: KnowledgeDocument, nextStatus: string) => {
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/knowledge/documents/${encodeURIComponent(doc.document_id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verification_status: nextStatus }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to update verification status.');
      setStatusMsg(`Updated '${doc.title}' verification status to ${nextStatus}.`);
      await Promise.all([loadAllMetadata(), loadDocuments()]);
      if (selectedDocDetail?.document.document_id === doc.document_id) {
        void handleOpenDocDetail(doc.document_id);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update verification status.');
    }
  };

  const handleDeleteDocument = async (docId: string) => {
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/knowledge/documents/${encodeURIComponent(docId)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to delete document.');
      setDeleteConfirmId(null);
      if (selectedDocDetail?.document.document_id === docId) {
        setSelectedDocDetail(null);
      }
      setStatusMsg(
        `Safely removed document ${docId} (${data.chunks_deleted} chunks, ${data.vectors_removed} vectors purged).`
      );
      await Promise.all([loadAllMetadata(), loadDocuments()]);
      onDataMutated?.();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete document.');
    }
  };

  const handleDeleteConversation = async (convId: string) => {
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/knowledge/conversations/${encodeURIComponent(convId)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const d = await res.json();
        throw new Error(d.error || 'Failed to delete conversation.');
      }
      if (activeConversationId === convId) {
        handleStartNewConversation('general');
      }
      await loadAllMetadata();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete conversation.');
    }
  };

  const handleCreateCategory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCatName.trim()) return;
    setErrorMsg(null);
    try {
      const res = await fetch('/api/knowledge/categories', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ display_name: newCatName.trim(), description: newCatDesc.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to create category.');
      setNewCatName('');
      setNewCatDesc('');
      setStatusMsg(`Added knowledge category '${data.category.display_name}'.`);
      await loadAllMetadata();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create category.');
    }
  };

  const categoryNameMap = useMemo(() => {
    const map: Record<string, string> = {};
    for (const c of categories) map[c.slug] = c.display_name;
    return map;
  }, [categories]);

  const privacyBadgeText = useMemo(() => {
    if (!allowExternalAi) {
      return 'Local Retrieval-Only Mode · Zero External Transmission';
    }
    if (chatMode === 'investigation') {
      return authorizeExternalAiForCase
        ? `External Gemini Authorized for ${selectedInvestigationId || 'Case'}`
        : 'Case Privacy Guard Active · External AI Blocked Until Case Authorized';
    }
    return `External Gemini (${indexStatus?.external_ai_model || 'gemini-helium'}) · Public Knowledge Excerpts Only`;
  }, [allowExternalAi, authorizeExternalAiForCase, chatMode, indexStatus?.external_ai_model, selectedInvestigationId]);

  return (
    <div className="space-y-6">
      {/* Header & Workspace Mode Bar */}
      <section className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="text-xs font-mono text-blue-400">
            Phase 10 · Retrieval-Augmented Generation (RAG)
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Digital Forensic Knowledge Assistant
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Grounded, source-cited forensic assistant retrieving exclusively from indexed technical standards,
            research papers, and strictly isolated authorized case records.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {(
            [
              { id: 'assistant', label: 'Knowledge Chat & Citations', icon: MessageSquare },
              { id: 'library', label: 'Document Library', icon: BookOpen },
              { id: 'index', label: 'Index & Domains', icon: Database },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium border transition-colors ${
                  active
                    ? 'bg-blue-600/20 border-blue-500/60 text-blue-200'
                    : 'bg-[#111B2E] border-slate-800 text-slate-300 hover:bg-slate-800/70'
                }`}
              >
                <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Top Live Metrics Bar */}
      <section className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        {[
          {
            label: 'Indexed Documents',
            value: `${indexStatus?.counts.indexed_documents ?? 0} / ${indexStatus?.counts.total_documents ?? 0}`,
            sub: `${indexStatus?.counts.verified_documents ?? 0} verified`,
          },
          {
            label: 'Indexed Vector Chunks',
            value: String(indexStatus?.vector_store.vector_count ?? 0),
            sub: indexStatus?.vector_store.vector_backend || 'local cosine',
          },
          {
            label: 'Embedding Engine',
            value: indexStatus?.embedding.backend === 'sentence_transformers' ? 'Sentence-Transformers' : 'Local Semantic 384d',
            sub: `dim=${indexStatus?.embedding.dimension ?? 384} · local-only`,
          },
          {
            label: 'Index Integrity',
            value: indexStatus?.vector_store.integrity_valid ? 'SHA-256 Valid' : 'Check Needed',
            sub: indexStatus?.vector_store.index_sha256
              ? indexStatus.vector_store.index_sha256.slice(0, 12) + '...'
              : 'Empty index',
          },
          {
            label: 'Saved Conversations',
            value: String(indexStatus?.counts.total_conversations ?? 0),
            sub: `${indexStatus?.counts.total_categories ?? 15} forensic domains`,
          },
        ].map((card) => (
          <div key={card.label} className="p-4 rounded-lg border border-slate-800 bg-[#111B2E] space-y-1">
            <div className="text-[11px] text-slate-400">{card.label}</div>
            <div className="text-base font-semibold font-mono text-slate-100 truncate">{card.value}</div>
            <div className="text-[11px] font-mono text-slate-500 truncate">{card.sub}</div>
          </div>
        ))}
      </section>

      {/* Feedback Banners */}
      {errorMsg && (
        <div
          role="alert"
          className="p-3.5 rounded-lg border border-red-900/70 bg-red-950/35 text-xs text-red-200 flex items-center justify-between gap-3"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-red-400" />
            <span>{errorMsg}</span>
          </span>
          <button type="button" onClick={() => setErrorMsg(null)} className="text-red-300 hover:underline">
            Dismiss
          </button>
        </div>
      )}
      {statusMsg && (
        <div className="p-3.5 rounded-lg border border-emerald-900/70 bg-emerald-950/30 text-xs text-emerald-200 flex items-center justify-between gap-3">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>{statusMsg}</span>
          </span>
          <button type="button" onClick={() => setStatusMsg(null)} className="text-emerald-300 hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {/* TAB 1: FORENSIC CHAT ASSISTANT + RETRIEVAL INSPECTOR + CITATION VIEWER */}
      {activeTab === 'assistant' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left Rail: Sessions & Scope Controls */}
          <div className="xl:col-span-3 space-y-4">
            {/* Mode & Privacy Policy Card */}
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-4 space-y-3.5">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-blue-400" />
                  <span>Context & Privacy Policy</span>
                </h2>
              </div>

              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => handleStartNewConversation('general')}
                  className={`px-2.5 py-2 rounded text-[11px] font-medium border transition-colors ${
                    chatMode === 'general'
                      ? 'bg-blue-600/20 border-blue-500/60 text-blue-200'
                      : 'bg-[#0A1120] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  General Knowledge
                </button>
                <button
                  type="button"
                  onClick={() => handleStartNewConversation('investigation')}
                  className={`px-2.5 py-2 rounded text-[11px] font-medium border transition-colors ${
                    chatMode === 'investigation'
                      ? 'bg-amber-600/20 border-amber-500/60 text-amber-200'
                      : 'bg-[#0A1120] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Investigation Mode
                </button>
              </div>

              {chatMode === 'investigation' && (
                <div className="space-y-2 pt-1 border-t border-slate-800">
                  <label className="block text-[11px] text-amber-300 font-medium">
                    Authorized Investigation (Strictly Isolated)
                  </label>
                  <select
                    value={selectedInvestigationId}
                    onChange={(e) => {
                      setSelectedInvestigationId(e.target.value);
                      setActiveConversationId(null);
                      setMessages([]);
                    }}
                    className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
                  >
                    <option value="">-- Select Case --</option>
                    {investigations.map((inv) => (
                      <option key={inv.investigation_id} value={inv.investigation_id}>
                        {inv.investigation_id} · {inv.case_title}
                      </option>
                    ))}
                  </select>

                  <label className="flex items-start gap-2 text-[11px] text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={includePrivateDocs}
                      onChange={(e) => setIncludePrivateDocs(e.target.checked)}
                      className="mt-0.5 rounded border-slate-600"
                    />
                    <span>Include private documents uploaded specifically for this case</span>
                  </label>
                </div>
              )}

              <div className="space-y-2 pt-2 border-t border-slate-800">
                <label className="flex items-start gap-2 text-[11px] text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowExternalAi}
                    onChange={(e) => {
                      setAllowExternalAi(e.target.checked);
                      if (!e.target.checked) setAuthorizeExternalAiForCase(false);
                    }}
                    className="mt-0.5 rounded border-slate-600"
                  />
                  <span>
                    Enable server-side Gemini synthesis ({indexStatus?.external_ai_model || 'gemini-helium'})
                    {!indexStatus?.external_ai_configured && (
                      <span className="block text-[10px] text-slate-500">
                        (Fallback to local retrieval-only if key not configured)
                      </span>
                    )}
                  </span>
                </label>

                {allowExternalAi && chatMode === 'investigation' && (
                  <label className="flex items-start gap-2 p-2 rounded border border-amber-800/60 bg-amber-950/25 text-[11px] text-amber-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={authorizeExternalAiForCase}
                      onChange={(e) => setAuthorizeExternalAiForCase(e.target.checked)}
                      className="mt-0.5 rounded border-amber-600"
                    />
                    <span>
                      I explicitly authorize transmitting retrieved excerpts for{' '}
                      <strong className="font-mono">{selectedInvestigationId || 'selected case'}</strong> to Gemini.
                    </span>
                  </label>
                )}
              </div>

              <div className="p-2.5 rounded bg-[#0A1120] border border-slate-800 text-[11px] font-mono text-slate-300">
                {privacyBadgeText}
              </div>
            </div>

            {/* Retrieval Filters Card */}
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-4 space-y-2.5">
              <h2 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                <Filter className="w-3.5 h-3.5 text-slate-400" />
                <span>Retrieval Filters</span>
              </h2>
              <select
                value={filterCategory}
                onChange={(e) => setFilterCategory(e.target.value)}
                className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Forensic Categories</option>
                {categories.map((c) => (
                  <option key={c.slug} value={c.slug}>
                    {c.display_name} ({c.document_count})
                  </option>
                ))}
              </select>
              <select
                value={filterDocType}
                onChange={(e) => setFilterDocType(e.target.value)}
                className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">All Document Types</option>
                {Object.entries(DOCUMENT_TYPES).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
              <select
                value={filterVerification}
                onChange={(e) => setFilterVerification(e.target.value)}
                className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">Any Verification Status</option>
                {Object.entries(VERIFICATION_STATUSES).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
              <div className="grid grid-cols-2 gap-2 pt-1">
                <div>
                  <label className="block text-[10px] text-slate-400 mb-1">Top-K Chunks</label>
                  <input
                    type="number"
                    min={1}
                    max={12}
                    value={topK}
                    onChange={(e) => setTopK(Math.max(1, Math.min(12, Number(e.target.value) || 5)))}
                    className="w-full rounded bg-[#0A1120] border border-slate-700 px-2 py-1 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-slate-400 mb-1">Min Score</label>
                  <input
                    type="number"
                    min={0.05}
                    max={0.9}
                    step={0.02}
                    value={threshold}
                    onChange={(e) => setThreshold(Math.max(0.05, Math.min(0.9, Number(e.target.value) || 0.18)))}
                    className="w-full rounded bg-[#0A1120] border border-slate-700 px-2 py-1 text-xs font-mono text-slate-100"
                  />
                </div>
              </div>
            </div>

            {/* Conversation History */}
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-xs font-semibold text-slate-200">Conversations</h2>
                <button
                  type="button"
                  onClick={() => handleStartNewConversation(chatMode)}
                  className="inline-flex items-center gap-1 text-[11px] text-blue-400 hover:text-blue-300"
                >
                  <Plus className="w-3 h-3" />
                  New
                </button>
              </div>
              <div className="max-h-64 overflow-y-auto divide-y divide-slate-800/70">
                {conversations.length === 0 ? (
                  <p className="p-4 text-xs text-slate-500">No saved knowledge sessions yet.</p>
                ) : (
                  conversations.map((conv) => (
                    <div
                      key={conv.conversation_id}
                      className={`px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs hover:bg-slate-800/40 ${
                        activeConversationId === conv.conversation_id ? 'bg-blue-950/35' : ''
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => void openConversation(conv.conversation_id)}
                        className="text-left min-w-0 flex-1"
                      >
                        <div className="text-slate-200 truncate font-medium">{conv.title}</div>
                        <div className="text-[10px] font-mono text-slate-500 truncate">
                          {conv.mode === 'investigation' ? `CASE ${conv.investigation_id}` : 'GENERAL'} ·{' '}
                          {conv.message_count} msgs
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteConversation(conv.conversation_id)}
                        title="Delete conversation"
                        className="p-1 text-slate-500 hover:text-red-400 shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Center Column: Grounded Chat Stream */}
          <div className="xl:col-span-5 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col min-h-[620px]">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-xs font-semibold text-slate-100 flex items-center gap-2">
                  <Sparkles className="w-3.5 h-3.5 text-blue-400" />
                  <span>Grounded Forensic Assistant</span>
                </div>
                <div className="text-[11px] font-mono text-slate-500 truncate">
                  {activeConversationId ? `Session ${activeConversationId}` : 'New Session'} ·{' '}
                  {chatMode === 'investigation'
                    ? `Isolated Case: ${selectedInvestigationId || 'None'}`
                    : 'Public Forensic Knowledge Base'}
                </div>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-4">
              {messages.length === 0 ? (
                <div className="py-10 px-4 text-center space-y-4">
                  <BookOpen className="w-8 h-8 text-slate-600 mx-auto" />
                  <div className="space-y-1">
                    <p className="text-sm font-medium text-slate-200">
                      Ask a forensic methodology, artifact, or evidence question
                    </p>
                    <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                      Every answer is grounded strictly in retrieved passages from your indexed forensic
                      documents (and authorized case records when in Investigation Mode). If sufficient
                      evidence is absent, the assistant states so explicitly.
                    </p>
                  </div>
                  <div className="grid grid-cols-1 gap-2 max-w-md mx-auto text-left">
                    {[
                      'How do $STANDARD_INFORMATION and $FILE_NAME timestamps differ during NTFS timestomping?',
                      'Why can NTFS file tunneling create benign $SI vs $FN discrepancies?',
                      'What role does Windows Event ID 4616 play in time-anchor identification?',
                    ].map((prompt) => (
                      <button
                        key={prompt}
                        type="button"
                        onClick={() => setQuestionInput(prompt)}
                        className="p-2.5 rounded border border-slate-800 bg-[#0A1120] hover:border-blue-500/50 text-xs text-slate-300 transition-colors"
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                messages.map((msg) => (
                  <div
                    key={msg.message_id}
                    className={`rounded-lg p-3.5 text-xs leading-relaxed space-y-2.5 ${
                      msg.role === 'user'
                        ? 'bg-blue-950/35 border border-blue-800/50 ml-6'
                        : 'bg-[#0A1120] border border-slate-800 mr-2'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[10px] font-mono">
                      <span className={msg.role === 'user' ? 'text-blue-300 font-semibold' : 'text-emerald-300 font-semibold'}>
                        {msg.role === 'user' ? 'INVESTIGATOR' : 'ETA-FORENSICS RAG ASSISTANT'}
                      </span>
                      {msg.role === 'assistant' && (
                        <span className="text-slate-400">
                          {msg.generation_mode === 'gemini_rag'
                            ? `GEMINI RAG (${msg.model_name})`
                            : msg.generation_mode === 'insufficient_context'
                              ? 'INSUFFICIENT CONTEXT'
                              : 'LOCAL RETRIEVAL-ONLY'}
                        </span>
                      )}
                    </div>

                    <div className="whitespace-pre-wrap text-slate-200">{msg.content}</div>

                    {msg.warnings && msg.warnings.length > 0 && (
                      <div className="p-2 rounded bg-amber-950/30 border border-amber-800/50 text-[11px] text-amber-200 space-y-1">
                        {msg.warnings.map((w, idx) => (
                          <div key={idx}>• {w}</div>
                        ))}
                      </div>
                    )}

                    {msg.citations && msg.citations.length > 0 && (
                      <div className="pt-2 border-t border-slate-800/80 flex flex-wrap gap-1.5">
                        {msg.citations.map((cit) => (
                          <button
                            key={`${msg.message_id}-${cit.source_ref}`}
                            type="button"
                            onClick={() => {
                              setInspectorTab('citations');
                              void handleInspectSource(cit.chunk_id);
                            }}
                            className="px-2 py-1 rounded bg-[#111B2E] border border-slate-700 hover:border-blue-500 text-[10px] font-mono text-blue-300"
                            title={`${cit.document_title} — ${cit.section_title}`}
                          >
                            [{cit.source_ref}] {cit.document_title.slice(0, 28)}
                            {cit.page_number ? ` p.${cit.page_number}` : ''}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            <form onSubmit={(e) => void handleSendQuestion(e)} className="p-3 border-t border-slate-800 bg-[#0D1526]">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={questionInput}
                  onChange={(e) => setQuestionInput(e.target.value)}
                  placeholder={
                    chatMode === 'investigation'
                      ? `Ask about forensic standards & authorized case ${selectedInvestigationId || ''}...`
                      : 'Ask a grounded digital forensics question...'
                  }
                  className="flex-1 rounded-md bg-[#0A1120] border border-slate-700 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
                />
                <button
                  type="submit"
                  disabled={sending || !questionInput.trim()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white shrink-0"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>{sending ? 'Retrieving...' : 'Ask'}</span>
                </button>
              </div>
            </form>
          </div>

          {/* Right Column: Retrieval Inspector & Citation Viewer */}
          <div className="xl:col-span-4 rounded-lg border border-slate-800 bg-[#111B2E] flex flex-col min-h-[620px]">
            <div className="px-3 py-2.5 border-b border-slate-800 flex items-center gap-1.5">
              {(
                [
                  { id: 'citations', label: `Citations (${lastTurnAudit?.citations.length ?? 0})` },
                  {
                    id: 'chunks',
                    label: `Chunks (${(lastTurnAudit?.passages.length ?? 0) + (lastTurnAudit?.investigation_context_passages.length ?? 0)})`,
                  },
                  { id: 'claims', label: `Audit & Conflicts (${lastTurnAudit?.conflicts.length ?? 0})` },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setInspectorTab(t.id)}
                  className={`px-2.5 py-1.5 rounded text-[11px] font-medium transition-colors ${
                    inspectorTab === t.id
                      ? 'bg-blue-600/20 text-blue-200 border border-blue-500/50'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-3 text-xs">
              {!lastTurnAudit ? (
                <p className="text-slate-500 py-8 text-center">
                  Submit a query to inspect retrieved chunks, similarity scores, verified citations, and conflict audits.
                </p>
              ) : (
                <>
                  {lastTurnAudit.privacy_notice && (
                    <div className="p-2.5 rounded bg-[#0A1120] border border-slate-800 text-[11px] text-slate-300">
                      <span className="font-semibold text-blue-300">Privacy Status: </span>
                      {lastTurnAudit.privacy_notice}
                    </div>
                  )}

                  {inspectorTab === 'citations' && (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between text-[11px] font-mono">
                        <span className={lastTurnAudit.all_citations_verified ? 'text-emerald-400' : 'text-amber-400'}>
                          {lastTurnAudit.all_citations_verified
                            ? '✓ All inline citations verified in retrieval'
                            : `⚠ Unverified refs: ${lastTurnAudit.unverified_referenced_ids.join(', ')}`}
                        </span>
                        <span className="text-slate-500">{lastTurnAudit.elapsed_ms.toFixed(1)} ms</span>
                      </div>

                      {lastTurnAudit.citations.length === 0 ? (
                        <p className="text-slate-500">No verified citations for this turn.</p>
                      ) : (
                        lastTurnAudit.citations.map((cit) => (
                          <div
                            key={cit.chunk_id}
                            className="p-3 rounded border border-slate-800 bg-[#0A1120] space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-blue-300">[{cit.source_ref}]</span>
                              <span className="font-mono text-[10px] text-emerald-400">
                                score {cit.similarity_score.toFixed(3)} · {cit.verification_status}
                              </span>
                            </div>
                            <div className="font-medium text-slate-100">{cit.document_title}</div>
                            <div className="text-[11px] text-slate-400 font-mono">
                              {cit.section_title}
                              {cit.page_number !== null ? ` · Page ${cit.page_number}` : ''} · {cit.chunk_id}
                            </div>
                            {(cit.author || cit.publisher || cit.publication_date) && (
                              <div className="text-[11px] text-slate-400">
                                {[cit.author, cit.publisher, cit.publication_date].filter(Boolean).join(' · ')}
                              </div>
                            )}
                            <p className="text-[11px] text-slate-300 leading-relaxed border-l-2 border-slate-700 pl-2.5">
                              {cit.supporting_passage}
                            </p>
                            {!cit.chunk_id.startsWith('CASE-') && (
                              <button
                                type="button"
                                onClick={() => void handleInspectSource(cit.chunk_id)}
                                className="text-[11px] text-blue-400 hover:underline font-mono"
                              >
                                Inspect full chunk source →
                              </button>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {inspectorTab === 'chunks' && (
                    <div className="space-y-3">
                      <div className="text-[11px] font-mono text-slate-400">
                        Threshold: {lastTurnAudit.threshold_used.toFixed(2)} · Duplicates suppressed:{' '}
                        {lastTurnAudit.duplicates_suppressed}
                      </div>
                      {[...lastTurnAudit.passages, ...lastTurnAudit.investigation_context_passages].map((p) => (
                        <div key={p.chunk_id} className="p-3 rounded border border-slate-800 bg-[#0A1120] space-y-1.5">
                          <div className="flex items-center justify-between font-mono text-[10px]">
                            <span className="text-blue-300 font-semibold">
                              [{p.source_ref}] {p.chunk_id}
                            </span>
                            <span className="text-slate-400">
                              comb {p.combined_score.toFixed(3)} (sem {p.semantic_score.toFixed(2)} / lex{' '}
                              {p.lexical_score.toFixed(2)})
                            </span>
                          </div>
                          <div className="text-slate-200 font-medium">{p.document_title}</div>
                          <div className="text-[10px] font-mono text-slate-500">
                            {p.source_location} · Tier {p.reliability_tier} · {p.access_scope}
                          </div>
                          {p.prompt_injection_flagged && (
                            <div className="text-[10px] text-amber-300 font-mono">
                              ⚠ Instruction-like text quarantined as untrusted data
                            </div>
                          )}
                          <p className="text-[11px] text-slate-300 whitespace-pre-wrap max-h-40 overflow-y-auto">
                            {p.chunk_text}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}

                  {inspectorTab === 'claims' && (
                    <div className="space-y-3">
                      {lastTurnAudit.conflicts.length > 0 && (
                        <div className="p-3 rounded border border-amber-800/70 bg-amber-950/25 space-y-2">
                          <div className="text-xs font-semibold text-amber-300">
                            Conflicting Source Statements Detected ({lastTurnAudit.conflicts.length})
                          </div>
                          {lastTurnAudit.conflicts.map((c) => (
                            <div key={c.conflict_id} className="text-[11px] text-amber-100 space-y-1">
                              <div className="font-mono text-amber-300">
                                {c.conflict_id} · {c.topic}
                              </div>
                              <div>{c.description}</div>
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="p-3 rounded border border-slate-800 bg-[#0A1120] space-y-1.5">
                        <div className="font-semibold text-emerald-300">Directly Supported Statements</div>
                        {lastTurnAudit.directly_supported.length === 0 ? (
                          <p className="text-slate-500">None parsed for this turn.</p>
                        ) : (
                          <ul className="list-disc pl-4 space-y-1 text-slate-300">
                            {lastTurnAudit.directly_supported.map((s, i) => (
                              <li key={i}>{s}</li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="p-3 rounded border border-slate-800 bg-[#0A1120] space-y-1.5">
                        <div className="font-semibold text-blue-300">Reasonable Interpretations</div>
                        {lastTurnAudit.reasonable_interpretations.length === 0 ? (
                          <p className="text-slate-500">None recorded.</p>
                        ) : (
                          <ul className="list-disc pl-4 space-y-1 text-slate-300">
                            {lastTurnAudit.reasonable_interpretations.map((s, i) => (
                              <li key={i}>{s}</li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="p-3 rounded border border-slate-800 bg-[#0A1120] space-y-1.5">
                        <div className="font-semibold text-slate-300">Unsupported / Limitations</div>
                        <ul className="list-disc pl-4 space-y-1 text-slate-400">
                          {lastTurnAudit.unsupported_information.map((s, i) => (
                            <li key={i}>{s}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  )}

                  {/* Full Source Drawer */}
                  {loadingSource && <div className="text-[11px] text-blue-300">Loading source chunk...</div>}
                  {inspectedSource && (
                    <div className="p-3 rounded border border-blue-700/60 bg-blue-950/25 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-blue-200">
                          Verified Source Record: {String(inspectedSource.chunk_id || '')}
                        </span>
                        <button
                          type="button"
                          onClick={() => setInspectedSource(null)}
                          className="text-[11px] text-slate-400 hover:text-slate-200"
                        >
                          Close
                        </button>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400">
                        SHA-256: {String(inspectedSource.document_sha256 || '').slice(0, 24)}...
                      </div>
                      <div className="text-[11px] text-slate-200 whitespace-pre-wrap max-h-56 overflow-y-auto bg-[#0A1120] p-2.5 rounded border border-slate-800">
                        {String(inspectedSource.chunk_text || '')}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: TRUSTED DOCUMENT LIBRARY & UPLOAD */}
      {activeTab === 'library' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Upload Form */}
          <form
            onSubmit={(e) => void handleUploadDocument(e)}
            className="xl:col-span-4 rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-3.5"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <Upload className="w-4 h-4 text-blue-400" />
                <span>Ingest Forensic Document</span>
              </h2>
              <span className="text-[10px] font-mono text-slate-500">PDF · DOCX · MD · TXT · HTML</span>
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Document File (Max 25 MB)</label>
              <input
                ref={fileInputRef}
                type="file"
                accept=".pdf,.docx,.txt,.md,.markdown,.html,.htm"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                className="w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border-0 file:bg-slate-800 file:text-slate-200 hover:file:bg-slate-700"
                required
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Document Title (optional — auto-detected)</label>
              <input
                type="text"
                value={uploadTitle}
                onChange={(e) => setUploadTitle(e.target.value)}
                placeholder="e.g., NIST SP 800-86 Guide to Integrating Forensic Techniques"
                className="w-full rounded bg-[#0A1120] border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
              />
            </div>

            <div className="grid grid-cols-1 gap-2.5">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Forensic Knowledge Domain</label>
                <select
                  value={uploadCategory}
                  onChange={(e) => setUploadCategory(e.target.value)}
                  className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
                >
                  {categories.map((c) => (
                    <option key={c.slug} value={c.slug}>
                      {c.display_name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Source Classification & Reliability Tier</label>
                <select
                  value={uploadDocType}
                  onChange={(e) => setUploadDocType(e.target.value)}
                  className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
                >
                  {Object.entries(DOCUMENT_TYPES).map(([k, label]) => (
                    <option key={k} value={k}>
                      {label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Access Scope</label>
                <select
                  value={uploadScope}
                  onChange={(e) =>
                    setUploadScope(e.target.value as 'public_knowledge' | 'investigation_private')
                  }
                  className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
                >
                  <option value="public_knowledge">Public Knowledge Base</option>
                  <option value="investigation_private">Investigation Private</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Verification Status</label>
                <select
                  value={uploadVerification}
                  onChange={(e) => setUploadVerification(e.target.value)}
                  className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
                >
                  {Object.entries(VERIFICATION_STATUSES).map(([k, label]) => (
                    <option key={k} value={k}>
                      {label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {uploadScope === 'investigation_private' && (
              <div>
                <label className="block text-xs text-amber-300 mb-1">Target Investigation (Required)</label>
                <select
                  value={uploadInvId}
                  onChange={(e) => setUploadInvId(e.target.value)}
                  className="w-full rounded bg-[#0A1120] border border-amber-700/60 px-2.5 py-1.5 text-xs text-slate-100"
                  required
                >
                  <option value="">-- Select Case --</option>
                  {investigations.map((inv) => (
                    <option key={inv.investigation_id} value={inv.investigation_id}>
                      {inv.investigation_id} · {inv.case_title}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="grid grid-cols-2 gap-2.5">
              <input
                type="text"
                value={uploadAuthor}
                onChange={(e) => setUploadAuthor(e.target.value)}
                placeholder="Author (optional)"
                className="rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <input
                type="text"
                value={uploadPublisher}
                onChange={(e) => setUploadPublisher(e.target.value)}
                placeholder="Publisher / Body (optional)"
                className="rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <input
                type="text"
                value={uploadPubDate}
                onChange={(e) => setUploadPubDate(e.target.value)}
                placeholder="Date e.g. 2024 (optional)"
                className="rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
              />
              <input
                type="text"
                value={uploadVersion}
                onChange={(e) => setUploadVersion(e.target.value)}
                placeholder="Version (optional)"
                className="rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>

            <input
              type="url"
              value={uploadSourceUrl}
              onChange={(e) => setUploadSourceUrl(e.target.value)}
              placeholder="Authoritative Source URL https://... (optional)"
              className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
            />

            <textarea
              value={uploadNotes}
              onChange={(e) => setUploadNotes(e.target.value)}
              rows={2}
              placeholder="Curation notes (optional)"
              className="w-full rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-100"
            />

            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={autoIndexUpload}
                onChange={(e) => setAutoIndexUpload(e.target.checked)}
              />
              <span>Automatically chunk & index immediately after SHA-256 verification</span>
            </label>

            <button
              type="submit"
              disabled={uploading || !uploadFile}
              className="w-full py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white"
            >
              {uploading ? 'Validating, Hashing & Indexing...' : 'Upload & Register Document'}
            </button>
          </form>

          {/* Document Table & Detail Drawer */}
          <div className="xl:col-span-8 space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="p-4 border-b border-slate-800 flex flex-wrap items-center gap-2.5">
                <div className="relative flex-1 min-w-[200px]">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    type="text"
                    value={libSearch}
                    onChange={(e) => setLibSearch(e.target.value)}
                    placeholder="Search title, filename, author..."
                    className="w-full pl-8 pr-3 py-1.5 rounded bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                  />
                </div>
                <select
                  value={libCategory}
                  onChange={(e) => setLibCategory(e.target.value)}
                  className="rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
                >
                  <option value="">All Categories</option>
                  {categories.map((c) => (
                    <option key={c.slug} value={c.slug}>
                      {c.display_name}
                    </option>
                  ))}
                </select>
                <select
                  value={libScope}
                  onChange={(e) => setLibScope(e.target.value)}
                  className="rounded bg-[#0A1120] border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200"
                >
                  <option value="public_knowledge">Public Knowledge</option>
                  <option value="all">Public + Selected Case</option>
                  <option value="investigation_private">Private Case Docs</option>
                </select>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-4 font-medium">Document & SHA-256</th>
                      <th className="py-2.5 px-3 font-medium">Domain / Scope</th>
                      <th className="py-2.5 px-3 font-medium">Status</th>
                      <th className="py-2.5 px-3 font-medium text-right">Chunks</th>
                      <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {documents.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-8 px-4 text-center text-slate-500">
                          No forensic knowledge documents match the current filters. Upload authoritative PDFs,
                          DOCX, Markdown, TXT, or HTML references to populate the knowledge base.
                        </td>
                      </tr>
                    ) : (
                      documents.map((doc) => (
                        <tr key={doc.document_id} className="hover:bg-slate-800/30">
                          <td className="py-3 px-4">
                            <button
                              type="button"
                              onClick={() => void handleOpenDocDetail(doc.document_id)}
                              className="text-left group"
                            >
                              <div className="font-medium text-slate-100 group-hover:text-blue-300">
                                {doc.title}
                              </div>
                              <div className="text-[10px] font-mono text-slate-500">
                                {doc.document_id} · {doc.file_format.toUpperCase()} · {formatBytes(doc.file_size_bytes)} ·{' '}
                                {doc.sha256_hash.slice(0, 14)}...
                              </div>
                            </button>
                          </td>
                          <td className="py-3 px-3">
                            <div className="text-slate-300">
                              {categoryNameMap[doc.category_slug] || doc.category_slug}
                            </div>
                            <div className="text-[10px] font-mono text-slate-500 flex items-center gap-1">
                              {doc.access_scope === 'investigation_private' ? (
                                <>
                                  <FolderLock className="w-3 h-3 text-amber-400" />
                                  <span className="text-amber-300">Private ({doc.investigation_id})</span>
                                </>
                              ) : (
                                <span>Public · Tier {doc.reliability_tier}</span>
                              )}
                            </div>
                          </td>
                          <td className="py-3 px-3 font-mono text-[11px]">
                            <div
                              className={
                                doc.verification_status === 'verified_authoritative'
                                  ? 'text-emerald-400'
                                  : doc.verification_status === 'deprecated' ||
                                      doc.verification_status === 'rejected'
                                    ? 'text-red-400'
                                    : 'text-amber-300'
                              }
                            >
                              {VERIFICATION_STATUSES[doc.verification_status] || doc.verification_status}
                            </div>
                            <div className="text-[10px] text-slate-500">{doc.index_status}</div>
                          </td>
                          <td className="py-3 px-3 text-right font-mono text-slate-200 tabular-nums">
                            {doc.chunk_count}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                            <button
                              type="button"
                              onClick={() =>
                                void handleToggleVerification(
                                  doc,
                                  doc.verification_status === 'verified_authoritative'
                                    ? 'unverified'
                                    : 'verified_authoritative'
                                )
                              }
                              className="text-[11px] text-emerald-400 hover:underline"
                            >
                              {doc.verification_status === 'verified_authoritative'
                                ? 'Unverify'
                                : 'Verify'}
                            </button>
                            {deleteConfirmId === doc.document_id ? (
                              <span className="inline-flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => void handleDeleteDocument(doc.document_id)}
                                  className="text-[11px] text-red-400 font-semibold hover:underline"
                                >
                                  Confirm
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setDeleteConfirmId(null)}
                                  className="text-[11px] text-slate-400 hover:underline"
                                >
                                  Cancel
                                </button>
                              </span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setDeleteConfirmId(doc.document_id)}
                                className="text-[11px] text-red-400/80 hover:text-red-300"
                              >
                                Delete
                              </button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Document Preview & Chunks */}
            {selectedDocDetail && (
              <div className="rounded-lg border border-blue-800/50 bg-[#111B2E] p-5 space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                      <FileText className="w-4 h-4 text-blue-400" />
                      <span>{selectedDocDetail.document.title}</span>
                    </h3>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      {selectedDocDetail.document.document_id} · SHA-256: {selectedDocDetail.document.sha256_hash}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedDocDetail(null)}
                    className="text-xs text-slate-400 hover:text-slate-200"
                  >
                    Close
                  </button>
                </div>

                <div className="p-2.5 rounded bg-[#0A1120] border border-slate-800 text-xs flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <ShieldCheck
                      className={`w-4 h-4 ${
                        selectedDocDetail.integrity.integrity_valid ? 'text-emerald-400' : 'text-red-400'
                      }`}
                    />
                    <span className="text-slate-200">{String(selectedDocDetail.integrity.message || '')}</span>
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {selectedDocDetail.chunks.length} chunks
                  </span>
                </div>

                <div className="max-h-72 overflow-y-auto space-y-2">
                  {selectedDocDetail.chunks.map((chk) => (
                    <div key={chk.chunk_id} className="p-3 rounded bg-[#0A1120] border border-slate-800 space-y-1">
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                        <span className="text-blue-300">
                          {chk.chunk_id} · #{chk.chunk_index + 1} · {chk.section_title}
                        </span>
                        <span>
                          {chk.page_number !== null ? `Page ${chk.page_number} · ` : ''}
                          {chk.char_count} chars
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 whitespace-pre-wrap">{chk.chunk_text}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: VECTOR INDEX OPERATIONS & 15 FORENSIC DOMAINS */}
      {activeTab === 'index' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Layers className="w-4 h-4 text-blue-400" />
                  <span>Vector Index Controls</span>
                </h2>
              </div>

              <dl className="divide-y divide-slate-800/70 text-xs">
                {[
                  ['Embedding Model', indexStatus?.embedding.model_name || '—'],
                  ['Model Version', indexStatus?.embedding.model_version || '—'],
                  ['Vector Backend', indexStatus?.vector_store.vector_backend || 'pure_python_cosine_v1'],
                  ['Index Status', indexStatus?.vector_store.status || 'empty'],
                  ['Index SHA-256', indexStatus?.vector_store.index_sha256 || 'Not built yet'],
                  ['Chunking Defaults', `${indexStatus?.default_chunk_size ?? 1000} chars / ${indexStatus?.default_chunk_overlap ?? 150} overlap`],
                ].map(([k, v]) => (
                  <div key={k} className="py-2.5 flex items-center justify-between gap-3">
                    <dt className="text-slate-400">{k}</dt>
                    <dd className="font-mono text-slate-200 truncate max-w-[65%]">{v}</dd>
                  </div>
                ))}
              </dl>

              <div className="flex gap-2.5 pt-2">
                <button
                  type="button"
                  disabled={indexing}
                  onClick={() => void handleTriggerIndex(false)}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${indexing ? 'animate-spin' : ''}`} />
                  <span>Index Pending</span>
                </button>
                <button
                  type="button"
                  disabled={indexing}
                  onClick={() => void handleTriggerIndex(true)}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-xs font-medium text-slate-200 border border-slate-700"
                >
                  <Database className="w-3.5 h-3.5" />
                  <span>Rebuild Full Index</span>
                </button>
              </div>
            </div>

            <form
              onSubmit={(e) => void handleCreateCategory(e)}
              className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-3"
            >
              <h2 className="text-sm font-semibold text-slate-100">Add Custom Forensic Category</h2>
              <input
                type="text"
                value={newCatName}
                onChange={(e) => setNewCatName(e.target.value)}
                placeholder="Category display name"
                className="w-full rounded bg-[#0A1120] border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
                required
              />
              <input
                type="text"
                value={newCatDesc}
                onChange={(e) => setNewCatDesc(e.target.value)}
                placeholder="Brief domain description"
                className="w-full rounded bg-[#0A1120] border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
              />
              <button
                type="submit"
                className="px-4 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white"
              >
                Add Category
              </button>
            </form>
          </div>

          <div className="lg:col-span-7 space-y-4">
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Supported Forensic Knowledge Domains</h2>
                <span className="text-xs font-mono text-slate-400">{categories.length} categories</span>
              </div>
              <div className="divide-y divide-slate-800/70 max-h-80 overflow-y-auto">
                {categories.map((cat) => (
                  <div key={cat.category_id} className="px-5 py-2.5 flex items-center justify-between gap-4 text-xs">
                    <div>
                      <div className="font-medium text-slate-200">{cat.display_name}</div>
                      <div className="text-[11px] text-slate-400">{cat.description}</div>
                    </div>
                    <span className="font-mono text-slate-300 shrink-0">{cat.document_count} docs</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800">
                <h2 className="text-sm font-semibold text-slate-100">Recent Indexing Runs</h2>
              </div>
              <div className="divide-y divide-slate-800/70 text-xs">
                {(indexStatus?.recent_runs || []).length === 0 ? (
                  <p className="p-4 text-slate-500">No indexing runs recorded yet.</p>
                ) : (
                  (indexStatus?.recent_runs || []).map((run) => (
                    <div key={run.run_id} className="px-5 py-3 flex items-center justify-between gap-3">
                      <div>
                        <div className="font-mono text-slate-200">
                          {run.run_id} · {run.run_type} ({run.status})
                        </div>
                        <div className="text-[11px] text-slate-400">{run.notes}</div>
                      </div>
                      <div className="text-right font-mono text-[11px] text-slate-400 shrink-0">
                        <div>
                          {run.documents_processed} docs / {run.chunks_indexed} chunks
                        </div>
                        <div className="text-[10px] text-slate-500">{run.started_at}</div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
