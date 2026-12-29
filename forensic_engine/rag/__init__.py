"""ETA-Forensics Phase 10 Retrieval-Augmented Generation (RAG) Package."""

from __future__ import annotations

from forensic_engine.rag.answer_generator import (
    FORENSIC_SYSTEM_INSTRUCTION,
    GeneratedAnswer,
    build_forensic_prompts,
    finalize_external_ai_answer,
    generate_insufficient_context_answer,
    generate_retrieval_only_answer,
)
from forensic_engine.rag.chunking import ChunkingConfig, chunk_processed_document
from forensic_engine.rag.citation_manager import (
    CitationValidationReport,
    StructuredCitation,
    build_citation_from_passage,
    extract_referenced_source_ids,
    validate_and_build_citations,
)
from forensic_engine.rag.context_builder import (
    BuiltContext,
    SourceConflict,
    build_rag_context,
    detect_source_conflicts,
)
from forensic_engine.rag.conversation_manager import ConversationManager
from forensic_engine.rag.document_loader import (
    ExtractedBlock,
    LoadedDocumentContent,
    detect_knowledge_format,
    load_document_from_bytes,
    load_document_from_path,
    store_knowledge_document_readonly,
    validate_knowledge_document_bytes,
)
from forensic_engine.rag.document_processor import (
    ProcessedDocument,
    ProcessedSection,
    detect_prompt_injection_markers,
    process_loaded_document,
)
from forensic_engine.rag.embeddings import (
    EmbeddingCompatibilityError,
    EmbeddingModelDescriptor,
    ForensicEmbeddingEngine,
)
from forensic_engine.rag.knowledge_manager import KnowledgeManager
from forensic_engine.rag.rag_pipeline import ForensicRAGPipeline, PreparedChatTurn
from forensic_engine.rag.retriever import (
    ForensicRetriever,
    RetrievalFilters,
    RetrievalResult,
    RetrievedPassage,
)
from forensic_engine.rag.vector_store import (
    FAISS_AVAILABLE,
    ForensicVectorStore,
    VectorRecord,
    VectorSearchHit,
)

__all__ = [
    "BuiltContext",
    "ChunkingConfig",
    "CitationValidationReport",
    "ConversationManager",
    "EmbeddingCompatibilityError",
    "EmbeddingModelDescriptor",
    "ExtractedBlock",
    "FAISS_AVAILABLE",
    "FORENSIC_SYSTEM_INSTRUCTION",
    "ForensicEmbeddingEngine",
    "ForensicRAGPipeline",
    "ForensicRetriever",
    "ForensicVectorStore",
    "GeneratedAnswer",
    "KnowledgeManager",
    "LoadedDocumentContent",
    "PreparedChatTurn",
    "ProcessedDocument",
    "ProcessedSection",
    "RetrievalFilters",
    "RetrievalResult",
    "RetrievedPassage",
    "SourceConflict",
    "StructuredCitation",
    "VectorRecord",
    "VectorSearchHit",
    "build_citation_from_passage",
    "build_forensic_prompts",
    "build_rag_context",
    "chunk_processed_document",
    "detect_knowledge_format",
    "detect_prompt_injection_markers",
    "detect_source_conflicts",
    "extract_referenced_source_ids",
    "finalize_external_ai_answer",
    "generate_insufficient_context_answer",
    "generate_retrieval_only_answer",
    "load_document_from_bytes",
    "load_document_from_path",
    "process_loaded_document",
    "store_knowledge_document_readonly",
    "validate_and_build_citations",
    "validate_knowledge_document_bytes",
]
