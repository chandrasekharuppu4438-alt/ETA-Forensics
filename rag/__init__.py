"""Retrieval-Augmented Generation (RAG) and Gemini explanation pipeline (Phases 10-11).

Re-exports the Phase 10 `forensic_engine.rag` package for top-level compatibility.
"""

from forensic_engine.rag import (
    BuiltContext,
    ChunkingConfig,
    CitationValidationReport,
    ConversationManager,
    EmbeddingCompatibilityError,
    ForensicEmbeddingEngine,
    ForensicRAGPipeline,
    ForensicRetriever,
    ForensicVectorStore,
    GeneratedAnswer,
    KnowledgeManager,
    LoadedDocumentContent,
    PreparedChatTurn,
    RetrievalFilters,
    RetrievalResult,
    RetrievedPassage,
    SourceConflict,
    StructuredCitation,
)

__all__ = [
    "BuiltContext",
    "ChunkingConfig",
    "CitationValidationReport",
    "ConversationManager",
    "EmbeddingCompatibilityError",
    "ForensicEmbeddingEngine",
    "ForensicRAGPipeline",
    "ForensicRetriever",
    "ForensicVectorStore",
    "GeneratedAnswer",
    "KnowledgeManager",
    "LoadedDocumentContent",
    "PreparedChatTurn",
    "RetrievalFilters",
    "RetrievalResult",
    "RetrievedPassage",
    "SourceConflict",
    "StructuredCitation",
]
