"""End-to-end Retrieval-Augmented Generation (RAG) Pipeline for ETA-Forensics Phase 10.

Aligned strictly with SQLite schema v10 (`knowledge_documents`, `knowledge_chunks`,
`knowledge_index_runs`, `knowledge_conversations`, `knowledge_messages`,
`knowledge_retrieval_logs`).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from database.db import DatabaseManager
from database.models import (
    KnowledgeDocumentRecord,
    KnowledgeIndexRunRecord,
    KnowledgeSecurityError,
    ValidationError,
    utc_now_iso,
)
from forensic_engine.evidence_hasher import ensure_confined_path
from forensic_engine.rag.answer_generator import (
    build_forensic_prompts,
    finalize_external_ai_answer,
    generate_insufficient_context_answer,
    generate_retrieval_only_answer,
    try_python_gemini_generation,
)
from forensic_engine.rag.chunking import ChunkingConfig, chunk_processed_document
from forensic_engine.rag.context_builder import BuiltContext, build_rag_context
from forensic_engine.rag.conversation_manager import ConversationManager
from forensic_engine.rag.document_loader import load_document_from_path
from forensic_engine.rag.document_processor import process_loaded_document
from forensic_engine.rag.embeddings import ForensicEmbeddingEngine
from forensic_engine.rag.knowledge_manager import KnowledgeManager
from forensic_engine.rag.retriever import ForensicRetriever, RetrievalFilters, RetrievalResult
from forensic_engine.rag.vector_store import ForensicVectorStore, INDEX_FORMAT_VERSION, VectorRecord


@dataclass
class PreparedChatTurn:
    """Intermediate payload produced by `prepare_turn` before optional external LLM call."""

    conversation_id: str
    user_message_id: str
    query: str
    effective_query: str
    mode: str
    investigation_id: Optional[str]
    retrieval: RetrievalResult
    built_context: BuiltContext
    system_prompt: str
    user_prompt: str
    can_call_external_ai: bool
    external_ai_authorized: bool
    privacy_notice: str
    fallback_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "conversation_id": self.conversation_id,
            "user_message_id": self.user_message_id,
            "query": self.query,
            "effective_query": self.effective_query,
            "mode": self.mode,
            "investigation_id": self.investigation_id,
            "insufficient_context": self.retrieval.insufficient_context,
            "can_call_external_ai": self.can_call_external_ai,
            "external_ai_authorized": self.external_ai_authorized,
            "privacy_notice": self.privacy_notice,
            "fallback_reason": self.fallback_reason,
            "system_prompt": self.system_prompt,
            "user_prompt": self.user_prompt,
            "retrieval": self.retrieval.to_dict(),
            "context_summary": self.built_context.to_dict(),
        }


class ForensicRAGPipeline:
    """Unified Phase 10 RAG pipeline coordinating indexing, retrieval, citations, and privacy."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        knowledge_docs_dir: Path,
        rag_index_dir: Path,
        embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2",
        gemini_model: str = "gemini-helium",
        default_chunk_size: int = 1000,
        default_chunk_overlap: int = 150,
        default_similarity_threshold: float = 0.18,
        max_doc_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        self.db_manager = db_manager
        self.knowledge_docs_dir = Path(knowledge_docs_dir).resolve()
        self.rag_index_dir = Path(rag_index_dir).resolve()
        self.gemini_model = gemini_model or "gemini-helium"
        self.default_chunk_config = ChunkingConfig(
            chunk_size=default_chunk_size,
            chunk_overlap=default_chunk_overlap,
        )
        self.default_similarity_threshold = float(default_similarity_threshold)

        self.knowledge_manager = KnowledgeManager(
            db_manager=db_manager,
            knowledge_docs_dir=self.knowledge_docs_dir,
            max_doc_bytes=max_doc_bytes,
        )
        self.conversation_manager = ConversationManager(db_manager=db_manager)
        self.embedding_engine = ForensicEmbeddingEngine(
            model_name=embedding_model,
            cache_dir=self.rag_index_dir / "embedding_cache",
        )
        self.vector_store = ForensicVectorStore(
            index_dir=self.rag_index_dir,
            embedding_model=self.embedding_engine.descriptor.model_name,
            embedding_model_version=self.embedding_engine.descriptor.model_version,
            dimension=self.embedding_engine.descriptor.dimension,
        )
        self.retriever = ForensicRetriever(
            db_manager=db_manager,
            embedding_engine=self.embedding_engine,
            vector_store=self.vector_store,
            default_threshold=self.default_similarity_threshold,
        )

    # ------------------------------------------------------------------
    # Indexing & Vector Store Lifecycle
    # ------------------------------------------------------------------
    def _index_single_document_to_records(
        self,
        doc: KnowledgeDocumentRecord,
        chunk_config: ChunkingConfig,
    ) -> List[VectorRecord]:
        stored_path = ensure_confined_path(self.knowledge_docs_dir, Path(doc.storage_path))
        loaded = load_document_from_path(
            file_path=stored_path,
            original_filename=doc.original_filename,
            max_bytes=self.knowledge_manager.max_doc_bytes,
        )
        if loaded.sha256_hash != doc.sha256_hash:
            raise KnowledgeSecurityError(
                f"SHA-256 integrity mismatch for knowledge document '{doc.document_id}' during indexing."
            )

        processed = process_loaded_document(
            loaded=loaded,
            document_id=doc.document_id,
            document_title=doc.document_title,
        )
        chunks = chunk_processed_document(
            processed=processed,
            config=chunk_config,
            access_scope=doc.access_scope,
            investigation_id=doc.investigation_id,
            category_slug=doc.category_slug,
            document_metadata={
                "author": doc.author,
                "publisher": doc.publisher,
                "publication_date": doc.publication_date,
                "source_url": doc.source_url,
                "document_type": doc.document_type,
                "document_version": doc.document_version,
                "reliability_tier": doc.reliability_tier,
                "verification_status": doc.verification_status,
            },
        )
        if not chunks:
            raise ValidationError(f"Document '{doc.document_id}' yielded zero indexable chunks.")

        vectors = self.embedding_engine.embed_texts([c.chunk_text for c in chunks], use_cache=True)

        now = utc_now_iso()
        with self.db_manager.connect() as conn:
            conn.execute("DELETE FROM knowledge_chunks WHERE document_id = ?", (doc.document_id,))
            for c in chunks:
                conn.execute(
                    """
                    INSERT INTO knowledge_chunks (
                        chunk_id, document_id, chunk_index, document_title, section_title,
                        page_number, source_location, content_hash, chunk_text, char_count,
                        token_estimate, access_scope, investigation_id, category_slug,
                        metadata_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c.chunk_id,
                        c.document_id,
                        c.chunk_index,
                        c.document_title,
                        c.section_title,
                        c.page_number,
                        c.source_location,
                        c.content_hash,
                        c.chunk_text,
                        c.char_count,
                        c.token_estimate,
                        c.access_scope,
                        c.investigation_id,
                        c.category_slug,
                        json.dumps(c.metadata),
                        c.created_at,
                    ),
                )
            conn.execute(
                """
                UPDATE knowledge_documents
                SET chunk_count = ?, index_status = 'indexed',
                    embedding_model = ?, embedding_model_version = ?,
                    index_version = ?, last_indexed_at = ?, updated_at = ?
                WHERE document_id = ?
                """,
                (
                    len(chunks),
                    self.embedding_engine.descriptor.model_name,
                    self.embedding_engine.descriptor.model_version,
                    INDEX_FORMAT_VERSION,
                    now,
                    now,
                    doc.document_id,
                ),
            )

        vec_records: List[VectorRecord] = []
        for c, vec in zip(chunks, vectors):
            vec_records.append(
                VectorRecord(
                    chunk_id=c.chunk_id,
                    document_id=doc.document_id,
                    vector=vec,
                    access_scope=doc.access_scope,
                    investigation_id=doc.investigation_id,
                    category_slug=doc.category_slug,
                    document_type=doc.document_type,
                    verification_status=doc.verification_status,
                    reliability_tier=doc.reliability_tier,
                    metadata={
                        "section_title": c.section_title,
                        "page_number": c.page_number,
                        "document_title": doc.document_title,
                    },
                )
            )
        return vec_records

    def index_documents(
        self,
        document_ids: Optional[Sequence[str]] = None,
        rebuild: bool = False,
        chunk_size: Optional[int] = None,
        chunk_overlap: Optional[int] = None,
        triggered_by: str = "Lead Investigator",
    ) -> KnowledgeIndexRunRecord:
        cfg = ChunkingConfig(
            chunk_size=int(chunk_size or self.default_chunk_config.chunk_size),
            chunk_overlap=int(
                self.default_chunk_config.chunk_overlap
                if chunk_overlap is None
                else chunk_overlap
            ),
        )
        cfg.validate()

        run_id = f"KIDX-{uuid.uuid4().hex[:10].upper()}"
        started_at = utc_now_iso()
        run_type = "full_rebuild" if rebuild else "incremental"

        with self.db_manager.connect() as conn:
            if rebuild:
                rows = conn.execute(
                    "SELECT * FROM knowledge_documents ORDER BY created_at ASC"
                ).fetchall()
            elif document_ids:
                placeholders = ",".join("?" for _ in document_ids)
                rows = conn.execute(
                    f"SELECT * FROM knowledge_documents WHERE document_id IN ({placeholders})",
                    tuple(document_ids),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM knowledge_documents
                    WHERE index_status != 'indexed'
                    ORDER BY created_at ASC
                    """
                ).fetchall()

        target_docs = [self.knowledge_manager._row_to_document(r) for r in rows]
        errors: List[str] = []
        processed_docs = 0
        all_new_vectors: List[VectorRecord] = []

        for doc in target_docs:
            try:
                vecs = self._index_single_document_to_records(doc, cfg)
                all_new_vectors.extend(vecs)
                processed_docs += 1
            except Exception as exc:
                errors.append(f"{doc.document_id} ({doc.document_title}): {exc}")
                with self.db_manager.connect() as conn:
                    conn.execute(
                        "UPDATE knowledge_documents SET index_status = 'failed', updated_at = ? WHERE document_id = ?",
                        (utc_now_iso(), doc.document_id),
                    )

        if rebuild:
            self.vector_store.rebuild(all_new_vectors, persist=True)
        else:
            for doc in target_docs:
                self.vector_store.delete_document(doc.document_id, persist=False)
            self.vector_store.add_vectors(all_new_vectors, persist=True)

        status = "completed" if not errors else ("completed_with_warnings" if processed_docs > 0 else "failed")
        completed_at = utc_now_iso()
        error_msg = "; ".join(errors)[:1000] if errors else ""

        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO knowledge_index_runs (
                    run_id, run_type, status, embedding_model, embedding_model_version,
                    embedding_backend, vector_dimension, vector_backend, index_version,
                    documents_processed, chunks_indexed, index_sha256, warnings_json,
                    error_message, actor, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    run_type,
                    status,
                    self.embedding_engine.descriptor.model_name,
                    self.embedding_engine.descriptor.model_version,
                    self.embedding_engine.descriptor.backend,
                    self.embedding_engine.descriptor.dimension,
                    self.vector_store.vector_backend,
                    INDEX_FORMAT_VERSION,
                    processed_docs,
                    len(all_new_vectors),
                    self.vector_store.index_sha256,
                    json.dumps(errors),
                    error_msg,
                    triggered_by,
                    started_at,
                    completed_at,
                ),
            )

        return KnowledgeIndexRunRecord(
            run_id=run_id,
            run_type=run_type,
            status=status,
            embedding_model=self.embedding_engine.descriptor.model_name,
            embedding_model_version=self.embedding_engine.descriptor.model_version,
            embedding_backend=self.embedding_engine.descriptor.backend,
            vector_dimension=self.embedding_engine.descriptor.dimension,
            vector_backend=self.vector_store.vector_backend,
            index_version=INDEX_FORMAT_VERSION,
            documents_processed=processed_docs,
            chunks_indexed=len(all_new_vectors),
            index_sha256=self.vector_store.index_sha256,
            warnings=errors,
            error_message=error_msg,
            actor=triggered_by,
            started_at=started_at,
            completed_at=completed_at,
        )

    def delete_document_safely(self, document_id: str) -> Dict[str, Any]:
        summary = self.knowledge_manager.delete_document_files_and_db(document_id)
        vectors_removed = self.vector_store.delete_document(document_id, persist=True)
        summary["vectors_removed"] = vectors_removed
        summary["index_sha256"] = self.vector_store.index_sha256
        return summary

    def get_index_status(self) -> Dict[str, Any]:
        integrity = self.vector_store.verify_integrity()
        with self.db_manager.connect() as conn:
            doc_counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_documents,
                    SUM(CASE WHEN index_status = 'indexed' THEN 1 ELSE 0 END) AS indexed_documents,
                    SUM(CASE WHEN index_status = 'pending' THEN 1 ELSE 0 END) AS pending_documents,
                    SUM(CASE WHEN index_status = 'failed' THEN 1 ELSE 0 END) AS failed_documents,
                    SUM(CASE WHEN verification_status = 'verified_authoritative' THEN 1 ELSE 0 END) AS verified_documents,
                    SUM(CASE WHEN access_scope = 'public_knowledge' THEN 1 ELSE 0 END) AS public_documents,
                    SUM(CASE WHEN access_scope = 'investigation_private' THEN 1 ELSE 0 END) AS private_documents
                FROM knowledge_documents
                """
            ).fetchone()
            chunk_total = conn.execute(
                "SELECT COUNT(*) AS cnt FROM knowledge_chunks"
            ).fetchone()["cnt"]
            conv_total = conn.execute(
                "SELECT COUNT(*) AS cnt FROM knowledge_conversations"
            ).fetchone()["cnt"]
            cat_total = conn.execute(
                "SELECT COUNT(*) AS cnt FROM knowledge_categories"
            ).fetchone()["cnt"]
            recent_runs = conn.execute(
                """
                SELECT * FROM knowledge_index_runs
                ORDER BY started_at DESC
                LIMIT 10
                """
            ).fetchall()

        runs_out = []
        for r in recent_runs:
            item = dict(r)
            item["notes"] = item.get("error_message") or f"Indexed {item.get('documents_processed', 0)} doc(s)."
            runs_out.append(item)

        return {
            "embedding": self.embedding_engine.descriptor.to_dict(),
            "vector_store": integrity,
            "counts": {
                "total_documents": int(doc_counts["total_documents"] or 0),
                "indexed_documents": int(doc_counts["indexed_documents"] or 0),
                "pending_documents": int(doc_counts["pending_documents"] or 0),
                "failed_documents": int(doc_counts["failed_documents"] or 0),
                "verified_documents": int(doc_counts["verified_documents"] or 0),
                "public_documents": int(doc_counts["public_documents"] or 0),
                "private_documents": int(doc_counts["private_documents"] or 0),
                "total_chunks": int(chunk_total or 0),
                "total_conversations": int(conv_total or 0),
                "total_categories": int(cat_total or 0),
            },
            "default_similarity_threshold": self.default_similarity_threshold,
            "default_chunk_size": self.default_chunk_config.chunk_size,
            "default_chunk_overlap": self.default_chunk_config.chunk_overlap,
            "gemini_model": self.gemini_model,
            "recent_runs": runs_out,
        }

    # ------------------------------------------------------------------
    # Grounded Chat
    # ------------------------------------------------------------------
    def _evaluate_privacy_policy(
        self,
        mode: str,
        investigation_id: Optional[str],
        allow_external_ai: bool,
        authorize_external_ai_for_case: bool,
        has_private_passages: bool,
    ) -> tuple[bool, str, Optional[str]]:
        if not allow_external_ai:
            return (
                False,
                "Local-only processing active: no documents or case data transmitted to external AI services.",
                None,
            )

        if mode == "investigation" or has_private_passages:
            if not authorize_external_ai_for_case:
                return (
                    False,
                    (
                        f"Privacy Safeguard Enforced: Investigation '{investigation_id}' context and "
                        "private documents were kept strictly local because explicit investigator "
                        "authorization to send case context to an external AI service was NOT granted."
                    ),
                    (
                        "External AI was blocked by privacy policy for Investigation Context Mode "
                        "without explicit case authorization; used local retrieval-only mode."
                    ),
                )
            return (
                True,
                (
                    f"Investigator explicitly authorized grounded Gemini synthesis for investigation "
                    f"'{investigation_id}'. Only retrieved excerpts are transmitted; original evidence "
                    "files remain read-only and local."
                ),
                None,
            )

        return (
            True,
            (
                "General Forensic Knowledge Mode: only public retrieved knowledge excerpts are sent "
                "to the server-side Gemini model; zero private investigation data is included."
            ),
            None,
        )

    def prepare_turn(
        self,
        query: str,
        mode: str = "general",
        investigation_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        top_k: int = 5,
        similarity_threshold: Optional[float] = None,
        category_slug: Optional[str] = None,
        document_type: Optional[str] = None,
        verification_status: Optional[str] = None,
        document_id: Optional[str] = None,
        include_private_docs: bool = False,
        allow_external_ai: bool = False,
        authorize_external_ai_for_case: bool = False,
        created_by: str = "Lead Investigator",
    ) -> PreparedChatTurn:
        cleaned_query = (query or "").strip()
        if not cleaned_query:
            raise ValidationError("Question cannot be empty.")

        mode_clean = (mode or "general").strip().lower()
        if mode_clean not in {"general", "investigation"}:
            raise ValidationError("mode must be 'general' or 'investigation'.")

        inv_id = investigation_id.strip() if investigation_id and investigation_id.strip() else None
        if mode_clean == "investigation" and not inv_id:
            raise ValidationError("investigation_id is required for Investigation Context Mode.")
        if mode_clean == "general":
            inv_id = None
            if include_private_docs:
                raise KnowledgeSecurityError(
                    "Private investigation documents cannot be included in General Forensic Knowledge Mode."
                )

        if conversation_id:
            conv, existing_msgs = self.conversation_manager.get_conversation_with_messages(
                conversation_id, include_messages=True
            )
            self.conversation_manager.validate_session_scope(conv, mode_clean, inv_id)
        else:
            conv = self.conversation_manager.create_conversation(
                title=cleaned_query[:80],
                mode=mode_clean,
                investigation_id=inv_id,
                created_by=created_by,
                external_ai_authorized=bool(
                    allow_external_ai and (mode_clean == "general" or authorize_external_ai_for_case)
                ),
                investigation_context_authorized=(mode_clean == "investigation"),
            )
            existing_msgs = []

        effective_query = self.conversation_manager.build_contextualized_query(
            cleaned_query, existing_msgs
        )
        user_msg = self.conversation_manager.append_message(
            conversation_id=conv.conversation_id,
            role="user",
            content=cleaned_query,
            mode=mode_clean,
            investigation_id=inv_id,
        )

        filters = RetrievalFilters(
            category_slug=category_slug or None,
            document_type=document_type or None,
            verification_status=verification_status or None,
            document_id=document_id or None,
            include_private_docs=bool(include_private_docs and mode_clean == "investigation"),
            investigation_id=inv_id,
        )
        retrieval = self.retriever.retrieve(
            query=cleaned_query,
            effective_query=effective_query,
            top_k=top_k,
            similarity_threshold=similarity_threshold,
            mode=mode_clean,
            filters=filters,
        )
        built_context = build_rag_context(retrieval)

        has_private = any(
            p.access_scope == "investigation_private"
            for p in (built_context.knowledge_passages + built_context.investigation_passages)
        )
        can_external, privacy_notice, fallback_reason = self._evaluate_privacy_policy(
            mode=mode_clean,
            investigation_id=inv_id,
            allow_external_ai=bool(allow_external_ai),
            authorize_external_ai_for_case=bool(authorize_external_ai_for_case),
            has_private_passages=has_private,
        )
        if retrieval.insufficient_context:
            can_external = False

        history_dicts = [{"role": m.role, "content": m.content} for m in existing_msgs[-4:]]
        sys_prompt, user_prompt = build_forensic_prompts(
            query=cleaned_query,
            built_context=built_context,
            mode=mode_clean,
            conversation_history=history_dicts,
            investigation_id=inv_id,
        )

        return PreparedChatTurn(
            conversation_id=conv.conversation_id,
            user_message_id=user_msg.message_id,
            query=cleaned_query,
            effective_query=effective_query,
            mode=mode_clean,
            investigation_id=inv_id,
            retrieval=retrieval,
            built_context=built_context,
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
            can_call_external_ai=can_external,
            external_ai_authorized=bool(
                allow_external_ai and (mode_clean == "general" or authorize_external_ai_for_case)
            ),
            privacy_notice=privacy_notice,
            fallback_reason=fallback_reason,
        )

    def finalize_turn(
        self,
        prepared: PreparedChatTurn,
        external_model_text: Optional[str] = None,
        external_model_name: Optional[str] = None,
        external_error: Optional[str] = None,
    ) -> Dict[str, Any]:
        if prepared.retrieval.insufficient_context:
            generated = generate_insufficient_context_answer(
                query=prepared.query,
                retrieval=prepared.retrieval,
                built_context=prepared.built_context,
                privacy_notice=prepared.privacy_notice,
                external_ai_authorized=prepared.external_ai_authorized,
            )
        elif external_model_text and prepared.can_call_external_ai:
            generated = finalize_external_ai_answer(
                raw_model_text=external_model_text,
                model_name=external_model_name or self.gemini_model,
                retrieval=prepared.retrieval,
                built_context=prepared.built_context,
                system_prompt=prepared.system_prompt,
                user_prompt=prepared.user_prompt,
                privacy_notice=prepared.privacy_notice,
                external_ai_authorized=prepared.external_ai_authorized,
            )
        else:
            reason = external_error or prepared.fallback_reason
            generated = generate_retrieval_only_answer(
                query=prepared.query,
                retrieval=prepared.retrieval,
                built_context=prepared.built_context,
                privacy_notice=prepared.privacy_notice,
                external_ai_authorized=prepared.external_ai_authorized,
                fallback_reason=reason,
            )

        verification_summary = {
            "mode": prepared.mode,
            "investigation_id": prepared.investigation_id,
            "threshold_used": prepared.retrieval.threshold_used,
            "top_k": prepared.retrieval.top_k,
            "knowledge_passages_count": len(prepared.built_context.knowledge_passages),
            "investigation_passages_count": len(prepared.built_context.investigation_passages),
            "duplicates_suppressed": prepared.retrieval.duplicates_suppressed,
            "conflicts_detected": len(prepared.built_context.conflicts),
            "all_citations_verified": generated.citation_report.all_citations_verified,
            "unverified_referenced_ids": generated.citation_report.unverified_referenced_ids,
            "warnings": generated.warnings,
            "elapsed_ms": round(prepared.retrieval.elapsed_ms, 2),
        }
        privacy_flags = {
            "external_ai_authorized": prepared.external_ai_authorized,
            "external_ai_used": generated.external_ai_used,
            "privacy_notice": generated.privacy_notice,
        }

        all_passages = prepared.retrieval.all_passages
        assistant_msg = self.conversation_manager.append_message(
            conversation_id=prepared.conversation_id,
            role="assistant",
            content=generated.answer_text,
            mode=prepared.mode,
            investigation_id=prepared.investigation_id,
            generation_mode=generated.generation_mode,
            model_used=generated.model_name,
            insufficient_context=prepared.retrieval.insufficient_context,
            has_conflicting_sources=bool(prepared.built_context.conflicts),
            citations=[c.to_dict() for c in generated.citation_report.citations],
            retrieved_chunks=[p.to_dict() for p in all_passages],
            verification_summary=verification_summary,
            privacy_flags=privacy_flags,
        )

        top_sim = max((p.combined_score for p in all_passages), default=None)
        log_id = self.conversation_manager.log_retrieval_audit(
            query_text=prepared.query,
            mode=prepared.mode,
            investigation_id=prepared.investigation_id,
            conversation_id=prepared.conversation_id,
            message_id=assistant_msg.message_id,
            top_k=prepared.retrieval.top_k,
            similarity_threshold=prepared.retrieval.threshold_used,
            filters=prepared.retrieval.filters_applied,
            retrieved_chunk_ids=[p.chunk_id for p in all_passages],
            retrieved_document_ids=[p.document_id for p in all_passages],
            top_similarity=top_sim,
            insufficient_context=prepared.retrieval.insufficient_context,
        )

        return {
            "conversation_id": prepared.conversation_id,
            "user_message_id": prepared.user_message_id,
            "assistant_message_id": assistant_msg.message_id,
            "retrieval_log_id": log_id,
            "mode": prepared.mode,
            "investigation_id": prepared.investigation_id,
            "query": prepared.query,
            "effective_query": prepared.effective_query,
            "insufficient_context": prepared.retrieval.insufficient_context,
            "answer": generated.to_dict(),
            "retrieval": prepared.retrieval.to_dict(),
            "context_summary": prepared.built_context.to_dict(),
            "created_at": assistant_msg.created_at,
        }

    def ask(
        self,
        query: str,
        mode: str = "general",
        investigation_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        top_k: int = 5,
        similarity_threshold: Optional[float] = None,
        category_slug: Optional[str] = None,
        document_type: Optional[str] = None,
        verification_status: Optional[str] = None,
        document_id: Optional[str] = None,
        include_private_docs: bool = False,
        allow_external_ai: bool = False,
        authorize_external_ai_for_case: bool = False,
        created_by: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        prepared = self.prepare_turn(
            query=query,
            mode=mode,
            investigation_id=investigation_id,
            conversation_id=conversation_id,
            top_k=top_k,
            similarity_threshold=similarity_threshold,
            category_slug=category_slug,
            document_type=document_type,
            verification_status=verification_status,
            document_id=document_id,
            include_private_docs=include_private_docs,
            allow_external_ai=allow_external_ai,
            authorize_external_ai_for_case=authorize_external_ai_for_case,
            created_by=created_by,
        )

        ext_text: Optional[str] = None
        ext_err: Optional[str] = None
        if prepared.can_call_external_ai and not prepared.retrieval.insufficient_context:
            ext_text, ext_err = try_python_gemini_generation(
                system_prompt=prepared.system_prompt,
                user_prompt=prepared.user_prompt,
                model_name=self.gemini_model,
            )

        return self.finalize_turn(
            prepared=prepared,
            external_model_text=ext_text,
            external_model_name=self.gemini_model if ext_text else None,
            external_error=ext_err,
        )
