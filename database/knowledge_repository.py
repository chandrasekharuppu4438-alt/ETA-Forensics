"""Phase 10 SQLite + RAG Knowledge Repository facade with audit logging.

Aligned strictly with SQLite schema v10 (`audit_logs` + 7 Phase 10 RAG tables).
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from config.settings import get_settings
from database.db import DatabaseManager, get_database_manager
from database.models import (
    KNOWLEDGE_ACCESS_SCOPE_LABELS,
    KNOWLEDGE_CHAT_MODE_LABELS,
    KNOWLEDGE_DOCUMENT_TYPE_LABELS,
    KNOWLEDGE_INDEX_STATUS_LABELS,
    KNOWLEDGE_RELIABILITY_TIERS,
    KNOWLEDGE_VERIFICATION_STATUS_LABELS,
    KnowledgeDocumentRecord,
    KnowledgeSecurityError,
    SUPPORTED_KNOWLEDGE_FORMATS,
    ValidationError,
    utc_now_iso,
)
from forensic_engine.evidence_hasher import ensure_confined_path
from forensic_engine.rag.context_builder import BuiltContext, SourceConflict
from forensic_engine.rag.rag_pipeline import ForensicRAGPipeline, PreparedChatTurn
from forensic_engine.rag.retriever import RetrievalResult, RetrievedPassage


def _serialize_doc(doc: KnowledgeDocumentRecord) -> Dict[str, Any]:
    """Serializes KnowledgeDocumentRecord with zero internal path exposure."""
    d = doc.to_dict(include_internal_path=False)
    d["title"] = doc.document_title
    d["page_count"] = doc.metadata.get("page_count")
    d["notes"] = doc.metadata.get("notes")
    d["uploaded_at"] = doc.created_at
    return d


class KnowledgeRepository:
    """High-level repository for Phase 10 RAG knowledge documents, indexing, and chat."""

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        knowledge_docs_dir: Optional[Path] = None,
        rag_index_dir: Optional[Path] = None,
        embedding_model: Optional[str] = None,
        gemini_model: Optional[str] = None,
        max_doc_bytes: Optional[int] = None,
    ) -> None:
        settings = get_settings()
        settings.ensure_directories()
        self.db_manager = db_manager or get_database_manager()
        self.db_manager.initialize()

        self.knowledge_docs_dir = Path(knowledge_docs_dir or settings.knowledge_docs_dir).resolve()
        self.rag_index_dir = Path(rag_index_dir or settings.rag_index_dir).resolve()
        self.knowledge_docs_dir.mkdir(parents=True, exist_ok=True)
        self.rag_index_dir.mkdir(parents=True, exist_ok=True)
        self._turn_cache_dir = self.rag_index_dir / "_turn_cache"
        self._turn_cache_dir.mkdir(parents=True, exist_ok=True)

        self.pipeline = ForensicRAGPipeline(
            db_manager=self.db_manager,
            knowledge_docs_dir=self.knowledge_docs_dir,
            rag_index_dir=self.rag_index_dir,
            embedding_model=embedding_model or settings.embedding_model,
            gemini_model=gemini_model or settings.gemini_model,
            default_chunk_size=settings.rag_chunk_size,
            default_chunk_overlap=settings.rag_chunk_overlap,
            default_similarity_threshold=settings.rag_similarity_threshold,
            max_doc_bytes=int(max_doc_bytes or settings.max_knowledge_doc_bytes),
        )

    def _write_audit_log(
        self,
        action: str,
        actor: str,
        details: str,
        investigation_id: Optional[str] = None,
    ) -> None:
        now = utc_now_iso()
        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module,
                    details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    action,
                    details[:500],
                    (actor or "Lead Investigator")[:120],
                    "forensic_knowledge_rag",
                    json.dumps({"summary": details[:1000]}),
                    now,
                    now,
                ),
            )

    # ------------------------------------------------------------------
    # Categories
    # ------------------------------------------------------------------
    def list_categories(self) -> Dict[str, Any]:
        cats = self.pipeline.knowledge_manager.list_categories()
        return {
            "categories": cats,
            "count": len(cats),
            "labels": {
                "document_types": KNOWLEDGE_DOCUMENT_TYPE_LABELS,
                "reliability_tiers": KNOWLEDGE_RELIABILITY_TIERS,
                "verification_statuses": KNOWLEDGE_VERIFICATION_STATUS_LABELS,
                "access_scopes": KNOWLEDGE_ACCESS_SCOPE_LABELS,
                "index_statuses": KNOWLEDGE_INDEX_STATUS_LABELS,
                "chat_modes": KNOWLEDGE_CHAT_MODE_LABELS,
                "supported_formats": {k: list(v) for k, v in SUPPORTED_KNOWLEDGE_FORMATS.items()},
            },
        }

    def create_category(
        self,
        display_name: str,
        description: str = "",
        slug: Optional[str] = None,
        actor: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        rec = self.pipeline.knowledge_manager.create_category(
            display_name=display_name,
            description=description,
            slug=slug,
            created_by=actor,
        )
        self._write_audit_log(
            action="knowledge_category_created",
            actor=actor,
            details=f"Created knowledge category '{rec['name']}' ({rec['slug']}).",
        )
        return {"category": rec}

    # ------------------------------------------------------------------
    # Documents
    # ------------------------------------------------------------------
    def upload_document_bytes(
        self,
        filename: str,
        raw_bytes: bytes,
        title: Optional[str] = None,
        category_slug: str = "digital_forensics_fundamentals",
        document_type: str = "uploaded_reference",
        author: Optional[str] = None,
        publisher: Optional[str] = None,
        publication_date: Optional[str] = None,
        source_url: Optional[str] = None,
        document_version: Optional[str] = None,
        verification_status: str = "unverified",
        access_scope: str = "public_knowledge",
        investigation_id: Optional[str] = None,
        uploaded_by: str = "Lead Investigator",
        notes: Optional[str] = None,
        auto_index: bool = True,
    ) -> Dict[str, Any]:
        doc, loaded = self.pipeline.knowledge_manager.ingest_document_bytes(
            filename=filename,
            raw_bytes=raw_bytes,
            title=title,
            category_slug=category_slug,
            document_type=document_type,
            author=author,
            publisher=publisher,
            publication_date=publication_date,
            source_url=source_url,
            document_version=document_version,
            verification_status=verification_status,
            access_scope=access_scope,
            investigation_id=investigation_id,
            uploaded_by=uploaded_by,
            notes=notes,
        )
        self._write_audit_log(
            action="knowledge_document_uploaded",
            actor=uploaded_by,
            investigation_id=doc.investigation_id,
            details=(
                f"Uploaded knowledge document {doc.document_id} ('{doc.document_title}', "
                f"format={doc.file_format}, scope={doc.access_scope}, sha256={doc.sha256_hash[:16]}...)."
            ),
        )

        index_run = None
        if auto_index:
            run = self.pipeline.index_documents(
                document_ids=[doc.document_id],
                rebuild=False,
                triggered_by=uploaded_by,
            )
            index_run = run.to_dict()
            doc = self.pipeline.knowledge_manager.get_document(doc.document_id)

        return {
            "document": _serialize_doc(doc),
            "extraction": {
                "extractor_backend": loaded.extractor_backend,
                "page_count": loaded.page_count,
                "block_count": len(loaded.blocks),
                "total_chars": len(loaded.full_text),
                "warnings": loaded.warnings,
            },
            "index_run": index_run,
        }

    def list_documents(
        self,
        category_slug: Optional[str] = None,
        document_type: Optional[str] = None,
        verification_status: Optional[str] = None,
        index_status: Optional[str] = None,
        access_scope: Optional[str] = None,
        investigation_id: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Dict[str, Any]:
        docs = self.pipeline.knowledge_manager.list_documents(
            category_slug=category_slug,
            document_type=document_type,
            verification_status=verification_status,
            index_status=index_status,
            access_scope=access_scope,
            investigation_id=investigation_id,
            search_text=search,
        )
        return {
            "documents": [_serialize_doc(d) for d in docs],
            "count": len(docs),
        }

    def get_document_detail(self, document_id: str, include_chunks: bool = True) -> Dict[str, Any]:
        doc = self.pipeline.knowledge_manager.get_document(document_id)
        integrity = self.pipeline.knowledge_manager.verify_document_integrity(document_id)
        chunks = (
            self.pipeline.knowledge_manager.get_document_chunks(document_id, limit=150)
            if include_chunks
            else []
        )
        return {
            "document": _serialize_doc(doc),
            "integrity": integrity,
            "chunks": chunks,
            "chunk_count": len(chunks),
        }

    def verify_document(self, document_id: str) -> Dict[str, Any]:
        return self.pipeline.knowledge_manager.verify_document_integrity(document_id)

    def update_document(
        self,
        document_id: str,
        actor: str = "Lead Investigator",
        **kwargs: Any,
    ) -> Dict[str, Any]:
        updated = self.pipeline.knowledge_manager.update_document_metadata(
            document_id=document_id,
            title=kwargs.get("title") or kwargs.get("document_title"),
            category_slug=kwargs.get("category_slug"),
            document_type=kwargs.get("document_type"),
            author=kwargs.get("author"),
            publisher=kwargs.get("publisher"),
            publication_date=kwargs.get("publication_date"),
            source_url=kwargs.get("source_url"),
            document_version=kwargs.get("document_version"),
            verification_status=kwargs.get("verification_status"),
            notes=kwargs.get("notes"),
        )
        if updated.index_status == "indexed":
            self.pipeline.index_documents(
                document_ids=[updated.document_id],
                rebuild=False,
                triggered_by=actor,
            )
            updated = self.pipeline.knowledge_manager.get_document(document_id)
        self._write_audit_log(
            action="knowledge_document_updated",
            actor=actor,
            investigation_id=updated.investigation_id,
            details=(
                f"Updated metadata for {updated.document_id} "
                f"(verification_status={updated.verification_status}, category={updated.category_slug})."
            ),
        )
        return {"document": _serialize_doc(updated)}

    def delete_document(
        self,
        document_id: str,
        actor: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        doc = self.pipeline.knowledge_manager.get_document(document_id)
        result = self.pipeline.delete_document_safely(document_id)
        self._write_audit_log(
            action="knowledge_document_deleted",
            actor=actor,
            investigation_id=doc.investigation_id,
            details=(
                f"Deleted knowledge document {document_id} ('{doc.document_title}'); "
                f"removed {result['chunks_deleted']} chunks and {result['vectors_removed']} vectors."
            ),
        )
        return {"deleted": True, **result}

    # ------------------------------------------------------------------
    # Indexing & Status
    # ------------------------------------------------------------------
    def run_index(
        self,
        document_ids: Optional[Sequence[str]] = None,
        rebuild: bool = False,
        chunk_size: Optional[int] = None,
        chunk_overlap: Optional[int] = None,
        actor: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        run = self.pipeline.index_documents(
            document_ids=document_ids,
            rebuild=rebuild,
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            triggered_by=actor,
        )
        self._write_audit_log(
            action="knowledge_index_rebuilt" if rebuild else "knowledge_index_updated",
            actor=actor,
            details=(
                f"RAG index run {run.run_id} ({run.run_type}): status={run.status}, "
                f"docs={run.documents_processed}, chunks={run.chunks_indexed}, "
                f"sha256={run.index_sha256[:16]}..."
            ),
        )
        return {
            "index_run": run.to_dict(),
            "status": self.pipeline.get_index_status(),
        }

    def get_index_status(self) -> Dict[str, Any]:
        return self.pipeline.get_index_status()

    # ------------------------------------------------------------------
    # Grounded Chat
    # ------------------------------------------------------------------
    def chat(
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
        actor: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        result = self.pipeline.ask(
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
            created_by=actor,
        )
        self._write_audit_log(
            action="knowledge_chat_queried",
            actor=actor,
            investigation_id=result.get("investigation_id"),
            details=(
                f"RAG chat ({result['mode']}, gen={result['answer']['generation_mode']}, "
                f"external_ai={result['answer']['external_ai_used']}, "
                f"citations={len(result['answer']['citations'])}) in conv {result['conversation_id']}."
            ),
        )
        return result

    def prepare_chat(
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
        actor: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        prepared = self.pipeline.prepare_turn(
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
            created_by=actor,
        )
        turn_id = f"TURN-{uuid.uuid4().hex[:12].upper()}"
        cache_path = ensure_confined_path(self._turn_cache_dir, self._turn_cache_dir / f"{turn_id}.json")
        state = {
            "turn_id": turn_id,
            "actor": actor,
            "conversation_id": prepared.conversation_id,
            "user_message_id": prepared.user_message_id,
            "query": prepared.query,
            "effective_query": prepared.effective_query,
            "mode": prepared.mode,
            "investigation_id": prepared.investigation_id,
            "can_call_external_ai": prepared.can_call_external_ai,
            "external_ai_authorized": prepared.external_ai_authorized,
            "privacy_notice": prepared.privacy_notice,
            "fallback_reason": prepared.fallback_reason,
            "system_prompt": prepared.system_prompt,
            "user_prompt": prepared.user_prompt,
            "retrieval": prepared.retrieval.to_dict(),
            "built_context": {
                "formatted_context": prepared.built_context.formatted_context,
                "knowledge_passages": [p.to_dict() for p in prepared.built_context.knowledge_passages],
                "investigation_passages": [p.to_dict() for p in prepared.built_context.investigation_passages],
                "conflicts": [c.to_dict() for c in prepared.built_context.conflicts],
                "prompt_injection_notices": list(prepared.built_context.prompt_injection_notices),
                "total_chars": prepared.built_context.total_chars,
                "truncated_count": prepared.built_context.truncated_count,
            },
        }
        cache_path.write_text(json.dumps(state), encoding="utf-8")
        return {
            "turn_id": turn_id,
            **prepared.to_dict(),
        }

    def finalize_chat(
        self,
        turn_id: str,
        external_model_text: Optional[str] = None,
        external_model_name: Optional[str] = None,
        external_error: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_tid = (turn_id or "").strip()
        if not clean_tid or "/" in clean_tid or "\\" in clean_tid or ".." in clean_tid:
            raise KnowledgeSecurityError("Invalid turn_id.")
        cache_path = ensure_confined_path(self._turn_cache_dir, self._turn_cache_dir / f"{clean_tid}.json")
        if not cache_path.is_file():
            raise ValidationError(f"Prepared chat turn '{clean_tid}' was not found or already finalized.")

        try:
            state = json.loads(cache_path.read_text(encoding="utf-8"))
        finally:
            try:
                cache_path.unlink(missing_ok=True)
            except OSError:
                pass

        def _rehydrate_passage(d: Dict[str, Any]) -> RetrievedPassage:
            return RetrievedPassage(
                source_ref=str(d["source_ref"]),
                source_kind=str(d["source_kind"]),
                chunk_id=str(d["chunk_id"]),
                document_id=str(d["document_id"]),
                document_title=str(d["document_title"]),
                section_title=str(d["section_title"]),
                page_number=d.get("page_number"),
                source_location=str(d["source_location"]),
                chunk_text=str(d["chunk_text"]),
                content_hash=str(d["content_hash"]),
                semantic_score=float(d["semantic_score"]),
                lexical_score=float(d["lexical_score"]),
                combined_score=float(d["combined_score"]),
                reliability_tier=int(d.get("reliability_tier", 5)),
                verification_status=str(d.get("verification_status", "unverified")),
                document_type=str(d.get("document_type", "uploaded_reference")),
                category_slug=str(d.get("category_slug", "digital_forensics_fundamentals")),
                access_scope=str(d.get("access_scope", "public_knowledge")),
                investigation_id=d.get("investigation_id"),
                author=d.get("author"),
                publisher=d.get("publisher"),
                publication_date=d.get("publication_date"),
                source_url=d.get("source_url"),
                prompt_injection_flagged=bool(d.get("prompt_injection_flagged", False)),
                metadata=dict(d.get("metadata") or {}),
            )

        r_dict = state["retrieval"]
        retrieval = RetrievalResult(
            query=str(r_dict["query"]),
            effective_query=str(r_dict["effective_query"]),
            mode=str(r_dict["mode"]),
            investigation_id=r_dict.get("investigation_id"),
            passages=[_rehydrate_passage(p) for p in r_dict.get("passages", [])],
            investigation_context_passages=[
                _rehydrate_passage(p) for p in r_dict.get("investigation_context_passages", [])
            ],
            insufficient_context=bool(r_dict["insufficient_context"]),
            insufficient_reason=r_dict.get("insufficient_reason"),
            threshold_used=float(r_dict["threshold_used"]),
            top_k=int(r_dict["top_k"]),
            total_candidates_scanned=int(r_dict["total_candidates_scanned"]),
            duplicates_suppressed=int(r_dict["duplicates_suppressed"]),
            filters_applied=dict(r_dict.get("filters_applied") or {}),
            elapsed_ms=float(r_dict.get("elapsed_ms", 0.0)),
        )

        bc = state["built_context"]
        k_passages = [_rehydrate_passage(p) for p in bc.get("knowledge_passages", [])]
        c_passages = [_rehydrate_passage(p) for p in bc.get("investigation_passages", [])]
        source_map = {p.source_ref: p for p in k_passages + c_passages}
        conflicts = [
            SourceConflict(
                conflict_id=str(c["conflict_id"]),
                topic=str(c["topic"]),
                source_a_ref=str(c["source_a_ref"]),
                source_a_title=str(c["source_a_title"]),
                source_a_excerpt=str(c["source_a_excerpt"]),
                source_b_ref=str(c["source_b_ref"]),
                source_b_title=str(c["source_b_title"]),
                source_b_excerpt=str(c["source_b_excerpt"]),
                description=str(c["description"]),
            )
            for c in bc.get("conflicts", [])
        ]
        built_context = BuiltContext(
            formatted_context=str(bc.get("formatted_context", "")),
            knowledge_passages=k_passages,
            investigation_passages=c_passages,
            conflicts=conflicts,
            prompt_injection_notices=list(bc.get("prompt_injection_notices", [])),
            total_chars=int(bc.get("total_chars", 0)),
            truncated_count=int(bc.get("truncated_count", 0)),
            source_map=source_map,
        )

        prepared = PreparedChatTurn(
            conversation_id=str(state["conversation_id"]),
            user_message_id=str(state["user_message_id"]),
            query=str(state["query"]),
            effective_query=str(state["effective_query"]),
            mode=str(state["mode"]),
            investigation_id=state.get("investigation_id"),
            retrieval=retrieval,
            built_context=built_context,
            system_prompt=str(state["system_prompt"]),
            user_prompt=str(state["user_prompt"]),
            can_call_external_ai=bool(state["can_call_external_ai"]),
            external_ai_authorized=bool(state["external_ai_authorized"]),
            privacy_notice=str(state["privacy_notice"]),
            fallback_reason=state.get("fallback_reason"),
        )

        result = self.pipeline.finalize_turn(
            prepared=prepared,
            external_model_text=external_model_text,
            external_model_name=external_model_name,
            external_error=external_error,
        )
        self._write_audit_log(
            action="knowledge_chat_queried",
            actor=str(state.get("actor", "Lead Investigator")),
            investigation_id=result.get("investigation_id"),
            details=(
                f"RAG chat ({result['mode']}, gen={result['answer']['generation_mode']}, "
                f"external_ai={result['answer']['external_ai_used']}, "
                f"citations={len(result['answer']['citations'])}) in conv {result['conversation_id']}."
            ),
        )
        return result

    # ------------------------------------------------------------------
    # Conversations & Source Inspector
    # ------------------------------------------------------------------
    def list_conversations(
        self,
        mode: Optional[str] = None,
        investigation_id: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        convs = self.pipeline.conversation_manager.list_conversations(
            mode=mode,
            investigation_id=investigation_id,
            limit=limit,
        )
        return {
            "conversations": [c.to_dict() for c in convs],
            "count": len(convs),
        }

    def get_conversation(self, conversation_id: str) -> Dict[str, Any]:
        conv, msgs = self.pipeline.conversation_manager.get_conversation_with_messages(
            conversation_id=conversation_id,
            include_messages=True,
        )
        payload = conv.to_dict()
        serialized_msgs = []
        for m in msgs:
            md = m.to_dict()
            md["model_name"] = m.model_used
            md["external_ai_used"] = bool(m.privacy_flags.get("external_ai_used", False))
            md["retrieval_summary"] = {
                **m.verification_summary,
                "privacy_notice": m.privacy_flags.get("privacy_notice", ""),
            }
            md["warnings"] = list(m.verification_summary.get("warnings", []))
            serialized_msgs.append(md)
        payload["messages"] = serialized_msgs
        return {"conversation": payload}

    def delete_conversation(
        self,
        conversation_id: str,
        actor: str = "Lead Investigator",
    ) -> Dict[str, Any]:
        self.pipeline.conversation_manager.delete_conversation(conversation_id)
        self._write_audit_log(
            action="knowledge_conversation_deleted",
            actor=actor,
            details=f"Deleted RAG conversation {conversation_id}.",
        )
        return {"deleted": True, "conversation_id": conversation_id}

    def get_source(self, source_id: str) -> Dict[str, Any]:
        return self.pipeline.knowledge_manager.get_source_by_id(source_id)
