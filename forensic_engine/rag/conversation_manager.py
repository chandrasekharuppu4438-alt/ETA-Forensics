"""Conversation persistence, session isolation, and follow-up query contextualization.

Aligned strictly with SQLite schema v10 (`knowledge_conversations`,
`knowledge_messages`, `knowledge_retrieval_logs`).
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.db import DatabaseManager
from database.models import (
    InvestigationNotFoundError,
    KnowledgeConversationNotFoundError,
    KnowledgeConversationRecord,
    KnowledgeMessageRecord,
    KnowledgeSecurityError,
    VALID_KNOWLEDGE_CHAT_MODES,
    ValidationError,
    utc_now_iso,
)


_FOLLOWUP_PRONOUN_RE = re.compile(
    r"\b(?:it|its|they|them|their|that|this|those|these|such|above|earlier|previous|same)\b",
    re.I,
)


class ConversationManager:
    """Manages persistent multi-turn RAG conversations and retrieval audit logs."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db_manager = db_manager

    def create_conversation(
        self,
        title: str = "Forensic Knowledge Session",
        mode: str = "general",
        investigation_id: Optional[str] = None,
        created_by: str = "Lead Investigator",
        external_ai_authorized: bool = False,
        investigation_context_authorized: bool = False,
    ) -> KnowledgeConversationRecord:
        mode_clean = (mode or "general").strip().lower()
        if mode_clean not in VALID_KNOWLEDGE_CHAT_MODES:
            raise ValidationError(
                f"Invalid chat mode '{mode_clean}'. Allowed: {sorted(VALID_KNOWLEDGE_CHAT_MODES)}."
            )

        inv_id: Optional[str] = None
        if mode_clean == "investigation":
            if not investigation_id or not investigation_id.strip():
                raise ValidationError(
                    "investigation_id is required when creating an Investigation Context conversation."
                )
            inv_id = investigation_id.strip()
            self._verify_investigation_exists(inv_id)

        title_clean = (title or "Forensic Knowledge Session").strip()[:160]
        now = utc_now_iso()
        conv_id = f"KCONV-{uuid.uuid4().hex[:10].upper()}"

        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO knowledge_conversations (
                    conversation_id, title, mode, investigation_id,
                    external_ai_authorized, investigation_context_authorized,
                    created_by, message_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    conv_id,
                    title_clean,
                    mode_clean,
                    inv_id,
                    1 if external_ai_authorized else 0,
                    1 if (mode_clean == "investigation" or investigation_context_authorized) else 0,
                    (created_by or "Lead Investigator").strip()[:120],
                    now,
                    now,
                ),
            )

        conv, _ = self.get_conversation_with_messages(conv_id, include_messages=False)
        return conv

    def _verify_investigation_exists(self, investigation_id: str) -> None:
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT investigation_id FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        if row is None:
            raise InvestigationNotFoundError(
                f"Investigation '{investigation_id}' does not exist."
            )

    def get_conversation_with_messages(
        self,
        conversation_id: str,
        include_messages: bool = True,
    ) -> Tuple[KnowledgeConversationRecord, List[KnowledgeMessageRecord]]:
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM knowledge_conversations WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if row is None:
                raise KnowledgeConversationNotFoundError(
                    f"Knowledge conversation '{conversation_id}' was not found."
                )

            messages: List[KnowledgeMessageRecord] = []
            if include_messages:
                msg_rows = conn.execute(
                    """
                    SELECT * FROM knowledge_messages
                    WHERE conversation_id = ?
                    ORDER BY created_at ASC, message_id ASC
                    """,
                    (conversation_id,),
                ).fetchall()
                messages = [self._row_to_message(r) for r in msg_rows]

        return self._row_to_conversation(row), messages

    def list_conversations(
        self,
        mode: Optional[str] = None,
        investigation_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[KnowledgeConversationRecord]:
        clauses: List[str] = []
        params: List[Any] = []
        if mode:
            clauses.append("mode = ?")
            params.append(mode)
        if investigation_id:
            clauses.append("investigation_id = ?")
            params.append(investigation_id)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM knowledge_conversations
            {where}
            ORDER BY updated_at DESC
            LIMIT ?
        """
        params.append(max(1, min(int(limit), 200)))
        with self.db_manager.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_conversation(r) for r in rows]

    def delete_conversation(self, conversation_id: str) -> bool:
        with self.db_manager.connect() as conn:
            existing = conn.execute(
                "SELECT conversation_id FROM knowledge_conversations WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if existing is None:
                raise KnowledgeConversationNotFoundError(
                    f"Knowledge conversation '{conversation_id}' was not found."
                )
            conn.execute(
                "DELETE FROM knowledge_conversations WHERE conversation_id = ?",
                (conversation_id,),
            )
        return True

    def validate_session_scope(
        self,
        conversation: KnowledgeConversationRecord,
        requested_mode: str,
        requested_investigation_id: Optional[str],
    ) -> None:
        if conversation.mode != requested_mode:
            raise KnowledgeSecurityError(
                f"Conversation '{conversation.conversation_id}' is bound to mode "
                f"'{conversation.mode}' and cannot be switched to '{requested_mode}'. "
                "Start a new conversation to switch modes."
            )
        if conversation.mode == "investigation":
            if conversation.investigation_id != requested_investigation_id:
                raise KnowledgeSecurityError(
                    f"Investigation isolation violation: conversation '{conversation.conversation_id}' "
                    f"is bound to '{conversation.investigation_id}', not '{requested_investigation_id}'."
                )

    def build_contextualized_query(
        self,
        query: str,
        history: Sequence[KnowledgeMessageRecord],
    ) -> str:
        cleaned = (query or "").strip()
        if not history:
            return cleaned
        user_turns = [m.content.strip() for m in history if m.role == "user" and m.content.strip()]
        if not user_turns:
            return cleaned

        if len(cleaned.split()) <= 10 or _FOLLOWUP_PRONOUN_RE.search(cleaned):
            prev_q = user_turns[-1][:200]
            return f"{cleaned} (Follow-up context: {prev_q})"
        return cleaned

    def append_message(
        self,
        conversation_id: str,
        role: str,
        content: str,
        mode: str = "general",
        investigation_id: Optional[str] = None,
        generation_mode: str = "retrieval_only",
        model_used: str = "",
        insufficient_context: bool = False,
        has_conflicting_sources: bool = False,
        citations: Optional[List[Dict[str, Any]]] = None,
        retrieved_chunks: Optional[List[Dict[str, Any]]] = None,
        verification_summary: Optional[Dict[str, Any]] = None,
        privacy_flags: Optional[Dict[str, Any]] = None,
    ) -> KnowledgeMessageRecord:
        if role not in {"user", "assistant", "system"}:
            raise ValidationError(f"Invalid message role '{role}'.")
        now = utc_now_iso()
        msg_id = f"KMSG-{uuid.uuid4().hex[:12].upper()}"

        with self.db_manager.connect() as conn:
            conv = conn.execute(
                "SELECT conversation_id, title, message_count FROM knowledge_conversations WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            if conv is None:
                raise KnowledgeConversationNotFoundError(
                    f"Knowledge conversation '{conversation_id}' was not found."
                )

            conn.execute(
                """
                INSERT INTO knowledge_messages (
                    message_id, conversation_id, role, content, mode, investigation_id,
                    generation_mode, model_used, insufficient_context, has_conflicting_sources,
                    citations_json, retrieved_chunks_json, verification_summary_json,
                    privacy_flags_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg_id,
                    conversation_id,
                    role,
                    content,
                    mode,
                    investigation_id,
                    generation_mode,
                    model_used,
                    1 if insufficient_context else 0,
                    1 if has_conflicting_sources else 0,
                    json.dumps(citations or []),
                    json.dumps(retrieved_chunks or []),
                    json.dumps(verification_summary or {}),
                    json.dumps(privacy_flags or {}),
                    now,
                ),
            )
            new_count = int(conv["message_count"] or 0) + 1
            new_title = conv["title"]
            if role == "user" and new_count == 1 and new_title in {
                "Forensic Knowledge Session",
                "New Conversation",
                "",
            }:
                new_title = content.strip().splitlines()[0][:80]

            conn.execute(
                """
                UPDATE knowledge_conversations
                SET message_count = ?, title = ?, updated_at = ?
                WHERE conversation_id = ?
                """,
                (new_count, new_title, now, conversation_id),
            )
            row = conn.execute(
                "SELECT * FROM knowledge_messages WHERE message_id = ?",
                (msg_id,),
            ).fetchone()
        return self._row_to_message(row)

    def log_retrieval_audit(
        self,
        query_text: str,
        mode: str,
        investigation_id: Optional[str],
        conversation_id: Optional[str],
        message_id: Optional[str],
        top_k: int,
        similarity_threshold: float,
        filters: Dict[str, Any],
        retrieved_chunk_ids: Sequence[str],
        retrieved_document_ids: Sequence[str],
        top_similarity: Optional[float],
        insufficient_context: bool,
    ) -> str:
        retrieval_id = f"KLOG-{uuid.uuid4().hex[:12].upper()}"
        now = utc_now_iso()
        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO knowledge_retrieval_logs (
                    retrieval_id, conversation_id, message_id, investigation_id, mode,
                    query_text, top_k, similarity_threshold, filters_json,
                    retrieved_chunk_ids_json, retrieved_document_ids_json,
                    top_similarity, insufficient_context, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    retrieval_id,
                    conversation_id,
                    message_id,
                    investigation_id,
                    mode,
                    query_text[:1000],
                    int(top_k),
                    float(similarity_threshold),
                    json.dumps(filters),
                    json.dumps(list(retrieved_chunk_ids)),
                    json.dumps(list(dict.fromkeys(retrieved_document_ids))),
                    round(float(top_similarity), 4) if top_similarity is not None else None,
                    1 if insufficient_context else 0,
                    now,
                ),
            )
        return retrieval_id

    @staticmethod
    def _row_to_conversation(row: Any) -> KnowledgeConversationRecord:
        return KnowledgeConversationRecord(
            conversation_id=str(row["conversation_id"]),
            title=str(row["title"]),
            mode=str(row["mode"]),
            investigation_id=row["investigation_id"],
            external_ai_authorized=bool(row["external_ai_authorized"]),
            investigation_context_authorized=bool(row["investigation_context_authorized"]),
            created_by=str(row["created_by"]),
            message_count=int(row["message_count"] or 0),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_message(row: Any) -> KnowledgeMessageRecord:
        def _safe_json(raw: Any, default: Any) -> Any:
            try:
                return json.loads(raw) if raw else default
            except Exception:
                return default

        return KnowledgeMessageRecord(
            message_id=str(row["message_id"]),
            conversation_id=str(row["conversation_id"]),
            role=str(row["role"]),
            content=str(row["content"]),
            mode=str(row["mode"]),
            investigation_id=row["investigation_id"],
            generation_mode=str(row["generation_mode"]),
            model_used=str(row["model_used"] or ""),
            insufficient_context=bool(row["insufficient_context"]),
            has_conflicting_sources=bool(row["has_conflicting_sources"]),
            citations=_safe_json(row["citations_json"], []),
            retrieved_chunks=_safe_json(row["retrieved_chunks_json"], []),
            verification_summary=_safe_json(row["verification_summary_json"], {}),
            privacy_flags=_safe_json(row["privacy_flags_json"], {}),
            created_at=str(row["created_at"]),
        )
