"""Phase 11 Investigation-Locked Assistant Conversation Manager.

Manages multi-turn forensic AI sessions inside `ai_investigation_sessions` and
`ai_investigation_messages` with strict investigation scope locking:
  - Every session is permanently locked to a single `investigation_id`.
  - Attempting to read, append to, or delete a session from a different
    `investigation_id` raises `InvestigationAISecurityError` (HTTP 403).
  - Supports follow-up contextualization (inferring prior question category and
    focused record IDs from recent turns), rolling conversation summary, and
    safe session clearing/deletion without touching Phase 1–10 forensic data.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

from database.db import DatabaseManager
from database.models import (
    AIInvestigationMessageRecord,
    AIInvestigationSessionRecord,
    InvestigationAINotFoundError,
    InvestigationAISecurityError,
    InvestigationNotFoundError,
    ValidationError,
    utc_now_iso,
)


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


class AssistantConversationManager:
    """Manages strictly investigation-scoped Phase 11 conversation sessions."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db_manager = db_manager

    def _ensure_investigation_exists(self, investigation_id: str) -> None:
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT investigation_id FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if row is None:
                raise InvestigationNotFoundError(f"Investigation '{investigation_id}' not found.")

    def create_or_validate_session(
        self,
        investigation_id: str,
        session_id: Optional[str] = None,
        initial_query: str = "",
        external_ai_authorized: bool = False,
        actor: str = "investigator",
    ) -> AIInvestigationSessionRecord:
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required for AI investigation sessions.")
        self._ensure_investigation_exists(inv_id)

        if session_id:
            sid = session_id.strip()
            with self.db_manager.connect() as conn:
                row = conn.execute(
                    "SELECT * FROM ai_investigation_sessions WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if row is None:
                    raise InvestigationAINotFoundError(f"AI session '{sid}' not found.")
                if str(row["investigation_id"]) != inv_id:
                    raise InvestigationAISecurityError(
                        f"Cross-investigation scope violation: session '{sid}' is locked to a different "
                        f"investigation and cannot be accessed from '{inv_id}'."
                    )
                if external_ai_authorized and not bool(row["external_ai_authorized"]):
                    conn.execute(
                        "UPDATE ai_investigation_sessions SET external_ai_authorized = 1, updated_at = ? WHERE session_id = ?",
                        (utc_now_iso(), sid),
                    )
                    row = conn.execute(
                        "SELECT * FROM ai_investigation_sessions WHERE session_id = ?",
                        (sid,),
                    ).fetchone()
                return self._row_to_session(row)

        now = utc_now_iso()
        new_sid = f"AISESS-{uuid.uuid4().hex[:12].upper()}"
        title = (initial_query.strip()[:88] or "Investigation AI Session").replace("\n", " ")
        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO ai_investigation_sessions (
                    session_id, investigation_id, title, external_ai_authorized,
                    message_count, summary_text, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 0, '', ?, ?, ?)
                """,
                (
                    new_sid,
                    inv_id,
                    title,
                    1 if external_ai_authorized else 0,
                    actor or "investigator",
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM ai_investigation_sessions WHERE session_id = ?",
                (new_sid,),
            ).fetchone()
            return self._row_to_session(row)

    def get_recent_context(
        self, session_id: str, investigation_id: str, limit: int = 6
    ) -> Tuple[Optional[str], List[Dict[str, str]]]:
        """Returns prior question category and recent turns for follow-up contextualization."""
        with self.db_manager.connect() as conn:
            sess = conn.execute(
                "SELECT investigation_id FROM ai_investigation_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if sess is None:
                return None, []
            if str(sess["investigation_id"]) != investigation_id:
                raise InvestigationAISecurityError(
                    f"Session '{session_id}' does not belong to investigation '{investigation_id}'."
                )
            rows = conn.execute(
                """
                SELECT role, content, question_category
                FROM ai_investigation_messages
                WHERE session_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (session_id, limit),
            ).fetchall()
        ordered = list(reversed(rows))
        prior_cat: Optional[str] = None
        for r in reversed(ordered):
            if r["question_category"]:
                prior_cat = str(r["question_category"])
                break
        turns = [{"role": str(r["role"]), "content": str(r["content"])} for r in ordered]
        return prior_cat, turns

    def append_message(
        self,
        session_id: str,
        investigation_id: str,
        role: str,
        content: str,
        question_category: str = "investigation_summary",
        explanation_id: Optional[str] = None,
        generation_mode: str = "local_grounded",
        model_used: str = "",
        insufficient_evidence: bool = False,
        source_record_ids: Optional[List[str]] = None,
        evidence_refs: Optional[List[Dict[str, Any]]] = None,
        knowledge_citations: Optional[List[Dict[str, Any]]] = None,
        limitations: Optional[List[str]] = None,
        privacy_flags: Optional[Dict[str, Any]] = None,
    ) -> AIInvestigationMessageRecord:
        now = utc_now_iso()
        msg_id = f"AIMSG-{uuid.uuid4().hex[:12].upper()}"
        with self.db_manager.connect() as conn:
            sess = conn.execute(
                "SELECT investigation_id, message_count, summary_text FROM ai_investigation_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if sess is None:
                raise InvestigationAINotFoundError(f"AI session '{session_id}' not found.")
            if str(sess["investigation_id"]) != investigation_id:
                raise InvestigationAISecurityError(
                    f"Session '{session_id}' is locked to '{sess['investigation_id']}', not '{investigation_id}'."
                )
            conn.execute(
                """
                INSERT INTO ai_investigation_messages (
                    message_id, session_id, investigation_id, role, content,
                    question_category, explanation_id, generation_mode, model_used,
                    insufficient_evidence, source_record_ids_json, evidence_refs_json,
                    knowledge_citations_json, limitations_json, privacy_flags_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg_id,
                    session_id,
                    investigation_id,
                    role,
                    content,
                    question_category,
                    explanation_id,
                    generation_mode,
                    model_used,
                    1 if insufficient_evidence else 0,
                    json.dumps(source_record_ids or []),
                    json.dumps(evidence_refs or []),
                    json.dumps(knowledge_citations or []),
                    json.dumps(limitations or []),
                    json.dumps(privacy_flags or {}),
                    now,
                ),
            )
            new_count = int(sess["message_count"] or 0) + 1
            summary_txt = str(sess["summary_text"] or "")
            if role == "user":
                snippet = content.strip().replace("\n", " ")[:120]
                summary_txt = (
                    f"{summary_txt} | {snippet}" if summary_txt else snippet
                )[-400:]
            conn.execute(
                """
                UPDATE ai_investigation_sessions
                SET message_count = ?, summary_text = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (new_count, summary_txt, now, session_id),
            )
            row = conn.execute(
                "SELECT * FROM ai_investigation_messages WHERE message_id = ?",
                (msg_id,),
            ).fetchone()
            return self._row_to_message(row)

    def list_sessions(
        self, investigation_id: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self.db_manager.connect() as conn:
            if investigation_id:
                rows = conn.execute(
                    """
                    SELECT * FROM ai_investigation_sessions
                    WHERE investigation_id = ?
                    ORDER BY updated_at DESC
                    LIMIT ?
                    """,
                    (investigation_id.strip(), max(1, min(limit, 200))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM ai_investigation_sessions
                    ORDER BY updated_at DESC
                    LIMIT ?
                    """,
                    (max(1, min(limit, 200)),),
                ).fetchall()
        return [self._row_to_session(r).to_dict() for r in rows]

    def get_session(
        self, session_id: str, investigation_id: Optional[str] = None
    ) -> Dict[str, Any]:
        sid = (session_id or "").strip()
        if not sid:
            raise ValidationError("session_id is required.")
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM ai_investigation_sessions WHERE session_id = ?",
                (sid,),
            ).fetchone()
            if row is None:
                raise InvestigationAINotFoundError(f"AI session '{sid}' not found.")
            if investigation_id and str(row["investigation_id"]) != investigation_id.strip():
                raise InvestigationAISecurityError(
                    f"Cross-investigation scope violation: session '{sid}' does not belong to '{investigation_id}'."
                )
            msg_rows = conn.execute(
                """
                SELECT * FROM ai_investigation_messages
                WHERE session_id = ?
                ORDER BY created_at ASC
                """,
                (sid,),
            ).fetchall()
        return {
            "session": self._row_to_session(row).to_dict(),
            "messages": [self._row_to_message(m).to_dict() for m in msg_rows],
        }

    def clear_session(
        self, session_id: str, investigation_id: Optional[str] = None
    ) -> Dict[str, Any]:
        sid = (session_id or "").strip()
        if not sid:
            raise ValidationError("session_id is required.")
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT investigation_id FROM ai_investigation_sessions WHERE session_id = ?",
                (sid,),
            ).fetchone()
            if row is None:
                raise InvestigationAINotFoundError(f"AI session '{sid}' not found.")
            owner_inv = str(row["investigation_id"])
            if investigation_id and owner_inv != investigation_id.strip():
                raise InvestigationAISecurityError(
                    f"Cross-investigation scope violation: cannot delete session '{sid}' from '{investigation_id}'."
                )
            conn.execute("DELETE FROM ai_investigation_sessions WHERE session_id = ?", (sid,))
        return {"deleted": True, "session_id": sid, "investigation_id": owner_inv}

    @staticmethod
    def _row_to_session(r: Any) -> AIInvestigationSessionRecord:
        return AIInvestigationSessionRecord(
            session_id=str(r["session_id"]),
            investigation_id=str(r["investigation_id"]),
            title=str(r["title"]),
            external_ai_authorized=bool(r["external_ai_authorized"]),
            message_count=int(r["message_count"] or 0),
            summary_text=str(r["summary_text"] or ""),
            created_by=str(r["created_by"] or "investigator"),
            created_at=str(r["created_at"]),
            updated_at=str(r["updated_at"]),
        )

    @staticmethod
    def _row_to_message(r: Any) -> AIInvestigationMessageRecord:
        return AIInvestigationMessageRecord(
            message_id=str(r["message_id"]),
            session_id=str(r["session_id"]),
            investigation_id=str(r["investigation_id"]),
            role=str(r["role"]),
            content=str(r["content"]),
            question_category=str(r["question_category"]),
            explanation_id=r["explanation_id"],
            generation_mode=str(r["generation_mode"]),
            model_used=str(r["model_used"]),
            insufficient_evidence=bool(r["insufficient_evidence"]),
            source_record_ids=_safe_json(r["source_record_ids_json"], []),
            evidence_refs=_safe_json(r["evidence_refs_json"], []),
            knowledge_citations=_safe_json(r["knowledge_citations_json"], []),
            limitations=_safe_json(r["limitations_json"], []),
            privacy_flags=_safe_json(r["privacy_flags_json"], {}),
            created_at=str(r["created_at"]),
        )
