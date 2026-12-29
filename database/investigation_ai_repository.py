"""Phase 11 Explainable AI-Assisted Investigation Repository.

Coordinates all Phase 11 engines (`InvestigationContextBuilder`,
`classify_forensic_question`, `correlate_investigation_evidence`,
`interpret_ml_results`, `analyze_evidence_gaps`,
`build_investigation_explanation`, `build_temporal_interpretation`,
`generate_investigation_summary`, `ResponseGenerator`,
`AssistantConversationManager`) with Phase 10 `ForensicRAGPipeline` and
persists sessions, messages, structured explanations, evidence relationships,
summaries, recommendations, and audit logs to SQLite schema v11.

Strict forensic & security guarantees:
  - Strictly read-only access to Phases 1–10 forensic tables via `PRAGMA query_only = ON`.
  - Never modifies Phase 3 evidence files, SHA-256 hashes, Phase 4 observed timestamps,
    or Phase 5–10 findings.
  - Strict single-investigation isolation; session scope lock raises
    `InvestigationAISecurityError` (HTTP 403) on cross-case access.
  - Local grounded synthesis is the default; external AI synthesis requires BOTH
    `allow_external_ai=True` AND `authorize_external_ai_for_case=True`.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.knowledge_repository import KnowledgeRepository
from database.models import (
    AI_EVIDENCE_DISTINCTION_LABELS,
    AI_EXPLANATION_REVIEW_STATUS_LABELS,
    AI_QUESTION_CATEGORY_LABELS,
    AI_RECOMMENDATION_PRIORITY_LABELS,
    AIEvidenceRelationshipRecord,
    AIInvestigationExplanationRecord,
    AIInvestigationSummaryRecord,
    AIRecommendationRecord,
    InvestigationAINotFoundError,
    InvestigationAISecurityError,
    InvestigationNotFoundError,
    VALID_AI_EXPLANATION_REVIEW_STATUSES,
    ValidationError,
    utc_now_iso,
)
from forensic_engine.ai_investigation.assistant_conversation import AssistantConversationManager
from forensic_engine.ai_investigation.context_builder import (
    InvestigationContextBuilder,
    InvestigationContextBundle,
)
from forensic_engine.ai_investigation.evidence_correlator import correlate_investigation_evidence
from forensic_engine.ai_investigation.evidence_gap_analyzer import analyze_evidence_gaps
from forensic_engine.ai_investigation.investigation_explainer import (
    build_investigation_explanation,
    build_temporal_interpretation,
)
from forensic_engine.ai_investigation.ml_interpreter import interpret_ml_results
from forensic_engine.ai_investigation.query_classifier import classify_forensic_question
from forensic_engine.ai_investigation.response_generator import (
    ResponseGenerator,
    build_rag_citations,
    validate_grounded_response,
)
from forensic_engine.ai_investigation.summary_generator import generate_investigation_summary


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


class InvestigationAIRepository:
    """Unified database & orchestration facade for Phase 11 Explainable Investigation AI."""

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        settings: Optional[AppSettings] = None,
        knowledge_repo: Optional[KnowledgeRepository] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db_manager = db_manager or get_database_manager(self.settings)
        self.db_manager.initialize()
        self.knowledge_repo = knowledge_repo or KnowledgeRepository(
            db_manager=self.db_manager,
            knowledge_docs_dir=self.settings.knowledge_docs_dir,
            rag_index_dir=self.settings.rag_index_dir,
        )
        self.context_builder = InvestigationContextBuilder(
            db_manager=self.db_manager,
            rag_pipeline=self.knowledge_repo.pipeline,
        )
        self.conversations = AssistantConversationManager(self.db_manager)
        self.response_generator = ResponseGenerator()
        self._turn_cache_dir = Path(self.settings.rag_index_dir) / "_ai_turn_cache"
        self._turn_cache_dir.mkdir(parents=True, exist_ok=True)

    def _audit(
        self,
        action: str,
        description: str,
        actor: str = "investigator",
        investigation_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.db_manager.record_audit_event(
            action=action,
            module="investigation_ai",
            actor=actor or "investigator",
            investigation_id=investigation_id,
            details=details or {},
            description=description,
        )

    def _ensure_investigation(self, investigation_id: str) -> str:
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required.")
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT investigation_id FROM investigations WHERE investigation_id = ?",
                (inv_id,),
            ).fetchone()
            if row is None:
                raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")
        return inv_id

    # ------------------------------------------------------------------
    # Dashboard, Temporal, ML, Summary & Recommendations
    # ------------------------------------------------------------------
    def get_dashboard(self, investigation_id: str) -> Dict[str, Any]:
        """Returns comprehensive Phase 11 dashboard state for a single investigation."""
        inv_id = self._ensure_investigation(investigation_id)
        bundle = self.context_builder.build_context(
            investigation_id=inv_id,
            query=None,
            include_rag=False,
        )
        correlation = correlate_investigation_evidence(bundle)
        ml_summary = interpret_ml_results(bundle)
        gap_report = analyze_evidence_gaps(bundle)
        temporal_interp = build_temporal_interpretation(bundle)
        summary_payload = generate_investigation_summary(bundle, correlation, ml_summary, gap_report)

        sessions = self.conversations.list_sessions(investigation_id=inv_id, limit=25)
        explanations = self.list_explanations(investigation_id=inv_id, limit=25)

        review_counts = {k: 0 for k in VALID_AI_EXPLANATION_REVIEW_STATUSES}
        for ex in explanations:
            st = ex.get("review_status", "pending_review")
            review_counts[st] = review_counts.get(st, 0) + 1

        return {
            "investigation_id": inv_id,
            "investigation": bundle.investigation,
            "context_overview": bundle.to_compact_dict(),
            "module_completion": bundle.module_completion,
            "temporal_interpretation": temporal_interp,
            "ml_interpretation": ml_summary.to_dict(),
            "correlation_report": correlation.to_dict(),
            "evidence_gap_report": gap_report.to_dict(),
            "live_summary": summary_payload.to_dict(),
            "sessions": sessions,
            "recent_explanations": explanations,
            "explanation_review_counts": review_counts,
            "catalogs": {
                "question_categories": AI_QUESTION_CATEGORY_LABELS,
                "review_statuses": AI_EXPLANATION_REVIEW_STATUS_LABELS,
                "evidence_distinctions": AI_EVIDENCE_DISTINCTION_LABELS,
                "recommendation_priorities": AI_RECOMMENDATION_PRIORITY_LABELS,
            },
        }

    def get_summary(
        self,
        investigation_id: str,
        persist: bool = True,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Generates (and optionally persists) an evidence-grounded investigation summary."""
        inv_id = self._ensure_investigation(investigation_id)
        bundle = self.context_builder.build_context(
            investigation_id=inv_id,
            query=None,
            include_rag=False,
        )
        correlation = correlate_investigation_evidence(bundle)
        ml_summary = interpret_ml_results(bundle)
        gap_report = analyze_evidence_gaps(bundle)
        payload = generate_investigation_summary(bundle, correlation, ml_summary, gap_report)

        now = utc_now_iso()
        summary_id = f"AISUM-{uuid.uuid4().hex[:12].upper()}"
        record = AIInvestigationSummaryRecord(
            summary_id=summary_id,
            investigation_id=inv_id,
            overview=payload.overview,
            completed_modules=payload.completed_modules,
            pending_modules=payload.pending_modules,
            summary_sections=payload.summary_sections,
            source_record_ids=payload.source_record_ids,
            limitations=payload.limitations,
            model_used=payload.model_used,
            created_by=actor or "investigator",
            created_at=now,
        )

        if persist:
            with self.db_manager.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO ai_investigation_summaries (
                        summary_id, investigation_id, overview_json, completed_modules_json,
                        pending_modules_json, summary_sections_json, source_record_ids_json,
                        limitations_json, model_used, created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.summary_id,
                        record.investigation_id,
                        json.dumps(record.overview),
                        json.dumps(record.completed_modules),
                        json.dumps(record.pending_modules),
                        json.dumps(record.summary_sections),
                        json.dumps(record.source_record_ids),
                        json.dumps(record.limitations),
                        record.model_used,
                        record.created_by,
                        record.created_at,
                    ),
                )
            self._audit(
                action="ai_summary_generated",
                description=f"Generated evidence-grounded summary {record.summary_id} for {inv_id}",
                actor=actor,
                investigation_id=inv_id,
                details={
                    "summary_id": record.summary_id,
                    "completed_modules": len(record.completed_modules),
                    "pending_modules": len(record.pending_modules),
                },
            )

        return {
            "summary": record.to_dict(),
            "temporal_interpretation": build_temporal_interpretation(bundle),
            "ml_interpretation": ml_summary.to_dict(),
        }

    def get_recommendations(
        self,
        investigation_id: str,
        persist: bool = True,
        explanation_id: Optional[str] = None,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Analyzes evidence gaps and persists prioritized further-investigation recommendations."""
        inv_id = self._ensure_investigation(investigation_id)
        bundle = self.context_builder.build_context(
            investigation_id=inv_id,
            query=None,
            include_rag=False,
        )
        gap_report = analyze_evidence_gaps(bundle)
        now = utc_now_iso()

        persisted: List[Dict[str, Any]] = []
        if persist:
            with self.db_manager.connect() as conn:
                # Replace stale open auto-generated recommendations for this case to avoid duplication
                if explanation_id is None:
                    conn.execute(
                        """
                        DELETE FROM ai_recommendations
                        WHERE investigation_id = ? AND explanation_id IS NULL AND status = 'open'
                        """,
                        (inv_id,),
                    )
                for g in gap_report.gaps:
                    rec_id = f"AIREC-{uuid.uuid4().hex[:12].upper()}"
                    rec = AIRecommendationRecord(
                        recommendation_id=rec_id,
                        investigation_id=inv_id,
                        explanation_id=explanation_id,
                        gap_code=g.gap_code,
                        category=g.category,
                        priority=g.priority,
                        title=g.title,
                        rationale=g.rationale,
                        suggested_action=g.suggested_action,
                        supporting_record_ids=g.supporting_record_ids,
                        status="open",
                        created_at=now,
                    )
                    conn.execute(
                        """
                        INSERT INTO ai_recommendations (
                            recommendation_id, investigation_id, explanation_id, gap_code,
                            category, priority, title, rationale, suggested_action,
                            supporting_record_ids_json, status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec.recommendation_id,
                            rec.investigation_id,
                            rec.explanation_id,
                            rec.gap_code,
                            rec.category,
                            rec.priority,
                            rec.title,
                            rec.rationale,
                            rec.suggested_action,
                            json.dumps(rec.supporting_record_ids),
                            rec.status,
                            rec.created_at,
                        ),
                    )
                    persisted.append(rec.to_dict())
            self._audit(
                action="ai_recommendations_generated",
                description=f"Generated {len(persisted)} evidence-gap recommendation(s) for {inv_id}",
                actor=actor,
                investigation_id=inv_id,
                details={
                    "count": len(persisted),
                    "high_priority": gap_report.high_priority_count,
                },
            )
        else:
            for g in gap_report.gaps:
                persisted.append(
                    AIRecommendationRecord(
                        recommendation_id=f"PREVIEW-{g.gap_code}",
                        investigation_id=inv_id,
                        explanation_id=explanation_id,
                        gap_code=g.gap_code,
                        category=g.category,
                        priority=g.priority,
                        title=g.title,
                        rationale=g.rationale,
                        suggested_action=g.suggested_action,
                        supporting_record_ids=g.supporting_record_ids,
                        status="open",
                        created_at=now,
                    ).to_dict()
                )

        return {
            "investigation_id": inv_id,
            "gap_report": gap_report.to_dict(),
            "recommendations": persisted,
        }

    # ------------------------------------------------------------------
    # Two-Phase Grounded Chat (Prepare -> Optional Gemini -> Finalize)
    # ------------------------------------------------------------------
    def prepare_chat(
        self,
        investigation_id: str,
        query: str,
        session_id: Optional[str] = None,
        include_rag: bool = True,
        include_private_docs: bool = True,
        rag_top_k: int = 5,
        allow_external_ai: bool = False,
        authorize_external_ai_for_case: bool = False,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Phase A: Scope lock, question classification, read-only context build, and deterministic reasoning."""
        inv_id = self._ensure_investigation(investigation_id)
        cleaned_query = (query or "").strip()
        if not cleaned_query:
            raise ValidationError("query is required and cannot be empty.")
        if len(cleaned_query) > 4000:
            raise ValidationError("query exceeds the 4000-character limit.")

        # Dual-consent privacy gate: private case data NEVER leaves local engine unless BOTH flags are true
        can_call_external = bool(allow_external_ai and authorize_external_ai_for_case)
        privacy_notice = (
            "External Gemini synthesis authorized explicitly for this turn; prompts are delimited and strictly verified."
            if can_call_external
            else (
                "Local grounded mode enforced: private investigation records are NOT transmitted to external AI "
                "(requires both allow_external_ai=true and authorize_external_ai_for_case=true)."
            )
        )

        # Validate or create investigation-locked session (raises 403 on cross-case session ID)
        session = self.conversations.create_or_validate_session(
            investigation_id=inv_id,
            session_id=session_id,
            initial_query=cleaned_query,
            external_ai_authorized=can_call_external,
            actor=actor,
        )

        prior_cat, recent_turns = self.conversations.get_recent_context(
            session_id=session.session_id,
            investigation_id=inv_id,
        )
        classification = classify_forensic_question(cleaned_query, prior_category=prior_cat)

        bundle = self.context_builder.build_context(
            investigation_id=inv_id,
            query=cleaned_query,
            required_modules=classification.required_modules,
            rag_categories=classification.recommended_rag_categories,
            focus_record_ids=classification.extracted_record_ids,
            focus_filenames=classification.extracted_filenames,
            include_rag=include_rag,
            include_private_docs=include_private_docs,
            rag_top_k=rag_top_k,
        )

        correlation = correlate_investigation_evidence(
            bundle,
            focus_record_ids=classification.extracted_record_ids,
            focus_filenames=classification.extracted_filenames,
        )
        ml_summary = interpret_ml_results(
            bundle,
            focus_prediction_ids=[
                rid for rid in classification.extracted_record_ids if rid.upper().startswith("MLPRED-")
            ],
        )
        gap_report = analyze_evidence_gaps(bundle)
        explanation = build_investigation_explanation(
            query=cleaned_query,
            classification=classification,
            bundle=bundle,
            correlation=correlation,
            ml_summary=ml_summary,
            gap_report=gap_report,
        )
        rag_citations = build_rag_citations(bundle)

        local_answer = self.response_generator.render_local_grounded_response(
            query=cleaned_query,
            classification=classification,
            bundle=bundle,
            explanation=explanation,
            correlation=correlation,
            ml_summary=ml_summary,
            gap_report=gap_report,
            rag_citations=rag_citations,
        )

        system_prompt = ""
        user_prompt = ""
        if can_call_external and not explanation.insufficient_evidence:
            system_prompt, user_prompt = self.response_generator.build_guarded_external_prompts(
                query=cleaned_query,
                classification=classification,
                bundle=bundle,
                explanation=explanation,
                rag_citations=rag_citations,
                prior_turns=recent_turns,
            )

        turn_id = f"AITURN-{uuid.uuid4().hex[:14].upper()}"
        cache_payload = {
            "turn_id": turn_id,
            "investigation_id": inv_id,
            "session_id": session.session_id,
            "actor": actor or "investigator",
            "query": cleaned_query,
            "classification": classification.to_dict(),
            "can_call_external_ai": can_call_external,
            "allow_external_ai": bool(allow_external_ai),
            "authorize_external_ai_for_case": bool(authorize_external_ai_for_case),
            "privacy_notice": privacy_notice,
            "local_answer": local_answer,
            "explanation": explanation.to_dict(),
            "correlation": correlation.to_dict(),
            "ml_interpretation": ml_summary.to_dict(),
            "gap_report": gap_report.to_dict(),
            "rag_citations": rag_citations,
            "valid_source_record_ids": sorted(bundle.valid_source_record_ids),
            "rag_passage_count": len(bundle.rag_passages),
            "evidence_ref_count": sum(1 for it in bundle.context_items if it.ref_code.startswith("E")),
            "prompt_injection_notices": bundle.prompt_injection_notices,
        }
        cache_file = self._turn_cache_dir / f"{turn_id}.json"
        cache_file.write_text(json.dumps(cache_payload), encoding="utf-8")

        return {
            "turn_id": turn_id,
            "investigation_id": inv_id,
            "session_id": session.session_id,
            "question_category": classification.primary_category,
            "insufficient_evidence": explanation.insufficient_evidence,
            "can_call_external_ai": can_call_external and not explanation.insufficient_evidence,
            "privacy_notice": privacy_notice,
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
        }

    def finalize_chat(
        self,
        turn_id: str,
        external_model_text: Optional[str] = None,
        external_model_name: Optional[str] = None,
        external_error: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Phase C: Anti-hallucination verification, SQLite persistence, and audit logging."""
        tid = (turn_id or "").strip()
        if not tid or "/" in tid or "\\" in tid or ".." in tid:
            raise ValidationError("Invalid turn_id.")
        cache_file = self._turn_cache_dir / f"{tid}.json"
        if not cache_file.is_file():
            raise InvestigationAINotFoundError(f"Prepared AI turn '{tid}' not found or already finalized.")

        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
        finally:
            try:
                cache_file.unlink(missing_ok=True)
            except OSError:
                pass

        inv_id = str(cached["investigation_id"])
        session_id = str(cached["session_id"])
        actor = str(cached["actor"])
        query = str(cached["query"])
        classification = cached["classification"]
        explanation_dict = cached["explanation"]
        correlation_dict = cached["correlation"]
        gap_dict = cached["gap_report"]
        rag_citations = cached["rag_citations"]
        local_answer = str(cached["local_answer"])

        # Reconstruct lightweight validation bundle for strict citation & record-ID checking
        val_bundle = InvestigationContextBundle(
            investigation_id=inv_id,
            investigation={"investigation_id": inv_id},
            valid_source_record_ids=set(cached.get("valid_source_record_ids", [])),
        )
        # Populate dummy placeholders sized to exact RAG and E# counts for index validation
        val_bundle.rag_passages = [None] * int(cached.get("rag_passage_count", 0))  # type: ignore[list-item]
        from forensic_engine.ai_investigation.context_builder import ContextItem

        val_bundle.context_items = [
            ContextItem(
                ref_code=f"E{i + 1}",
                investigation_id=inv_id,
                source_module="",
                source_record_id="",
                evidence_id=None,
                timestamp=None,
                retrieval_method="",
                access_scope="",
                source_provenance="",
                evidence_distinction="",
                summary="",
            )
            for i in range(int(cached.get("evidence_ref_count", 0)))
        ]

        generation_mode = "local_grounded"
        model_used = "local_deterministic_explainer"
        final_answer = local_answer
        limitations = list(explanation_dict.get("limitations") or [])

        if external_model_text and external_model_text.strip() and cached.get("can_call_external_ai"):
            ext_check = validate_grounded_response(external_model_text, val_bundle)
            if ext_check.passed:
                final_answer = external_model_text.strip()
                generation_mode = "external_gemini_grounded"
                model_used = str(external_model_name or self.settings.gemini_model)
                verification = ext_check
            else:
                limitations.append(
                    f"External AI output failed anti-hallucination guard ({ext_check.reason}); "
                    "reverted to verified local grounded explanation."
                )
                verification = validate_grounded_response(local_answer, val_bundle)
                verification.fallback_triggered = True
                verification.reason = (
                    f"Fallback to local grounded synthesis triggered: {ext_check.reason}"
                )
        else:
            if external_error:
                limitations.append(str(external_error))
            verification = validate_grounded_response(local_answer, val_bundle)

        privacy_flags = {
            "allow_external_ai": bool(cached.get("allow_external_ai")),
            "authorize_external_ai_for_case": bool(cached.get("authorize_external_ai_for_case")),
            "external_ai_used": generation_mode == "external_gemini_grounded",
            "privacy_notice": cached.get("privacy_notice", ""),
            "prompt_injection_notices": cached.get("prompt_injection_notices", []),
        }

        # 1. Append user message
        user_msg = self.conversations.append_message(
            session_id=session_id,
            investigation_id=inv_id,
            role="user",
            content=query,
            question_category=classification["primary_category"],
            generation_mode=generation_mode,
            model_used=model_used,
            privacy_flags=privacy_flags,
        )

        # 2. Persist structured explanation record
        now = utc_now_iso()
        explanation_id = f"AIEXPL-{uuid.uuid4().hex[:12].upper()}"
        explanation_record = AIInvestigationExplanationRecord(
            explanation_id=explanation_id,
            investigation_id=inv_id,
            session_id=session_id,
            message_id=None,
            question_text=query,
            question_category=classification["primary_category"],
            generation_mode=generation_mode,
            model_used=model_used,
            insufficient_evidence=bool(explanation_dict.get("insufficient_evidence")),
            source_record_ids=list(explanation_dict.get("referenced_record_ids") or []),
            evidence_refs=list(explanation_dict.get("evidence_refs") or []),
            explanation_structure=dict(explanation_dict.get("sections") or {}),
            knowledge_citations=rag_citations,
            verification_report=verification.to_dict(),
            limitations=limitations,
            review_status="pending_review",
            created_at=now,
            updated_at=now,
        )

        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO ai_investigation_explanations (
                    explanation_id, investigation_id, session_id, message_id,
                    question_text, question_category, generation_mode, model_used,
                    insufficient_evidence, source_record_ids_json, evidence_refs_json,
                    explanation_structure_json, knowledge_citations_json,
                    verification_report_json, limitations_json, review_status,
                    reviewer_name, reviewer_notes, reviewed_at, review_history_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', '', '', NULL, '[]', ?, ?)
                """,
                (
                    explanation_record.explanation_id,
                    inv_id,
                    session_id,
                    None,
                    query,
                    explanation_record.question_category,
                    generation_mode,
                    model_used,
                    1 if explanation_record.insufficient_evidence else 0,
                    json.dumps(explanation_record.source_record_ids),
                    json.dumps(explanation_record.evidence_refs),
                    json.dumps(explanation_record.explanation_structure),
                    json.dumps(explanation_record.knowledge_citations),
                    json.dumps(explanation_record.verification_report),
                    json.dumps(explanation_record.limitations),
                    now,
                    now,
                ),
            )

        # 3. Append assistant message linked to explanation_id
        assistant_msg = self.conversations.append_message(
            session_id=session_id,
            investigation_id=inv_id,
            role="assistant",
            content=final_answer,
            question_category=classification["primary_category"],
            explanation_id=explanation_id,
            generation_mode=generation_mode,
            model_used=model_used,
            insufficient_evidence=explanation_record.insufficient_evidence,
            source_record_ids=explanation_record.source_record_ids,
            evidence_refs=explanation_record.evidence_refs,
            knowledge_citations=rag_citations,
            limitations=limitations,
            privacy_flags=privacy_flags,
        )

        # Link message_id back onto explanation and persist top cross-artifact relationships & recommendations
        with self.db_manager.connect() as conn:
            conn.execute(
                "UPDATE ai_investigation_explanations SET message_id = ? WHERE explanation_id = ?",
                (assistant_msg.message_id, explanation_id),
            )
            all_rels = (
                list(correlation_dict.get("supporting_relationships", []))[:8]
                + list(correlation_dict.get("contradictions", []))[:6]
                + list(correlation_dict.get("duplicate_suppressions", []))[:4]
            )
            for rel in all_rels:
                rel_id = f"AIREL-{uuid.uuid4().hex[:12].upper()}"
                conn.execute(
                    """
                    INSERT INTO ai_evidence_relationships (
                        relationship_id, investigation_id, explanation_id, relationship_type,
                        correlation_basis, source_module_a, source_record_id_a,
                        source_module_b, source_record_id_b, evidence_distinction,
                        independent_sources_count, duplicate_suppressed_count,
                        summary, details_json, limitations, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rel_id,
                        inv_id,
                        explanation_id,
                        rel["relationship_type"],
                        rel["correlation_basis"],
                        rel["source_module_a"],
                        rel["source_record_id_a"],
                        rel["source_module_b"],
                        rel["source_record_id_b"],
                        rel["evidence_distinction"],
                        int(rel.get("independent_sources_count") or 1),
                        int(rel.get("duplicate_suppressed_count") or 0),
                        rel["summary"],
                        json.dumps(rel.get("details") or {}),
                        rel.get("limitations") or "",
                        now,
                    ),
                )

            for g in list(gap_dict.get("gaps", []))[:5]:
                rec_id = f"AIREC-{uuid.uuid4().hex[:12].upper()}"
                conn.execute(
                    """
                    INSERT INTO ai_recommendations (
                        recommendation_id, investigation_id, explanation_id, gap_code,
                        category, priority, title, rationale, suggested_action,
                        supporting_record_ids_json, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                    """,
                    (
                        rec_id,
                        inv_id,
                        explanation_id,
                        g["gap_code"],
                        g["category"],
                        g["priority"],
                        g["title"],
                        g["rationale"],
                        g["suggested_action"],
                        json.dumps(g.get("supporting_record_ids") or []),
                        now,
                    ),
                )

        explanation_record.message_id = assistant_msg.message_id

        self._audit(
            action="ai_investigation_query",
            description=(
                f"Answered {classification['primary_category']} query in session {session_id} "
                f"({generation_mode}, explanation {explanation_id})"
            ),
            actor=actor,
            investigation_id=inv_id,
            details={
                "session_id": session_id,
                "explanation_id": explanation_id,
                "question_category": classification["primary_category"],
                "generation_mode": generation_mode,
                "model_used": model_used,
                "insufficient_evidence": explanation_record.insufficient_evidence,
                "verification_passed": verification.passed,
                "external_ai_used": generation_mode == "external_gemini_grounded",
            },
        )

        return {
            "investigation_id": inv_id,
            "session_id": session_id,
            "user_message": user_msg.to_dict(),
            "assistant_message": assistant_msg.to_dict(),
            "classification": classification,
            "explanation": explanation_record.to_dict(),
            "correlation_report": correlation_dict,
            "ml_interpretation": cached["ml_interpretation"],
            "evidence_gap_report": gap_dict,
            "knowledge_citations": rag_citations,
            "verification_report": verification.to_dict(),
            "privacy_flags": privacy_flags,
        }

    def chat(
        self,
        investigation_id: str,
        query: str,
        session_id: Optional[str] = None,
        include_rag: bool = True,
        include_private_docs: bool = True,
        rag_top_k: int = 5,
        allow_external_ai: bool = False,
        authorize_external_ai_for_case: bool = False,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Single-step local grounded chat used directly by Streamlit and unit tests."""
        prepared = self.prepare_chat(
            investigation_id=investigation_id,
            query=query,
            session_id=session_id,
            include_rag=include_rag,
            include_private_docs=include_private_docs,
            rag_top_k=rag_top_k,
            allow_external_ai=allow_external_ai,
            authorize_external_ai_for_case=authorize_external_ai_for_case,
            actor=actor,
        )
        return self.finalize_chat(turn_id=prepared["turn_id"])

    # ------------------------------------------------------------------
    # Sessions, Explanations & Investigator Review
    # ------------------------------------------------------------------
    def list_sessions(
        self, investigation_id: Optional[str] = None, limit: int = 50
    ) -> Dict[str, Any]:
        sessions = self.conversations.list_sessions(investigation_id=investigation_id, limit=limit)
        return {"sessions": sessions, "count": len(sessions)}

    def get_session(
        self, session_id: str, investigation_id: Optional[str] = None
    ) -> Dict[str, Any]:
        return self.conversations.get_session(
            session_id=session_id, investigation_id=investigation_id
        )

    def clear_session(
        self,
        session_id: str,
        investigation_id: Optional[str] = None,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        res = self.conversations.clear_session(
            session_id=session_id, investigation_id=investigation_id
        )
        self._audit(
            action="ai_session_cleared",
            description=f"Deleted AI investigation session {session_id}",
            actor=actor,
            investigation_id=res["investigation_id"],
            details={"session_id": session_id},
        )
        return res

    def list_explanations(
        self, investigation_id: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        inv_id = self._ensure_investigation(investigation_id)
        with self.db_manager.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM ai_investigation_explanations
                WHERE investigation_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (inv_id, max(1, min(limit, 200))),
            ).fetchall()
        return [self._row_to_explanation(r).to_dict() for r in rows]

    def get_explanation(
        self, explanation_id: str, investigation_id: Optional[str] = None
    ) -> Dict[str, Any]:
        eid = (explanation_id or "").strip()
        if not eid:
            raise ValidationError("explanation_id is required.")
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM ai_investigation_explanations WHERE explanation_id = ?",
                (eid,),
            ).fetchone()
            if row is None:
                raise InvestigationAINotFoundError(f"AI explanation '{eid}' not found.")
            if investigation_id and str(row["investigation_id"]) != investigation_id.strip():
                raise InvestigationAISecurityError(
                    f"Cross-investigation scope violation: explanation '{eid}' does not belong to '{investigation_id}'."
                )
            rel_rows = conn.execute(
                """
                SELECT * FROM ai_evidence_relationships
                WHERE explanation_id = ?
                ORDER BY created_at ASC
                """,
                (eid,),
            ).fetchall()
            rec_rows = conn.execute(
                """
                SELECT * FROM ai_recommendations
                WHERE explanation_id = ?
                ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END ASC
                """,
                (eid,),
            ).fetchall()
        return {
            "explanation": self._row_to_explanation(row).to_dict(),
            "relationships": [self._row_to_relationship(r).to_dict() for r in rel_rows],
            "recommendations": [self._row_to_recommendation(r).to_dict() for r in rec_rows],
        }

    def review_explanation(
        self,
        explanation_id: str,
        review_status: str,
        reviewer_name: str,
        reviewer_notes: str,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Records human investigator adjudication on an AI explanation without mutating Phase 1–10 findings."""
        eid = (explanation_id or "").strip()
        status = (review_status or "").strip().lower()
        reviewer = (reviewer_name or "").strip() or "Lead Investigator"
        notes = (reviewer_notes or "").strip()

        if not eid:
            raise ValidationError("explanation_id is required.")
        if status not in VALID_AI_EXPLANATION_REVIEW_STATUSES:
            raise ValidationError(
                f"Invalid review_status '{status}'. Must be one of: {', '.join(VALID_AI_EXPLANATION_REVIEW_STATUSES)}."
            )
        if not notes:
            raise ValidationError("reviewer_notes (rationale) is required to record an investigator review.")
        if len(notes) > 2000:
            raise ValidationError("reviewer_notes exceeds 2000-character limit.")

        now = utc_now_iso()
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM ai_investigation_explanations WHERE explanation_id = ?",
                (eid,),
            ).fetchone()
            if row is None:
                raise InvestigationAINotFoundError(f"AI explanation '{eid}' not found.")
            owner_inv = str(row["investigation_id"])
            if investigation_id and owner_inv != investigation_id.strip():
                raise InvestigationAISecurityError(
                    f"Cross-investigation scope violation: explanation '{eid}' does not belong to '{investigation_id}'."
                )

            prev_status = str(row["review_status"])
            history = _safe_json(row["review_history_json"], [])
            history.append(
                {
                    "previous_status": prev_status,
                    "new_status": status,
                    "reviewer_name": reviewer,
                    "reviewer_notes": notes,
                    "reviewed_at": now,
                }
            )
            conn.execute(
                """
                UPDATE ai_investigation_explanations
                SET review_status = ?, reviewer_name = ?, reviewer_notes = ?,
                    reviewed_at = ?, review_history_json = ?, updated_at = ?
                WHERE explanation_id = ?
                """,
                (status, reviewer, notes, now, json.dumps(history), now, eid),
            )
            updated = conn.execute(
                "SELECT * FROM ai_investigation_explanations WHERE explanation_id = ?",
                (eid,),
            ).fetchone()

        self._audit(
            action="ai_explanation_reviewed",
            description=f"Investigator '{reviewer}' marked AI explanation {eid} as '{status}'",
            actor=reviewer,
            investigation_id=owner_inv,
            details={
                "explanation_id": eid,
                "previous_status": prev_status,
                "new_status": status,
                "notes_length": len(notes),
            },
        )
        return {
            "explanation": self._row_to_explanation(updated).to_dict(),
            "notice": (
                "Investigator review recorded on Phase 11 AI explanation only; "
                "all underlying Phase 1–10 forensic findings and read-only evidence remain unmodified."
            ),
        }

    # ------------------------------------------------------------------
    # Row mappers
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_explanation(r: Any) -> AIInvestigationExplanationRecord:
        return AIInvestigationExplanationRecord(
            explanation_id=str(r["explanation_id"]),
            investigation_id=str(r["investigation_id"]),
            session_id=r["session_id"],
            message_id=r["message_id"],
            question_text=str(r["question_text"]),
            question_category=str(r["question_category"]),
            generation_mode=str(r["generation_mode"]),
            model_used=str(r["model_used"]),
            insufficient_evidence=bool(r["insufficient_evidence"]),
            source_record_ids=_safe_json(r["source_record_ids_json"], []),
            evidence_refs=_safe_json(r["evidence_refs_json"], []),
            explanation_structure=_safe_json(r["explanation_structure_json"], {}),
            knowledge_citations=_safe_json(r["knowledge_citations_json"], []),
            verification_report=_safe_json(r["verification_report_json"], {}),
            limitations=_safe_json(r["limitations_json"], []),
            review_status=str(r["review_status"]),
            reviewer_name=str(r["reviewer_name"] or ""),
            reviewer_notes=str(r["reviewer_notes"] or ""),
            reviewed_at=r["reviewed_at"],
            review_history=_safe_json(r["review_history_json"], []),
            created_at=str(r["created_at"]),
            updated_at=str(r["updated_at"]),
        )

    @staticmethod
    def _row_to_relationship(r: Any) -> AIEvidenceRelationshipRecord:
        return AIEvidenceRelationshipRecord(
            relationship_id=str(r["relationship_id"]),
            investigation_id=str(r["investigation_id"]),
            explanation_id=r["explanation_id"],
            relationship_type=str(r["relationship_type"]),
            correlation_basis=str(r["correlation_basis"]),
            source_module_a=str(r["source_module_a"]),
            source_record_id_a=str(r["source_record_id_a"]),
            source_module_b=str(r["source_module_b"]),
            source_record_id_b=str(r["source_record_id_b"]),
            evidence_distinction=str(r["evidence_distinction"]),
            independent_sources_count=int(r["independent_sources_count"] or 1),
            duplicate_suppressed_count=int(r["duplicate_suppressed_count"] or 0),
            summary=str(r["summary"]),
            details=_safe_json(r["details_json"], {}),
            limitations=str(r["limitations"] or ""),
            created_at=str(r["created_at"]),
        )

    @staticmethod
    def _row_to_recommendation(r: Any) -> AIRecommendationRecord:
        return AIRecommendationRecord(
            recommendation_id=str(r["recommendation_id"]),
            investigation_id=str(r["investigation_id"]),
            explanation_id=r["explanation_id"],
            gap_code=str(r["gap_code"]),
            category=str(r["category"]),
            priority=str(r["priority"]),
            title=str(r["title"]),
            rationale=str(r["rationale"]),
            suggested_action=str(r["suggested_action"]),
            supporting_record_ids=_safe_json(r["supporting_record_ids_json"], []),
            status=str(r["status"]),
            created_at=str(r["created_at"]),
        )
