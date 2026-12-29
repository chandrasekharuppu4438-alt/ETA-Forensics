"""Hybrid semantic + lexical forensic retriever with strict scope isolation.

Aligned strictly with SQLite schema v10 and Phases 2–9 tables.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from database.db import DatabaseManager
from database.models import (
    InvestigationNotFoundError,
    KnowledgeSecurityError,
    ValidationError,
)
from forensic_engine.rag.embeddings import ForensicEmbeddingEngine, _tokenize_forensic_text
from forensic_engine.rag.vector_store import ForensicVectorStore


@dataclass
class RetrievalFilters:
    """Optional filters applied strictly during retrieval."""

    category_slug: Optional[str] = None
    document_type: Optional[str] = None
    verification_status: Optional[str] = None
    document_id: Optional[str] = None
    include_private_docs: bool = False
    investigation_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category_slug": self.category_slug,
            "document_type": self.document_type,
            "verification_status": self.verification_status,
            "document_id": self.document_id,
            "include_private_docs": self.include_private_docs,
            "investigation_id": self.investigation_id,
        }


@dataclass
class RetrievedPassage:
    """Single retrieved passage from either the knowledge base or authorized case context."""

    source_ref: str
    source_kind: str  # "knowledge" | "investigation_context"
    chunk_id: str
    document_id: str
    document_title: str
    section_title: str
    page_number: Optional[int]
    source_location: str
    chunk_text: str
    content_hash: str
    semantic_score: float
    lexical_score: float
    combined_score: float
    reliability_tier: int = 5
    verification_status: str = "unverified"
    document_type: str = "uploaded_reference"
    category_slug: str = "digital_forensics_fundamentals"
    access_scope: str = "public_knowledge"
    investigation_id: Optional[str] = None
    author: Optional[str] = None
    publisher: Optional[str] = None
    publication_date: Optional[str] = None
    source_url: Optional[str] = None
    prompt_injection_flagged: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_ref": self.source_ref,
            "source_kind": self.source_kind,
            "chunk_id": self.chunk_id,
            "document_id": self.document_id,
            "document_title": self.document_title,
            "section_title": self.section_title,
            "page_number": self.page_number,
            "source_location": self.source_location,
            "chunk_text": self.chunk_text,
            "content_hash": self.content_hash,
            "semantic_score": round(self.semantic_score, 4),
            "lexical_score": round(self.lexical_score, 4),
            "combined_score": round(self.combined_score, 4),
            "reliability_tier": self.reliability_tier,
            "verification_status": self.verification_status,
            "document_type": self.document_type,
            "category_slug": self.category_slug,
            "access_scope": self.access_scope,
            "investigation_id": self.investigation_id,
            "author": self.author,
            "publisher": self.publisher,
            "publication_date": self.publication_date,
            "source_url": self.source_url,
            "prompt_injection_flagged": self.prompt_injection_flagged,
            "metadata": self.metadata,
        }


@dataclass
class RetrievalResult:
    """Complete output of a single RAG retrieval execution."""

    query: str
    effective_query: str
    mode: str
    investigation_id: Optional[str]
    passages: List[RetrievedPassage] = field(default_factory=list)
    investigation_context_passages: List[RetrievedPassage] = field(default_factory=list)
    insufficient_context: bool = False
    insufficient_reason: Optional[str] = None
    threshold_used: float = 0.18
    top_k: int = 5
    total_candidates_scanned: int = 0
    duplicates_suppressed: int = 0
    filters_applied: Dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0

    @property
    def all_passages(self) -> List[RetrievedPassage]:
        return list(self.passages) + list(self.investigation_context_passages)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query": self.query,
            "effective_query": self.effective_query,
            "mode": self.mode,
            "investigation_id": self.investigation_id,
            "passages": [p.to_dict() for p in self.passages],
            "investigation_context_passages": [
                p.to_dict() for p in self.investigation_context_passages
            ],
            "insufficient_context": self.insufficient_context,
            "insufficient_reason": self.insufficient_reason,
            "threshold_used": self.threshold_used,
            "top_k": self.top_k,
            "total_candidates_scanned": self.total_candidates_scanned,
            "duplicates_suppressed": self.duplicates_suppressed,
            "filters_applied": self.filters_applied,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def _jaccard_similarity(tokens_a: Set[str], tokens_b: Set[str]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    inter = len(tokens_a & tokens_b)
    union = len(tokens_a | tokens_b)
    return inter / union if union > 0 else 0.0


def _compute_lexical_score(query_tokens: Sequence[str], doc_text: str, section_title: str) -> float:
    if not query_tokens:
        return 0.0
    doc_tokens = set(_tokenize_forensic_text(doc_text))
    title_tokens = set(_tokenize_forensic_text(section_title))
    if not doc_tokens and not title_tokens:
        return 0.0

    q_unique = list(dict.fromkeys(query_tokens))
    matched_weight = 0.0
    total_weight = 0.0

    for tok in q_unique:
        is_technical = (
            tok.startswith("$")
            or any(ch.isdigit() for ch in tok)
            or len(tok) >= 7
            or tok in {"mft", "usn", "ntfs", "evtx", "ntp", "w32time", "utc", "sha256", "rag"}
        )
        w = 1.6 if is_technical else 1.0
        total_weight += w
        if tok in doc_tokens:
            matched_weight += w
        elif tok in title_tokens:
            matched_weight += w * 0.9
        elif len(tok) >= 5 and any(dt.startswith(tok[:5]) for dt in doc_tokens):
            matched_weight += w * 0.55

    raw_score = (matched_weight / total_weight) if total_weight > 0 else 0.0
    return min(1.0, round(raw_score, 6))


class ForensicRetriever:
    """Hybrid retriever combining vector similarity, lexical precision, and scope isolation."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        embedding_engine: ForensicEmbeddingEngine,
        vector_store: ForensicVectorStore,
        default_threshold: float = 0.18,
    ) -> None:
        self.db_manager = db_manager
        self.embedding_engine = embedding_engine
        self.vector_store = vector_store
        self.default_threshold = float(default_threshold)

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        similarity_threshold: Optional[float] = None,
        mode: str = "general",
        filters: Optional[RetrievalFilters] = None,
        effective_query: Optional[str] = None,
    ) -> RetrievalResult:
        t0 = time.perf_counter()
        cleaned_query = (query or "").strip()
        if not cleaned_query:
            raise ValidationError("Query cannot be empty.")
        search_query = (effective_query or cleaned_query).strip()

        if mode not in {"general", "investigation"}:
            raise ValidationError("mode must be 'general' or 'investigation'.")

        top_k_clamped = max(1, min(int(top_k), 20))
        threshold = (
            self.default_threshold
            if similarity_threshold is None
            else max(0.0, min(float(similarity_threshold), 0.99))
        )
        flt = filters or RetrievalFilters()

        allowed_scopes: List[str] = ["public_knowledge"]
        active_inv_id: Optional[str] = None
        if mode == "investigation":
            if not flt.investigation_id or not flt.investigation_id.strip():
                raise ValidationError(
                    "investigation_id is required when using Investigation Context Mode."
                )
            active_inv_id = flt.investigation_id.strip()
            self._verify_investigation_exists(active_inv_id)
            if flt.include_private_docs:
                allowed_scopes.append("investigation_private")
        else:
            if flt.include_private_docs:
                raise KnowledgeSecurityError(
                    "Private investigation documents cannot be queried in general forensic knowledge mode."
                )

        self.vector_store.load(strict_model_check=True)

        query_vec = self.embedding_engine.embed_query(search_query)
        query_tokens = _tokenize_forensic_text(search_query)

        candidate_hits = self.vector_store.search(
            query_vector=query_vec,
            top_k=max(top_k_clamped * 6, 30),
            allowed_scopes=allowed_scopes,
            investigation_id=active_inv_id,
            category_slug=flt.category_slug,
            document_type=flt.document_type,
            verification_status=flt.verification_status,
            document_id=flt.document_id,
            min_similarity=0.0,
        )

        chunk_rows = self._hydrate_chunks([h.chunk_id for h in candidate_hits])

        scored_candidates: List[Tuple[float, RetrievedPassage]] = []
        for hit in candidate_hits:
            row = chunk_rows.get(hit.chunk_id)
            if row is None:
                continue
            if row["index_status"] != "indexed":
                continue
            if row["access_scope"] == "investigation_private":
                if mode != "investigation" or row["doc_investigation_id"] != active_inv_id:
                    continue

            chunk_text = str(row["chunk_text"])
            section_title = str(row["section_title"] or "Document Content")
            lexical = _compute_lexical_score(query_tokens, chunk_text, section_title)
            semantic = max(0.0, min(1.0, float(hit.similarity)))
            combined = min(1.0, round((0.62 * semantic) + (0.38 * lexical), 6))

            if combined < threshold and semantic < threshold:
                continue

            rel_tier = int(row["reliability_tier"] or 5)
            ver_status = str(row["verification_status"] or "unverified")
            tier_bonus = max(0, 6 - rel_tier) * 0.004
            ver_bonus = 0.008 if ver_status == "verified_authoritative" else 0.0
            rank_score = combined + tier_bonus + ver_bonus

            passage = RetrievedPassage(
                source_ref="",
                source_kind="knowledge",
                chunk_id=str(row["chunk_id"]),
                document_id=str(row["document_id"]),
                document_title=str(row["document_title"]),
                section_title=section_title,
                page_number=row["page_number"],
                source_location=str(row["source_location"] or ""),
                chunk_text=chunk_text,
                content_hash=str(row["content_hash"]),
                semantic_score=semantic,
                lexical_score=lexical,
                combined_score=combined,
                reliability_tier=rel_tier,
                verification_status=ver_status,
                document_type=str(row["document_type"]),
                category_slug=str(row["category_slug"]),
                access_scope=str(row["access_scope"]),
                investigation_id=row["doc_investigation_id"],
                author=row["author"],
                publisher=row["publisher"],
                publication_date=row["publication_date"],
                source_url=row["source_url"],
                prompt_injection_flagged=bool(row.get("prompt_injection_flagged", False)),
                metadata={
                    "chunk_index": row["chunk_index"],
                    "file_format": row["file_format"],
                    "sha256_hash": row["doc_sha256"],
                    "document_version": row["document_version"],
                },
            )
            scored_candidates.append((rank_score, passage))

        scored_candidates.sort(
            key=lambda item: (-item[0], item[1].reliability_tier, item[1].chunk_id)
        )

        selected_passages: List[RetrievedPassage] = []
        seen_hashes: Set[str] = set()
        seen_token_sets: List[Set[str]] = []
        duplicates_suppressed = 0

        for _, passage in scored_candidates:
            if len(selected_passages) >= top_k_clamped:
                break
            if passage.content_hash in seen_hashes:
                duplicates_suppressed += 1
                continue
            p_tokens = set(_tokenize_forensic_text(passage.chunk_text))
            if any(_jaccard_similarity(p_tokens, prev) >= 0.85 for prev in seen_token_sets):
                duplicates_suppressed += 1
                continue
            seen_hashes.add(passage.content_hash)
            seen_token_sets.append(p_tokens)
            passage.source_ref = f"S{len(selected_passages) + 1}"
            selected_passages.append(passage)

        case_passages: List[RetrievedPassage] = []
        if mode == "investigation" and active_inv_id:
            case_passages = self._retrieve_authorized_investigation_context(
                investigation_id=active_inv_id,
                query_tokens=query_tokens,
            )

        insufficient = False
        insufficient_reason: Optional[str] = None
        if not selected_passages and not case_passages:
            insufficient = True
            if self.vector_store.vector_count == 0:
                insufficient_reason = (
                    "The forensic knowledge base currently has no indexed documents. "
                    "Upload and index authoritative forensic references to enable grounded answers."
                )
            else:
                insufficient_reason = (
                    f"No indexed knowledge passages met the relevance threshold ({threshold:.2f}) "
                    "under the active filters."
                )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return RetrievalResult(
            query=cleaned_query,
            effective_query=search_query,
            mode=mode,
            investigation_id=active_inv_id,
            passages=selected_passages,
            investigation_context_passages=case_passages,
            insufficient_context=insufficient,
            insufficient_reason=insufficient_reason,
            threshold_used=threshold,
            top_k=top_k_clamped,
            total_candidates_scanned=len(candidate_hits),
            duplicates_suppressed=duplicates_suppressed,
            filters_applied=flt.to_dict(),
            elapsed_ms=elapsed_ms,
        )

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

    def _hydrate_chunks(self, chunk_ids: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        if not chunk_ids:
            return {}
        placeholders = ",".join("?" for _ in chunk_ids)
        sql = f"""
            SELECT
                c.chunk_id,
                c.document_id,
                c.chunk_index,
                c.section_title,
                c.page_number,
                c.source_location,
                c.content_hash,
                c.chunk_text,
                c.access_scope,
                c.metadata_json AS chunk_meta_json,
                d.document_title,
                d.author,
                d.publisher,
                d.publication_date,
                d.source_url,
                d.document_type,
                d.document_version,
                d.category_slug,
                d.reliability_tier,
                d.verification_status,
                d.index_status,
                d.file_format,
                d.sha256_hash AS doc_sha256,
                d.investigation_id AS doc_investigation_id
            FROM knowledge_chunks c
            JOIN knowledge_documents d ON d.document_id = c.document_id
            WHERE c.chunk_id IN ({placeholders})
        """
        result: Dict[str, Dict[str, Any]] = {}
        with self.db_manager.connect() as conn:
            rows = conn.execute(sql, tuple(chunk_ids)).fetchall()
        for r in rows:
            item = dict(r)
            try:
                cmeta = json.loads(item.get("chunk_meta_json") or "{}")
            except Exception:
                cmeta = {}
            item["prompt_injection_flagged"] = bool(cmeta.get("prompt_injection_flagged", False))
            result[str(item["chunk_id"])] = item
        return result

    def _retrieve_authorized_investigation_context(
        self,
        investigation_id: str,
        query_tokens: Sequence[str],
    ) -> List[RetrievedPassage]:
        """Loads strictly isolated, read-only forensic summaries for ONE investigation."""
        candidates: List[Tuple[float, str, str, str, Dict[str, Any]]] = []
        with self.db_manager.connect() as conn:
            inv = conn.execute(
                """
                SELECT investigation_id, case_title, investigator_name, case_type,
                       investigation_status, case_description, created_at
                FROM investigations
                WHERE investigation_id = ?
                """,
                (investigation_id,),
            ).fetchone()
            if inv is None:
                return []

            ev_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM evidence_files WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()["cnt"]
            event_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM forensic_events WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()["cnt"]

            overview_text = (
                f"Authorized Investigation {inv['investigation_id']}: {inv['case_title']} "
                f"(Type: {inv['case_type']}, Status: {inv['investigation_status']}, "
                f"Lead: {inv['investigator_name']}). "
                f"Evidence files registered: {ev_count}; normalized forensic events: {event_count}. "
                f"Case notes: {inv['case_description'] or 'None recorded.'}"
            )
            candidates.append(
                (
                    1.0,
                    f"CASE-OVERVIEW-{investigation_id}",
                    "Investigation Metadata & Evidence Scope",
                    overview_text,
                    {"table": "investigations", "evidence_count": ev_count, "event_count": event_count},
                )
            )

            # Phase 5 Time Anchors
            anchors = conn.execute(
                """
                SELECT anchor_id, anchor_type, system_timestamp_utc, external_timestamp_utc,
                       calculated_offset_seconds, clock_skew_seconds, anchor_reliability,
                       confidence_level, detection_status
                FROM time_anchors
                WHERE investigation_id = ?
                ORDER BY system_timestamp_utc ASC
                LIMIT 10
                """,
                (investigation_id,),
            ).fetchall()
            if anchors:
                lines = [f"Phase 5 Time Anchors ({len(anchors)} recorded for {investigation_id}):"]
                for a in anchors:
                    off = (
                        a["calculated_offset_seconds"]
                        if a["calculated_offset_seconds"] is not None
                        else a["clock_skew_seconds"]
                    )
                    lines.append(
                        f"- {a['anchor_id']} ({a['anchor_type']}, status={a['detection_status']}, "
                        f"reliability={a['anchor_reliability']}): observed={a['system_timestamp_utc']}, "
                        f"reference={a['external_timestamp_utc']}, offset={off}s, "
                        f"confidence={a['confidence_level']}."
                    )
                txt = "\n".join(lines)
                lex = _compute_lexical_score(query_tokens, txt, "Phase 5 Time Anchors")
                candidates.append(
                    (
                        0.55 + lex * 0.45,
                        f"CASE-ANCHORS-{investigation_id}",
                        "Phase 5 Time-Anchor Summary",
                        txt,
                        {"table": "time_anchors", "record_count": len(anchors)},
                    )
                )

            # Phase 6 Temporal Windows & Boundaries
            windows = conn.execute(
                """
                SELECT window_id, window_start_utc, window_end_utc, weighted_offset_seconds,
                       mean_offset_seconds, confidence_level, coverage_status
                FROM temporal_windows
                WHERE investigation_id = ?
                ORDER BY window_start_utc ASC
                LIMIT 8
                """,
                (investigation_id,),
            ).fetchall()
            boundaries = conn.execute(
                """
                SELECT boundary_id, boundary_start_utc, boundary_end_utc, boundary_type,
                       offset_change_seconds, confidence_level, explanation
                FROM temporal_boundaries
                WHERE investigation_id = ?
                ORDER BY boundary_start_utc ASC
                LIMIT 8
                """,
                (investigation_id,),
            ).fetchall()
            if windows or boundaries:
                lines = [f"Phase 6 Temporal Windows ({len(windows)}) & Boundaries ({len(boundaries)}):"]
                for w in windows[:5]:
                    off = w["weighted_offset_seconds"] if w["weighted_offset_seconds"] is not None else w["mean_offset_seconds"]
                    lines.append(
                        f"- Window {w['window_id']} [{w['window_start_utc']} to {w['window_end_utc']}]: "
                        f"offset={off}s, coverage={w['coverage_status']}, confidence={w['confidence_level']}."
                    )
                for b in boundaries[:5]:
                    lines.append(
                        f"- Boundary {b['boundary_id']} [{b['boundary_start_utc']}..{b['boundary_end_utc']}] "
                        f"({b['boundary_type']}): delta={b['offset_change_seconds']}s, confidence={b['confidence_level']}."
                    )
                txt = "\n".join(lines)
                lex = _compute_lexical_score(query_tokens, txt, "Phase 6 Temporal Analysis")
                candidates.append(
                    (
                        0.50 + lex * 0.50,
                        f"CASE-TEMPORAL-{investigation_id}",
                        "Phase 6 Windowed Clock & Boundary Summary",
                        txt,
                        {"table": "temporal_windows", "windows": len(windows), "boundaries": len(boundaries)},
                    )
                )

            # Phase 7 NTFS Detection Findings
            ntfs = conn.execute(
                """
                SELECT finding_id, file_name, rule_id, rule_name, classification,
                       severity, confidence_level, summary
                FROM ntfs_detection_findings
                WHERE investigation_id = ?
                ORDER BY created_at DESC
                LIMIT 8
                """,
                (investigation_id,),
            ).fetchall()
            if ntfs:
                lines = [f"Phase 7 NTFS Manipulation Findings ({len(ntfs)} for {investigation_id}):"]
                for f in ntfs:
                    lines.append(
                        f"- {f['finding_id']} ({f['file_name']}): rule={f['rule_id']} ({f['rule_name']}), "
                        f"classification={f['classification']}, severity={f['severity']}, "
                        f"confidence={f['confidence_level']}. {f['summary']}"
                    )
                txt = "\n".join(lines)
                lex = _compute_lexical_score(query_tokens, txt, "Phase 7 NTFS Findings")
                candidates.append(
                    (
                        0.50 + lex * 0.50,
                        f"CASE-NTFS-{investigation_id}",
                        "Phase 7 NTFS Timestamp Findings",
                        txt,
                        {"table": "ntfs_detection_findings", "record_count": len(ntfs)},
                    )
                )

            # Phase 8 Isolation Forest Temporal Anomaly Predictions
            ml_rows = conn.execute(
                """
                SELECT prediction_id, primary_event_id, object_name, anomaly_score,
                       anomaly_classification, observed_timestamp_utc
                FROM temporal_anomaly_predictions
                WHERE investigation_id = ?
                  AND anomaly_classification IN ('high_anomaly_score', 'unusual_pattern')
                ORDER BY anomaly_score DESC
                LIMIT 8
                """,
                (investigation_id,),
            ).fetchall()
            if ml_rows:
                lines = [f"Phase 8 Isolation Forest Anomalies ({len(ml_rows)} flagged for {investigation_id}):"]
                for m in ml_rows:
                    lines.append(
                        f"- {m['prediction_id']} (event {m['primary_event_id']}, object={m['object_name']}): "
                        f"score={m['anomaly_score']}, class={m['anomaly_classification']}, "
                        f"observed_utc={m['observed_timestamp_utc']}."
                    )
                txt = "\n".join(lines)
                lex = _compute_lexical_score(query_tokens, txt, "Phase 8 Isolation Forest Anomalies")
                candidates.append(
                    (
                        0.50 + lex * 0.50,
                        f"CASE-ML-{investigation_id}",
                        "Phase 8 Isolation Forest Anomaly Summary",
                        txt,
                        {"table": "temporal_anomaly_predictions", "record_count": len(ml_rows)},
                    )
                )

        overview = candidates[0:1]
        rest = sorted(candidates[1:], key=lambda x: -x[0])[:4]
        ordered = overview + rest

        passages: List[RetrievedPassage] = []
        for idx, (score, cid, title, text, meta) in enumerate(ordered, start=1):
            passages.append(
                RetrievedPassage(
                    source_ref=f"C{idx}",
                    source_kind="investigation_context",
                    chunk_id=cid,
                    document_id=f"CASE-{investigation_id}",
                    document_title=f"Authorized Case Record ({investigation_id})",
                    section_title=title,
                    page_number=None,
                    source_location=f"Investigation {investigation_id} | {title}",
                    chunk_text=text,
                    content_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    semantic_score=round(min(1.0, score), 4),
                    lexical_score=round(min(1.0, score), 4),
                    combined_score=round(min(1.0, score), 4),
                    reliability_tier=1,
                    verification_status="verified_authoritative",
                    document_type="forensic_procedure",
                    category_slug="forensic_reporting_standards",
                    access_scope="investigation_private",
                    investigation_id=investigation_id,
                    metadata=meta,
                )
            )
        return passages
