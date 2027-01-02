"""Phase 11 Investigation Context Engine.

Collects strictly read-only, strictly isolated single-investigation forensic
context across Phases 1–10:
  - Investigation details (Phase 2)
  - Evidence inventory & SHA-256 verification history (Phase 3)
  - Extracted forensic events (Phase 4)
  - Verified time anchors & clock-offset estimates (Phase 5)
  - Temporal windows, clock boundaries, temporal anomalies & piecewise clock models (Phase 6)
  - NTFS detection findings & cross-artifact correlations (Phase 7)
  - Isolation Forest ML predictions, explanations & ML correlations (Phase 8)
  - Unified forensic timeline events (Phase 9)
  - Retrieved RAG forensic knowledge passages (Phase 10)

Every ContextItem retains provenance fields (`investigation_id`, `source_module`,
`source_record_id`, `evidence_id`, `timestamp`, `retrieval_method`,
`access_scope`, `source_provenance`) and NEVER exposes internal filesystem paths.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

from database.db import DatabaseManager
from database.models import InvestigationNotFoundError, ValidationError
from forensic_engine.rag.document_processor import detect_prompt_injection_markers
from forensic_engine.rag.rag_pipeline import ForensicRAGPipeline
from forensic_engine.rag.retriever import RetrievalFilters, RetrievedPassage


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


def _sanitize_text(text: Any, max_len: int = 800) -> str:
    s = str(text or "").strip()
    if len(s) > max_len:
        return s[:max_len] + "..."
    return s


@dataclass
class ContextItem:
    """Single provenance-tracked item in the investigation context bundle."""

    ref_code: str
    investigation_id: str
    source_module: str
    source_record_id: str
    evidence_id: Optional[str]
    timestamp: Optional[str]
    retrieval_method: str
    access_scope: str
    source_provenance: str
    evidence_distinction: str
    summary: str
    data: Dict[str, Any] = field(default_factory=dict)
    prompt_injection_flagged: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ref_code": self.ref_code,
            "investigation_id": self.investigation_id,
            "source_module": self.source_module,
            "source_record_id": self.source_record_id,
            "evidence_id": self.evidence_id,
            "timestamp": self.timestamp,
            "retrieval_method": self.retrieval_method,
            "access_scope": self.access_scope,
            "source_provenance": self.source_provenance,
            "evidence_distinction": self.evidence_distinction,
            "summary": self.summary,
            "data": self.data,
            "prompt_injection_flagged": self.prompt_injection_flagged,
        }


@dataclass
class InvestigationContextBundle:
    """Complete read-only forensic snapshot for a single investigation."""

    investigation_id: str
    investigation: Dict[str, Any]
    evidence_inventory: List[Dict[str, Any]] = field(default_factory=list)
    verifications: List[Dict[str, Any]] = field(default_factory=list)
    extraction_runs: List[Dict[str, Any]] = field(default_factory=list)
    forensic_events: List[Dict[str, Any]] = field(default_factory=list)
    event_counts_by_artifact: Dict[str, int] = field(default_factory=dict)
    missing_timestamp_event_count: int = 0
    time_anchors: List[Dict[str, Any]] = field(default_factory=list)
    clock_offset_estimates: List[Dict[str, Any]] = field(default_factory=list)
    anchor_correlations: List[Dict[str, Any]] = field(default_factory=list)
    temporal_runs: List[Dict[str, Any]] = field(default_factory=list)
    temporal_windows: List[Dict[str, Any]] = field(default_factory=list)
    temporal_boundaries: List[Dict[str, Any]] = field(default_factory=list)
    temporal_anomalies: List[Dict[str, Any]] = field(default_factory=list)
    clock_model_segments: List[Dict[str, Any]] = field(default_factory=list)
    ntfs_runs: List[Dict[str, Any]] = field(default_factory=list)
    ntfs_findings: List[Dict[str, Any]] = field(default_factory=list)
    ntfs_correlations: List[Dict[str, Any]] = field(default_factory=list)
    ntfs_rule_results: List[Dict[str, Any]] = field(default_factory=list)
    ml_runs: List[Dict[str, Any]] = field(default_factory=list)
    ml_models: List[Dict[str, Any]] = field(default_factory=list)
    ml_predictions: List[Dict[str, Any]] = field(default_factory=list)
    ml_explanations: List[Dict[str, Any]] = field(default_factory=list)
    ml_correlations: List[Dict[str, Any]] = field(default_factory=list)
    timeline_snapshot: Optional[Dict[str, Any]] = None
    timeline_events: List[Dict[str, Any]] = field(default_factory=list)
    rag_passages: List[RetrievedPassage] = field(default_factory=list)
    context_items: List[ContextItem] = field(default_factory=list)
    valid_source_record_ids: Set[str] = field(default_factory=set)
    prompt_injection_notices: List[str] = field(default_factory=list)
    module_completion: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def to_compact_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "investigation": self.investigation,
            "counts": {
                "evidence_files": len(self.evidence_inventory),
                "verifications": len(self.verifications),
                "extraction_runs": len(self.extraction_runs),
                "forensic_events_total": sum(self.event_counts_by_artifact.values()),
                "forensic_events_loaded": len(self.forensic_events),
                "missing_timestamp_events": self.missing_timestamp_event_count,
                "time_anchors": len(self.time_anchors),
                "clock_offset_estimates": len(self.clock_offset_estimates),
                "temporal_windows": len(self.temporal_windows),
                "temporal_boundaries": len(self.temporal_boundaries),
                "temporal_anomalies": len(self.temporal_anomalies),
                "clock_model_segments": len(self.clock_model_segments),
                "ntfs_findings": len(self.ntfs_findings),
                "ntfs_correlations": len(self.ntfs_correlations),
                "ml_models": len(self.ml_models),
                "ml_predictions": len(self.ml_predictions),
                "ml_explanations": len(self.ml_explanations),
                "ml_correlations": len(self.ml_correlations),
                "timeline_events_loaded": len(self.timeline_events),
                "rag_passages": len(self.rag_passages),
                "context_items": len(self.context_items),
            },
            "event_counts_by_artifact": self.event_counts_by_artifact,
            "module_completion": self.module_completion,
            "prompt_injection_notices": self.prompt_injection_notices,
        }


class InvestigationContextBuilder:
    """Read-only, strictly isolated context collector across Phases 1–10."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        rag_pipeline: Optional[ForensicRAGPipeline] = None,
    ) -> None:
        self.db_manager = db_manager
        self.rag_pipeline = rag_pipeline

    def _connect_readonly(self) -> sqlite3.Connection:
        """Opens SQLite connection configured with query_only = ON for strict read-only safety."""
        conn = sqlite3.connect(str(self.db_manager.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA query_only = ON;")
        return conn

    def build_context(
        self,
        investigation_id: str,
        query: Optional[str] = None,
        required_modules: Optional[Sequence[str]] = None,
        rag_categories: Optional[Sequence[str]] = None,
        focus_record_ids: Optional[Sequence[str]] = None,
        focus_filenames: Optional[Sequence[str]] = None,
        include_rag: bool = True,
        include_private_docs: bool = True,
        rag_top_k: int = 5,
        max_events: int = 80,
        max_timeline_events: int = 80,
    ) -> InvestigationContextBundle:
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required to build investigation context.")

        req_set: Set[str] = set(required_modules) if required_modules else {
            "investigation",
            "evidence",
            "verifications",
            "events",
            "anchors",
            "offsets",
            "temporal_windows",
            "temporal_boundaries",
            "temporal_anomalies",
            "clock_segments",
            "ntfs_findings",
            "ntfs_correlations",
            "ml_predictions",
            "ml_explanations",
            "ml_correlations",
            "timeline",
        }
        focus_ids = {r.strip() for r in (focus_record_ids or []) if r and r.strip()}
        focus_names = {n.strip().lower() for n in (focus_filenames or []) if n and n.strip()}

        if getattr(self.db_manager, "backend_type", "sqlite") == "mongodb":
            bundle = self._build_context_from_mongo(
                inv_id=inv_id,
                req_set=req_set,
                focus_ids=focus_ids,
                focus_names=focus_names,
                max_events=max_events,
                max_timeline_events=max_timeline_events,
            )
            if include_rag and self.rag_pipeline is not None and query and query.strip():
                self._load_phase10_rag(
                    bundle=bundle,
                    query=query.strip(),
                    rag_categories=rag_categories,
                    include_private_docs=include_private_docs,
                    top_k=rag_top_k,
                )
            self._compute_module_completion(bundle)
            self._build_context_items(bundle, req_set, focus_ids, focus_names)
            return bundle

        conn = self._connect_readonly()
        try:
            inv_row = conn.execute(
                """
                SELECT investigation_id, case_title, investigator_name, case_description,
                       description, case_type, investigation_status, status, created_at, updated_at
                FROM investigations
                WHERE investigation_id = ?
                """,
                (inv_id,),
            ).fetchone()
            if inv_row is None:
                raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")

            investigation = {
                "investigation_id": str(inv_row["investigation_id"]),
                "case_title": str(inv_row["case_title"]),
                "investigator_name": str(inv_row["investigator_name"]),
                "case_description": str(inv_row["case_description"] or inv_row["description"] or ""),
                "case_type": str(inv_row["case_type"] or ""),
                "investigation_status": str(inv_row["investigation_status"] or inv_row["status"] or "open"),
                "created_at": str(inv_row["created_at"]),
                "updated_at": str(inv_row["updated_at"]),
            }

            bundle = InvestigationContextBundle(
                investigation_id=inv_id,
                investigation=investigation,
            )

            # Always load lightweight case-wide counts/inventory so module completion & gaps are accurate
            self._load_evidence_and_verifications(conn, bundle)
            self._load_extraction_and_events(conn, bundle, focus_ids, focus_names, max_events, load_rows=("events" in req_set or "investigation" in req_set))
            self._load_phase5_anchors(conn, bundle)
            self._load_phase6_temporal(conn, bundle)
            self._load_phase7_ntfs(conn, bundle)
            self._load_phase8_ml(conn, bundle)
            self._load_phase9_timeline(conn, bundle, focus_ids, focus_names, max_timeline_events)
        finally:
            conn.close()

        # Phase 10 RAG knowledge retrieval (scoped strictly to public + authorized case private docs)
        if include_rag and self.rag_pipeline is not None and query and query.strip():
            self._load_phase10_rag(
                bundle=bundle,
                query=query.strip(),
                rag_categories=rag_categories,
                include_private_docs=include_private_docs,
                top_k=rag_top_k,
            )

        self._compute_module_completion(bundle)
        self._build_context_items(bundle, req_set, focus_ids, focus_names)
        return bundle

    def _build_context_from_mongo(
        self,
        inv_id: str,
        req_set: Set[str],
        focus_ids: Set[str],
        focus_names: Set[str],
        max_events: int,
        max_timeline_events: int,
    ) -> InvestigationContextBundle:
        """Read-only, investigation-isolated context collection from MongoDB."""
        db = self.db_manager.db
        inv_doc = db["investigations"].find_one({"investigation_id": inv_id}, {"_id": 0})
        if inv_doc is None:
            raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")

        investigation = {
            "investigation_id": str(inv_doc["investigation_id"]),
            "case_title": str(inv_doc.get("case_title", "")),
            "investigator_name": str(inv_doc.get("investigator_name", "")),
            "case_description": str(inv_doc.get("case_description") or inv_doc.get("description") or ""),
            "case_type": str(inv_doc.get("case_type") or ""),
            "investigation_status": str(inv_doc.get("investigation_status") or inv_doc.get("status") or "open"),
            "created_at": str(inv_doc.get("created_at", "")),
            "updated_at": str(inv_doc.get("updated_at", "")),
        }
        bundle = InvestigationContextBundle(investigation_id=inv_id, investigation=investigation)

        scope = {"investigation_id": inv_id}
        bundle.evidence_inventory = list(
            db["evidence_files"].find(scope, {"_id": 0, "stored_path": 0, "storage_path": 0}).sort("uploaded_at", -1)
        )
        bundle.verifications = list(
            db["evidence_verifications"].find(scope, {"_id": 0}).sort("verified_at", -1)
        )
        bundle.extraction_runs = list(
            db["extraction_runs"].find(scope, {"_id": 0}).sort("completed_at", -1)
        )
        bundle.total_events_count = db["forensic_events"].count_documents(scope)
        if "events" in req_set or "investigation" in req_set:
            bundle.events = list(
                db["forensic_events"].find(scope, {"_id": 0}).sort("observed_timestamp_utc", 1).limit(max_events)
            )
        bundle.time_anchors = list(db["time_anchors"].find(scope, {"_id": 0}))
        bundle.clock_offset_estimates = list(db["clock_offset_estimates"].find(scope, {"_id": 0}))
        bundle.temporal_windows = list(db["temporal_windows"].find(scope, {"_id": 0}))
        bundle.temporal_boundaries = list(db["temporal_boundaries"].find(scope, {"_id": 0}))
        bundle.temporal_anomalies = list(db["temporal_anomalies"].find(scope, {"_id": 0}))
        bundle.clock_model_segments = list(db["clock_model_segments"].find(scope, {"_id": 0}))
        bundle.ntfs_findings = list(db["ntfs_detection_findings"].find(scope, {"_id": 0}))
        bundle.ntfs_correlations = list(db["ntfs_record_correlations"].find(scope, {"_id": 0}))
        bundle.ml_predictions = list(db["temporal_anomaly_predictions"].find(scope, {"_id": 0}))
        bundle.ml_explanations = list(db["ml_anomaly_explanations"].find(scope, {"_id": 0}))
        bundle.ml_correlations = list(db["ml_forensic_correlations"].find(scope, {"_id": 0}))
        bundle.total_timeline_count = db["timeline_events_cache"].count_documents(scope)
        bundle.timeline_events = list(
            db["timeline_events_cache"]
            .find(scope, {"_id": 0})
            .sort("observed_timestamp_utc", 1)
            .limit(max_timeline_events)
        )
        return bundle

    # ------------------------------------------------------------------
    # Read-only loaders (never exposing storage_path / stored_path / artifact_filename)
    # ------------------------------------------------------------------
    def _load_evidence_and_verifications(
        self, conn: sqlite3.Connection, bundle: InvestigationContextBundle
    ) -> None:
        ev_rows = conn.execute(
            """
            SELECT evidence_id, investigation_id, original_filename, evidence_category,
                   artifact_type, mime_type, file_size_bytes, sha256_hash, is_read_only,
                   validation_status, verification_status, parser_status, uploaded_at,
                   last_verified_at, last_verified_hash, verification_count,
                   is_duplicate, duplicate_of_evidence_id, notes
            FROM evidence_files
            WHERE investigation_id = ?
            ORDER BY uploaded_at DESC
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in ev_rows:
            bundle.evidence_inventory.append(
                {
                    "evidence_id": str(r["evidence_id"]),
                    "investigation_id": str(r["investigation_id"]),
                    "original_filename": str(r["original_filename"]),
                    "evidence_category": str(r["evidence_category"] or r["artifact_type"]),
                    "mime_type": str(r["mime_type"]),
                    "file_size_bytes": int(r["file_size_bytes"] or 0),
                    "sha256_hash": str(r["sha256_hash"]),
                    "is_read_only": bool(r["is_read_only"]),
                    "verification_status": str(r["verification_status"] or r["validation_status"]),
                    "parser_status": str(r["parser_status"]),
                    "uploaded_at": str(r["uploaded_at"]),
                    "last_verified_at": r["last_verified_at"],
                    "last_verified_hash": r["last_verified_hash"],
                    "verification_count": int(r["verification_count"] or 0),
                    "is_duplicate": bool(r["is_duplicate"]),
                    "duplicate_of_evidence_id": r["duplicate_of_evidence_id"],
                    "notes": _sanitize_text(r["notes"], 300),
                }
            )

        ver_rows = conn.execute(
            """
            SELECT verification_id, evidence_id, investigation_id, expected_sha256,
                   computed_sha256, status, verified_at, verified_by, notes
            FROM evidence_verifications
            WHERE investigation_id = ?
            ORDER BY verified_at DESC
            LIMIT 100
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in ver_rows:
            bundle.verifications.append(
                {
                    "verification_id": int(r["verification_id"]),
                    "evidence_id": str(r["evidence_id"]),
                    "expected_sha256": str(r["expected_sha256"]),
                    "computed_sha256": str(r["computed_sha256"]),
                    "status": str(r["status"]),
                    "verified_at": str(r["verified_at"]),
                    "verified_by": str(r["verified_by"]),
                    "notes": _sanitize_text(r["notes"], 250),
                }
            )

    def _load_extraction_and_events(
        self,
        conn: sqlite3.Connection,
        bundle: InvestigationContextBundle,
        focus_ids: Set[str],
        focus_names: Set[str],
        max_events: int,
        load_rows: bool,
    ) -> None:
        run_rows = conn.execute(
            """
            SELECT run_id, evidence_id, parser_name, status, events_extracted,
                   records_scanned, warnings_count, errors_count, sha256_before,
                   sha256_after, integrity_preserved, started_at, completed_at
            FROM extraction_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC
            LIMIT 50
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in run_rows:
            bundle.extraction_runs.append(
                {
                    "run_id": str(r["run_id"]),
                    "evidence_id": str(r["evidence_id"]),
                    "parser_name": str(r["parser_name"]),
                    "status": str(r["status"]),
                    "events_extracted": int(r["events_extracted"] or 0),
                    "records_scanned": int(r["records_scanned"] or 0),
                    "warnings_count": int(r["warnings_count"] or 0),
                    "errors_count": int(r["errors_count"] or 0),
                    "sha256_before": str(r["sha256_before"]),
                    "sha256_after": str(r["sha256_after"]),
                    "integrity_preserved": bool(r["integrity_preserved"]),
                    "completed_at": str(r["completed_at"]),
                }
            )

        cnt_rows = conn.execute(
            """
            SELECT source_artifact, COUNT(*) AS cnt
            FROM forensic_events
            WHERE investigation_id = ?
            GROUP BY source_artifact
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in cnt_rows:
            bundle.event_counts_by_artifact[str(r["source_artifact"])] = int(r["cnt"] or 0)

        miss_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM forensic_events
            WHERE investigation_id = ?
              AND (extraction_status = 'timestamp_error'
                   OR normalized_timestamp_utc = ''
                   OR normalized_utc = '')
            """,
            (bundle.investigation_id,),
        ).fetchone()
        bundle.missing_timestamp_event_count = int(miss_row["cnt"] or 0) if miss_row else 0

        if not load_rows:
            return

        rows = conn.execute(
            """
            SELECT event_id, evidence_id, source_artifact, event_type, object_name,
                   object_path, original_timestamp, normalized_timestamp_utc, normalized_utc,
                   estimated_utc, timezone_assumption, timestamp_type, source_record_id,
                   extraction_status, metadata_json
            FROM forensic_events
            WHERE investigation_id = ?
            ORDER BY normalized_utc ASC
            LIMIT ?
            """,
            (bundle.investigation_id, max(max_events, 40)),
        ).fetchall()

        seen_ids: Set[str] = set()
        for r in rows:
            eid = str(r["event_id"])
            seen_ids.add(eid)
            bundle.forensic_events.append(self._row_to_event_dict(r))

        # Ensure specifically mentioned event IDs or filenames are included even on large cases
        for fid in focus_ids:
            if fid.upper().startswith("EVT-") and fid not in seen_ids:
                r = conn.execute(
                    """
                    SELECT event_id, evidence_id, source_artifact, event_type, object_name,
                           object_path, original_timestamp, normalized_timestamp_utc, normalized_utc,
                           estimated_utc, timezone_assumption, timestamp_type, source_record_id,
                           extraction_status, metadata_json
                    FROM forensic_events
                    WHERE investigation_id = ? AND event_id = ?
                    """,
                    (bundle.investigation_id, fid),
                ).fetchone()
                if r is not None:
                    seen_ids.add(str(r["event_id"]))
                    bundle.forensic_events.append(self._row_to_event_dict(r))

        for fname in focus_names:
            escaped = fname.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            f_rows = conn.execute(
                """
                SELECT event_id, evidence_id, source_artifact, event_type, object_name,
                       object_path, original_timestamp, normalized_timestamp_utc, normalized_utc,
                       estimated_utc, timezone_assumption, timestamp_type, source_record_id,
                       extraction_status, metadata_json
                FROM forensic_events
                WHERE investigation_id = ?
                  AND (LOWER(object_name) LIKE ? ESCAPE '\\' OR LOWER(object_path) LIKE ? ESCAPE '\\')
                ORDER BY normalized_utc ASC
                LIMIT 25
                """,
                (bundle.investigation_id, f"%{escaped}%", f"%{escaped}%"),
            ).fetchall()
            for r in f_rows:
                eid = str(r["event_id"])
                if eid not in seen_ids:
                    seen_ids.add(eid)
                    bundle.forensic_events.append(self._row_to_event_dict(r))

    @staticmethod
    def _row_to_event_dict(r: sqlite3.Row) -> Dict[str, Any]:
        meta = _safe_json(r["metadata_json"], {})
        return {
            "event_id": str(r["event_id"]),
            "evidence_id": str(r["evidence_id"]),
            "source_artifact": str(r["source_artifact"]),
            "event_type": str(r["event_type"]),
            "object_name": _sanitize_text(r["object_name"], 200),
            "object_path": _sanitize_text(r["object_path"], 260),
            "original_timestamp": str(r["original_timestamp"]),
            "normalized_timestamp_utc": str(r["normalized_timestamp_utc"] or r["normalized_utc"]),
            "estimated_utc": r["estimated_utc"],
            "timezone_assumption": str(r["timezone_assumption"] or "UTC"),
            "timestamp_type": str(r["timestamp_type"]),
            "source_record_id": str(r["source_record_id"]),
            "extraction_status": str(r["extraction_status"]),
            "mft_entry_number": meta.get("entry_number") or meta.get("mft_entry_number"),
            "sequence_number": meta.get("sequence_number"),
            "reason_flags": meta.get("update_reasons") or meta.get("reason_flags"),
            "event_code": meta.get("event_id") or meta.get("windows_event_id"),
        }

    def _load_phase5_anchors(
        self, conn: sqlite3.Connection, bundle: InvestigationContextBundle
    ) -> None:
        a_rows = conn.execute(
            """
            SELECT anchor_id, evidence_id, forensic_event_id, event_id, anchor_scope,
                   anchoring_classification, anchor_type, source_description,
                   system_timestamp_utc, external_timestamp_utc, reference_timezone,
                   reference_source, source_name, calculated_offset_seconds, clock_skew_seconds,
                   estimated_corrected_timestamp, source_reliability, anchor_reliability,
                   confidence_level, confidence_score, uncertainty_seconds,
                   detection_status, limitations, explanation_json, created_at
            FROM time_anchors
            WHERE investigation_id = ?
            ORDER BY system_timestamp_utc ASC
            LIMIT 100
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in a_rows:
            offset_val = r["calculated_offset_seconds"]
            if offset_val is None:
                offset_val = r["clock_skew_seconds"]
            bundle.time_anchors.append(
                {
                    "anchor_id": str(r["anchor_id"]),
                    "evidence_id": r["evidence_id"],
                    "forensic_event_id": r["forensic_event_id"] or r["event_id"],
                    "anchor_scope": str(r["anchor_scope"]),
                    "anchoring_classification": str(r["anchoring_classification"]),
                    "anchor_type": str(r["anchor_type"]),
                    "source_description": _sanitize_text(r["source_description"], 240),
                    "system_timestamp_utc": str(r["system_timestamp_utc"]),
                    "external_timestamp_utc": str(r["external_timestamp_utc"]),
                    "reference_timezone": str(r["reference_timezone"] or "UTC"),
                    "reference_source": str(r["reference_source"] or r["source_name"]),
                    "calculated_offset_seconds": float(offset_val) if offset_val is not None else None,
                    "estimated_corrected_timestamp": r["estimated_corrected_timestamp"],
                    "source_reliability": str(r["source_reliability"]),
                    "confidence_level": str(r["confidence_level"]),
                    "confidence_score": float(r["confidence_score"] or 0.0),
                    "uncertainty_seconds": float(r["uncertainty_seconds"] or 0.0),
                    "detection_status": str(r["detection_status"]),
                    "limitations": _sanitize_text(r["limitations"], 300),
                    "explanation": _safe_json(r["explanation_json"], {}),
                }
            )

        est_rows = conn.execute(
            """
            SELECT estimate_id, anchor_count, valid_anchor_count, mean_offset_seconds,
                   median_offset_seconds, min_offset_seconds, max_offset_seconds,
                   std_dev_seconds, offset_variation_seconds, weighted_mean_offset_seconds,
                   propagated_uncertainty_seconds, confidence_level, has_conflicts,
                   outlier_anchor_ids_json, supporting_anchor_ids_json, limitations, computed_at
            FROM clock_offset_estimates
            WHERE investigation_id = ?
            ORDER BY computed_at DESC
            LIMIT 10
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in est_rows:
            bundle.clock_offset_estimates.append(
                {
                    "estimate_id": str(r["estimate_id"]),
                    "anchor_count": int(r["anchor_count"] or 0),
                    "valid_anchor_count": int(r["valid_anchor_count"] or 0),
                    "mean_offset_seconds": r["mean_offset_seconds"],
                    "median_offset_seconds": r["median_offset_seconds"],
                    "min_offset_seconds": r["min_offset_seconds"],
                    "max_offset_seconds": r["max_offset_seconds"],
                    "std_dev_seconds": r["std_dev_seconds"],
                    "offset_variation_seconds": r["offset_variation_seconds"],
                    "weighted_mean_offset_seconds": r["weighted_mean_offset_seconds"],
                    "propagated_uncertainty_seconds": r["propagated_uncertainty_seconds"],
                    "confidence_level": str(r["confidence_level"]),
                    "has_conflicts": bool(r["has_conflicts"]),
                    "outlier_anchor_ids": _safe_json(r["outlier_anchor_ids_json"], []),
                    "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
                    "limitations": _sanitize_text(r["limitations"], 300),
                    "computed_at": str(r["computed_at"]),
                }
            )

        corr_rows = conn.execute(
            """
            SELECT correlation_id, anchor_id, forensic_event_id, classification, reason,
                   time_delta_seconds, observed_timestamp_utc, reference_timestamp_utc,
                   applied_offset_seconds, estimated_corrected_timestamp_utc,
                   confidence_level, uncertainty_seconds, limitations
            FROM anchor_correlations
            WHERE investigation_id = ?
            ORDER BY created_at DESC
            LIMIT 60
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in corr_rows:
            bundle.anchor_correlations.append(
                {
                    "correlation_id": str(r["correlation_id"]),
                    "anchor_id": r["anchor_id"],
                    "forensic_event_id": r["forensic_event_id"],
                    "classification": str(r["classification"]),
                    "reason": _sanitize_text(r["reason"], 240),
                    "time_delta_seconds": r["time_delta_seconds"],
                    "observed_timestamp_utc": str(r["observed_timestamp_utc"]),
                    "estimated_corrected_timestamp_utc": r["estimated_corrected_timestamp_utc"],
                    "confidence_level": str(r["confidence_level"]),
                    "uncertainty_seconds": r["uncertainty_seconds"],
                    "limitations": _sanitize_text(r["limitations"], 220),
                }
            )

    def _load_phase6_temporal(
        self, conn: sqlite3.Connection, bundle: InvestigationContextBundle
    ) -> None:
        run_rows = conn.execute(
            """
            SELECT run_id, window_duration_seconds, overlap_seconds, min_anchor_count,
                   window_count, supported_window_count, boundary_count, anomaly_count,
                   segment_count, drift_classification, drift_rate_sec_per_hour,
                   drift_rate_sec_per_day, drift_summary_json, limitations, completed_at
            FROM temporal_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC
            LIMIT 5
            """,
            (bundle.investigation_id,),
        ).fetchall()
        latest_run_id: Optional[str] = None
        for idx, r in enumerate(run_rows):
            if idx == 0:
                latest_run_id = str(r["run_id"])
            bundle.temporal_runs.append(
                {
                    "run_id": str(r["run_id"]),
                    "window_duration_seconds": float(r["window_duration_seconds"]),
                    "overlap_seconds": float(r["overlap_seconds"]),
                    "window_count": int(r["window_count"] or 0),
                    "supported_window_count": int(r["supported_window_count"] or 0),
                    "boundary_count": int(r["boundary_count"] or 0),
                    "anomaly_count": int(r["anomaly_count"] or 0),
                    "segment_count": int(r["segment_count"] or 0),
                    "drift_classification": str(r["drift_classification"]),
                    "drift_rate_sec_per_hour": r["drift_rate_sec_per_hour"],
                    "drift_rate_sec_per_day": r["drift_rate_sec_per_day"],
                    "drift_summary": _safe_json(r["drift_summary_json"], {}),
                    "limitations": _sanitize_text(r["limitations"], 300),
                    "completed_at": str(r["completed_at"]),
                }
            )

        if not latest_run_id:
            return

        w_rows = conn.execute(
            """
            SELECT window_id, window_index, window_mode, window_start_utc, window_end_utc,
                   anchor_count, valid_anchor_count, mean_offset_seconds, median_offset_seconds,
                   weighted_offset_seconds, uncertainty_seconds, confidence_level,
                   coverage_status, supporting_anchor_ids_json, warnings_json
            FROM temporal_windows
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY window_index ASC
            LIMIT 60
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in w_rows:
            bundle.temporal_windows.append(
                {
                    "window_id": str(r["window_id"]),
                    "window_index": int(r["window_index"]),
                    "window_mode": str(r["window_mode"]),
                    "window_start_utc": str(r["window_start_utc"]),
                    "window_end_utc": str(r["window_end_utc"]),
                    "anchor_count": int(r["anchor_count"] or 0),
                    "valid_anchor_count": int(r["valid_anchor_count"] or 0),
                    "mean_offset_seconds": r["mean_offset_seconds"],
                    "median_offset_seconds": r["median_offset_seconds"],
                    "weighted_offset_seconds": r["weighted_offset_seconds"],
                    "uncertainty_seconds": r["uncertainty_seconds"],
                    "confidence_level": str(r["confidence_level"]),
                    "coverage_status": str(r["coverage_status"]),
                    "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
                    "warnings": _safe_json(r["warnings_json"], []),
                }
            )

        b_rows = conn.execute(
            """
            SELECT boundary_id, boundary_type, boundary_start_utc, boundary_end_utc,
                   earliest_possible_time, latest_possible_time, estimated_transition_time,
                   transition_time_uncertainty, is_observed_system_event,
                   previous_offset_seconds, next_offset_seconds, offset_change_seconds,
                   uncertainty_seconds, confidence_level, detection_method,
                   supporting_event_ids_json, supporting_anchor_ids_json,
                   explanation, explanation_json, limitations
            FROM temporal_boundaries
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY boundary_start_utc ASC
            LIMIT 50
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in b_rows:
            bundle.temporal_boundaries.append(
                {
                    "boundary_id": str(r["boundary_id"]),
                    "boundary_type": str(r["boundary_type"]),
                    "boundary_start_utc": str(r["boundary_start_utc"]),
                    "boundary_end_utc": str(r["boundary_end_utc"]),
                    "earliest_possible_time": str(r["earliest_possible_time"]),
                    "latest_possible_time": str(r["latest_possible_time"]),
                    "estimated_transition_time": r["estimated_transition_time"],
                    "transition_time_uncertainty": r["transition_time_uncertainty"],
                    "is_observed_system_event": bool(r["is_observed_system_event"]),
                    "previous_offset_seconds": r["previous_offset_seconds"],
                    "next_offset_seconds": r["next_offset_seconds"],
                    "offset_change_seconds": r["offset_change_seconds"],
                    "uncertainty_seconds": r["uncertainty_seconds"],
                    "confidence_level": str(r["confidence_level"]),
                    "detection_method": str(r["detection_method"]),
                    "supporting_event_ids": _safe_json(r["supporting_event_ids_json"], []),
                    "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
                    "explanation": _sanitize_text(r["explanation"], 350),
                    "explanation_detail": _safe_json(r["explanation_json"], {}),
                    "limitations": _sanitize_text(r["limitations"], 300),
                }
            )

        an_rows = conn.execute(
            """
            SELECT anomaly_id, anomaly_type, severity, confidence_level, window_id, boundary_id,
                   observed_start_utc, observed_end_utc, affected_event_ids_json,
                   supporting_anchor_ids_json, observed_value, expected_value, threshold_used,
                   uncertainty_seconds, explanation, alternative_explanations_json,
                   limitations, review_status, review_notes
            FROM temporal_anomalies
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY created_at DESC
            LIMIT 60
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in an_rows:
            bundle.temporal_anomalies.append(
                {
                    "anomaly_id": str(r["anomaly_id"]),
                    "anomaly_type": str(r["anomaly_type"]),
                    "severity": str(r["severity"]),
                    "confidence_level": str(r["confidence_level"]),
                    "window_id": r["window_id"],
                    "boundary_id": r["boundary_id"],
                    "observed_start_utc": str(r["observed_start_utc"]),
                    "observed_end_utc": str(r["observed_end_utc"]),
                    "affected_event_ids": _safe_json(r["affected_event_ids_json"], []),
                    "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
                    "observed_value": str(r["observed_value"]),
                    "expected_value": str(r["expected_value"]),
                    "threshold_used": str(r["threshold_used"]),
                    "uncertainty_seconds": r["uncertainty_seconds"],
                    "explanation": _sanitize_text(r["explanation"], 350),
                    "alternative_explanations": _safe_json(r["alternative_explanations_json"], []),
                    "limitations": _sanitize_text(r["limitations"], 280),
                    "review_status": str(r["review_status"]),
                    "review_notes": _sanitize_text(r["review_notes"], 200),
                }
            )

        s_rows = conn.execute(
            """
            SELECT segment_id, segment_index, segment_start_utc, segment_end_utc,
                   segment_type, base_offset_seconds, drift_rate_sec_per_hour,
                   drift_rate_sec_per_day, reference_epoch_utc, uncertainty_seconds,
                   confidence_level, is_supported, extrapolation_warning,
                   supporting_anchor_ids_json, limitations
            FROM clock_model_segments
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY segment_index ASC
            LIMIT 40
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in s_rows:
            bundle.clock_model_segments.append(
                {
                    "segment_id": str(r["segment_id"]),
                    "segment_index": int(r["segment_index"]),
                    "segment_start_utc": str(r["segment_start_utc"]),
                    "segment_end_utc": str(r["segment_end_utc"]),
                    "segment_type": str(r["segment_type"]),
                    "base_offset_seconds": r["base_offset_seconds"],
                    "drift_rate_sec_per_hour": r["drift_rate_sec_per_hour"],
                    "drift_rate_sec_per_day": r["drift_rate_sec_per_day"],
                    "uncertainty_seconds": r["uncertainty_seconds"],
                    "confidence_level": str(r["confidence_level"]),
                    "is_supported": bool(r["is_supported"]),
                    "extrapolation_warning": _sanitize_text(r["extrapolation_warning"], 240),
                    "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
                    "limitations": _sanitize_text(r["limitations"], 240),
                }
            )

    def _load_phase7_ntfs(
        self, conn: sqlite3.Connection, bundle: InvestigationContextBundle
    ) -> None:
        run_rows = conn.execute(
            """
            SELECT run_id, status, mft_records_analyzed, usn_records_analyzed,
                   logfile_records_analyzed, findings_count, suspicious_count,
                   strong_indicator_count, correlations_count, artifact_coverage_json,
                   summary_json, limitations, completed_at
            FROM ntfs_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC
            LIMIT 5
            """,
            (bundle.investigation_id,),
        ).fetchall()
        latest_run_id: Optional[str] = None
        for idx, r in enumerate(run_rows):
            if idx == 0:
                latest_run_id = str(r["run_id"])
            bundle.ntfs_runs.append(
                {
                    "run_id": str(r["run_id"]),
                    "status": str(r["status"]),
                    "mft_records_analyzed": int(r["mft_records_analyzed"] or 0),
                    "usn_records_analyzed": int(r["usn_records_analyzed"] or 0),
                    "logfile_records_analyzed": int(r["logfile_records_analyzed"] or 0),
                    "findings_count": int(r["findings_count"] or 0),
                    "suspicious_count": int(r["suspicious_count"] or 0),
                    "strong_indicator_count": int(r["strong_indicator_count"] or 0),
                    "correlations_count": int(r["correlations_count"] or 0),
                    "artifact_coverage": _safe_json(r["artifact_coverage_json"], {}),
                    "limitations": _sanitize_text(r["limitations"], 300),
                    "completed_at": str(r["completed_at"]),
                }
            )

        if not latest_run_id:
            return

        f_rows = conn.execute(
            """
            SELECT finding_id, evidence_id, rule_id, rule_name, classification, severity,
                   confidence_level, confidence_rationale, file_name, file_path,
                   file_reference, sequence_number, summary, finding_fingerprint,
                   supporting_artifacts_json, supporting_record_ids_json,
                   supporting_event_ids_json, supporting_anchor_ids_json,
                   supporting_boundary_ids_json, timestamps_compared_json,
                   calculated_difference_seconds, explanation_json,
                   alternative_explanations_json, limitations, review_status,
                   reviewer_notes, created_at
            FROM ntfs_detection_findings
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY CASE severity
                WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0
            END DESC, created_at DESC
            LIMIT 80
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in f_rows:
            bundle.ntfs_findings.append(
                {
                    "finding_id": str(r["finding_id"]),
                    "evidence_id": r["evidence_id"],
                    "rule_id": str(r["rule_id"]),
                    "rule_name": str(r["rule_name"]),
                    "classification": str(r["classification"]),
                    "severity": str(r["severity"]),
                    "confidence_level": str(r["confidence_level"]),
                    "file_name": _sanitize_text(r["file_name"], 180),
                    "file_path": _sanitize_text(r["file_path"], 240),
                    "file_reference": str(r["file_reference"]),
                    "sequence_number": str(r["sequence_number"]),
                    "summary": _sanitize_text(r["summary"], 350),
                    "finding_fingerprint": str(r["finding_fingerprint"]),
                    "supporting_artifacts": _safe_json(r["supporting_artifacts_json"], []),
                    "supporting_record_ids": _safe_json(r["supporting_record_ids_json"], []),
                    "supporting_event_ids": _safe_json(r["supporting_event_ids_json"], []),
                    "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
                    "supporting_boundary_ids": _safe_json(r["supporting_boundary_ids_json"], []),
                    "timestamps_compared": _safe_json(r["timestamps_compared_json"], {}),
                    "calculated_difference_seconds": r["calculated_difference_seconds"],
                    "explanation": _safe_json(r["explanation_json"], {}),
                    "alternative_explanations": _safe_json(r["alternative_explanations_json"], []),
                    "limitations": _sanitize_text(r["limitations"], 300),
                    "review_status": str(r["review_status"]),
                    "reviewer_notes": _sanitize_text(r["reviewer_notes"], 200),
                    "created_at": str(r["created_at"]),
                }
            )

        c_rows = conn.execute(
            """
            SELECT correlation_id, file_name, file_reference, sequence_number,
                   source_artifact_a, source_record_a, source_artifact_b, source_record_b,
                   correlation_method, time_delta_seconds, confidence_level,
                   confidence_explanation, limitations, independent_sources_count
            FROM ntfs_record_correlations
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY independent_sources_count DESC
            LIMIT 60
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in c_rows:
            bundle.ntfs_correlations.append(
                {
                    "correlation_id": str(r["correlation_id"]),
                    "file_name": _sanitize_text(r["file_name"], 180),
                    "file_reference": str(r["file_reference"]),
                    "sequence_number": str(r["sequence_number"]),
                    "source_artifact_a": str(r["source_artifact_a"]),
                    "source_record_a": str(r["source_record_a"]),
                    "source_artifact_b": str(r["source_artifact_b"]),
                    "source_record_b": str(r["source_record_b"]),
                    "correlation_method": str(r["correlation_method"]),
                    "time_delta_seconds": r["time_delta_seconds"],
                    "confidence_level": str(r["confidence_level"]),
                    "confidence_explanation": _sanitize_text(r["confidence_explanation"], 240),
                    "limitations": _sanitize_text(r["limitations"], 220),
                    "independent_sources_count": int(r["independent_sources_count"] or 2),
                }
            )

        rr_rows = conn.execute(
            """
            SELECT rule_id, rule_name, status, classification, records_evaluated,
                   findings_triggered, limitations
            FROM ntfs_rule_results
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY rule_id ASC
            """,
            (bundle.investigation_id, latest_run_id),
        ).fetchall()
        for r in rr_rows:
            bundle.ntfs_rule_results.append(
                {
                    "rule_id": str(r["rule_id"]),
                    "rule_name": str(r["rule_name"]),
                    "status": str(r["status"]),
                    "classification": str(r["classification"]),
                    "records_evaluated": int(r["records_evaluated"] or 0),
                    "findings_triggered": int(r["findings_triggered"] or 0),
                    "limitations": _sanitize_text(r["limitations"], 220),
                }
            )

    def _load_phase8_ml(
        self, conn: sqlite3.Connection, bundle: InvestigationContextBundle
    ) -> None:
        m_rows = conn.execute(
            """
            SELECT model_id, model_version, backend, feature_schema_version,
                   selected_features_json, baseline_stats_json, training_sample_count,
                   feature_count, artifact_sha256, status, is_active, created_at
            FROM ml_models
            WHERE investigation_id = ?
            ORDER BY created_at DESC
            LIMIT 10
            """,
            (bundle.investigation_id,),
        ).fetchall()
        for r in m_rows:
            # Never expose artifact_filename
            bundle.ml_models.append(
                {
                    "model_id": str(r["model_id"]),
                    "model_version": str(r["model_version"]),
                    "backend": str(r["backend"]),
                    "feature_schema_version": str(r["feature_schema_version"]),
                    "selected_features": _safe_json(r["selected_features_json"], []),
                    "baseline_stats": _safe_json(r["baseline_stats_json"], {}),
                    "training_sample_count": int(r["training_sample_count"] or 0),
                    "feature_count": int(r["feature_count"] or 0),
                    "artifact_sha256": str(r["artifact_sha256"]),
                    "status": str(r["status"]),
                    "is_active": bool(r["is_active"]),
                    "created_at": str(r["created_at"]),
                }
            )

        run_rows = conn.execute(
            """
            SELECT run_id, run_type, status, model_id, model_version, records_analyzed,
                   feature_count, anomalies_detected, high_anomaly_count,
                   unusual_pattern_count, normal_pattern_count,
                   insufficient_coverage_count, correlations_count, limitations, completed_at
            FROM ml_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC
            LIMIT 10
            """,
            (bundle.investigation_id,),
        ).fetchall()
        latest_pred_run_id: Optional[str] = None
        for r in run_rows:
            if r["run_type"] == "prediction" and latest_pred_run_id is None:
                latest_pred_run_id = str(r["run_id"])
            bundle.ml_runs.append(
                {
                    "run_id": str(r["run_id"]),
                    "run_type": str(r["run_type"]),
                    "status": str(r["status"]),
                    "model_id": r["model_id"],
                    "model_version": str(r["model_version"]),
                    "records_analyzed": int(r["records_analyzed"] or 0),
                    "anomalies_detected": int(r["anomalies_detected"] or 0),
                    "high_anomaly_count": int(r["high_anomaly_count"] or 0),
                    "unusual_pattern_count": int(r["unusual_pattern_count"] or 0),
                    "normal_pattern_count": int(r["normal_pattern_count"] or 0),
                    "insufficient_coverage_count": int(r["insufficient_coverage_count"] or 0),
                    "correlations_count": int(r["correlations_count"] or 0),
                    "limitations": _sanitize_text(r["limitations"], 280),
                    "completed_at": str(r["completed_at"]),
                }
            )

        if not latest_pred_run_id:
            return

        p_rows = conn.execute(
            """
            SELECT prediction_id, model_id, model_version, record_key, primary_event_id,
                   observed_timestamp_utc, source_artifact, object_name, anomaly_score,
                   raw_decision_score, anomaly_rank, anomaly_classification,
                   feature_coverage_ratio, missing_feature_count, feature_contributions_json,
                   related_event_ids_json, related_evidence_ids_json, related_anchor_ids_json,
                   related_ntfs_finding_ids_json, review_status, reviewer_notes, created_at
            FROM temporal_anomaly_predictions
            WHERE investigation_id = ? AND run_id = ?
            ORDER BY CASE WHEN anomaly_rank IS NULL THEN 999999 ELSE anomaly_rank END ASC
            LIMIT 60
            """,
            (bundle.investigation_id, latest_pred_run_id),
        ).fetchall()
        for r in p_rows:
            bundle.ml_predictions.append(
                {
                    "prediction_id": str(r["prediction_id"]),
                    "model_id": str(r["model_id"]),
                    "model_version": str(r["model_version"]),
                    "record_key": str(r["record_key"]),
                    "primary_event_id": r["primary_event_id"],
                    "observed_timestamp_utc": str(r["observed_timestamp_utc"]),
                    "source_artifact": str(r["source_artifact"]),
                    "object_name": _sanitize_text(r["object_name"], 180),
                    "anomaly_score": r["anomaly_score"],
                    "raw_decision_score": r["raw_decision_score"],
                    "anomaly_rank": r["anomaly_rank"],
                    "anomaly_classification": str(r["anomaly_classification"]),
                    "feature_coverage_ratio": float(r["feature_coverage_ratio"] or 0.0),
                    "missing_feature_count": int(r["missing_feature_count"] or 0),
                    "feature_contributions": _safe_json(r["feature_contributions_json"], []),
                    "related_event_ids": _safe_json(r["related_event_ids_json"], []),
                    "related_evidence_ids": _safe_json(r["related_evidence_ids_json"], []),
                    "related_anchor_ids": _safe_json(r["related_anchor_ids_json"], []),
                    "related_ntfs_finding_ids": _safe_json(r["related_ntfs_finding_ids_json"], []),
                    "review_status": str(r["review_status"]),
                    "reviewer_notes": _sanitize_text(r["reviewer_notes"], 200),
                    "created_at": str(r["created_at"]),
                }
            )

        e_rows = conn.execute(
            """
            SELECT explanation_id, prediction_id, model_id, unusual_features_json,
                   baseline_comparison_json, perturbation_sensitivity_json, explanation_json
            FROM ml_anomaly_explanations
            WHERE investigation_id = ? AND run_id = ?
            LIMIT 60
            """,
            (bundle.investigation_id, latest_pred_run_id),
        ).fetchall()
        for r in e_rows:
            bundle.ml_explanations.append(
                {
                    "explanation_id": str(r["explanation_id"]),
                    "prediction_id": str(r["prediction_id"]),
                    "model_id": str(r["model_id"]),
                    "unusual_features": _safe_json(r["unusual_features_json"], []),
                    "baseline_comparison": _safe_json(r["baseline_comparison_json"], []),
                    "perturbation_sensitivity": _safe_json(r["perturbation_sensitivity_json"], []),
                    "explanation": _safe_json(r["explanation_json"], {}),
                }
            )

        mc_rows = conn.execute(
            """
            SELECT correlation_id, prediction_id, correlation_type, ml_classification,
                   rule_classification, related_event_ids_json, related_anchor_ids_json,
                   related_boundary_ids_json, related_ntfs_finding_ids_json,
                   independent_evidence_count, summary, limitations
            FROM ml_forensic_correlations
            WHERE investigation_id = ? AND run_id = ?
            LIMIT 60
            """,
            (bundle.investigation_id, latest_pred_run_id),
        ).fetchall()
        for r in mc_rows:
            bundle.ml_correlations.append(
                {
                    "correlation_id": str(r["correlation_id"]),
                    "prediction_id": r["prediction_id"],
                    "correlation_type": str(r["correlation_type"]),
                    "ml_classification": str(r["ml_classification"]),
                    "rule_classification": str(r["rule_classification"]),
                    "related_event_ids": _safe_json(r["related_event_ids_json"], []),
                    "related_anchor_ids": _safe_json(r["related_anchor_ids_json"], []),
                    "related_boundary_ids": _safe_json(r["related_boundary_ids_json"], []),
                    "related_ntfs_finding_ids": _safe_json(r["related_ntfs_finding_ids_json"], []),
                    "independent_evidence_count": int(r["independent_evidence_count"] or 0),
                    "summary": _sanitize_text(r["summary"], 300),
                    "limitations": _sanitize_text(r["limitations"], 240),
                }
            )

    def _load_phase9_timeline(
        self,
        conn: sqlite3.Connection,
        bundle: InvestigationContextBundle,
        focus_ids: Set[str],
        focus_names: Set[str],
        max_timeline_events: int,
    ) -> None:
        snap = conn.execute(
            """
            SELECT investigation_id, source_fingerprint, event_count, boundary_count,
                   anomaly_count, correlation_group_count, coverage_json, built_at
            FROM timeline_snapshots
            WHERE investigation_id = ?
            """,
            (bundle.investigation_id,),
        ).fetchone()
        if snap is not None:
            bundle.timeline_snapshot = {
                "investigation_id": str(snap["investigation_id"]),
                "source_fingerprint": str(snap["source_fingerprint"]),
                "event_count": int(snap["event_count"] or 0),
                "boundary_count": int(snap["boundary_count"] or 0),
                "anomaly_count": int(snap["anomaly_count"] or 0),
                "correlation_group_count": int(snap["correlation_group_count"] or 0),
                "coverage": _safe_json(snap["coverage_json"], {}),
                "built_at": str(snap["built_at"]),
            }

        t_rows = conn.execute(
            """
            SELECT timeline_event_id, source_type, source_artifact, source_evidence_id,
                   source_record_id, forensic_event_id, event_type, event_category,
                   object_name, object_path, file_reference, observed_timestamp_utc,
                   estimated_corrected_timestamp_utc, estimated_time_earliest_utc,
                   estimated_time_latest_utc, timestamp_status, clock_offset_seconds,
                   uncertainty_seconds, clock_model_segment_id, boundary_period_id,
                   anomaly_classification, ml_classification, ntfs_rule_ids_json,
                   severity, review_status, is_anomaly, is_uncertain,
                   supporting_anchor_ids_json, supporting_ntfs_finding_ids_json,
                   supporting_ml_prediction_ids_json, supporting_boundary_ids_json,
                   explanation_summary, group_id, group_type
            FROM timeline_events_cache
            WHERE investigation_id = ?
            ORDER BY is_anomaly DESC, severity_rank DESC, observed_timestamp_utc ASC
            LIMIT ?
            """,
            (bundle.investigation_id, max(max_timeline_events, 40)),
        ).fetchall()
        seen_tl: Set[str] = set()
        for r in t_rows:
            tid = str(r["timeline_event_id"])
            seen_tl.add(tid)
            bundle.timeline_events.append(self._row_to_timeline_dict(r))

        for fid in focus_ids:
            if fid.upper().startswith("TL-") and fid not in seen_tl:
                r = conn.execute(
                    """
                    SELECT timeline_event_id, source_type, source_artifact, source_evidence_id,
                           source_record_id, forensic_event_id, event_type, event_category,
                           object_name, object_path, file_reference, observed_timestamp_utc,
                           estimated_corrected_timestamp_utc, estimated_time_earliest_utc,
                           estimated_time_latest_utc, timestamp_status, clock_offset_seconds,
                           uncertainty_seconds, clock_model_segment_id, boundary_period_id,
                           anomaly_classification, ml_classification, ntfs_rule_ids_json,
                           severity, review_status, is_anomaly, is_uncertain,
                           supporting_anchor_ids_json, supporting_ntfs_finding_ids_json,
                           supporting_ml_prediction_ids_json, supporting_boundary_ids_json,
                           explanation_summary, group_id, group_type
                    FROM timeline_events_cache
                    WHERE investigation_id = ? AND timeline_event_id = ?
                    """,
                    (bundle.investigation_id, fid),
                ).fetchone()
                if r is not None:
                    seen_tl.add(str(r["timeline_event_id"]))
                    bundle.timeline_events.append(self._row_to_timeline_dict(r))

    @staticmethod
    def _row_to_timeline_dict(r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "timeline_event_id": str(r["timeline_event_id"]),
            "source_type": str(r["source_type"]),
            "source_artifact": str(r["source_artifact"]),
            "source_evidence_id": r["source_evidence_id"],
            "source_record_id": str(r["source_record_id"]),
            "forensic_event_id": r["forensic_event_id"],
            "event_type": str(r["event_type"]),
            "event_category": str(r["event_category"]),
            "object_name": _sanitize_text(r["object_name"], 180),
            "object_path": _sanitize_text(r["object_path"], 240),
            "file_reference": str(r["file_reference"]),
            "observed_timestamp_utc": r["observed_timestamp_utc"],
            "estimated_corrected_timestamp_utc": r["estimated_corrected_timestamp_utc"],
            "estimated_time_earliest_utc": r["estimated_time_earliest_utc"],
            "estimated_time_latest_utc": r["estimated_time_latest_utc"],
            "timestamp_status": str(r["timestamp_status"]),
            "clock_offset_seconds": r["clock_offset_seconds"],
            "uncertainty_seconds": r["uncertainty_seconds"],
            "clock_model_segment_id": r["clock_model_segment_id"],
            "boundary_period_id": r["boundary_period_id"],
            "anomaly_classification": str(r["anomaly_classification"]),
            "ml_classification": str(r["ml_classification"]),
            "ntfs_rule_ids": _safe_json(r["ntfs_rule_ids_json"], []),
            "severity": str(r["severity"]),
            "review_status": str(r["review_status"]),
            "is_anomaly": bool(r["is_anomaly"]),
            "is_uncertain": bool(r["is_uncertain"]),
            "supporting_anchor_ids": _safe_json(r["supporting_anchor_ids_json"], []),
            "supporting_ntfs_finding_ids": _safe_json(r["supporting_ntfs_finding_ids_json"], []),
            "supporting_ml_prediction_ids": _safe_json(r["supporting_ml_prediction_ids_json"], []),
            "supporting_boundary_ids": _safe_json(r["supporting_boundary_ids_json"], []),
            "explanation_summary": _sanitize_text(r["explanation_summary"], 280),
            "group_id": str(r["group_id"]),
            "group_type": str(r["group_type"]),
        }

    def _load_phase10_rag(
        self,
        bundle: InvestigationContextBundle,
        query: str,
        rag_categories: Optional[Sequence[str]],
        include_private_docs: bool,
        top_k: int,
    ) -> None:
        assert self.rag_pipeline is not None
        clamped_top_k = max(1, min(int(top_k), 8))
        threshold = self.rag_pipeline.retriever.default_threshold
        filters = RetrievalFilters(
            investigation_id=bundle.investigation_id,
            include_private_docs=include_private_docs,
        )
        # Try broad investigation-scoped retrieval (public + authorized private docs for THIS case)
        result = self.rag_pipeline.retriever.retrieve(
            query=query,
            top_k=clamped_top_k,
            similarity_threshold=threshold,
            mode="investigation",
            filters=filters,
        )
        passages = list(result.passages)
        # If empty and rag_categories provided, try category-hinted query terms
        if not passages and rag_categories:
            hint = f"{query} {' '.join(c.replace('_', ' ') for c in rag_categories[:3])}"
            result2 = self.rag_pipeline.retriever.retrieve(
                query=hint,
                top_k=clamped_top_k,
                similarity_threshold=threshold,
                mode="investigation",
                filters=filters,
            )
            passages = list(result2.passages)
        bundle.rag_passages = passages

    def _compute_module_completion(self, bundle: InvestigationContextBundle) -> None:
        total_events = sum(bundle.event_counts_by_artifact.values())
        bundle.module_completion = {
            "phase2_investigation": {
                "label": "Phase 2 — Investigation Case",
                "completed": True,
                "count": 1,
                "status": bundle.investigation["investigation_status"],
            },
            "phase3_evidence_custody": {
                "label": "Phase 3 — Evidence Custody & SHA-256",
                "completed": len(bundle.evidence_inventory) > 0,
                "count": len(bundle.evidence_inventory),
                "verified_count": sum(1 for v in bundle.verifications if v["status"] == "PASS"),
                "failed_count": sum(1 for v in bundle.verifications if v["status"] in ("FAIL", "MISSING")),
            },
            "phase4_artifact_extraction": {
                "label": "Phase 4 — Artifact Extraction",
                "completed": total_events > 0,
                "count": total_events,
                "runs": len(bundle.extraction_runs),
            },
            "phase5_time_anchors": {
                "label": "Phase 5 — Time Anchors & Offsets",
                "completed": len(bundle.time_anchors) > 0,
                "count": len(bundle.time_anchors),
                "estimates": len(bundle.clock_offset_estimates),
            },
            "phase6_temporal_analysis": {
                "label": "Phase 6 — Windowed Clock & Boundaries",
                "completed": len(bundle.temporal_runs) > 0,
                "windows": len(bundle.temporal_windows),
                "boundaries": len(bundle.temporal_boundaries),
                "anomalies": len(bundle.temporal_anomalies),
                "segments": len(bundle.clock_model_segments),
            },
            "phase7_ntfs_detection": {
                "label": "Phase 7 — NTFS Manipulation Detection",
                "completed": len(bundle.ntfs_runs) > 0,
                "findings": len(bundle.ntfs_findings),
                "correlations": len(bundle.ntfs_correlations),
            },
            "phase8_ml_anomaly": {
                "label": "Phase 8 — Isolation Forest ML",
                "completed": len(bundle.ml_predictions) > 0,
                "models": len(bundle.ml_models),
                "predictions": len(bundle.ml_predictions),
                "flagged": sum(
                    1
                    for p in bundle.ml_predictions
                    if p["anomaly_classification"] in ("unusual_pattern", "high_anomaly_score")
                ),
            },
            "phase9_unified_timeline": {
                "label": "Phase 9 — Unified Forensic Timeline",
                "completed": bundle.timeline_snapshot is not None,
                "events": bundle.timeline_snapshot["event_count"] if bundle.timeline_snapshot else 0,
            },
            "phase10_rag_knowledge": {
                "label": "Phase 10 — RAG Knowledge Retrieval",
                "completed": len(bundle.rag_passages) > 0,
                "passages": len(bundle.rag_passages),
            },
        }

    def _build_context_items(
        self,
        bundle: InvestigationContextBundle,
        req_set: Set[str],
        focus_ids: Set[str],
        focus_names: Set[str],
    ) -> None:
        items: List[ContextItem] = []
        valid_ids: Set[str] = {bundle.investigation_id}
        counter = 0

        def _add(
            source_module: str,
            source_record_id: str,
            evidence_id: Optional[str],
            timestamp: Optional[str],
            retrieval_method: str,
            access_scope: str,
            source_provenance: str,
            evidence_distinction: str,
            summary: str,
            data: Dict[str, Any],
        ) -> None:
            nonlocal counter
            counter += 1
            valid_ids.add(source_record_id)
            if evidence_id:
                valid_ids.add(evidence_id)
            markers = detect_prompt_injection_markers(summary)
            flagged = len(markers) > 0
            if flagged:
                bundle.prompt_injection_notices.append(
                    f"Quarantined prompt-like text inside untrusted record {source_record_id} ({source_module})."
                )
            items.append(
                ContextItem(
                    ref_code=f"E{counter}",
                    investigation_id=bundle.investigation_id,
                    source_module=source_module,
                    source_record_id=source_record_id,
                    evidence_id=evidence_id,
                    timestamp=timestamp,
                    retrieval_method=retrieval_method,
                    access_scope=access_scope,
                    source_provenance=source_provenance,
                    evidence_distinction=evidence_distinction,
                    summary=summary,
                    data=data,
                    prompt_injection_flagged=flagged,
                )
            )

        # Evidence inventory
        if "evidence" in req_set or "verifications" in req_set:
            for ev in bundle.evidence_inventory[:20]:
                _add(
                    source_module="phase3_evidence",
                    source_record_id=ev["evidence_id"],
                    evidence_id=ev["evidence_id"],
                    timestamp=ev["uploaded_at"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"evidence_files ({ev['evidence_category']})",
                    evidence_distinction="observed_evidence",
                    summary=(
                        f"Evidence {ev['evidence_id']}: {ev['original_filename']} "
                        f"({ev['evidence_category']}, SHA-256 {ev['sha256_hash'][:16]}..., "
                        f"status={ev['verification_status']}, read_only={ev['is_read_only']})"
                    ),
                    data=ev,
                )

        # Phase 5 anchors & offsets
        if "anchors" in req_set or "offsets" in req_set:
            for a in bundle.time_anchors[:20]:
                off_txt = (
                    f"{a['calculated_offset_seconds']:+.2f}s"
                    if a["calculated_offset_seconds"] is not None
                    else "undetermined"
                )
                _add(
                    source_module="phase5_time_anchors",
                    source_record_id=a["anchor_id"],
                    evidence_id=a["evidence_id"],
                    timestamp=a["system_timestamp_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"time_anchors ({a['anchor_type']})",
                    evidence_distinction="observed_evidence"
                    if a["anchor_scope"] == "local"
                    else "correlated_evidence",
                    summary=(
                        f"Anchor {a['anchor_id']} ({a['anchor_type']}): sys={a['system_timestamp_utc']}, "
                        f"ref={a['external_timestamp_utc']}, offset={off_txt} ±{a['uncertainty_seconds']:.2f}s, "
                        f"confidence={a['confidence_level']}"
                    ),
                    data=a,
                )
            for est in bundle.clock_offset_estimates[:3]:
                _add(
                    source_module="phase5_clock_offset",
                    source_record_id=est["estimate_id"],
                    evidence_id=None,
                    timestamp=est["computed_at"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance="clock_offset_estimates",
                    evidence_distinction="statistical_anomaly"
                    if est["has_conflicts"]
                    else "correlated_evidence",
                    summary=(
                        f"Offset Estimate {est['estimate_id']}: valid_anchors={est['valid_anchor_count']}/{est['anchor_count']}, "
                        f"weighted_mean={est['weighted_mean_offset_seconds']}s, "
                        f"uncertainty=±{est['propagated_uncertainty_seconds']}s, "
                        f"conflicts={est['has_conflicts']}"
                    ),
                    data=est,
                )

        # Phase 6 boundaries, anomalies & segments
        if "temporal_boundaries" in req_set or "temporal_windows" in req_set or "clock_segments" in req_set:
            for b in bundle.temporal_boundaries[:15]:
                _add(
                    source_module="phase6_temporal_boundary",
                    source_record_id=b["boundary_id"],
                    evidence_id=None,
                    timestamp=b["boundary_start_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"temporal_boundaries ({b['boundary_type']})",
                    evidence_distinction="observed_evidence"
                    if b["is_observed_system_event"]
                    else "deterministic_finding",
                    summary=(
                        f"Boundary {b['boundary_id']} ({b['boundary_type']}): "
                        f"[{b['earliest_possible_time']} .. {b['latest_possible_time']}], "
                        f"change={b['offset_change_seconds']}s, observed_os_event={b['is_observed_system_event']}"
                    ),
                    data=b,
                )
            for seg in bundle.clock_model_segments[:10]:
                _add(
                    source_module="phase6_clock_model",
                    source_record_id=seg["segment_id"],
                    evidence_id=None,
                    timestamp=seg["segment_start_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"clock_model_segments ({seg['segment_type']})",
                    evidence_distinction="deterministic_finding",
                    summary=(
                        f"Clock Segment {seg['segment_id']} ({seg['segment_type']}): "
                        f"[{seg['segment_start_utc']} .. {seg['segment_end_utc']}], "
                        f"base_offset={seg['base_offset_seconds']}s, drift={seg['drift_rate_sec_per_hour']}s/hr, "
                        f"supported={seg['is_supported']}"
                    ),
                    data=seg,
                )
        if "temporal_anomalies" in req_set:
            for an in bundle.temporal_anomalies[:15]:
                _add(
                    source_module="phase6_temporal_anomaly",
                    source_record_id=an["anomaly_id"],
                    evidence_id=None,
                    timestamp=an["observed_start_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"temporal_anomalies ({an['anomaly_type']})",
                    evidence_distinction="deterministic_finding",
                    summary=(
                        f"Temporal Anomaly {an['anomaly_id']} ({an['anomaly_type']}, {an['severity']}): "
                        f"{an['explanation'][:200]}"
                    ),
                    data=an,
                )

        # Phase 7 NTFS findings
        if "ntfs_findings" in req_set or "ntfs_correlations" in req_set:
            for f in bundle.ntfs_findings[:25]:
                distinction = (
                    "investigator_reviewed"
                    if f["review_status"] in ("accepted_indicator", "rejected_indicator")
                    else "deterministic_finding"
                )
                _add(
                    source_module="phase7_ntfs_detection",
                    source_record_id=f["finding_id"],
                    evidence_id=f["evidence_id"],
                    timestamp=f["created_at"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"ntfs_detection_findings ({f['rule_id']})",
                    evidence_distinction=distinction,
                    summary=(
                        f"NTFS Finding {f['finding_id']} [{f['rule_id']} {f['classification']}, {f['severity']}]: "
                        f"file='{f['file_name'] or f['file_reference']}', {f['summary'][:200]}"
                    ),
                    data=f,
                )

        # Phase 8 ML predictions
        if "ml_predictions" in req_set or "ml_explanations" in req_set:
            flagged_first = sorted(
                bundle.ml_predictions,
                key=lambda p: (
                    0 if p["anomaly_classification"] in ("high_anomaly_score", "unusual_pattern") else 1,
                    p["anomaly_rank"] if p["anomaly_rank"] is not None else 999999,
                ),
            )
            for p in flagged_first[:20]:
                ev_id = p["related_evidence_ids"][0] if p["related_evidence_ids"] else None
                _add(
                    source_module="phase8_ml_prediction",
                    source_record_id=p["prediction_id"],
                    evidence_id=ev_id,
                    timestamp=p["observed_timestamp_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"temporal_anomaly_predictions ({p['model_version']})",
                    evidence_distinction="ml_anomaly",
                    summary=(
                        f"ML Prediction {p['prediction_id']} ({p['anomaly_classification']}, "
                        f"score={p['anomaly_score']}, rank=#{p['anomaly_rank']}): "
                        f"artifact={p['source_artifact']}, object='{p['object_name']}'"
                    ),
                    data=p,
                )

        # Phase 4 focused/sample forensic events
        if "events" in req_set:
            prioritized_events = sorted(
                bundle.forensic_events,
                key=lambda e: (
                    0 if (e["event_id"] in focus_ids or e["object_name"].lower() in focus_names) else 1,
                    e["normalized_timestamp_utc"],
                ),
            )
            for e in prioritized_events[:20]:
                _add(
                    source_module="phase4_forensic_event",
                    source_record_id=e["event_id"],
                    evidence_id=e["evidence_id"],
                    timestamp=e["normalized_timestamp_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"forensic_events ({e['source_artifact']})",
                    evidence_distinction="observed_evidence",
                    summary=(
                        f"Event {e['event_id']} ({e['source_artifact']}/{e['event_type']}): "
                        f"obs_utc={e['normalized_timestamp_utc']}, object='{e['object_name']}'"
                    ),
                    data=e,
                )

        # Phase 9 timeline events
        if "timeline" in req_set:
            for t in bundle.timeline_events[:15]:
                _add(
                    source_module="phase9_timeline",
                    source_record_id=t["timeline_event_id"],
                    evidence_id=t["source_evidence_id"],
                    timestamp=t["observed_timestamp_utc"] or t["estimated_corrected_timestamp_utc"],
                    retrieval_method="sqlite_readonly_query",
                    access_scope=f"investigation:{bundle.investigation_id}",
                    source_provenance=f"timeline_events_cache ({t['event_category']})",
                    evidence_distinction="correlated_evidence" if t["is_anomaly"] else "observed_evidence",
                    summary=(
                        f"Timeline {t['timeline_event_id']} ({t['event_category']}/{t['timestamp_status']}): "
                        f"obs={t['observed_timestamp_utc']}, est={t['estimated_corrected_timestamp_utc']}, "
                        f"object='{t['object_name']}'"
                    ),
                    data=t,
                )

        # Phase 10 RAG retrieved knowledge passages
        for idx, p in enumerate(bundle.rag_passages, start=1):
            valid_ids.add(p.chunk_id)
            valid_ids.add(p.document_id)
            markers = detect_prompt_injection_markers(p.chunk_text)
            if markers:
                bundle.prompt_injection_notices.append(
                    f"Quarantined prompt-like text inside RAG source [S{idx}] ({p.document_title}, {p.chunk_id})."
                )
            items.append(
                ContextItem(
                    ref_code=f"S{idx}",
                    investigation_id=bundle.investigation_id,
                    source_module="phase10_rag_knowledge",
                    source_record_id=p.chunk_id,
                    evidence_id=None,
                    timestamp=None,
                    retrieval_method="phase10_hybrid_rag_retrieval",
                    access_scope=p.access_scope,
                    source_provenance=f"{p.document_title} ({p.section_title or 'General'})",
                    evidence_distinction="retrieved_knowledge",
                    summary=f"[S{idx}] {p.document_title} (sim={p.combined_score:.3f}): {p.chunk_text[:220]}",
                    data=p.to_dict(),
                    prompt_injection_flagged=len(markers) > 0,
                )
            )

        # Also add all loaded record IDs into valid_source_record_ids for strict anti-hallucination checking
        for ev in bundle.evidence_inventory:
            valid_ids.add(ev["evidence_id"])
        for e in bundle.forensic_events:
            valid_ids.add(e["event_id"])
        for a in bundle.time_anchors:
            valid_ids.add(a["anchor_id"])
        for est in bundle.clock_offset_estimates:
            valid_ids.add(est["estimate_id"])
        for w in bundle.temporal_windows:
            valid_ids.add(w["window_id"])
        for b in bundle.temporal_boundaries:
            valid_ids.add(b["boundary_id"])
        for an in bundle.temporal_anomalies:
            valid_ids.add(an["anomaly_id"])
        for seg in bundle.clock_model_segments:
            valid_ids.add(seg["segment_id"])
        for f in bundle.ntfs_findings:
            valid_ids.add(f["finding_id"])
            valid_ids.add(f["rule_id"])
        for c in bundle.ntfs_correlations:
            valid_ids.add(c["correlation_id"])
        for m in bundle.ml_models:
            valid_ids.add(m["model_id"])
        for p in bundle.ml_predictions:
            valid_ids.add(p["prediction_id"])
        for t in bundle.timeline_events:
            valid_ids.add(t["timeline_event_id"])

        bundle.context_items = items
        bundle.valid_source_record_ids = valid_ids
