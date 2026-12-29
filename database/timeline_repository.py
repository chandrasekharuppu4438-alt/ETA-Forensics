"""Phase 9 Unified Interactive Digital Forensic Timeline Repository.

Provides database-backed, source-fingerprinted caching, indexed filtering,
pagination, sorting, 10-part event detail explainability, identifier-grounded
related-event correlation, Phase 6 boundary overlays, source/filter catalogs,
and formula-injection-safe CSV export for ETA-Forensics Phase 9.

Forensic & Security Guarantees:
- Strictly read-only against Phase 3–8 evidence & analysis tables.
- Strict investigation isolation on every query (`investigation_id` enforced).
- Never exposes internal filesystem paths (`stored_path`, `storage_path`).
- Logs `timeline_exported` audit entries without logging raw evidence content.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from database.db import DatabaseManager, get_database_manager
from database.models import (
    ForensicDatabaseError,
    InvestigationNotFoundError,
    ML_CLASSIFICATION_LABELS,
    NTFS_CLASSIFICATION_LABELS,
    NTFS_RULE_CATALOG,
    TIMELINE_EVENT_CATEGORY_LABELS,
    TIMELINE_GROUP_TYPE_LABELS,
    TIMELINE_MODE_LABELS,
    TIMELINE_SEVERITY_LABELS,
    TIMELINE_TIMESTAMP_STATUS_LABELS,
    TimelineEventRecord,
    ValidationError,
    utc_now_iso,
)
from forensic_engine.timeline_builder import build_unified_timeline
from forensic_engine.timeline_correlator import find_related_events
from forensic_engine.timeline_explainer import build_timeline_event_explanation
from forensic_engine.timeline_filters import (
    build_timeline_where_clause,
    render_timeline_csv,
    validate_filter_params,
)


class TimelineEventNotFoundError(ForensicDatabaseError):
    """Raised when a requested timeline event ID does not exist or belongs to another case."""


_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return default
    return default


def _row_to_timeline_dict(row: sqlite3.Row) -> Dict[str, Any]:
    data = dict(row)
    ntfs_rules = _safe_json(data.pop("ntfs_rule_ids_json", "[]"), [])
    anchors = _safe_json(data.pop("supporting_anchor_ids_json", "[]"), [])
    ntfs_ids = _safe_json(data.pop("supporting_ntfs_finding_ids_json", "[]"), [])
    ml_ids = _safe_json(data.pop("supporting_ml_prediction_ids_json", "[]"), [])
    bound_ids = _safe_json(data.pop("supporting_boundary_ids_json", "[]"), [])
    unc_details = _safe_json(data.pop("uncertainty_details_json", "{}"), {})
    prov = _safe_json(data.pop("source_provenance_json", "{}"), {})

    # Extra defense-in-depth: strip any internal path keys if ever present
    if isinstance(prov, dict):
        prov.pop("stored_path", None)
        prov.pop("storage_path", None)
        prov.pop("artifact_path", None)

    data["is_anomaly"] = bool(data.get("is_anomaly"))
    data["is_uncertain"] = bool(data.get("is_uncertain"))
    data["ntfs_rule_ids"] = ntfs_rules if isinstance(ntfs_rules, list) else []
    data["supporting_anchor_ids"] = anchors if isinstance(anchors, list) else []
    data["supporting_ntfs_finding_ids"] = ntfs_ids if isinstance(ntfs_ids, list) else []
    data["supporting_ml_prediction_ids"] = ml_ids if isinstance(ml_ids, list) else []
    data["supporting_boundary_ids"] = bound_ids if isinstance(bound_ids, list) else []
    data["uncertainty_details"] = unc_details if isinstance(unc_details, dict) else {}
    data["source_provenance"] = prov if isinstance(prov, dict) else {}
    data["event_category_label"] = TIMELINE_EVENT_CATEGORY_LABELS.get(
        str(data.get("event_category") or ""), str(data.get("event_category") or "")
    )
    data["timestamp_status_label"] = TIMELINE_TIMESTAMP_STATUS_LABELS.get(
        str(data.get("timestamp_status") or ""), str(data.get("timestamp_status") or "")
    )
    data["group_type_label"] = TIMELINE_GROUP_TYPE_LABELS.get(
        str(data.get("group_type") or ""), str(data.get("group_type") or "")
    )
    data["severity_label"] = TIMELINE_SEVERITY_LABELS.get(
        str(data.get("severity") or ""), str(data.get("severity") or "")
    )
    return data


class TimelineRepository:
    """Database-backed repository for Phase 9 Unified Forensic Timeline operations."""

    def __init__(self, db_manager: Optional[DatabaseManager] = None) -> None:
        self.db_manager = db_manager or get_database_manager()
        self.db_manager.initialize()

    def _verify_investigation(self, conn: sqlite3.Connection, investigation_id: str) -> Dict[str, Any]:
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required.")
        row = conn.execute(
            """
            SELECT investigation_id, case_title, investigator_name, case_type,
                   investigation_status, created_at, updated_at
            FROM investigations
            WHERE investigation_id = ?
            """,
            (inv_id,),
        ).fetchone()
        if not row:
            raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")
        return dict(row)

    def _compute_source_fingerprint(self, conn: sqlite3.Connection, inv_id: str) -> str:
        """Computes a fast deterministic fingerprint over all Phase 3–8 tables for an investigation."""
        probes = [
            ("evidence_files", "SELECT COUNT(*), COALESCE(MAX(uploaded_at), ''), COALESCE(MAX(last_verified_at), '') FROM evidence_files WHERE investigation_id = ?"),
            ("forensic_events", "SELECT COUNT(*), COALESCE(MAX(created_at), ''), COALESCE(MAX(event_id), '') FROM forensic_events WHERE investigation_id = ?"),
            ("time_anchors", "SELECT COUNT(*), COALESCE(MAX(created_at), ''), COALESCE(MAX(anchor_id), '') FROM time_anchors WHERE investigation_id = ?"),
            ("anchor_correlations", "SELECT COUNT(*), COALESCE(MAX(created_at), '') FROM anchor_correlations WHERE investigation_id = ?"),
            ("temporal_analysis_runs", "SELECT COUNT(*), COALESCE(MAX(completed_at), ''), COALESCE(MAX(run_id), '') FROM temporal_analysis_runs WHERE investigation_id = ?"),
            ("temporal_boundaries", "SELECT COUNT(*), COALESCE(MAX(created_at), '') FROM temporal_boundaries WHERE investigation_id = ?"),
            ("temporal_anomalies", "SELECT COUNT(*), COALESCE(MAX(created_at), ''), COALESCE(MAX(review_status), ''), COALESCE(MAX(review_notes), '') FROM temporal_anomalies WHERE investigation_id = ?"),
            ("clock_model_segments", "SELECT COUNT(*), COALESCE(MAX(created_at), '') FROM clock_model_segments WHERE investigation_id = ?"),
            ("ntfs_analysis_runs", "SELECT COUNT(*), COALESCE(MAX(completed_at), ''), COALESCE(MAX(run_id), '') FROM ntfs_analysis_runs WHERE investigation_id = ?"),
            ("ntfs_detection_findings", "SELECT COUNT(*), COALESCE(MAX(updated_at), ''), COALESCE(MAX(review_status), '') FROM ntfs_detection_findings WHERE investigation_id = ?"),
            ("ntfs_record_correlations", "SELECT COUNT(*), COALESCE(MAX(created_at), '') FROM ntfs_record_correlations WHERE investigation_id = ?"),
            ("ml_analysis_runs", "SELECT COUNT(*), COALESCE(MAX(completed_at), ''), COALESCE(MAX(run_id), '') FROM ml_analysis_runs WHERE investigation_id = ?"),
            ("temporal_anomaly_predictions", "SELECT COUNT(*), COALESCE(MAX(created_at), ''), COALESCE(MAX(reviewed_at), ''), COALESCE(MAX(review_status), '') FROM temporal_anomaly_predictions WHERE investigation_id = ?"),
            ("ml_forensic_correlations", "SELECT COUNT(*), COALESCE(MAX(created_at), '') FROM ml_forensic_correlations WHERE investigation_id = ?"),
        ]
        parts: List[str] = ["v9.0"]
        for name, sql in probes:
            row = conn.execute(sql, (inv_id,)).fetchone()
            vals = "|".join(str(v) for v in (tuple(row) if row else ()))
            parts.append(f"{name}:{vals}")
        return hashlib.sha256(";".join(parts).encode("utf-8")).hexdigest()

    def _latest_temporal_run_id(self, conn: sqlite3.Connection, inv_id: str) -> Optional[str]:
        row = conn.execute(
            """
            SELECT run_id FROM temporal_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC, run_id DESC
            LIMIT 1
            """,
            (inv_id,),
        ).fetchone()
        return str(row["run_id"]) if row else None

    def _latest_ntfs_run_id(self, conn: sqlite3.Connection, inv_id: str) -> Optional[str]:
        row = conn.execute(
            """
            SELECT run_id FROM ntfs_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC, run_id DESC
            LIMIT 1
            """,
            (inv_id,),
        ).fetchone()
        return str(row["run_id"]) if row else None

    def _latest_ml_prediction_run_id(self, conn: sqlite3.Connection, inv_id: str) -> Optional[str]:
        row = conn.execute(
            """
            SELECT run_id FROM ml_analysis_runs
            WHERE investigation_id = ? AND run_type = 'prediction'
            ORDER BY completed_at DESC, run_id DESC
            LIMIT 1
            """,
            (inv_id,),
        ).fetchone()
        return str(row["run_id"]) if row else None

    def ensure_timeline_fresh(
        self,
        investigation_id: str,
        *,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """Rebuilds `timeline_events_cache` & `timeline_snapshots` atomically if upstream data changed."""
        with self.db_manager.connect() as conn:
            self._verify_investigation(conn, investigation_id)
            fingerprint = self._compute_source_fingerprint(conn, investigation_id)
            snap_row = conn.execute(
                "SELECT * FROM timeline_snapshots WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()

            if (
                snap_row is not None
                and not force_refresh
                and str(snap_row["source_fingerprint"]) == fingerprint
            ):
                return {
                    "investigation_id": investigation_id,
                    "source_fingerprint": fingerprint,
                    "rebuilt": False,
                    "event_count": int(snap_row["event_count"]),
                    "boundary_count": int(snap_row["boundary_count"]),
                    "anomaly_count": int(snap_row["anomaly_count"]),
                    "correlation_group_count": int(snap_row["correlation_group_count"]),
                    "coverage": _safe_json(snap_row["coverage_json"], {}),
                    "built_at": str(snap_row["built_at"]),
                }

            # Load Phase 3–8 records read-only (using latest analysis runs for Phases 6–8)
            evidence_rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT evidence_id, original_filename, evidence_category, artifact_type,
                           sha256_hash, verification_status, file_size_bytes, uploaded_at
                    FROM evidence_files
                    WHERE investigation_id = ?
                    ORDER BY uploaded_at ASC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            valid_evidence_ids: Set[str] = {str(r["evidence_id"]) for r in evidence_rows}

            forensic_events = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT * FROM forensic_events
                    WHERE investigation_id = ?
                    ORDER BY COALESCE(normalized_timestamp_utc, '') ASC, event_id ASC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            valid_event_ids: Set[str] = {str(r["event_id"]) for r in forensic_events}

            time_anchors = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT * FROM time_anchors
                    WHERE investigation_id = ?
                    ORDER BY COALESCE(system_timestamp_utc, '') ASC, anchor_id ASC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            anchor_correlations = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM anchor_correlations WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchall()
            ]

            temp_run_id = self._latest_temporal_run_id(conn, investigation_id)
            if temp_run_id:
                temporal_boundaries = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM temporal_boundaries WHERE investigation_id = ? AND run_id = ? ORDER BY COALESCE(earliest_possible_time, boundary_start_utc) ASC",
                        (investigation_id, temp_run_id),
                    ).fetchall()
                ]
                temporal_anomalies = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM temporal_anomalies WHERE investigation_id = ? AND run_id = ?",
                        (investigation_id, temp_run_id),
                    ).fetchall()
                ]
                clock_model_segments = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM clock_model_segments WHERE investigation_id = ? AND run_id = ? ORDER BY segment_index ASC",
                        (investigation_id, temp_run_id),
                    ).fetchall()
                ]
            else:
                temporal_boundaries = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM temporal_boundaries WHERE investigation_id = ?",
                        (investigation_id,),
                    ).fetchall()
                ]
                temporal_anomalies = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM temporal_anomalies WHERE investigation_id = ?",
                        (investigation_id,),
                    ).fetchall()
                ]
                clock_model_segments = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM clock_model_segments WHERE investigation_id = ? ORDER BY segment_index ASC",
                        (investigation_id,),
                    ).fetchall()
                ]

            ntfs_run_id = self._latest_ntfs_run_id(conn, investigation_id)
            if ntfs_run_id:
                ntfs_findings = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM ntfs_detection_findings WHERE investigation_id = ? AND run_id = ?",
                        (investigation_id, ntfs_run_id),
                    ).fetchall()
                ]
                ntfs_correlations = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM ntfs_record_correlations WHERE investigation_id = ? AND run_id = ?",
                        (investigation_id, ntfs_run_id),
                    ).fetchall()
                ]
            else:
                ntfs_findings = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM ntfs_detection_findings WHERE investigation_id = ?",
                        (investigation_id,),
                    ).fetchall()
                ]
                ntfs_correlations = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM ntfs_record_correlations WHERE investigation_id = ?",
                        (investigation_id,),
                    ).fetchall()
                ]

            ml_run_id = self._latest_ml_prediction_run_id(conn, investigation_id)
            if ml_run_id:
                ml_predictions = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM temporal_anomaly_predictions WHERE investigation_id = ? AND run_id = ?",
                        (investigation_id, ml_run_id),
                    ).fetchall()
                ]
                ml_correlations = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM ml_forensic_correlations WHERE investigation_id = ? AND run_id = ?",
                        (investigation_id, ml_run_id),
                    ).fetchall()
                ]
            else:
                ml_predictions = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM temporal_anomaly_predictions WHERE investigation_id = ?",
                        (investigation_id,),
                    ).fetchall()
                ]
                ml_correlations = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM ml_forensic_correlations WHERE investigation_id = ?",
                        (investigation_id,),
                    ).fetchall()
                ]

            # Parse JSON fields expected by Phase 9 timeline engines
            for seg in clock_model_segments:
                seg["supporting_anchor_ids"] = _safe_json(seg.get("supporting_anchor_ids_json"), [])
            for mc in ml_correlations:
                mc["related_event_ids"] = _safe_json(mc.get("related_event_ids_json"), [])

            records, coverage = build_unified_timeline(
                investigation_id,
                evidence_files=evidence_rows,
                forensic_events=forensic_events,
                time_anchors=time_anchors,
                anchor_correlations=anchor_correlations,
                temporal_boundaries=temporal_boundaries,
                temporal_anomalies=temporal_anomalies,
                clock_model_segments=clock_model_segments,
                ntfs_findings=ntfs_findings,
                ntfs_correlations=ntfs_correlations,
                ml_predictions=ml_predictions,
                ml_correlations=ml_correlations,
            )

            built_at = utc_now_iso()
            conn.execute(
                "DELETE FROM timeline_events_cache WHERE investigation_id = ?",
                (investigation_id,),
            )

            insert_sql = """
                INSERT INTO timeline_events_cache (
                    timeline_event_id, investigation_id, source_type, source_artifact,
                    source_evidence_id, source_record_id, forensic_event_id, event_type,
                    event_category, object_name, object_path, file_reference,
                    observed_timestamp_utc, estimated_corrected_timestamp_utc,
                    estimated_time_earliest_utc, estimated_time_latest_utc,
                    timestamp_status, clock_offset_seconds, uncertainty_seconds,
                    clock_model_segment_id, clock_model_confidence, boundary_period_id,
                    anomaly_classification, ml_classification, ntfs_rule_ids_json,
                    severity, severity_rank, review_status, is_anomaly, is_uncertain,
                    supporting_anchor_ids_json, supporting_ntfs_finding_ids_json,
                    supporting_ml_prediction_ids_json, supporting_boundary_ids_json,
                    explanation_summary, uncertainty_details_json, source_provenance_json,
                    group_id, group_type, created_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
            """
            rows_to_insert: List[Tuple[Any, ...]] = []
            for rec in records:
                # Enforce FK integrity cleanly if upstream records reference a deleted evidence/event
                safe_evid = rec.source_evidence_id if rec.source_evidence_id in valid_evidence_ids else None
                safe_feid = rec.forensic_event_id if rec.forensic_event_id in valid_event_ids else None
                rows_to_insert.append(
                    (
                        rec.timeline_event_id,
                        rec.investigation_id,
                        rec.source_type,
                        rec.source_artifact,
                        safe_evid,
                        rec.source_record_id,
                        safe_feid,
                        rec.event_type,
                        rec.event_category,
                        rec.object_name,
                        rec.object_path,
                        rec.file_reference,
                        rec.observed_timestamp_utc,
                        rec.estimated_corrected_timestamp_utc,
                        rec.estimated_time_earliest_utc,
                        rec.estimated_time_latest_utc,
                        rec.timestamp_status,
                        rec.clock_offset_seconds,
                        rec.uncertainty_seconds,
                        rec.clock_model_segment_id,
                        rec.clock_model_confidence,
                        rec.boundary_period_id,
                        rec.anomaly_classification,
                        rec.ml_classification,
                        json.dumps(rec.ntfs_rule_ids),
                        rec.severity,
                        int(rec.severity_rank),
                        rec.review_status,
                        1 if rec.is_anomaly else 0,
                        1 if rec.is_uncertain else 0,
                        json.dumps(rec.supporting_anchor_ids),
                        json.dumps(rec.supporting_ntfs_finding_ids),
                        json.dumps(rec.supporting_ml_prediction_ids),
                        json.dumps(rec.supporting_boundary_ids),
                        rec.explanation_summary,
                        json.dumps(rec.uncertainty_details),
                        json.dumps(rec.source_provenance),
                        rec.group_id,
                        rec.group_type,
                        rec.created_at or built_at,
                    )
                )

            if rows_to_insert:
                conn.executemany(insert_sql, rows_to_insert)

            conn.execute(
                """
                INSERT INTO timeline_snapshots (
                    investigation_id, source_fingerprint, event_count, boundary_count,
                    anomaly_count, correlation_group_count, coverage_json, built_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(investigation_id) DO UPDATE SET
                    source_fingerprint = excluded.source_fingerprint,
                    event_count = excluded.event_count,
                    boundary_count = excluded.boundary_count,
                    anomaly_count = excluded.anomaly_count,
                    correlation_group_count = excluded.correlation_group_count,
                    coverage_json = excluded.coverage_json,
                    built_at = excluded.built_at
                """,
                (
                    investigation_id,
                    fingerprint,
                    len(records),
                    len(temporal_boundaries),
                    int(coverage.get("anomaly_events_count", 0)),
                    int(coverage.get("correlation_groups_count", 0)),
                    json.dumps(coverage),
                    built_at,
                ),
            )

            return {
                "investigation_id": investigation_id,
                "source_fingerprint": fingerprint,
                "rebuilt": True,
                "event_count": len(records),
                "boundary_count": len(temporal_boundaries),
                "anomaly_count": int(coverage.get("anomaly_events_count", 0)),
                "correlation_group_count": int(coverage.get("correlation_groups_count", 0)),
                "coverage": coverage,
                "built_at": built_at,
            }

    def get_summary(
        self,
        investigation_id: str,
        *,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """Returns comprehensive timeline summary, investigation metadata, and coverage counts."""
        snap = self.ensure_timeline_fresh(investigation_id, force_refresh=force_refresh)

        with self.db_manager.connect() as conn:
            inv = self._verify_investigation(conn, investigation_id)
            ev_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM evidence_files WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchone()[0]
            )

            cat_counts = {
                str(r["event_category"]): int(r["cnt"])
                for r in conn.execute(
                    """
                    SELECT event_category, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY event_category
                    """,
                    (investigation_id,),
                ).fetchall()
            }
            source_counts = {
                str(r["source_artifact"]): int(r["cnt"])
                for r in conn.execute(
                    """
                    SELECT source_artifact, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY source_artifact
                    ORDER BY cnt DESC, source_artifact ASC
                    """,
                    (investigation_id,),
                ).fetchall()
            }
            severity_counts = {
                str(r["severity"]): int(r["cnt"])
                for r in conn.execute(
                    """
                    SELECT severity, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY severity
                    """,
                    (investigation_id,),
                ).fetchall()
            }
            ts_status_counts = {
                str(r["timestamp_status"]): int(r["cnt"])
                for r in conn.execute(
                    """
                    SELECT timestamp_status, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY timestamp_status
                    """,
                    (investigation_id,),
                ).fetchall()
            }
            bounds_row = conn.execute(
                """
                SELECT
                    MIN(CASE WHEN observed_timestamp_utc IS NOT NULL AND observed_timestamp_utc != '' THEN observed_timestamp_utc END) AS min_obs,
                    MAX(CASE WHEN observed_timestamp_utc IS NOT NULL AND observed_timestamp_utc != '' THEN observed_timestamp_utc END) AS max_obs,
                    MIN(CASE WHEN estimated_corrected_timestamp_utc IS NOT NULL AND estimated_corrected_timestamp_utc != '' THEN estimated_corrected_timestamp_utc END) AS min_est,
                    MAX(CASE WHEN estimated_corrected_timestamp_utc IS NOT NULL AND estimated_corrected_timestamp_utc != '' THEN estimated_corrected_timestamp_utc END) AS max_est
                FROM timeline_events_cache
                WHERE investigation_id = ?
                """,
                (investigation_id,),
            ).fetchone()

            return {
                "investigation": {
                    **inv,
                    "evidence_count": ev_count,
                },
                "snapshot": {
                    "built_at": snap["built_at"],
                    "rebuilt": snap["rebuilt"],
                    "source_fingerprint": snap["source_fingerprint"][:16],
                    "event_count": snap["event_count"],
                    "boundary_count": snap["boundary_count"],
                    "anomaly_count": snap["anomaly_count"],
                    "correlation_group_count": snap["correlation_group_count"],
                },
                "coverage": snap["coverage"],
                "time_bounds": {
                    "observed_earliest_utc": bounds_row["min_obs"] if bounds_row else None,
                    "observed_latest_utc": bounds_row["max_obs"] if bounds_row else None,
                    "estimated_earliest_utc": bounds_row["min_est"] if bounds_row else None,
                    "estimated_latest_utc": bounds_row["max_est"] if bounds_row else None,
                },
                "counts_by_category": cat_counts,
                "counts_by_source_artifact": source_counts,
                "counts_by_severity": severity_counts,
                "counts_by_timestamp_status": ts_status_counts,
                "modes": [
                    {"id": k, "label": v}
                    for k, v in TIMELINE_MODE_LABELS.items()
                ],
                "forensic_notice": (
                    "Observed artifact UTC timestamps are preserved verbatim from Phase 4 and never overwritten. "
                    "Estimated corrected timestamps, NTFS manipulation indicators, and ML anomaly scores are "
                    "separate analytical outputs requiring human forensic verification."
                ),
            }

    def query_events(
        self,
        investigation_id: str,
        *,
        mode: Optional[str] = "observed",
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        time_from: Optional[str] = None,
        time_to: Optional[str] = None,
        event_category: Optional[str] = None,
        source_artifact: Optional[str] = None,
        evidence_id: Optional[str] = None,
        event_type: Optional[str] = None,
        file_path: Optional[str] = None,
        file_name: Optional[str] = None,
        anomaly_classification: Optional[str] = None,
        severity: Optional[str] = None,
        boundary_id: Optional[str] = None,
        ntfs_rule_id: Optional[str] = None,
        ml_classification: Optional[str] = None,
        review_status: Optional[str] = None,
        search: Optional[str] = None,
        sort_by: Optional[str] = None,
        sort_dir: Optional[str] = "asc",
        page: int = 1,
        page_size: int = 50,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """Executes parameterized, paginated, indexed queries against the unified timeline cache."""
        params = validate_filter_params(
            investigation_id,
            mode=mode,
            date_from=date_from,
            date_to=date_to,
            time_from=time_from,
            time_to=time_to,
            event_category=event_category,
            source_artifact=source_artifact,
            evidence_id=evidence_id,
            event_type=event_type,
            file_path=file_path,
            file_name=file_name,
            anomaly_classification=anomaly_classification,
            severity=severity,
            boundary_id=boundary_id,
            ntfs_rule_id=ntfs_rule_id,
            ml_classification=ml_classification,
            review_status=review_status,
            search=search,
            sort_by=sort_by,
            sort_dir=sort_dir,
            page=page,
            page_size=page_size,
        )
        snap = self.ensure_timeline_fresh(params.investigation_id, force_refresh=force_refresh)
        where_sql, bind, order_by = build_timeline_where_clause(params)

        with self.db_manager.connect() as conn:
            total_items = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM timeline_events_cache WHERE {where_sql}",
                    bind,
                ).fetchone()[0]
            )
            total_pages = max(1, math.ceil(total_items / params.page_size)) if total_items > 0 else 1
            safe_page = min(params.page, total_pages)
            offset = (safe_page - 1) * params.page_size

            rows = conn.execute(
                f"""
                SELECT * FROM timeline_events_cache
                WHERE {where_sql}
                ORDER BY {order_by}
                LIMIT ? OFFSET ?
                """,
                [*bind, params.page_size, offset],
            ).fetchall()
            events = [_row_to_timeline_dict(r) for r in rows]

            # Track breakdown for filtered set (especially helpful for evidence_source & comparative views)
            track_rows = conn.execute(
                f"""
                SELECT source_artifact, COUNT(*) AS event_count,
                       SUM(is_anomaly) AS anomaly_count,
                       SUM(is_uncertain) AS uncertain_count
                FROM timeline_events_cache
                WHERE {where_sql}
                GROUP BY source_artifact
                ORDER BY event_count DESC, source_artifact ASC
                """,
                bind,
            ).fetchall()
            tracks = [
                {
                    "source_artifact": str(r["source_artifact"]),
                    "event_count": int(r["event_count"]),
                    "anomaly_count": int(r["anomaly_count"] or 0),
                    "uncertain_count": int(r["uncertain_count"] or 0),
                }
                for r in track_rows
            ]

            # Filtered set time bounds + missing timestamp count
            bounds_row = conn.execute(
                f"""
                SELECT
                    MIN(CASE WHEN observed_timestamp_utc IS NOT NULL AND observed_timestamp_utc != '' THEN observed_timestamp_utc END) AS min_obs,
                    MAX(CASE WHEN observed_timestamp_utc IS NOT NULL AND observed_timestamp_utc != '' THEN observed_timestamp_utc END) AS max_obs,
                    MIN(CASE WHEN estimated_corrected_timestamp_utc IS NOT NULL AND estimated_corrected_timestamp_utc != '' THEN estimated_corrected_timestamp_utc END) AS min_est,
                    MAX(CASE WHEN estimated_corrected_timestamp_utc IS NOT NULL AND estimated_corrected_timestamp_utc != '' THEN estimated_corrected_timestamp_utc END) AS max_est,
                    SUM(CASE WHEN timestamp_status = 'missing_or_invalid_timestamp' THEN 1 ELSE 0 END) AS missing_ts_count,
                    SUM(CASE WHEN timestamp_status = 'observed_with_supported_correction' THEN 1 ELSE 0 END) AS corrected_count
                FROM timeline_events_cache
                WHERE {where_sql}
                """,
                bind,
            ).fetchone()

            # Latest Phase 6 boundaries for overlay markers
            temp_run_id = self._latest_temporal_run_id(conn, params.investigation_id)
            if temp_run_id:
                b_rows = conn.execute(
                    """
                    SELECT boundary_id, boundary_type, boundary_start_utc, boundary_end_utc,
                           earliest_possible_time, latest_possible_time, estimated_transition_time,
                           transition_time_uncertainty, offset_change_seconds, confidence_level,
                           is_observed_system_event, explanation
                    FROM temporal_boundaries
                    WHERE investigation_id = ? AND run_id = ?
                    ORDER BY COALESCE(earliest_possible_time, boundary_start_utc) ASC
                    """,
                    (params.investigation_id, temp_run_id),
                ).fetchall()
            else:
                b_rows = conn.execute(
                    """
                    SELECT boundary_id, boundary_type, boundary_start_utc, boundary_end_utc,
                           earliest_possible_time, latest_possible_time, estimated_transition_time,
                           transition_time_uncertainty, offset_change_seconds, confidence_level,
                           is_observed_system_event, explanation
                    FROM temporal_boundaries
                    WHERE investigation_id = ?
                    ORDER BY COALESCE(earliest_possible_time, boundary_start_utc) ASC
                    """,
                    (params.investigation_id,),
                ).fetchall()
            boundaries = [
                {**dict(r), "is_observed_system_event": bool(r["is_observed_system_event"])}
                for r in b_rows
            ]

            mode_descriptions = {
                "observed": (
                    "Observed Timeline Mode: Displays preserved Phase 4 normalized UTC timestamps exactly as extracted from forensic artifacts without applying any clock-model adjustments."
                ),
                "corrected": (
                    "Estimated Corrected Timeline Mode (Advisory): Displays estimated corrected UTC timestamps strictly where a supported Phase 6 piecewise clock model exists. Events outside supported intervals retain their observed timestamp with an explicit unsupported notice."
                ),
                "comparative": (
                    "Comparative Timeline Mode: Displays observed UTC timestamps side-by-side with estimated corrected timestamps and ±uncertainty intervals so investigators can inspect exact clock shifts."
                ),
                "anomaly": (
                    "Anomaly-Focused Timeline Mode: Highlights Phase 6 temporal boundaries/anomalies, Phase 7 deterministic NTFS timestamp manipulation indicators, and Phase 8 Isolation Forest advisory scores."
                ),
                "evidence_source": (
                    "Evidence-Source Timeline Mode: Organizes events by forensic source artifact track (Chrome, Windows EVTX, MFT, USN Journal, LogFile, Anchors, Analysis layers) to trace cross-artifact sequences."
                ),
            }

            return {
                "investigation_id": params.investigation_id,
                "mode": params.mode,
                "mode_label": TIMELINE_MODE_LABELS[params.mode],
                "mode_description": mode_descriptions[params.mode],
                "has_supported_clock_model": bool(snap["coverage"].get("has_clock_model")),
                "sort": {
                    "sort_by": params.sort_by,
                    "sort_dir": params.sort_dir,
                },
                "pagination": {
                    "page": safe_page,
                    "page_size": params.page_size,
                    "total_items": total_items,
                    "total_pages": total_pages,
                    "has_next": safe_page < total_pages,
                    "has_prev": safe_page > 1,
                },
                "time_bounds": {
                    "observed_earliest_utc": bounds_row["min_obs"] if bounds_row else None,
                    "observed_latest_utc": bounds_row["max_obs"] if bounds_row else None,
                    "estimated_earliest_utc": bounds_row["min_est"] if bounds_row else None,
                    "estimated_latest_utc": bounds_row["max_est"] if bounds_row else None,
                    "missing_timestamp_count": int(bounds_row["missing_ts_count"] or 0) if bounds_row else 0,
                    "supported_correction_count": int(bounds_row["corrected_count"] or 0) if bounds_row else 0,
                },
                "tracks": tracks,
                "boundaries": boundaries,
                "events": events,
            }

    def get_event_detail(
        self,
        timeline_event_id: str,
        *,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Returns complete details, linked Phase 5–8 records, and 10-part explanation for one event."""
        eid = (timeline_event_id or "").strip()
        if not eid:
            raise ValidationError("timeline_event_id is required.")

        if investigation_id:
            self.ensure_timeline_fresh(investigation_id)

        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM timeline_events_cache WHERE timeline_event_id = ?",
                (eid,),
            ).fetchone()
            if not row:
                raise TimelineEventNotFoundError(f"Timeline event '{eid}' not found.")
            event = _row_to_timeline_dict(row)

            # Strict investigation isolation
            if investigation_id and str(event["investigation_id"]) != investigation_id.strip():
                raise TimelineEventNotFoundError(
                    f"Timeline event '{eid}' not found in investigation '{investigation_id}'."
                )
            inv_id = str(event["investigation_id"])

            # Load matching Phase 6 clock segment
            clock_segment: Optional[Dict[str, Any]] = None
            if event.get("clock_model_segment_id"):
                seg_row = conn.execute(
                    """
                    SELECT segment_id, segment_index, segment_type, segment_start_utc,
                           segment_end_utc, base_offset_seconds, drift_rate_sec_per_hour,
                           uncertainty_seconds, confidence_level, is_supported,
                           extrapolation_warning, limitations
                    FROM clock_model_segments
                    WHERE segment_id = ? AND investigation_id = ?
                    """,
                    (event["clock_model_segment_id"], inv_id),
                ).fetchone()
                if seg_row:
                    clock_segment = {
                        **dict(seg_row),
                        "is_supported": bool(seg_row["is_supported"]),
                    }

            # Load linked Phase 5 time anchors
            supporting_anchors: List[Dict[str, Any]] = []
            anchor_ids = event.get("supporting_anchor_ids") or []
            if anchor_ids:
                placeholders = ",".join("?" for _ in anchor_ids)
                a_rows = conn.execute(
                    f"""
                    SELECT anchor_id, anchor_type, source_name, reference_source,
                           system_timestamp_utc, external_timestamp_utc,
                           calculated_offset_seconds, uncertainty_seconds,
                           confidence_level, detection_status, explanation_json
                    FROM time_anchors
                    WHERE investigation_id = ? AND anchor_id IN ({placeholders})
                    """,
                    [inv_id, *anchor_ids],
                ).fetchall()
                for r in a_rows:
                    item = dict(r)
                    item["explanation"] = _safe_json(item.pop("explanation_json", "{}"), {})
                    supporting_anchors.append(item)

            # Load linked Phase 7 NTFS findings
            related_ntfs: List[Dict[str, Any]] = []
            ntfs_ids = event.get("supporting_ntfs_finding_ids") or []
            if ntfs_ids:
                placeholders = ",".join("?" for _ in ntfs_ids)
                n_rows = conn.execute(
                    f"""
                    SELECT finding_id, rule_id, rule_name, classification, severity,
                           confidence_level, file_name, file_path, file_reference,
                           summary, calculated_difference_seconds, review_status,
                           timestamps_compared_json, limitations
                    FROM ntfs_detection_findings
                    WHERE investigation_id = ? AND finding_id IN ({placeholders})
                    """,
                    [inv_id, *ntfs_ids],
                ).fetchall()
                for r in n_rows:
                    item = dict(r)
                    item["timestamps_compared"] = _safe_json(item.pop("timestamps_compared_json", "{}"), {})
                    item["classification_label"] = NTFS_CLASSIFICATION_LABELS.get(
                        str(item.get("classification") or ""), str(item.get("classification") or "")
                    )
                    related_ntfs.append(item)

            # Load linked Phase 8 ML predictions
            related_ml: List[Dict[str, Any]] = []
            ml_ids = event.get("supporting_ml_prediction_ids") or []
            if ml_ids:
                placeholders = ",".join("?" for _ in ml_ids)
                m_rows = conn.execute(
                    f"""
                    SELECT prediction_id, model_id, model_version, anomaly_score,
                           anomaly_rank, anomaly_classification, feature_coverage_ratio,
                           missing_feature_count, review_status, observed_timestamp_utc,
                           feature_contributions_json
                    FROM temporal_anomaly_predictions
                    WHERE investigation_id = ? AND prediction_id IN ({placeholders})
                    """,
                    [inv_id, *ml_ids],
                ).fetchall()
                for r in m_rows:
                    item = dict(r)
                    item["feature_contributions"] = _safe_json(
                        item.pop("feature_contributions_json", "[]"), []
                    )
                    item["classification_label"] = ML_CLASSIFICATION_LABELS.get(
                        str(item.get("anomaly_classification") or ""),
                        str(item.get("anomaly_classification") or ""),
                    )
                    related_ml.append(item)

            # Load linked Phase 6 boundaries
            related_boundaries: List[Dict[str, Any]] = []
            bound_ids = event.get("supporting_boundary_ids") or []
            if bound_ids:
                placeholders = ",".join("?" for _ in bound_ids)
                b_rows = conn.execute(
                    f"""
                    SELECT boundary_id, boundary_type, earliest_possible_time,
                           latest_possible_time, estimated_transition_time,
                           offset_change_seconds, confidence_level,
                           is_observed_system_event, explanation
                    FROM temporal_boundaries
                    WHERE investigation_id = ? AND boundary_id IN ({placeholders})
                    """,
                    [inv_id, *bound_ids],
                ).fetchall()
                related_boundaries = [
                    {**dict(r), "is_observed_system_event": bool(r["is_observed_system_event"])}
                    for r in b_rows
                ]

            # Count related events via indexed lookup
            related_events = self._load_related_events_conn(conn, event, limit=15)

            explanation = build_timeline_event_explanation(
                event,
                clock_segment=clock_segment,
                supporting_anchors=supporting_anchors,
                related_ntfs_findings=related_ntfs,
                related_ml_predictions=related_ml,
                related_events_count=len(related_events),
            )

            return {
                "event": event,
                "clock_segment": clock_segment,
                "supporting_anchors": supporting_anchors,
                "related_ntfs_findings": related_ntfs,
                "related_ml_predictions": related_ml,
                "related_boundaries": related_boundaries,
                "related_events_preview": related_events[:8],
                "related_events_count": len(related_events),
                "explanation": explanation,
                "navigation_links": {
                    "evidence_upload": {"module": "evidence", "evidence_id": event.get("source_evidence_id")},
                    "time_anchor_analysis": {
                        "module": "anchors",
                        "anchor_ids": anchor_ids,
                    },
                    "clock_offset_analysis": {
                        "module": "clock_offset",
                        "segment_id": event.get("clock_model_segment_id"),
                        "boundary_ids": bound_ids,
                    },
                    "ntfs_analysis": {
                        "module": "ntfs",
                        "finding_ids": ntfs_ids,
                    },
                    "ml_anomaly_detection": {
                        "module": "ml_anomaly",
                        "prediction_ids": ml_ids,
                    },
                },
            }

    def _load_related_events_conn(
        self,
        conn: sqlite3.Connection,
        target: Dict[str, Any],
        *,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Fetches targeted candidate rows via indexes and runs identifier-first correlation."""
        inv_id = str(target["investigation_id"])
        target_id = str(target["timeline_event_id"])

        clauses: List[str] = []
        bind: List[Any] = [inv_id, target_id]

        if target.get("forensic_event_id"):
            clauses.append("forensic_event_id = ?")
            bind.append(target["forensic_event_id"])
        if target.get("file_reference"):
            clauses.append("file_reference = ?")
            bind.append(target["file_reference"])
        if target.get("source_record_id"):
            clauses.append("source_record_id = ?")
            bind.append(target["source_record_id"])
        if target.get("object_path"):
            clauses.append("object_path = ?")
            bind.append(target["object_path"])
        if target.get("group_id"):
            clauses.append("group_id = ?")
            bind.append(target["group_id"])
        if target.get("boundary_period_id"):
            clauses.append("boundary_period_id = ?")
            bind.append(target["boundary_period_id"])
        if target.get("source_evidence_id"):
            clauses.append("source_evidence_id = ?")
            bind.append(target["source_evidence_id"])

        for aid in (target.get("supporting_anchor_ids") or [])[:5]:
            clauses.append("supporting_anchor_ids_json LIKE ?")
            bind.append(f'%"{aid}"%')
        for fid in (target.get("supporting_ntfs_finding_ids") or [])[:5]:
            clauses.append("supporting_ntfs_finding_ids_json LIKE ?")
            bind.append(f'%"{fid}"%')
        for pid in (target.get("supporting_ml_prediction_ids") or [])[:5]:
            clauses.append("supporting_ml_prediction_ids_json LIKE ?")
            bind.append(f'%"{pid}"%')

        if not clauses:
            return []

        or_block = " OR ".join(clauses)
        rows = conn.execute(
            f"""
            SELECT * FROM timeline_events_cache
            WHERE investigation_id = ?
              AND timeline_event_id != ?
              AND ({or_block})
            LIMIT 400
            """,
            bind,
        ).fetchall()
        candidates = [_row_to_timeline_dict(r) for r in rows]
        return find_related_events(target, candidates, limit=limit)

    def get_related_events(
        self,
        timeline_event_id: str,
        *,
        investigation_id: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Returns correlated events and explicit relationship explanations for a timeline event."""
        eid = (timeline_event_id or "").strip()
        if not eid:
            raise ValidationError("timeline_event_id is required.")

        if investigation_id:
            self.ensure_timeline_fresh(investigation_id)

        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM timeline_events_cache WHERE timeline_event_id = ?",
                (eid,),
            ).fetchone()
            if not row:
                raise TimelineEventNotFoundError(f"Timeline event '{eid}' not found.")
            target = _row_to_timeline_dict(row)
            if investigation_id and str(target["investigation_id"]) != investigation_id.strip():
                raise TimelineEventNotFoundError(
                    f"Timeline event '{eid}' not found in investigation '{investigation_id}'."
                )

            related = self._load_related_events_conn(conn, target, limit=limit)
            return {
                "timeline_event_id": eid,
                "investigation_id": target["investigation_id"],
                "group_id": target.get("group_id"),
                "group_type": target.get("group_type"),
                "group_type_label": target.get("group_type_label"),
                "related_count": len(related),
                "related_events": related,
                "correlation_policy": (
                    "Correlations prioritize exact forensic identifiers (forensic_event_id, NTFS file_reference, "
                    "Phase 5/6/7/8 record IDs, and shared evidence provenance). Unrelated artifacts are never "
                    "correlated solely on timestamp proximity."
                ),
            }

    def get_boundaries(self, investigation_id: str) -> Dict[str, Any]:
        """Returns Phase 6 temporal boundaries and clock-model segments for timeline overlays."""
        self.ensure_timeline_fresh(investigation_id)
        with self.db_manager.connect() as conn:
            self._verify_investigation(conn, investigation_id)
            temp_run_id = self._latest_temporal_run_id(conn, investigation_id)

            if temp_run_id:
                b_rows = conn.execute(
                    """
                    SELECT * FROM temporal_boundaries
                    WHERE investigation_id = ? AND run_id = ?
                    ORDER BY COALESCE(earliest_possible_time, boundary_start_utc) ASC
                    """,
                    (investigation_id, temp_run_id),
                ).fetchall()
                s_rows = conn.execute(
                    """
                    SELECT * FROM clock_model_segments
                    WHERE investigation_id = ? AND run_id = ?
                    ORDER BY segment_index ASC
                    """,
                    (investigation_id, temp_run_id),
                ).fetchall()
            else:
                b_rows = conn.execute(
                    "SELECT * FROM temporal_boundaries WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchall()
                s_rows = conn.execute(
                    "SELECT * FROM clock_model_segments WHERE investigation_id = ? ORDER BY segment_index ASC",
                    (investigation_id,),
                ).fetchall()

            boundaries = []
            for r in b_rows:
                item = dict(r)
                item["is_observed_system_event"] = bool(item.get("is_observed_system_event"))
                item["supporting_anchor_ids"] = _safe_json(item.pop("supporting_anchor_ids_json", "[]"), [])
                item["supporting_event_ids"] = _safe_json(item.pop("supporting_event_ids_json", "[]"), [])
                boundaries.append(item)

            segments = []
            for r in s_rows:
                item = dict(r)
                item["is_supported"] = bool(item.get("is_supported"))
                item["supporting_anchor_ids"] = _safe_json(item.pop("supporting_anchor_ids_json", "[]"), [])
                segments.append(item)

            return {
                "investigation_id": investigation_id,
                "temporal_run_id": temp_run_id,
                "boundary_count": len(boundaries),
                "segment_count": len(segments),
                "boundaries": boundaries,
                "clock_model_segments": segments,
            }

    def get_sources(self, investigation_id: str) -> Dict[str, Any]:
        """Returns safe evidence sources and active filter value catalogs for the UI."""
        self.ensure_timeline_fresh(investigation_id)
        with self.db_manager.connect() as conn:
            self._verify_investigation(conn, investigation_id)

            # Never expose stored_path / storage_path
            ev_rows = conn.execute(
                """
                SELECT evidence_id, original_filename, evidence_category, artifact_type,
                       sha256_hash, verification_status, file_size_bytes, uploaded_at
                FROM evidence_files
                WHERE investigation_id = ?
                ORDER BY uploaded_at DESC
                """,
                (investigation_id,),
            ).fetchall()

            source_artifacts = [
                {"value": str(r["source_artifact"]), "count": int(r["cnt"])}
                for r in conn.execute(
                    """
                    SELECT source_artifact, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY source_artifact
                    ORDER BY cnt DESC, source_artifact ASC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            categories = [
                {
                    "value": str(r["event_category"]),
                    "label": TIMELINE_EVENT_CATEGORY_LABELS.get(str(r["event_category"]), str(r["event_category"])),
                    "count": int(r["cnt"]),
                }
                for r in conn.execute(
                    """
                    SELECT event_category, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY event_category
                    ORDER BY cnt DESC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            event_types = [
                {"value": str(r["event_type"]), "count": int(r["cnt"])}
                for r in conn.execute(
                    """
                    SELECT event_type, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY event_type
                    ORDER BY cnt DESC, event_type ASC
                    LIMIT 100
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            anomaly_classes = [
                {"value": str(r["anomaly_classification"]), "count": int(r["cnt"])}
                for r in conn.execute(
                    """
                    SELECT anomaly_classification, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ? AND anomaly_classification != 'none'
                    GROUP BY anomaly_classification
                    ORDER BY cnt DESC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            ml_classes = [
                {
                    "value": str(r["ml_classification"]),
                    "label": ML_CLASSIFICATION_LABELS.get(str(r["ml_classification"]), str(r["ml_classification"])),
                    "count": int(r["cnt"]),
                }
                for r in conn.execute(
                    """
                    SELECT ml_classification, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ? AND ml_classification != 'not_evaluated'
                    GROUP BY ml_classification
                    ORDER BY cnt DESC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]
            review_statuses = [
                {"value": str(r["review_status"]), "count": int(r["cnt"])}
                for r in conn.execute(
                    """
                    SELECT review_status, COUNT(*) AS cnt
                    FROM timeline_events_cache
                    WHERE investigation_id = ?
                    GROUP BY review_status
                    ORDER BY cnt DESC
                    """,
                    (investigation_id,),
                ).fetchall()
            ]

            return {
                "investigation_id": investigation_id,
                "evidence_files": [dict(r) for r in ev_rows],
                "source_artifacts": source_artifacts,
                "event_categories": categories,
                "event_types": event_types,
                "anomaly_classifications": anomaly_classes,
                "ml_classifications": ml_classes,
                "review_statuses": review_statuses,
                "severities": [
                    {"value": k, "label": v} for k, v in TIMELINE_SEVERITY_LABELS.items()
                ],
                "ntfs_rules": [
                    {"value": rid, "label": f"{rid}: {meta.get('rule_name', rid)}"}
                    for rid, meta in NTFS_RULE_CATALOG.items()
                ],
            }

    def export_timeline_csv(
        self,
        investigation_id: str,
        *,
        actor: str = "investigator",
        max_rows: int = 10000,
        mode: Optional[str] = "observed",
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        time_from: Optional[str] = None,
        time_to: Optional[str] = None,
        event_category: Optional[str] = None,
        source_artifact: Optional[str] = None,
        evidence_id: Optional[str] = None,
        event_type: Optional[str] = None,
        file_path: Optional[str] = None,
        file_name: Optional[str] = None,
        anomaly_classification: Optional[str] = None,
        severity: Optional[str] = None,
        boundary_id: Optional[str] = None,
        ntfs_rule_id: Optional[str] = None,
        ml_classification: Optional[str] = None,
        review_status: Optional[str] = None,
        search: Optional[str] = None,
        sort_by: Optional[str] = None,
        sort_dir: Optional[str] = "asc",
    ) -> Dict[str, Any]:
        """Exports filtered timeline events to safe, formula-neutralized CSV and logs audit event."""
        params = validate_filter_params(
            investigation_id,
            mode=mode,
            date_from=date_from,
            date_to=date_to,
            time_from=time_from,
            time_to=time_to,
            event_category=event_category,
            source_artifact=source_artifact,
            evidence_id=evidence_id,
            event_type=event_type,
            file_path=file_path,
            file_name=file_name,
            anomaly_classification=anomaly_classification,
            severity=severity,
            boundary_id=boundary_id,
            ntfs_rule_id=ntfs_rule_id,
            ml_classification=ml_classification,
            review_status=review_status,
            search=search,
            sort_by=sort_by,
            sort_dir=sort_dir,
            page=1,
            page_size=50,
        )
        self.ensure_timeline_fresh(params.investigation_id)
        where_sql, bind, order_by = build_timeline_where_clause(params)
        safe_max = max(1, min(int(max_rows or 10000), 25000))

        with self.db_manager.connect() as conn:
            total_matching = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM timeline_events_cache WHERE {where_sql}",
                    bind,
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM timeline_events_cache
                WHERE {where_sql}
                ORDER BY {order_by}
                LIMIT ?
                """,
                [*bind, safe_max],
            ).fetchall()
            events = [_row_to_timeline_dict(r) for r in rows]
            csv_content = render_timeline_csv(events, mode=params.mode)

            # Audit log export action (metadata only — never logs raw evidence content)
            active_filters = {
                k: v
                for k, v in {
                    "mode": params.mode,
                    "date_from": params.date_from,
                    "date_to": params.date_to,
                    "event_category": params.event_category,
                    "source_artifact": params.source_artifact,
                    "evidence_id": params.evidence_id,
                    "severity": params.severity,
                    "ntfs_rule_id": params.ntfs_rule_id,
                    "ml_classification": params.ml_classification,
                    "review_status": params.review_status,
                    "has_search": bool(params.search),
                }.items()
                if v is not None
            }
            now_ts = utc_now_iso()
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module,
                    details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    params.investigation_id,
                    "timeline_exported",
                    f"Exported {len(events)} timeline event(s) ({params.mode} mode) to CSV.",
                    (actor or "investigator")[:80],
                    "forensic_timeline",
                    json.dumps(
                        {
                            "row_count": len(events),
                            "total_matching": total_matching,
                            "truncated": total_matching > len(events),
                            "filters": active_filters,
                        }
                    ),
                    now_ts,
                    now_ts,
                ),
            )

        safe_inv = _SAFE_FILENAME_RE.sub("_", params.investigation_id).strip("_") or "case"
        filename = f"eta_timeline_{safe_inv}_{params.mode}.csv"

        return {
            "investigation_id": params.investigation_id,
            "mode": params.mode,
            "filename": filename,
            "row_count": len(events),
            "total_matching": total_matching,
            "truncated": total_matching > len(events),
            "csv_content": csv_content,
        }
