"""Transactional NTFS Manipulation Detection & Cross-Artifact Correlation Repository (Phase 7).

Persists NTFS analysis runs, explainable rule findings, cross-artifact record
correlations, per-rule execution results, and immutable investigator review
history in SQLite with strict investigation isolation, non-destructive reads
of Phase 3–6 records, and full forensic audit logging.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.models import (
    NTFS_CLASSIFICATION_LABELS,
    NTFS_REVIEW_STATUS_LABELS,
    NTFS_RULE_CATALOG,
    NTFS_SEVERITY_LABELS,
    VALID_NTFS_CLASSIFICATIONS,
    VALID_NTFS_REVIEW_STATUSES,
    VALID_NTFS_SEVERITIES,
    InvestigationNotFoundError,
    NTFSAnalysisRunRecord,
    NTFSDetectionFindingRecord,
    NTFSInvestigatorReviewRecord,
    NTFSRecordCorrelationRecord,
    NTFSRuleResultRecord,
    ValidationError,
    utc_now_iso,
)
from database.repository import INVESTIGATION_ID_PATTERN
from forensic_engine.ntfs_manipulation_detector import run_ntfs_manipulation_detection


class NTFSRecordNotFoundError(ValidationError):
    """Raised when a requested NTFS analysis run or finding ID is not found."""


class NTFSAnalysisRepository:
    """Manages Phase 7 NTFS analysis runs, findings, correlations, rules, and reviews."""

    def __init__(self, db: Optional[DatabaseManager] = None) -> None:
        settings: AppSettings = get_settings()
        self.db = db or get_database_manager(settings)
        self.db.initialize()

    def _assert_investigation_exists(self, conn: sqlite3.Connection, investigation_id: str) -> str:
        cleaned = (investigation_id or "").strip().upper()
        if not cleaned or not INVESTIGATION_ID_PATTERN.match(cleaned):
            raise ValidationError("A valid Investigation ID is required.")
        row = conn.execute(
            "SELECT investigation_id FROM investigations WHERE investigation_id = ?",
            (cleaned,),
        ).fetchone()
        if row is None:
            raise InvestigationNotFoundError(f"Investigation '{cleaned}' does not exist.")
        return cleaned

    @staticmethod
    def _generate_run_id() -> str:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        return f"NRUN-{date_part}-{secrets.token_hex(3).upper()}"

    @staticmethod
    def _safe_json_loads(raw: Any, default: Any) -> Any:
        try:
            parsed = json.loads(raw or "")
            return parsed if isinstance(parsed, type(default)) else default
        except (TypeError, json.JSONDecodeError):
            return default

    def _row_to_run(self, row: sqlite3.Row) -> NTFSAnalysisRunRecord:
        return NTFSAnalysisRunRecord(
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            status=str(row["status"] or "completed"),
            discrepancy_threshold_seconds=float(row["discrepancy_threshold_seconds"] or 300.0),
            large_discrepancy_threshold_seconds=float(row["large_discrepancy_threshold_seconds"] or 86400.0),
            tunneling_window_seconds=float(row["tunneling_window_seconds"] or 15.0),
            repeated_metadata_threshold=int(row["repeated_metadata_threshold"] or 3),
            correlation_tolerance_seconds=float(row["correlation_tolerance_seconds"] or 300.0),
            mft_records_analyzed=int(row["mft_records_analyzed"] or 0),
            usn_records_analyzed=int(row["usn_records_analyzed"] or 0),
            logfile_records_analyzed=int(row["logfile_records_analyzed"] or 0),
            findings_count=int(row["findings_count"] or 0),
            suspicious_count=int(row["suspicious_count"] or 0),
            strong_indicator_count=int(row["strong_indicator_count"] or 0),
            correlations_count=int(row["correlations_count"] or 0),
            artifact_coverage=self._safe_json_loads(row["artifact_coverage_json"], {}),
            summary=self._safe_json_loads(row["summary_json"], {}),
            limitations=str(row["limitations"] or ""),
            actor=str(row["actor"] or "investigator"),
            started_at=str(row["started_at"]),
            completed_at=str(row["completed_at"]),
        )

    def _row_to_finding(self, row: sqlite3.Row) -> NTFSDetectionFindingRecord:
        return NTFSDetectionFindingRecord(
            finding_id=str(row["finding_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            evidence_id=str(row["evidence_id"]) if row["evidence_id"] is not None else None,
            rule_id=str(row["rule_id"]),
            rule_name=str(row["rule_name"]),
            classification=str(row["classification"]),
            severity=str(row["severity"]),
            confidence_level=str(row["confidence_level"]),
            confidence_rationale=str(row["confidence_rationale"] or ""),
            file_name=str(row["file_name"] or ""),
            file_path=str(row["file_path"] or ""),
            file_reference=str(row["file_reference"] or ""),
            sequence_number=str(row["sequence_number"] or ""),
            summary=str(row["summary"] or ""),
            finding_fingerprint=str(row["finding_fingerprint"] or ""),
            supporting_artifacts=self._safe_json_loads(row["supporting_artifacts_json"], []),
            supporting_record_ids=self._safe_json_loads(row["supporting_record_ids_json"], []),
            supporting_event_ids=self._safe_json_loads(row["supporting_event_ids_json"], []),
            supporting_anchor_ids=self._safe_json_loads(row["supporting_anchor_ids_json"], []),
            supporting_boundary_ids=self._safe_json_loads(row["supporting_boundary_ids_json"], []),
            timestamps_compared=self._safe_json_loads(row["timestamps_compared_json"], {}),
            calculated_difference_seconds=(
                float(row["calculated_difference_seconds"])
                if row["calculated_difference_seconds"] is not None
                else None
            ),
            explanation=self._safe_json_loads(row["explanation_json"], {}),
            alternative_explanations=self._safe_json_loads(row["alternative_explanations_json"], []),
            limitations=str(row["limitations"] or ""),
            review_status=str(row["review_status"] or "pending_review"),
            reviewer_notes=str(row["reviewer_notes"] or ""),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def _row_to_correlation(self, row: sqlite3.Row) -> NTFSRecordCorrelationRecord:
        return NTFSRecordCorrelationRecord(
            correlation_id=str(row["correlation_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            file_name=str(row["file_name"] or ""),
            file_reference=str(row["file_reference"] or ""),
            sequence_number=str(row["sequence_number"] or ""),
            source_artifact_a=str(row["source_artifact_a"]),
            source_record_a=str(row["source_record_a"]),
            source_artifact_b=str(row["source_artifact_b"]),
            source_record_b=str(row["source_record_b"]),
            correlation_method=str(row["correlation_method"]),
            time_tolerance_seconds=float(row["time_tolerance_seconds"] or 300.0),
            time_delta_seconds=(
                float(row["time_delta_seconds"])
                if row["time_delta_seconds"] is not None
                else None
            ),
            supporting_fields=self._safe_json_loads(row["supporting_fields_json"], {}),
            source_artifact_ids=self._safe_json_loads(row["source_artifact_ids_json"], []),
            confidence_level=str(row["confidence_level"] or "medium"),
            confidence_explanation=str(row["confidence_explanation"] or ""),
            limitations=str(row["limitations"] or ""),
            independent_sources_count=int(row["independent_sources_count"] or 2),
            created_at=str(row["created_at"]),
        )

    def _row_to_rule_result(self, row: sqlite3.Row) -> NTFSRuleResultRecord:
        return NTFSRuleResultRecord(
            rule_result_id=str(row["rule_result_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            rule_id=str(row["rule_id"]),
            rule_name=str(row["rule_name"]),
            description=str(row["description"] or ""),
            required_artifacts=self._safe_json_loads(row["required_artifacts_json"], []),
            available_artifacts=self._safe_json_loads(row["available_artifacts_json"], []),
            status=str(row["status"] or "executed"),
            classification=str(row["classification"] or "no_anomaly_detected"),
            records_evaluated=int(row["records_evaluated"] or 0),
            findings_triggered=int(row["findings_triggered"] or 0),
            conditions_summary=str(row["conditions_summary"] or ""),
            limitations=str(row["limitations"] or ""),
            created_at=str(row["created_at"]),
        )

    def _row_to_review(self, row: sqlite3.Row) -> NTFSInvestigatorReviewRecord:
        return NTFSInvestigatorReviewRecord(
            review_id=int(row["review_id"]),
            finding_id=str(row["finding_id"]),
            investigation_id=str(row["investigation_id"]),
            previous_status=str(row["previous_status"]),
            new_status=str(row["new_status"]),
            reviewer=str(row["reviewer"] or "investigator"),
            reason=str(row["reason"] or ""),
            reviewed_at=str(row["reviewed_at"]),
        )

    def _load_forensic_events_readonly(
        self, conn: sqlite3.Connection, investigation_id: str
    ) -> List[Dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT
                event_id, investigation_id, evidence_id, source_artifact,
                event_type, timestamp_type, original_timestamp, normalized_utc,
                normalized_timestamp_utc, timezone_assumption, object_name, object_path,
                source_record_id, extraction_status, evidence_reference,
                metadata_json, raw_payload_json
            FROM forensic_events
            WHERE investigation_id = ?
            ORDER BY COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) ASC, event_id ASC
            """,
            (investigation_id,),
        ).fetchall()
        events: List[Dict[str, Any]] = []
        for row in rows:
            meta = self._safe_json_loads(row["metadata_json"], {})
            if not meta:
                meta = self._safe_json_loads(row["raw_payload_json"], {})
            events.append(
                {
                    "event_id": str(row["event_id"]),
                    "investigation_id": str(row["investigation_id"]),
                    "evidence_id": str(row["evidence_id"]),
                    "source_artifact": str(row["source_artifact"] or ""),
                    "event_type": str(row["event_type"] or ""),
                    "timestamp_type": str(row["timestamp_type"] or ""),
                    "original_timestamp": str(row["original_timestamp"] or ""),
                    "raw_timestamp": str(row["original_timestamp"] or ""),
                    "normalized_utc": str(row["normalized_utc"] or ""),
                    "normalized_timestamp_utc": str(
                        row["normalized_timestamp_utc"] or row["normalized_utc"] or ""
                    ),
                    "timezone_assumption": str(row["timezone_assumption"] or "UTC"),
                    "object_name": str(row["object_name"] or ""),
                    "object_path": str(row["object_path"] or ""),
                    "source_record_id": str(row["source_record_id"] or ""),
                    "extraction_status": str(row["extraction_status"] or "parsed"),
                    "evidence_reference": str(row["evidence_reference"] or ""),
                    "metadata": meta,
                }
            )
        return events

    def _load_time_anchors_readonly(
        self, conn: sqlite3.Connection, investigation_id: str
    ) -> List[Dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT
                anchor_id, investigation_id, evidence_id, forensic_event_id, anchor_type,
                source_description, system_timestamp, system_timestamp_utc,
                reference_timestamp, external_timestamp_utc, reference_timezone,
                reference_source, source_name, anchor_reliability, confidence_level,
                uncertainty_seconds, calculated_offset_seconds, detection_status
            FROM time_anchors
            WHERE investigation_id = ?
            ORDER BY COALESCE(NULLIF(system_timestamp, ''), system_timestamp_utc) ASC
            """,
            (investigation_id,),
        ).fetchall()
        return [
            {
                "anchor_id": str(r["anchor_id"]),
                "investigation_id": str(r["investigation_id"]),
                "evidence_id": str(r["evidence_id"]) if r["evidence_id"] else None,
                "forensic_event_id": str(r["forensic_event_id"]) if r["forensic_event_id"] else None,
                "anchor_type": str(r["anchor_type"] or ""),
                "source_description": str(r["source_description"] or ""),
                "system_timestamp": str(r["system_timestamp"] or r["system_timestamp_utc"] or ""),
                "system_timestamp_utc": str(r["system_timestamp_utc"] or r["system_timestamp"] or ""),
                "reference_timestamp": str(r["reference_timestamp"] or r["external_timestamp_utc"] or ""),
                "external_timestamp_utc": str(r["external_timestamp_utc"] or r["reference_timestamp"] or ""),
                "reference_timezone": str(r["reference_timezone"] or "UTC"),
                "reference_source": str(r["reference_source"] or r["source_name"] or ""),
                "anchor_reliability": str(r["anchor_reliability"] or "medium"),
                "confidence_level": str(r["confidence_level"] or "insufficient"),
                "uncertainty_seconds": float(r["uncertainty_seconds"] or 0.0),
                "calculated_offset_seconds": (
                    float(r["calculated_offset_seconds"])
                    if r["calculated_offset_seconds"] is not None
                    else None
                ),
                "detection_status": str(r["detection_status"] or "candidate"),
            }
            for r in rows
        ]

    def _load_latest_phase6_readonly(
        self, conn: sqlite3.Connection, investigation_id: str
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        run_row = conn.execute(
            """
            SELECT run_id FROM temporal_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC, started_at DESC
            LIMIT 1
            """,
            (investigation_id,),
        ).fetchone()
        if run_row is None:
            return [], [], []

        p6_run_id = str(run_row["run_id"])
        windows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM temporal_windows WHERE investigation_id = ? AND run_id = ? ORDER BY window_index ASC",
                (investigation_id, p6_run_id),
            ).fetchall()
        ]
        boundaries = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM temporal_boundaries WHERE investigation_id = ? AND run_id = ? ORDER BY boundary_start_utc ASC",
                (investigation_id, p6_run_id),
            ).fetchall()
        ]
        segments: List[Dict[str, Any]] = []
        for r in conn.execute(
            "SELECT * FROM clock_model_segments WHERE investigation_id = ? AND run_id = ? ORDER BY segment_index ASC",
            (investigation_id, p6_run_id),
        ).fetchall():
            item = dict(r)
            item["is_supported"] = bool(item.get("is_supported"))
            segments.append(item)
        return windows, boundaries, segments

    def _resolve_run_row(
        self,
        conn: sqlite3.Connection,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Optional[sqlite3.Row]:
        if run_id:
            cleaned_run = run_id.strip()
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                row = conn.execute(
                    """
                    SELECT * FROM ntfs_analysis_runs
                    WHERE run_id = ? AND investigation_id = ?
                    """,
                    (cleaned_run, inv_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM ntfs_analysis_runs WHERE run_id = ?",
                    (cleaned_run,),
                ).fetchone()
            if row is None:
                raise NTFSRecordNotFoundError(f"NTFS analysis run '{cleaned_run}' was not found.")
            return row

        if investigation_id:
            inv_id = self._assert_investigation_exists(conn, investigation_id)
            return conn.execute(
                """
                SELECT * FROM ntfs_analysis_runs
                WHERE investigation_id = ?
                ORDER BY completed_at DESC, started_at DESC
                LIMIT 1
                """,
                (inv_id,),
            ).fetchone()

        return conn.execute(
            """
            SELECT * FROM ntfs_analysis_runs
            ORDER BY completed_at DESC, started_at DESC
            LIMIT 1
            """
        ).fetchone()

    def run_analysis(
        self,
        investigation_id: str,
        discrepancy_threshold_seconds: float = 300.0,
        large_discrepancy_threshold_seconds: float = 86400.0,
        tunneling_window_seconds: float = 15.0,
        repeated_metadata_threshold: int = 3,
        correlation_tolerance_seconds: float = 300.0,
        actor: str = "investigator",
        reference_now_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes Phase 7 NTFS manipulation detection and persists results transactionally."""
        if discrepancy_threshold_seconds <= 0 or discrepancy_threshold_seconds > 31536000:
            raise ValidationError("discrepancy_threshold_seconds must be between 1 and 31,536,000 seconds.")
        if (
            large_discrepancy_threshold_seconds < discrepancy_threshold_seconds
            or large_discrepancy_threshold_seconds > 315360000
        ):
            raise ValidationError(
                "large_discrepancy_threshold_seconds must be >= discrepancy_threshold_seconds and <= 315,360,000."
            )
        if tunneling_window_seconds < 0 or tunneling_window_seconds > 3600:
            raise ValidationError("tunneling_window_seconds must be between 0 and 3,600 seconds.")
        if repeated_metadata_threshold < 2 or repeated_metadata_threshold > 1000:
            raise ValidationError("repeated_metadata_threshold must be between 2 and 1,000.")
        if correlation_tolerance_seconds < 0 or correlation_tolerance_seconds > 86400:
            raise ValidationError("correlation_tolerance_seconds must be between 0 and 86,400 seconds.")

        cleaned_actor = (actor or "investigator").strip()[:80] or "investigator"
        started_at = utc_now_iso()
        run_id = self._generate_run_id()

        with self.db.connect() as conn:
            inv_id = self._assert_investigation_exists(conn, investigation_id)
            events = self._load_forensic_events_readonly(conn, inv_id)
            anchors = self._load_time_anchors_readonly(conn, inv_id)
            p6_windows, p6_boundaries, p6_segments = self._load_latest_phase6_readonly(conn, inv_id)

            pipeline = run_ntfs_manipulation_detection(
                investigation_id=inv_id,
                run_id=run_id,
                forensic_events=events,
                time_anchors=anchors,
                temporal_windows=p6_windows,
                temporal_boundaries=p6_boundaries,
                clock_segments=p6_segments,
                discrepancy_threshold_seconds=float(discrepancy_threshold_seconds),
                large_discrepancy_threshold_seconds=float(large_discrepancy_threshold_seconds),
                tunneling_window_seconds=float(tunneling_window_seconds),
                repeated_metadata_threshold=int(repeated_metadata_threshold),
                correlation_tolerance_seconds=float(correlation_tolerance_seconds),
                reference_now_utc=reference_now_utc,
            )

            # Deduplicate findings defensively by finding_fingerprint within this run
            deduped_findings: List[NTFSDetectionFindingRecord] = []
            seen_fps: set[str] = set()
            for f in pipeline.findings:
                fp = f.finding_fingerprint or f.finding_id
                if fp in seen_fps:
                    continue
                seen_fps.add(fp)
                deduped_findings.append(f)

            # Cap embedded inspector arrays in summary_json to keep SQLite rows fast
            bounded_summary = dict(pipeline.summary)
            bounded_summary["si_fn_comparisons"] = list(bounded_summary.get("si_fn_comparisons", []))[:500]
            bounded_summary["usn_records"] = list(bounded_summary.get("usn_records", []))[:500]
            bounded_summary["logfile_records"] = list(bounded_summary.get("logfile_records", []))[:500]

            completed_at = utc_now_iso()
            suspicious_count = sum(
                1 for f in deduped_findings if f.classification == "suspicious_timestamp_pattern"
            )
            strong_count = sum(
                1 for f in deduped_findings if f.classification == "strong_cross_artifact_indicator"
            )
            limitations_text = " ".join(pipeline.limitations)

            run_record = NTFSAnalysisRunRecord(
                run_id=run_id,
                investigation_id=inv_id,
                status="completed",
                discrepancy_threshold_seconds=float(discrepancy_threshold_seconds),
                large_discrepancy_threshold_seconds=float(large_discrepancy_threshold_seconds),
                tunneling_window_seconds=float(tunneling_window_seconds),
                repeated_metadata_threshold=int(repeated_metadata_threshold),
                correlation_tolerance_seconds=float(correlation_tolerance_seconds),
                mft_records_analyzed=pipeline.mft_batch.unique_mft_entries,
                usn_records_analyzed=pipeline.usn_result.unique_records,
                logfile_records_analyzed=pipeline.logfile_result.unique_records,
                findings_count=len(deduped_findings),
                suspicious_count=suspicious_count,
                strong_indicator_count=strong_count,
                correlations_count=len(pipeline.correlations),
                artifact_coverage=pipeline.artifact_coverage,
                summary=bounded_summary,
                limitations=limitations_text,
                actor=cleaned_actor,
                started_at=started_at,
                completed_at=completed_at,
            )

            conn.execute(
                """
                INSERT INTO ntfs_analysis_runs (
                    run_id, investigation_id, status,
                    discrepancy_threshold_seconds, large_discrepancy_threshold_seconds,
                    tunneling_window_seconds, repeated_metadata_threshold,
                    correlation_tolerance_seconds,
                    mft_records_analyzed, usn_records_analyzed, logfile_records_analyzed,
                    findings_count, suspicious_count, strong_indicator_count, correlations_count,
                    artifact_coverage_json, summary_json, limitations, actor,
                    started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_record.run_id,
                    run_record.investigation_id,
                    run_record.status,
                    run_record.discrepancy_threshold_seconds,
                    run_record.large_discrepancy_threshold_seconds,
                    run_record.tunneling_window_seconds,
                    run_record.repeated_metadata_threshold,
                    run_record.correlation_tolerance_seconds,
                    run_record.mft_records_analyzed,
                    run_record.usn_records_analyzed,
                    run_record.logfile_records_analyzed,
                    run_record.findings_count,
                    run_record.suspicious_count,
                    run_record.strong_indicator_count,
                    run_record.correlations_count,
                    json.dumps(run_record.artifact_coverage),
                    json.dumps(run_record.summary),
                    run_record.limitations,
                    run_record.actor,
                    run_record.started_at,
                    run_record.completed_at,
                ),
            )

            for f in deduped_findings:
                conn.execute(
                    """
                    INSERT INTO ntfs_detection_findings (
                        finding_id, run_id, investigation_id, evidence_id,
                        rule_id, rule_name, classification, severity,
                        confidence_level, confidence_rationale,
                        file_name, file_path, file_reference, sequence_number,
                        summary, finding_fingerprint,
                        supporting_artifacts_json, supporting_record_ids_json,
                        supporting_event_ids_json, supporting_anchor_ids_json,
                        supporting_boundary_ids_json, timestamps_compared_json,
                        calculated_difference_seconds, explanation_json,
                        alternative_explanations_json, limitations,
                        review_status, reviewer_notes, created_at, updated_at
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    (
                        f.finding_id,
                        run_id,
                        inv_id,
                        f.evidence_id,
                        f.rule_id,
                        f.rule_name,
                        f.classification,
                        f.severity,
                        f.confidence_level,
                        f.confidence_rationale,
                        f.file_name,
                        f.file_path,
                        f.file_reference,
                        f.sequence_number,
                        f.summary,
                        f.finding_fingerprint,
                        json.dumps(f.supporting_artifacts),
                        json.dumps(f.supporting_record_ids),
                        json.dumps(f.supporting_event_ids),
                        json.dumps(f.supporting_anchor_ids),
                        json.dumps(f.supporting_boundary_ids),
                        json.dumps(f.timestamps_compared),
                        f.calculated_difference_seconds,
                        json.dumps(f.explanation),
                        json.dumps(f.alternative_explanations),
                        f.limitations,
                        f.review_status,
                        f.reviewer_notes,
                        f.created_at,
                        f.updated_at,
                    ),
                )

            for c in pipeline.correlations:
                conn.execute(
                    """
                    INSERT INTO ntfs_record_correlations (
                        correlation_id, run_id, investigation_id,
                        file_name, file_reference, sequence_number,
                        source_artifact_a, source_record_a,
                        source_artifact_b, source_record_b,
                        correlation_method, time_tolerance_seconds, time_delta_seconds,
                        supporting_fields_json, source_artifact_ids_json,
                        confidence_level, confidence_explanation, limitations,
                        independent_sources_count, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c.correlation_id,
                        run_id,
                        inv_id,
                        c.file_name,
                        c.file_reference,
                        c.sequence_number,
                        c.source_artifact_a,
                        c.source_record_a,
                        c.source_artifact_b,
                        c.source_record_b,
                        c.correlation_method,
                        c.time_tolerance_seconds,
                        c.time_delta_seconds,
                        json.dumps(c.supporting_fields),
                        json.dumps(c.source_artifact_ids),
                        c.confidence_level,
                        c.confidence_explanation,
                        c.limitations,
                        c.independent_sources_count,
                        c.created_at,
                    ),
                )

            for r in pipeline.rule_results:
                conn.execute(
                    """
                    INSERT INTO ntfs_rule_results (
                        rule_result_id, run_id, investigation_id,
                        rule_id, rule_name, description,
                        required_artifacts_json, available_artifacts_json,
                        status, classification, records_evaluated, findings_triggered,
                        conditions_summary, limitations, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r.rule_result_id,
                        run_id,
                        inv_id,
                        r.rule_id,
                        r.rule_name,
                        r.description,
                        json.dumps(r.required_artifacts),
                        json.dumps(r.available_artifacts),
                        r.status,
                        r.classification,
                        r.records_evaluated,
                        r.findings_triggered,
                        r.conditions_summary,
                        r.limitations,
                        r.created_at,
                    ),
                )

            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inv_id,
                    "ntfs_analysis_executed",
                    (
                        f"Completed Phase 7 NTFS manipulation detection run {run_id}: "
                        f"{run_record.mft_records_analyzed} MFT, {run_record.usn_records_analyzed} USN, "
                        f"{run_record.logfile_records_analyzed} LogFile record(s); "
                        f"{run_record.findings_count} finding(s), {run_record.correlations_count} correlation(s)."
                    ),
                    cleaned_actor,
                    "database.ntfs_repository",
                    json.dumps(
                        {
                            "run_id": run_id,
                            "mft_records_analyzed": run_record.mft_records_analyzed,
                            "usn_records_analyzed": run_record.usn_records_analyzed,
                            "logfile_records_analyzed": run_record.logfile_records_analyzed,
                            "findings_count": run_record.findings_count,
                            "suspicious_count": run_record.suspicious_count,
                            "strong_indicator_count": run_record.strong_indicator_count,
                            "correlations_count": run_record.correlations_count,
                        },
                        sort_keys=True,
                    ),
                    completed_at,
                    completed_at,
                ),
            )

        return {
            "run": run_record.to_dict(),
            "findings": [f.to_dict() for f in deduped_findings],
            "correlations": [c.to_dict() for c in pipeline.correlations],
            "rule_results": [r.to_dict() for r in pipeline.rule_results],
            "artifact_coverage": pipeline.artifact_coverage,
            "limitations": pipeline.limitations,
        }

    def get_summary(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Returns comprehensive Phase 7 NTFS analysis summary, artifact coverage, and explorer tables."""
        with self.db.connect() as conn:
            inv_id: Optional[str] = None
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)

            run_row = self._resolve_run_row(conn, investigation_id=inv_id, run_id=run_id)
            effective_inv_id = inv_id or (str(run_row["investigation_id"]) if run_row else None)

            evidence_rows: List[Dict[str, Any]] = []
            if effective_inv_id:
                ev_q = conn.execute(
                    """
                    SELECT
                        evidence_id, original_filename, evidence_category, artifact_type,
                        verification_status, sha256_hash, uploaded_at
                    FROM evidence_files
                    WHERE investigation_id = ?
                      AND (
                        evidence_category IN ('ntfs_mft_csv', 'ntfs_usn_csv', 'ntfs_logfile_csv')
                        OR artifact_type IN ('ntfs_mft_csv', 'ntfs_usn_csv', 'ntfs_logfile_csv')
                      )
                    ORDER BY uploaded_at DESC
                    """,
                    (effective_inv_id,),
                ).fetchall()
                evidence_rows = [dict(r) for r in ev_q]

            if run_row is None:
                return {
                    "investigation_id": effective_inv_id,
                    "has_analysis": False,
                    "run": None,
                    "available_ntfs_evidence": evidence_rows,
                    "artifact_coverage": {
                        "has_mft_csv": any(
                            (e.get("evidence_category") or e.get("artifact_type")) == "ntfs_mft_csv"
                            for e in evidence_rows
                        ),
                        "has_usn_csv": any(
                            (e.get("evidence_category") or e.get("artifact_type")) == "ntfs_usn_csv"
                            for e in evidence_rows
                        ),
                        "has_logfile_csv": any(
                            (e.get("evidence_category") or e.get("artifact_type")) == "ntfs_logfile_csv"
                            for e in evidence_rows
                        ),
                        "raw_binary_ntfs_parsed": False,
                    },
                    "counts": {
                        "total_findings": 0,
                        "by_classification": {k: 0 for k in VALID_NTFS_CLASSIFICATIONS},
                        "by_severity": {k: 0 for k in VALID_NTFS_SEVERITIES},
                        "by_review_status": {k: 0 for k in VALID_NTFS_REVIEW_STATUSES},
                    },
                    "rule_results": [],
                    "si_fn_comparisons": [],
                    "usn_records": [],
                    "usn_reason_distribution": {},
                    "logfile_records": [],
                    "limitations": [
                        "No Phase 7 NTFS analysis run has been executed yet for this investigation."
                    ],
                    "labels": {
                        "classifications": NTFS_CLASSIFICATION_LABELS,
                        "severities": NTFS_SEVERITY_LABELS,
                        "review_statuses": NTFS_REVIEW_STATUS_LABELS,
                        "rule_catalog": NTFS_RULE_CATALOG,
                    },
                }

            run_record = self._row_to_run(run_row)
            finding_rows = conn.execute(
                """
                SELECT classification, severity, review_status
                FROM ntfs_detection_findings
                WHERE run_id = ? AND investigation_id = ?
                """,
                (run_record.run_id, run_record.investigation_id),
            ).fetchall()

            by_cls = {k: 0 for k in VALID_NTFS_CLASSIFICATIONS}
            by_sev = {k: 0 for k in VALID_NTFS_SEVERITIES}
            by_rev = {k: 0 for k in VALID_NTFS_REVIEW_STATUSES}
            for fr in finding_rows:
                c = str(fr["classification"])
                s = str(fr["severity"])
                rv = str(fr["review_status"])
                if c in by_cls:
                    by_cls[c] += 1
                if s in by_sev:
                    by_sev[s] += 1
                if rv in by_rev:
                    by_rev[rv] += 1

            rule_rows = conn.execute(
                """
                SELECT * FROM ntfs_rule_results
                WHERE run_id = ? AND investigation_id = ?
                ORDER BY rule_id ASC
                """,
                (run_record.run_id, run_record.investigation_id),
            ).fetchall()
            rule_results = [self._row_to_rule_result(r).to_dict() for r in rule_rows]

            summary_blob = run_record.summary or {}
            return {
                "investigation_id": run_record.investigation_id,
                "has_analysis": True,
                "run": run_record.to_dict(),
                "available_ntfs_evidence": evidence_rows,
                "artifact_coverage": run_record.artifact_coverage,
                "counts": {
                    "total_findings": len(finding_rows),
                    "by_classification": by_cls,
                    "by_severity": by_sev,
                    "by_review_status": by_rev,
                },
                "rule_results": rule_results,
                "si_fn_comparisons": summary_blob.get("si_fn_comparisons", []),
                "usn_records": summary_blob.get("usn_records", []),
                "usn_reason_distribution": summary_blob.get("usn_reason_distribution", {}),
                "logfile_records": summary_blob.get("logfile_records", []),
                "limitations": [run_record.limitations] if run_record.limitations else [],
                "labels": {
                    "classifications": NTFS_CLASSIFICATION_LABELS,
                    "severities": NTFS_SEVERITY_LABELS,
                    "review_statuses": NTFS_REVIEW_STATUS_LABELS,
                    "rule_catalog": NTFS_RULE_CATALOG,
                },
            }

    def list_findings(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        classification: Optional[str] = None,
        severity: Optional[str] = None,
        review_status: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        """Lists Phase 7 NTFS detection findings with strict investigation scoping and filters."""
        clamped_limit = max(1, min(int(limit or 200), 500))
        if classification and classification not in VALID_NTFS_CLASSIFICATIONS:
            raise ValidationError(f"Unsupported classification filter: '{classification}'.")
        if severity and severity not in VALID_NTFS_SEVERITIES:
            raise ValidationError(f"Unsupported severity filter: '{severity}'.")
        if review_status and review_status not in VALID_NTFS_REVIEW_STATUSES:
            raise ValidationError(f"Unsupported review_status filter: '{review_status}'.")
        if rule_id and rule_id not in NTFS_RULE_CATALOG:
            raise ValidationError(f"Unsupported rule_id filter: '{rule_id}'.")

        with self.db.connect() as conn:
            run_row = self._resolve_run_row(conn, investigation_id=investigation_id, run_id=run_id)
            if run_row is None:
                return {"run_id": None, "investigation_id": investigation_id, "total": 0, "findings": []}

            resolved_run_id = str(run_row["run_id"])
            resolved_inv_id = str(run_row["investigation_id"])

            clauses = ["run_id = ?", "investigation_id = ?"]
            params: List[Any] = [resolved_run_id, resolved_inv_id]

            if rule_id:
                clauses.append("rule_id = ?")
                params.append(rule_id)
            if classification:
                clauses.append("classification = ?")
                params.append(classification)
            if severity:
                clauses.append("severity = ?")
                params.append(severity)
            if review_status:
                clauses.append("review_status = ?")
                params.append(review_status)
            if search and search.strip():
                like = f"%{search.strip()}%"
                clauses.append(
                    "(file_name LIKE ? OR file_path LIKE ? OR file_reference LIKE ? OR summary LIKE ? OR rule_id LIKE ?)"
                )
                params.extend([like, like, like, like, like])

            where_sql = " AND ".join(clauses)
            total_row = conn.execute(
                f"SELECT COUNT(*) FROM ntfs_detection_findings WHERE {where_sql}",
                tuple(params),
            ).fetchone()
            total = int(total_row[0]) if total_row else 0

            rows = conn.execute(
                f"""
                SELECT * FROM ntfs_detection_findings
                WHERE {where_sql}
                ORDER BY
                    CASE severity
                        WHEN 'critical' THEN 5
                        WHEN 'high' THEN 4
                        WHEN 'medium' THEN 3
                        WHEN 'low' THEN 2
                        ELSE 1
                    END DESC,
                    rule_id ASC,
                    file_name ASC
                LIMIT ?
                """,
                tuple(params + [clamped_limit]),
            ).fetchall()

            return {
                "run_id": resolved_run_id,
                "investigation_id": resolved_inv_id,
                "total": total,
                "findings": [self._row_to_finding(r).to_dict() for r in rows],
            }

    def get_finding_detail(
        self,
        finding_id: str,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Returns a single NTFS finding with its 12-part explanation, related correlations, and review history."""
        cleaned_id = (finding_id or "").strip()
        if not cleaned_id:
            raise ValidationError("A finding_id is required.")

        with self.db.connect() as conn:
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                row = conn.execute(
                    """
                    SELECT * FROM ntfs_detection_findings
                    WHERE finding_id = ? AND investigation_id = ?
                    """,
                    (cleaned_id, inv_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM ntfs_detection_findings WHERE finding_id = ?",
                    (cleaned_id,),
                ).fetchone()

            if row is None:
                raise NTFSRecordNotFoundError(f"NTFS detection finding '{cleaned_id}' was not found.")

            finding = self._row_to_finding(row)

            # Related correlations for this file in the same run
            corr_rows = conn.execute(
                """
                SELECT * FROM ntfs_record_correlations
                WHERE run_id = ? AND investigation_id = ?
                  AND (
                    (file_reference != '' AND file_reference = ?)
                    OR (file_name != '' AND LOWER(file_name) = LOWER(?))
                  )
                ORDER BY independent_sources_count DESC, created_at ASC
                LIMIT 100
                """,
                (finding.run_id, finding.investigation_id, finding.file_reference, finding.file_name),
            ).fetchall()

            review_rows = conn.execute(
                """
                SELECT * FROM ntfs_investigator_reviews
                WHERE finding_id = ? AND investigation_id = ?
                ORDER BY review_id ASC
                """,
                (finding.finding_id, finding.investigation_id),
            ).fetchall()

            return {
                "finding": finding.to_dict(),
                "related_correlations": [self._row_to_correlation(r).to_dict() for r in corr_rows],
                "reviews": [self._row_to_review(r).to_dict() for r in review_rows],
            }

    def list_runs(
        self,
        investigation_id: Optional[str] = None,
        limit: int = 25,
    ) -> List[Dict[str, Any]]:
        """Lists historical Phase 7 NTFS analysis runs ordered newest-first."""
        clamped_limit = max(1, min(int(limit or 25), 100))
        with self.db.connect() as conn:
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                rows = conn.execute(
                    """
                    SELECT * FROM ntfs_analysis_runs
                    WHERE investigation_id = ?
                    ORDER BY completed_at DESC, started_at DESC
                    LIMIT ?
                    """,
                    (inv_id, clamped_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM ntfs_analysis_runs
                    ORDER BY completed_at DESC, started_at DESC
                    LIMIT ?
                    """,
                    (clamped_limit,),
                ).fetchall()
            # Omit bulky embedded explorer arrays from run list responses
            results: List[Dict[str, Any]] = []
            for r in rows:
                d = self._row_to_run(r).to_dict()
                summary = dict(d.get("summary") or {})
                summary.pop("si_fn_comparisons", None)
                summary.pop("usn_records", None)
                summary.pop("logfile_records", None)
                d["summary"] = summary
                results.append(d)
            return results

    def list_correlations(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
        correlation_method: Optional[str] = None,
        artifact_type: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        """Lists cross-artifact record correlations for an NTFS analysis run."""
        clamped_limit = max(1, min(int(limit or 200), 500))
        with self.db.connect() as conn:
            run_row = self._resolve_run_row(conn, investigation_id=investigation_id, run_id=run_id)
            if run_row is None:
                return {"run_id": None, "investigation_id": investigation_id, "total": 0, "correlations": []}

            resolved_run_id = str(run_row["run_id"])
            resolved_inv_id = str(run_row["investigation_id"])

            clauses = ["run_id = ?", "investigation_id = ?"]
            params: List[Any] = [resolved_run_id, resolved_inv_id]
            if correlation_method and correlation_method.strip():
                clauses.append("correlation_method = ?")
                params.append(correlation_method.strip())
            if artifact_type and artifact_type.strip():
                clauses.append("(source_artifact_a = ? OR source_artifact_b = ?)")
                params.extend([artifact_type.strip(), artifact_type.strip()])

            where_sql = " AND ".join(clauses)
            total_row = conn.execute(
                f"SELECT COUNT(*) FROM ntfs_record_correlations WHERE {where_sql}",
                tuple(params),
            ).fetchone()
            total = int(total_row[0]) if total_row else 0

            rows = conn.execute(
                f"""
                SELECT * FROM ntfs_record_correlations
                WHERE {where_sql}
                ORDER BY independent_sources_count DESC, file_name ASC, created_at ASC
                LIMIT ?
                """,
                tuple(params + [clamped_limit]),
            ).fetchall()

            return {
                "run_id": resolved_run_id,
                "investigation_id": resolved_inv_id,
                "total": total,
                "correlations": [self._row_to_correlation(r).to_dict() for r in rows],
            }

    def review_finding(
        self,
        finding_id: str,
        review_status: str,
        reason: str = "",
        reviewer: str = "investigator",
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Records an auditable investigator review decision on a Phase 7 NTFS finding."""
        cleaned_id = (finding_id or "").strip()
        cleaned_status = (review_status or "").strip().lower()
        cleaned_reason = (reason or "").strip()[:2000]
        cleaned_reviewer = (reviewer or "investigator").strip()[:80] or "investigator"

        if not cleaned_id:
            raise ValidationError("A finding_id is required.")
        if cleaned_status not in VALID_NTFS_REVIEW_STATUSES:
            raise ValidationError(
                f"Invalid review_status '{cleaned_status}'. Allowed: {', '.join(VALID_NTFS_REVIEW_STATUSES)}."
            )
        if cleaned_status in ("accepted_indicator", "rejected_indicator") and not cleaned_reason:
            raise ValidationError(
                "A documented investigator rationale (reason) is required when accepting or rejecting an indicator."
            )

        now = utc_now_iso()
        with self.db.connect() as conn:
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                row = conn.execute(
                    """
                    SELECT * FROM ntfs_detection_findings
                    WHERE finding_id = ? AND investigation_id = ?
                    """,
                    (cleaned_id, inv_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM ntfs_detection_findings WHERE finding_id = ?",
                    (cleaned_id,),
                ).fetchone()

            if row is None:
                raise NTFSRecordNotFoundError(f"NTFS detection finding '{cleaned_id}' was not found.")

            previous_status = str(row["review_status"] or "pending_review")
            target_inv_id = str(row["investigation_id"])

            conn.execute(
                """
                INSERT INTO ntfs_investigator_reviews (
                    finding_id, investigation_id, previous_status, new_status,
                    reviewer, reason, reviewed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cleaned_id,
                    target_inv_id,
                    previous_status,
                    cleaned_status,
                    cleaned_reviewer,
                    cleaned_reason,
                    now,
                ),
            )

            conn.execute(
                """
                UPDATE ntfs_detection_findings
                SET review_status = ?, reviewer_notes = ?, updated_at = ?
                WHERE finding_id = ? AND investigation_id = ?
                """,
                (cleaned_status, cleaned_reason, now, cleaned_id, target_inv_id),
            )

            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target_inv_id,
                    "ntfs_finding_reviewed",
                    (
                        f"Investigator '{cleaned_reviewer}' updated NTFS finding {cleaned_id} "
                        f"from '{previous_status}' to '{cleaned_status}'."
                    ),
                    cleaned_reviewer,
                    "database.ntfs_repository",
                    json.dumps(
                        {
                            "finding_id": cleaned_id,
                            "previous_status": previous_status,
                            "new_status": cleaned_status,
                            "reason": cleaned_reason,
                        },
                        sort_keys=True,
                    ),
                    now,
                    now,
                ),
            )

            updated_row = conn.execute(
                "SELECT * FROM ntfs_detection_findings WHERE finding_id = ?",
                (cleaned_id,),
            ).fetchone()
            review_rows = conn.execute(
                """
                SELECT * FROM ntfs_investigator_reviews
                WHERE finding_id = ? AND investigation_id = ?
                ORDER BY review_id ASC
                """,
                (cleaned_id, target_inv_id),
            ).fetchall()

            return {
                "finding": self._row_to_finding(updated_row).to_dict(),
                "reviews": [self._row_to_review(r).to_dict() for r in review_rows],
            }
