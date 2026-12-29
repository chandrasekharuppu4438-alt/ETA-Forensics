"""Transactional Time-Anchor, Clock Offset & Correlation Repository (Phase 5).

Connects Phase 5 time-anchor detection, external reference CSV/JSON import,
clock-offset aggregation, and Phase 4 event correlation to SQLite with strict
investigation isolation, duplicate prevention, and audit logging.

Never modifies original evidence files or Phase 4 normalized observed timestamps.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.event_repository import EventRepository
from database.models import (
    ANCHOR_TYPE_LABELS,
    CORRELATION_CLASSIFICATION_LABELS,
    VALID_ANCHOR_TYPES,
    VALID_CORRELATION_CLASSIFICATIONS,
    AnchorCorrelationRecord,
    ClockOffsetEstimateRecord,
    InvestigationNotFoundError,
    TimeAnchorRecord,
    ValidationError,
    utc_now_iso,
)
from database.repository import INVESTIGATION_ID_PATTERN, _escape_like
from forensic_engine.anchor_correlator import correlate_anchors_with_events
from forensic_engine.clock_offset import compute_aggregate_offsets, parse_utc_iso
from forensic_engine.reference_validator import parse_and_validate_reference_file
from forensic_engine.time_anchor_detector import (
    build_anchor_from_validated_reference,
    detect_anchors_from_events,
)


class AnchorNotFoundError(ValidationError):
    """Raised when a requested time anchor ID does not exist."""


class AnchorRepository:
    """Manages Phase 5 time anchors, clock offset estimates, and event correlations."""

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
    def _generate_estimate_id() -> str:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        return f"OFF-{date_part}-{secrets.token_hex(3).upper()}"

    @staticmethod
    def _row_to_anchor(row: sqlite3.Row) -> TimeAnchorRecord:
        try:
            supp = json.loads(row["supporting_evidence_json"] or "[]")
        except json.JSONDecodeError:
            supp = []
        try:
            expl = json.loads(row["explanation_json"] or "{}")
        except json.JSONDecodeError:
            expl = {}
        ev_id = row["forensic_event_id"] or row["event_id"]
        calc_off = row["calculated_offset_seconds"]
        return TimeAnchorRecord(
            anchor_id=str(row["anchor_id"]),
            investigation_id=str(row["investigation_id"]),
            evidence_id=str(row["evidence_id"]) if row["evidence_id"] else None,
            event_id=str(ev_id) if ev_id else None,
            anchor_scope=str(row["anchor_scope"]),
            anchoring_classification=str(row["anchoring_classification"]),
            system_timestamp_utc=str(row["system_timestamp_utc"]),
            external_timestamp_utc=str(row["external_timestamp_utc"]),
            clock_skew_seconds=float(row["clock_skew_seconds"]),
            source_name=str(row["source_name"]),
            source_reliability=str(row["source_reliability"]),
            anchor_reliability=str(row["anchor_reliability"]),
            confidence_score=float(row["confidence_score"]),
            provenance=str(row["provenance"] or ""),
            retrieved_at_utc=str(row["retrieved_at_utc"]) if row["retrieved_at_utc"] else None,
            evidence_reference=str(row["evidence_reference"] or ""),
            anchor_type=str(row["anchor_type"] or "trusted_third_party_record"),
            source_description=str(row["source_description"] or ""),
            system_timestamp=str(row["system_timestamp"] or row["system_timestamp_utc"]),
            reference_timestamp=str(row["reference_timestamp"] or row["external_timestamp_utc"]),
            reference_timezone=str(row["reference_timezone"] or "UTC"),
            reference_source=str(row["reference_source"] or row["source_name"]),
            matching_method=str(row["matching_method"] or ""),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            uncertainty_seconds=float(row["uncertainty_seconds"] or 0.0),
            calculated_offset_seconds=float(calc_off) if calc_off is not None else None,
            estimated_corrected_timestamp=(
                str(row["estimated_corrected_timestamp"])
                if row["estimated_corrected_timestamp"]
                else None
            ),
            supporting_evidence=supp if isinstance(supp, list) else [],
            limitations=str(row["limitations"] or ""),
            explanation=expl if isinstance(expl, dict) else {},
            detection_status=str(row["detection_status"] or "candidate"),
            reference_fingerprint=str(row["reference_fingerprint"] or ""),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _row_to_estimate(row: sqlite3.Row) -> ClockOffsetEstimateRecord:
        try:
            outliers = json.loads(row["outlier_anchor_ids_json"] or "[]")
        except json.JSONDecodeError:
            outliers = []
        try:
            supporting = json.loads(row["supporting_anchor_ids_json"] or "[]")
        except json.JSONDecodeError:
            supporting = []
        return ClockOffsetEstimateRecord(
            estimate_id=str(row["estimate_id"]),
            investigation_id=str(row["investigation_id"]),
            anchor_count=int(row["anchor_count"] or 0),
            valid_anchor_count=int(row["valid_anchor_count"] or 0),
            mean_offset_seconds=(
                float(row["mean_offset_seconds"]) if row["mean_offset_seconds"] is not None else None
            ),
            median_offset_seconds=(
                float(row["median_offset_seconds"]) if row["median_offset_seconds"] is not None else None
            ),
            min_offset_seconds=(
                float(row["min_offset_seconds"]) if row["min_offset_seconds"] is not None else None
            ),
            max_offset_seconds=(
                float(row["max_offset_seconds"]) if row["max_offset_seconds"] is not None else None
            ),
            std_dev_seconds=(
                float(row["std_dev_seconds"]) if row["std_dev_seconds"] is not None else None
            ),
            offset_variation_seconds=(
                float(row["offset_variation_seconds"])
                if row["offset_variation_seconds"] is not None
                else None
            ),
            weighted_mean_offset_seconds=(
                float(row["weighted_mean_offset_seconds"])
                if row["weighted_mean_offset_seconds"] is not None
                else None
            ),
            propagated_uncertainty_seconds=(
                float(row["propagated_uncertainty_seconds"])
                if row["propagated_uncertainty_seconds"] is not None
                else None
            ),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            has_conflicts=bool(row["has_conflicts"]),
            outlier_anchor_ids=outliers if isinstance(outliers, list) else [],
            supporting_anchor_ids=supporting if isinstance(supporting, list) else [],
            limitations=str(row["limitations"] or ""),
            computed_at=str(row["computed_at"]),
        )

    @staticmethod
    def _row_to_correlation(row: sqlite3.Row) -> AnchorCorrelationRecord:
        try:
            supp = json.loads(row["supporting_event_ids_json"] or "[]")
        except json.JSONDecodeError:
            supp = []
        return AnchorCorrelationRecord(
            correlation_id=str(row["correlation_id"]),
            investigation_id=str(row["investigation_id"]),
            anchor_id=str(row["anchor_id"]) if row["anchor_id"] else None,
            forensic_event_id=str(row["forensic_event_id"]) if row["forensic_event_id"] else None,
            classification=str(row["classification"]),
            reason=str(row["reason"] or ""),
            matching_tolerance_seconds=float(row["matching_tolerance_seconds"] or 300.0),
            time_delta_seconds=(
                float(row["time_delta_seconds"]) if row["time_delta_seconds"] is not None else None
            ),
            observed_timestamp_utc=str(row["observed_timestamp_utc"] or ""),
            reference_timestamp_utc=(
                str(row["reference_timestamp_utc"]) if row["reference_timestamp_utc"] else None
            ),
            applied_offset_seconds=(
                float(row["applied_offset_seconds"])
                if row["applied_offset_seconds"] is not None
                else None
            ),
            estimated_corrected_timestamp_utc=(
                str(row["estimated_corrected_timestamp_utc"])
                if row["estimated_corrected_timestamp_utc"]
                else None
            ),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            uncertainty_seconds=(
                float(row["uncertainty_seconds"]) if row["uncertainty_seconds"] is not None else None
            ),
            supporting_event_ids=supp if isinstance(supp, list) else [],
            limitations=str(row["limitations"] or ""),
            created_at=str(row["created_at"]),
        )

    def _fetch_case_events(
        self,
        conn: sqlite3.Connection,
        investigation_id: str,
        event_ids: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        if event_ids:
            cleaned_ids = [str(eid).strip().upper() for eid in event_ids if str(eid).strip()]
            if not cleaned_ids:
                return []
            placeholders = ",".join("?" for _ in cleaned_ids)
            rows = conn.execute(
                f"""
                SELECT * FROM forensic_events
                WHERE investigation_id = ? AND event_id IN ({placeholders})
                ORDER BY COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) ASC
                """,
                tuple([investigation_id] + cleaned_ids),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM forensic_events
                WHERE investigation_id = ?
                ORDER BY COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) ASC
                """,
                (investigation_id,),
            ).fetchall()
        return [EventRepository._row_to_event(r).to_dict() for r in rows]

    @staticmethod
    def _insert_anchor(conn: sqlite3.Connection, anchor: TimeAnchorRecord) -> None:
        conn.execute(
            """
            INSERT INTO time_anchors (
                anchor_id, investigation_id, evidence_id, event_id, forensic_event_id,
                anchor_scope, anchoring_classification, anchor_type, source_description,
                system_timestamp, system_timestamp_utc, reference_timestamp, external_timestamp_utc,
                reference_timezone, reference_source, clock_skew_seconds, calculated_offset_seconds,
                estimated_corrected_timestamp, source_name, source_reliability, anchor_reliability,
                matching_method, confidence_level, confidence_score, uncertainty_seconds,
                supporting_evidence_json, limitations, explanation_json, detection_status,
                reference_fingerprint, provenance, retrieved_at_utc, evidence_reference, created_at
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                anchor.anchor_id,
                anchor.investigation_id,
                anchor.evidence_id,
                anchor.event_id,
                anchor.event_id,
                anchor.anchor_scope,
                anchor.anchoring_classification,
                anchor.anchor_type,
                anchor.source_description,
                anchor.system_timestamp,
                anchor.system_timestamp_utc,
                anchor.reference_timestamp,
                anchor.external_timestamp_utc,
                anchor.reference_timezone,
                anchor.reference_source,
                anchor.clock_skew_seconds,
                anchor.calculated_offset_seconds,
                anchor.estimated_corrected_timestamp,
                anchor.source_name,
                anchor.source_reliability,
                anchor.anchor_reliability,
                anchor.matching_method,
                anchor.confidence_level,
                anchor.confidence_score,
                anchor.uncertainty_seconds,
                json.dumps(anchor.supporting_evidence),
                anchor.limitations,
                json.dumps(anchor.explanation, sort_keys=True),
                anchor.detection_status,
                anchor.reference_fingerprint,
                anchor.provenance,
                anchor.retrieved_at_utc,
                anchor.evidence_reference,
                anchor.created_at,
            ),
        )

    def _recompute_offsets_and_correlations_tx(
        self,
        conn: sqlite3.Connection,
        investigation_id: str,
        matching_tolerance_seconds: float,
        conflict_threshold_seconds: float,
        event_ids: Optional[Sequence[str]] = None,
    ) -> Tuple[ClockOffsetEstimateRecord, List[AnchorCorrelationRecord], Dict[str, Any]]:
        anchor_rows = conn.execute(
            """
            SELECT * FROM time_anchors
            WHERE investigation_id = ?
            ORDER BY system_timestamp_utc ASC, created_at ASC
            """,
            (investigation_id,),
        ).fetchall()
        anchors = [self._row_to_anchor(r).to_dict() for r in anchor_rows]
        events = self._fetch_case_events(conn, investigation_id, event_ids=event_ids)

        correlations, status_updates = correlate_anchors_with_events(
            investigation_id=investigation_id,
            anchors=anchors,
            forensic_events=events,
            matching_tolerance_seconds=matching_tolerance_seconds,
            conflict_threshold_seconds=conflict_threshold_seconds,
        )

        # Persist any conflict/unreliable status updates back to time_anchors
        for aid, new_status in status_updates.items():
            conn.execute(
                "UPDATE time_anchors SET detection_status = ? WHERE anchor_id = ? AND investigation_id = ?",
                (new_status, aid, investigation_id),
            )
            for a in anchors:
                if a["anchor_id"] == aid:
                    a["detection_status"] = new_status

        agg = compute_aggregate_offsets(anchors, conflict_threshold_seconds=conflict_threshold_seconds)
        now = utc_now_iso()
        estimate = ClockOffsetEstimateRecord(
            estimate_id=self._generate_estimate_id(),
            investigation_id=investigation_id,
            anchor_count=agg.anchor_count,
            valid_anchor_count=agg.valid_anchor_count,
            mean_offset_seconds=agg.mean_offset_seconds,
            median_offset_seconds=agg.median_offset_seconds,
            min_offset_seconds=agg.min_offset_seconds,
            max_offset_seconds=agg.max_offset_seconds,
            std_dev_seconds=agg.std_dev_seconds,
            offset_variation_seconds=agg.offset_variation_seconds,
            weighted_mean_offset_seconds=agg.weighted_mean_offset_seconds,
            propagated_uncertainty_seconds=agg.propagated_uncertainty_seconds,
            confidence_level=agg.confidence_level,
            has_conflicts=agg.has_conflicts,
            outlier_anchor_ids=agg.outlier_anchor_ids,
            supporting_anchor_ids=agg.supporting_anchor_ids,
            limitations=agg.limitations,
            computed_at=now,
        )

        conn.execute(
            """
            INSERT INTO clock_offset_estimates (
                estimate_id, investigation_id, anchor_count, valid_anchor_count,
                mean_offset_seconds, median_offset_seconds, min_offset_seconds, max_offset_seconds,
                std_dev_seconds, offset_variation_seconds, weighted_mean_offset_seconds,
                propagated_uncertainty_seconds, confidence_level, has_conflicts,
                outlier_anchor_ids_json, supporting_anchor_ids_json, limitations, computed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                estimate.estimate_id,
                estimate.investigation_id,
                estimate.anchor_count,
                estimate.valid_anchor_count,
                estimate.mean_offset_seconds,
                estimate.median_offset_seconds,
                estimate.min_offset_seconds,
                estimate.max_offset_seconds,
                estimate.std_dev_seconds,
                estimate.offset_variation_seconds,
                estimate.weighted_mean_offset_seconds,
                estimate.propagated_uncertainty_seconds,
                estimate.confidence_level,
                1 if estimate.has_conflicts else 0,
                json.dumps(estimate.outlier_anchor_ids),
                json.dumps(estimate.supporting_anchor_ids),
                estimate.limitations,
                estimate.computed_at,
            ),
        )

        # Replace case correlations cleanly with latest transparent correlation pass
        conn.execute("DELETE FROM anchor_correlations WHERE investigation_id = ?", (investigation_id,))
        if correlations:
            conn.executemany(
                """
                INSERT INTO anchor_correlations (
                    correlation_id, investigation_id, anchor_id, forensic_event_id,
                    classification, reason, matching_tolerance_seconds, time_delta_seconds,
                    observed_timestamp_utc, reference_timestamp_utc, applied_offset_seconds,
                    estimated_corrected_timestamp_utc, confidence_level, uncertainty_seconds,
                    supporting_event_ids_json, limitations, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        c.correlation_id,
                        c.investigation_id,
                        c.anchor_id,
                        c.forensic_event_id,
                        c.classification,
                        c.reason,
                        c.matching_tolerance_seconds,
                        c.time_delta_seconds,
                        c.observed_timestamp_utc,
                        c.reference_timestamp_utc,
                        c.applied_offset_seconds,
                        c.estimated_corrected_timestamp_utc,
                        c.confidence_level,
                        c.uncertainty_seconds,
                        json.dumps(c.supporting_event_ids),
                        c.limitations,
                        c.created_at,
                    )
                    for c in correlations
                ],
            )

        return estimate, correlations, agg.to_dict()

    def detect_anchors(
        self,
        investigation_id: str,
        event_ids: Optional[Sequence[str]] = None,
        matching_tolerance_seconds: float = 300.0,
        conflict_threshold_seconds: float = 15.0,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Scans Phase 4 events for candidate anchors, deduplicates, computes offsets & correlates."""
        tol = float(matching_tolerance_seconds)
        conflict_th = float(conflict_threshold_seconds)
        if tol <= 0 or tol > 86400:
            raise ValidationError("matching_tolerance_seconds must be between 1 and 86400 seconds.")
        if conflict_th <= 0 or conflict_th > 86400:
            raise ValidationError("conflict_threshold_seconds must be between 1 and 86400 seconds.")
        cleaned_actor = (actor or "investigator").strip()[:120]

        with self.db.connect() as conn:
            case_id = self._assert_investigation_exists(conn, investigation_id)
            events = self._fetch_case_events(conn, case_id, event_ids=event_ids)
            existing_fps = {
                str(r["reference_fingerprint"])
                for r in conn.execute(
                    "SELECT reference_fingerprint FROM time_anchors WHERE investigation_id = ?",
                    (case_id,),
                ).fetchall()
                if r["reference_fingerprint"]
            }

            detected = detect_anchors_from_events(case_id, events)
            newly_added: List[TimeAnchorRecord] = []
            duplicates_skipped = 0
            for anchor in detected:
                if anchor.reference_fingerprint in existing_fps:
                    duplicates_skipped += 1
                    continue
                self._insert_anchor(conn, anchor)
                existing_fps.add(anchor.reference_fingerprint)
                newly_added.append(anchor)

            estimate, correlations, offset_summary = self._recompute_offsets_and_correlations_tx(
                conn=conn,
                investigation_id=case_id,
                matching_tolerance_seconds=tol,
                conflict_threshold_seconds=conflict_th,
                event_ids=event_ids,
            )

            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    "time_anchors_detected",
                    (
                        f"Time-anchor detection scanned {len(events)} forensic events for {case_id}: "
                        f"{len(newly_added)} new candidate(s), {duplicates_skipped} duplicate(s) skipped, "
                        f"{len(correlations)} correlation record(s)."
                    ),
                    cleaned_actor,
                    "database.anchor_repository",
                    json.dumps(
                        {
                            "events_scanned": len(events),
                            "anchors_added": len(newly_added),
                            "duplicates_skipped": duplicates_skipped,
                            "correlations_created": len(correlations),
                            "estimate_id": estimate.estimate_id,
                            "matching_tolerance_seconds": tol,
                            "conflict_threshold_seconds": conflict_th,
                        },
                        sort_keys=True,
                    ),
                    now,
                    now,
                ),
            )

        all_anchors = self.list_anchors(investigation_id=case_id)
        return {
            "investigation_id": case_id,
            "events_scanned": len(events),
            "new_anchors_added": len(newly_added),
            "duplicates_skipped": duplicates_skipped,
            "anchors": [a.to_dict() for a in all_anchors],
            "offset_estimate": estimate.to_dict(),
            "offset_summary": offset_summary,
            "correlations_count": len(correlations),
        }

    def import_references(
        self,
        investigation_id: str,
        raw_content: str,
        filename: str = "references.json",
        file_format: str = "auto",
        matching_tolerance_seconds: float = 300.0,
        conflict_threshold_seconds: float = 15.0,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Validates CSV/JSON external references, persists valid anchors, and correlates with events."""
        tol = float(matching_tolerance_seconds)
        conflict_th = float(conflict_threshold_seconds)
        if tol <= 0 or tol > 86400:
            raise ValidationError("matching_tolerance_seconds must be between 1 and 86400 seconds.")
        cleaned_actor = (actor or "investigator").strip()[:120]

        with self.db.connect() as conn:
            case_id = self._assert_investigation_exists(conn, investigation_id)
            existing_fps = {
                str(r["reference_fingerprint"])
                for r in conn.execute(
                    "SELECT reference_fingerprint FROM time_anchors WHERE investigation_id = ?",
                    (case_id,),
                ).fetchall()
                if r["reference_fingerprint"]
            }

            validation = parse_and_validate_reference_file(
                raw_text=raw_content,
                filename=filename,
                file_format=file_format,
                existing_fingerprints=existing_fps,
                conflict_threshold_seconds=conflict_th,
            )

            case_events = self._fetch_case_events(conn, case_id)
            event_by_id = {str(e["event_id"]).upper(): e for e in case_events}
            case_evidence_ids = {
                str(r["evidence_id"]).upper()
                for r in conn.execute(
                    "SELECT evidence_id FROM evidence_files WHERE investigation_id = ?",
                    (case_id,),
                ).fetchall()
            }

            imported_anchors: List[TimeAnchorRecord] = []
            extra_rejections: List[Dict[str, Any]] = []

            for vrec in validation.valid_records:
                matched_event: Optional[Dict[str, Any]] = None
                if vrec.forensic_event_id:
                    matched_event = event_by_id.get(vrec.forensic_event_id)
                    if matched_event is None:
                        extra_rejections.append(
                            {
                                "row_index": vrec.row_index,
                                "reason_code": "event_not_in_investigation",
                                "reason": (
                                    f"Referenced forensic_event_id '{vrec.forensic_event_id}' does not "
                                    f"belong to investigation '{case_id}'."
                                ),
                            }
                        )
                        continue

                if vrec.evidence_id and vrec.evidence_id not in case_evidence_ids:
                    extra_rejections.append(
                        {
                            "row_index": vrec.row_index,
                            "reason_code": "evidence_not_in_investigation",
                            "reason": (
                                f"Referenced evidence_id '{vrec.evidence_id}' does not belong to "
                                f"investigation '{case_id}'."
                            ),
                        }
                    )
                    continue

                # If no explicit system_timestamp and no forensic_event_id, attempt closest-window match
                if not vrec.system_timestamp_utc and matched_event is None and case_events:
                    ref_ep = parse_utc_iso(vrec.reference_timestamp_utc).timestamp()
                    best_ev: Optional[Dict[str, Any]] = None
                    best_gap = float("inf")
                    for ev in case_events:
                        ev_ts = str(ev.get("normalized_timestamp_utc") or "")
                        if not ev_ts or ev.get("extraction_status") == "timestamp_error":
                            continue
                        try:
                            gap = abs(parse_utc_iso(ev_ts).timestamp() - ref_ep)
                        except ValueError:
                            continue
                        if gap <= tol and gap < best_gap:
                            best_gap = gap
                            best_ev = ev
                    matched_event = best_ev

                anchor = build_anchor_from_validated_reference(
                    investigation_id=case_id,
                    validated_ref=vrec,
                    matched_event=matched_event,
                )
                if anchor.reference_fingerprint in existing_fps:
                    extra_rejections.append(
                        {
                            "row_index": vrec.row_index,
                            "reason_code": "duplicate_anchor",
                            "reason": "Identical anchor already registered in this investigation.",
                        }
                    )
                    continue

                self._insert_anchor(conn, anchor)
                existing_fps.add(anchor.reference_fingerprint)
                imported_anchors.append(anchor)

            estimate, correlations, offset_summary = self._recompute_offsets_and_correlations_tx(
                conn=conn,
                investigation_id=case_id,
                matching_tolerance_seconds=tol,
                conflict_threshold_seconds=conflict_th,
            )

            all_rejections = [r.to_dict() for r in validation.rejected_records] + extra_rejections
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    "external_references_imported",
                    (
                        f"Imported external references from '{filename}' into {case_id}: "
                        f"{len(imported_anchors)} accepted, {len(all_rejections)} rejected "
                        f"({validation.duplicate_count} duplicate)."
                    ),
                    cleaned_actor,
                    "database.anchor_repository",
                    json.dumps(
                        {
                            "filename": filename[:120],
                            "rows_scanned": validation.total_rows_scanned,
                            "anchors_imported": len(imported_anchors),
                            "rejected_count": len(all_rejections),
                            "duplicate_count": validation.duplicate_count,
                            "estimate_id": estimate.estimate_id,
                        },
                        sort_keys=True,
                    ),
                    now,
                    now,
                ),
            )

        return {
            "investigation_id": case_id,
            "rows_scanned": validation.total_rows_scanned,
            "imported_count": len(imported_anchors),
            "rejected_count": len(all_rejections),
            "duplicate_count": validation.duplicate_count,
            "consistency_warnings": validation.consistency_warnings,
            "imported_anchors": [a.to_dict() for a in imported_anchors],
            "rejected_records": all_rejections,
            "offset_estimate": estimate.to_dict(),
            "offset_summary": offset_summary,
            "correlations_count": len(correlations),
        }

    def list_anchors(
        self,
        investigation_id: Optional[str] = None,
        anchor_type: Optional[str] = None,
        detection_status: Optional[str] = None,
        confidence_level: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[TimeAnchorRecord]:
        clauses: List[str] = []
        params: List[Any] = []

        if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
            clauses.append("investigation_id = ?")
            params.append(investigation_id.strip().upper())

        if anchor_type and anchor_type.strip().lower() not in {"all", ""}:
            cleaned_type = anchor_type.strip().lower()
            if cleaned_type not in VALID_ANCHOR_TYPES:
                raise ValidationError(f"Invalid anchor_type filter '{anchor_type}'.")
            clauses.append("anchor_type = ?")
            params.append(cleaned_type)

        if detection_status and detection_status.strip().lower() not in {"all", ""}:
            clauses.append("detection_status = ?")
            params.append(detection_status.strip().lower())

        if confidence_level and confidence_level.strip().lower() not in {"all", ""}:
            clauses.append("confidence_level = ?")
            params.append(confidence_level.strip().lower())

        if search and search.strip():
            pattern = f"%{_escape_like(search.strip())}%"
            clauses.append(
                """(
                    anchor_id LIKE ? ESCAPE '\\'
                    OR reference_source LIKE ? ESCAPE '\\'
                    OR source_description LIKE ? ESCAPE '\\'
                    OR anchor_type LIKE ? ESCAPE '\\'
                    OR forensic_event_id LIKE ? ESCAPE '\\'
                )"""
            )
            params.extend([pattern] * 5)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM time_anchors
                {where_sql}
                ORDER BY
                    CASE WHEN system_timestamp_utc = '' THEN 1 ELSE 0 END ASC,
                    system_timestamp_utc ASC,
                    created_at DESC
                """,
                tuple(params),
            ).fetchall()
        return [self._row_to_anchor(r) for r in rows]

    def get_anchor(self, anchor_id: str) -> Dict[str, Any]:
        cleaned = (anchor_id or "").strip().upper()
        if not cleaned:
            raise ValidationError("Anchor ID is required.")
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM time_anchors WHERE anchor_id = ?",
                (cleaned,),
            ).fetchone()
            if row is None:
                raise AnchorNotFoundError(f"Time anchor '{cleaned}' was not found.")
            anchor = self._row_to_anchor(row)

            linked_event: Optional[Dict[str, Any]] = None
            if anchor.event_id:
                ev_row = conn.execute(
                    "SELECT * FROM forensic_events WHERE event_id = ? AND investigation_id = ?",
                    (anchor.event_id, anchor.investigation_id),
                ).fetchone()
                if ev_row is not None:
                    linked_event = EventRepository._row_to_event(ev_row).to_dict()

            corr_rows = conn.execute(
                """
                SELECT * FROM anchor_correlations
                WHERE anchor_id = ? AND investigation_id = ?
                ORDER BY created_at DESC
                LIMIT 100
                """,
                (anchor.anchor_id, anchor.investigation_id),
            ).fetchall()

        return {
            "anchor": anchor.to_dict(),
            "linked_event": linked_event,
            "correlations": [self._row_to_correlation(r).to_dict() for r in corr_rows],
        }

    def get_offsets(
        self,
        investigation_id: Optional[str] = None,
        conflict_threshold_seconds: float = 15.0,
    ) -> Dict[str, Any]:
        anchors = [a.to_dict() for a in self.list_anchors(investigation_id=investigation_id)]
        live_summary = compute_aggregate_offsets(
            anchors, conflict_threshold_seconds=conflict_threshold_seconds
        )
        history: List[Dict[str, Any]] = []
        with self.db.connect() as conn:
            if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
                rows = conn.execute(
                    """
                    SELECT * FROM clock_offset_estimates
                    WHERE investigation_id = ?
                    ORDER BY computed_at DESC
                    LIMIT 25
                    """,
                    (investigation_id.strip().upper(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM clock_offset_estimates ORDER BY computed_at DESC LIMIT 25"
                ).fetchall()
            history = [self._row_to_estimate(r).to_dict() for r in rows]

        return {
            "investigation_id": investigation_id,
            "offset_summary": live_summary.to_dict(),
            "estimate_history": history,
        }

    def list_correlations(
        self,
        investigation_id: Optional[str] = None,
        anchor_id: Optional[str] = None,
        classification: Optional[str] = None,
        limit: int = 300,
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []

        if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
            clauses.append("investigation_id = ?")
            params.append(investigation_id.strip().upper())

        if anchor_id and anchor_id.strip().lower() not in {"all", ""}:
            clauses.append("anchor_id = ?")
            params.append(anchor_id.strip().upper())

        if classification and classification.strip().lower() not in {"all", ""}:
            cleaned_cls = classification.strip().lower()
            if cleaned_cls not in VALID_CORRELATION_CLASSIFICATIONS:
                raise ValidationError(f"Invalid correlation classification '{classification}'.")
            clauses.append("classification = ?")
            params.append(cleaned_cls)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit or 300), 1000))

        with self.db.connect() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM anchor_correlations {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM anchor_correlations
                {where_sql}
                ORDER BY
                    CASE WHEN observed_timestamp_utc = '' THEN 1 ELSE 0 END ASC,
                    observed_timestamp_utc ASC,
                    correlation_id ASC
                LIMIT ?
                """,
                tuple(params + [safe_limit]),
            ).fetchall()

            breakdown_rows = conn.execute(
                f"""
                SELECT classification, COUNT(*) AS cnt
                FROM anchor_correlations
                {where_sql}
                GROUP BY classification
                ORDER BY cnt DESC, classification ASC
                """,
                tuple(params),
            ).fetchall()

        return {
            "correlations": [self._row_to_correlation(r).to_dict() for r in rows],
            "total_count": total,
            "classification_breakdown": [
                {
                    "classification": str(r["classification"]),
                    "label": CORRELATION_CLASSIFICATION_LABELS.get(
                        str(r["classification"]), str(r["classification"])
                    ),
                    "count": int(r["cnt"]),
                }
                for r in breakdown_rows
            ],
        }

    def get_summary(self, investigation_id: Optional[str] = None) -> Dict[str, Any]:
        case_filter = (
            investigation_id.strip().upper()
            if investigation_id and investigation_id.strip().lower() not in {"all", ""}
            else None
        )
        where_case = "WHERE investigation_id = ?" if case_filter else ""
        params: Tuple[Any, ...] = (case_filter,) if case_filter else ()

        with self.db.connect() as conn:
            total_anchors = int(
                conn.execute(f"SELECT COUNT(*) FROM time_anchors {where_case}", params).fetchone()[0]
            )
            valid_ref_anchors = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM time_anchors {where_case + (' AND ' if case_filter else 'WHERE ')}calculated_offset_seconds IS NOT NULL AND detection_status NOT IN ('rejected', 'insufficient_reference')",
                    params,
                ).fetchone()[0]
            )
            conflicting = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM time_anchors {where_case + (' AND ' if case_filter else 'WHERE ')}detection_status = 'conflicting'",
                    params,
                ).fetchone()[0]
            )
            unreliable = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM time_anchors {where_case + (' AND ' if case_filter else 'WHERE ')}detection_status IN ('unreliable', 'insufficient_reference')",
                    params,
                ).fetchone()[0]
            )
            by_type = [
                {
                    "anchor_type": str(r["anchor_type"]),
                    "label": ANCHOR_TYPE_LABELS.get(str(r["anchor_type"]), str(r["anchor_type"])),
                    "count": int(r["cnt"]),
                }
                for r in conn.execute(
                    f"""
                    SELECT anchor_type, COUNT(*) AS cnt
                    FROM time_anchors
                    {where_case}
                    GROUP BY anchor_type
                    ORDER BY cnt DESC, anchor_type ASC
                    """,
                    params,
                ).fetchall()
            ]
            total_correlations = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM anchor_correlations {where_case}", params
                ).fetchone()[0]
            )

        offset_info = self.get_offsets(investigation_id=case_filter)["offset_summary"]
        return {
            "total_anchors": total_anchors,
            "valid_reference_anchors": valid_ref_anchors,
            "conflicting_anchors": conflicting,
            "unreliable_or_insufficient_anchors": unreliable,
            "total_correlations": total_correlations,
            "by_anchor_type": by_type,
            "offset_summary": offset_info,
            "anchor_types": ANCHOR_TYPE_LABELS,
        }
