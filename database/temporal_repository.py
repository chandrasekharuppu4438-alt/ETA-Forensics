"""Transactional Temporal Analysis Repository (Phase 6).

Persists windowed clock offsets, clock drift summaries, temporal boundaries,
rule-based temporal anomalies, and piecewise clock model segments in SQLite
with strict investigation isolation, non-destructive preservation of historical
Phase 5 anchors/estimates and Phase 4 forensic events, and full audit logging.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from config.settings import AppSettings, get_settings
from database.anchor_repository import AnchorRepository
from database.db import DatabaseManager, get_database_manager
from database.event_repository import EventRepository
from database.models import (
    BOUNDARY_TYPE_LABELS,
    DRIFT_CLASSIFICATION_LABELS,
    SEGMENT_TYPE_LABELS,
    TEMPORAL_ANOMALY_TYPE_LABELS,
    VALID_ANOMALY_SEVERITIES,
    VALID_BOUNDARY_TYPES,
    VALID_REVIEW_STATUSES,
    VALID_TEMPORAL_ANOMALY_TYPES,
    ClockModelSegmentRecord,
    InvestigationNotFoundError,
    TemporalAnalysisRunRecord,
    TemporalAnomalyRecord,
    TemporalBoundaryRecord,
    TemporalWindowRecord,
    ValidationError,
    utc_now_iso,
)
from database.repository import INVESTIGATION_ID_PATTERN
from forensic_engine.clock_drift import analyze_clock_drift
from forensic_engine.piecewise_clock_model import (
    build_piecewise_clock_model,
    estimate_corrected_events,
)
from forensic_engine.temporal_anomaly import detect_temporal_anomalies
from forensic_engine.temporal_boundary import detect_temporal_boundaries
from forensic_engine.windowed_offset import compute_windowed_offsets


class TemporalRecordNotFoundError(ValidationError):
    """Raised when a requested temporal analysis run or anomaly ID is not found."""


class TemporalAnalysisRepository:
    """Manages Phase 6 windowed clock offset, boundary, anomaly, and clock model records."""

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
        return f"TRUN-{date_part}-{secrets.token_hex(3).upper()}"

    @staticmethod
    def _safe_json_loads(raw: Any, default: Any) -> Any:
        try:
            parsed = json.loads(raw or "")
            return parsed if isinstance(parsed, type(default)) else default
        except (TypeError, json.JSONDecodeError):
            return default

    def _row_to_run(self, row: sqlite3.Row) -> TemporalAnalysisRunRecord:
        return TemporalAnalysisRunRecord(
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            window_duration_seconds=float(row["window_duration_seconds"]),
            overlap_seconds=float(row["overlap_seconds"] or 0.0),
            min_anchor_count=int(row["min_anchor_count"] or 2),
            offset_change_threshold_seconds=float(row["offset_change_threshold_seconds"] or 15.0),
            uncertainty_threshold_seconds=float(row["uncertainty_threshold_seconds"] or 10.0),
            drift_rate_threshold_sec_per_hour=float(row["drift_rate_threshold_sec_per_hour"] or 2.0),
            window_count=int(row["window_count"] or 0),
            supported_window_count=int(row["supported_window_count"] or 0),
            boundary_count=int(row["boundary_count"] or 0),
            anomaly_count=int(row["anomaly_count"] or 0),
            segment_count=int(row["segment_count"] or 0),
            drift_classification=str(row["drift_classification"] or "insufficient_evidence"),
            drift_rate_sec_per_hour=(
                float(row["drift_rate_sec_per_hour"])
                if row["drift_rate_sec_per_hour"] is not None
                else None
            ),
            drift_rate_sec_per_day=(
                float(row["drift_rate_sec_per_day"])
                if row["drift_rate_sec_per_day"] is not None
                else None
            ),
            drift_summary=self._safe_json_loads(row["drift_summary_json"], {}),
            limitations=str(row["limitations"] or ""),
            actor=str(row["actor"] or "investigator"),
            started_at=str(row["started_at"]),
            completed_at=str(row["completed_at"]),
        )

    def _row_to_window(self, row: sqlite3.Row) -> TemporalWindowRecord:
        return TemporalWindowRecord(
            window_id=str(row["window_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            window_index=int(row["window_index"] or 0),
            window_mode=str(row["window_mode"] or "fixed"),
            window_start_utc=str(row["window_start_utc"]),
            window_end_utc=str(row["window_end_utc"]),
            window_duration_seconds=float(row["window_duration_seconds"]),
            overlap_seconds=float(row["overlap_seconds"] or 0.0),
            anchor_count=int(row["anchor_count"] or 0),
            valid_anchor_count=int(row["valid_anchor_count"] or 0),
            mean_offset_seconds=(
                float(row["mean_offset_seconds"]) if row["mean_offset_seconds"] is not None else None
            ),
            median_offset_seconds=(
                float(row["median_offset_seconds"]) if row["median_offset_seconds"] is not None else None
            ),
            weighted_offset_seconds=(
                float(row["weighted_offset_seconds"])
                if row["weighted_offset_seconds"] is not None
                else None
            ),
            standard_deviation_seconds=(
                float(row["standard_deviation_seconds"])
                if row["standard_deviation_seconds"] is not None
                else None
            ),
            mad_seconds=float(row["mad_seconds"]) if row["mad_seconds"] is not None else None,
            uncertainty_seconds=(
                float(row["uncertainty_seconds"]) if row["uncertainty_seconds"] is not None else None
            ),
            offset_min_seconds=(
                float(row["offset_min_seconds"]) if row["offset_min_seconds"] is not None else None
            ),
            offset_max_seconds=(
                float(row["offset_max_seconds"]) if row["offset_max_seconds"] is not None else None
            ),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            coverage_status=str(row["coverage_status"] or "insufficient_coverage"),
            measurement_basis=str(row["measurement_basis"] or "insufficient"),
            supporting_anchor_ids=self._safe_json_loads(row["supporting_anchor_ids_json"], []),
            warnings=self._safe_json_loads(row["warnings_json"], []),
            created_at=str(row["created_at"]),
        )

    def _row_to_boundary(self, row: sqlite3.Row) -> TemporalBoundaryRecord:
        return TemporalBoundaryRecord(
            boundary_id=str(row["boundary_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            boundary_type=str(row["boundary_type"]),
            boundary_start_utc=str(row["boundary_start_utc"]),
            boundary_end_utc=str(row["boundary_end_utc"]),
            earliest_possible_time=str(row["earliest_possible_time"]),
            latest_possible_time=str(row["latest_possible_time"]),
            estimated_transition_time=(
                str(row["estimated_transition_time"]) if row["estimated_transition_time"] else None
            ),
            transition_time_uncertainty=(
                float(row["transition_time_uncertainty"])
                if row["transition_time_uncertainty"] is not None
                else None
            ),
            is_observed_system_event=bool(row["is_observed_system_event"]),
            previous_offset_seconds=(
                float(row["previous_offset_seconds"])
                if row["previous_offset_seconds"] is not None
                else None
            ),
            next_offset_seconds=(
                float(row["next_offset_seconds"]) if row["next_offset_seconds"] is not None else None
            ),
            offset_change_seconds=(
                float(row["offset_change_seconds"]) if row["offset_change_seconds"] is not None else None
            ),
            uncertainty_seconds=(
                float(row["uncertainty_seconds"]) if row["uncertainty_seconds"] is not None else None
            ),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            detection_method=str(row["detection_method"] or ""),
            supporting_event_ids=self._safe_json_loads(row["supporting_event_ids_json"], []),
            supporting_anchor_ids=self._safe_json_loads(row["supporting_anchor_ids_json"], []),
            explanation=str(row["explanation"] or ""),
            explanation_details=self._safe_json_loads(row["explanation_json"], {}),
            limitations=str(row["limitations"] or ""),
            created_at=str(row["created_at"]),
        )

    def _row_to_anomaly(self, row: sqlite3.Row) -> TemporalAnomalyRecord:
        return TemporalAnomalyRecord(
            anomaly_id=str(row["anomaly_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            anomaly_type=str(row["anomaly_type"]),
            severity=str(row["severity"] or "info"),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            window_id=str(row["window_id"]) if row["window_id"] else None,
            boundary_id=str(row["boundary_id"]) if row["boundary_id"] else None,
            observed_start_utc=str(row["observed_start_utc"] or ""),
            observed_end_utc=str(row["observed_end_utc"] or ""),
            affected_event_ids=self._safe_json_loads(row["affected_event_ids_json"], []),
            supporting_anchor_ids=self._safe_json_loads(row["supporting_anchor_ids_json"], []),
            observed_value=str(row["observed_value"] or ""),
            expected_value=str(row["expected_value"] or ""),
            threshold_used=str(row["threshold_used"] or ""),
            uncertainty_seconds=(
                float(row["uncertainty_seconds"]) if row["uncertainty_seconds"] is not None else None
            ),
            explanation=str(row["explanation"] or ""),
            explanation_details=self._safe_json_loads(row["explanation_json"], {}),
            alternative_explanations=self._safe_json_loads(row["alternative_explanations_json"], []),
            limitations=str(row["limitations"] or ""),
            review_status=str(row["review_status"] or "unreviewed"),
            review_notes=str(row["review_notes"] or ""),
            created_at=str(row["created_at"]),
        )

    def _row_to_segment(self, row: sqlite3.Row) -> ClockModelSegmentRecord:
        return ClockModelSegmentRecord(
            segment_id=str(row["segment_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            segment_index=int(row["segment_index"] or 0),
            segment_start_utc=str(row["segment_start_utc"]),
            segment_end_utc=str(row["segment_end_utc"]),
            segment_type=str(row["segment_type"]),
            base_offset_seconds=(
                float(row["base_offset_seconds"]) if row["base_offset_seconds"] is not None else None
            ),
            drift_rate_sec_per_hour=(
                float(row["drift_rate_sec_per_hour"])
                if row["drift_rate_sec_per_hour"] is not None
                else None
            ),
            drift_rate_sec_per_day=(
                float(row["drift_rate_sec_per_day"])
                if row["drift_rate_sec_per_day"] is not None
                else None
            ),
            reference_epoch_utc=(
                str(row["reference_epoch_utc"]) if row["reference_epoch_utc"] else None
            ),
            uncertainty_seconds=(
                float(row["uncertainty_seconds"]) if row["uncertainty_seconds"] is not None else None
            ),
            confidence_level=str(row["confidence_level"] or "insufficient"),
            is_supported=bool(row["is_supported"]),
            extrapolation_warning=str(row["extrapolation_warning"] or ""),
            supporting_anchor_ids=self._safe_json_loads(row["supporting_anchor_ids_json"], []),
            supporting_window_ids=self._safe_json_loads(row["supporting_window_ids_json"], []),
            limitations=str(row["limitations"] or ""),
            created_at=str(row["created_at"]),
        )

    def _resolve_target_run(
        self,
        conn: sqlite3.Connection,
        investigation_id: Optional[str],
        run_id: Optional[str],
    ) -> Optional[TemporalAnalysisRunRecord]:
        if run_id and run_id.strip():
            cleaned_run = run_id.strip().upper()
            if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
                row = conn.execute(
                    "SELECT * FROM temporal_analysis_runs WHERE run_id = ? AND investigation_id = ?",
                    (cleaned_run, investigation_id.strip().upper()),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM temporal_analysis_runs WHERE run_id = ?",
                    (cleaned_run,),
                ).fetchone()
            if row is None:
                raise TemporalRecordNotFoundError(f"Temporal analysis run '{cleaned_run}' not found.")
            return self._row_to_run(row)

        if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
            row = conn.execute(
                """
                SELECT * FROM temporal_analysis_runs
                WHERE investigation_id = ?
                ORDER BY completed_at DESC, run_id DESC
                LIMIT 1
                """,
                (investigation_id.strip().upper(),),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM temporal_analysis_runs ORDER BY completed_at DESC, run_id DESC LIMIT 1"
            ).fetchone()
        return self._row_to_run(row) if row is not None else None

    def run_analysis(
        self,
        investigation_id: str,
        window_duration_seconds: float = 3600.0,
        overlap_seconds: float = 0.0,
        min_anchor_count: int = 2,
        offset_change_threshold_seconds: float = 15.0,
        uncertainty_threshold_seconds: float = 10.0,
        drift_rate_threshold_sec_per_hour: float = 2.0,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Executes full Phase 6 windowed offset, drift, boundary, anomaly, and piecewise model pipeline."""
        try:
            win_dur = float(window_duration_seconds)
            ovl = float(overlap_seconds)
            min_a = int(min_anchor_count)
            off_th = float(offset_change_threshold_seconds)
            unc_th = float(uncertainty_threshold_seconds)
            drift_th = float(drift_rate_threshold_sec_per_hour)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"Invalid temporal analysis parameter: {exc}") from exc

        if win_dur < 60.0 or win_dur > 30.0 * 86400.0:
            raise ValidationError("window_duration_seconds must be between 60 and 2592000 seconds.")
        if ovl < 0.0 or ovl >= win_dur:
            raise ValidationError("overlap_seconds must satisfy 0 <= overlap_seconds < window_duration_seconds.")
        if min_a < 1 or min_a > 50:
            raise ValidationError("min_anchor_count must be between 1 and 50.")
        if off_th <= 0.0 or off_th > 86400.0:
            raise ValidationError("offset_change_threshold_seconds must be between 0 and 86400.")
        if unc_th <= 0.0 or unc_th > 86400.0:
            raise ValidationError("uncertainty_threshold_seconds must be between 0 and 86400.")
        if drift_th <= 0.0 or drift_th > 3600.0:
            raise ValidationError("drift_rate_threshold_sec_per_hour must be between 0 and 3600.")

        cleaned_actor = (actor or "investigator").strip()[:120]
        started_at = utc_now_iso()
        run_id = self._generate_run_id()

        with self.db.connect() as conn:
            case_id = self._assert_investigation_exists(conn, investigation_id)

            anchor_rows = conn.execute(
                """
                SELECT * FROM time_anchors
                WHERE investigation_id = ?
                ORDER BY system_timestamp_utc ASC, created_at ASC
                """,
                (case_id,),
            ).fetchall()
            anchors = [AnchorRepository._row_to_anchor(r).to_dict() for r in anchor_rows]

            event_rows = conn.execute(
                """
                SELECT * FROM forensic_events
                WHERE investigation_id = ?
                ORDER BY COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) ASC, event_id ASC
                """,
                (case_id,),
            ).fetchall()
            events = [EventRepository._row_to_event(r).to_dict() for r in event_rows]

            # 1. Windowed offset analysis
            win_result = compute_windowed_offsets(
                investigation_id=case_id,
                run_id=run_id,
                anchors=anchors,
                forensic_events=events,
                window_duration_seconds=win_dur,
                overlap_seconds=ovl,
                min_anchor_count=min_a,
                max_uncertainty_seconds=unc_th,
                conflict_threshold_seconds=off_th,
            )

            # 2. Clock drift analysis
            drift_result = analyze_clock_drift(
                valid_points=win_result.valid_anchor_points,
                total_anchor_count=len(win_result.all_anchor_points),
                offset_change_threshold_seconds=off_th,
                drift_rate_threshold_sec_per_hour=drift_th,
                conflict_threshold_seconds=off_th,
            )

            # 3. Temporal boundary detection
            boundaries = detect_temporal_boundaries(
                investigation_id=case_id,
                run_id=run_id,
                valid_points=win_result.valid_anchor_points,
                windows=win_result.windows,
                forensic_events=events,
                drift_result=drift_result,
                offset_change_threshold_seconds=off_th,
                window_duration_seconds=win_dur,
            )

            # 4. Piecewise clock model
            segments = build_piecewise_clock_model(
                investigation_id=case_id,
                run_id=run_id,
                valid_points=win_result.valid_anchor_points,
                windows=win_result.windows,
                boundaries=boundaries,
                timeline_start_utc=win_result.timeline_start_utc,
                timeline_end_utc=win_result.timeline_end_utc,
                min_anchor_count=min_a,
                offset_change_threshold_seconds=off_th,
                drift_rate_threshold_sec_per_hour=drift_th,
                conflict_threshold_seconds=off_th,
            )

            # 5. Rule-based explainable temporal anomaly detection
            anomalies = detect_temporal_anomalies(
                investigation_id=case_id,
                run_id=run_id,
                valid_points=win_result.valid_anchor_points,
                all_points=win_result.all_anchor_points,
                windows=win_result.windows,
                boundaries=boundaries,
                segments=segments,
                drift_result=drift_result,
                forensic_events=events,
                min_anchor_count=min_a,
                offset_change_threshold_seconds=off_th,
                uncertainty_threshold_seconds=unc_th,
                drift_rate_threshold_sec_per_hour=drift_th,
                conflict_threshold_seconds=off_th,
                window_duration_seconds=win_dur,
            )

            completed_at = utc_now_iso()
            limitation_parts = [drift_result.limitations] + list(win_result.warnings)
            run_limitations = " ".join(p for p in limitation_parts if p).strip()

            run_record = TemporalAnalysisRunRecord(
                run_id=run_id,
                investigation_id=case_id,
                window_duration_seconds=win_dur,
                overlap_seconds=ovl,
                min_anchor_count=min_a,
                offset_change_threshold_seconds=off_th,
                uncertainty_threshold_seconds=unc_th,
                drift_rate_threshold_sec_per_hour=drift_th,
                window_count=len(win_result.windows),
                supported_window_count=win_result.supported_window_count,
                boundary_count=len(boundaries),
                anomaly_count=len(anomalies),
                segment_count=len(segments),
                drift_classification=drift_result.classification,
                drift_rate_sec_per_hour=drift_result.drift_rate_sec_per_hour,
                drift_rate_sec_per_day=drift_result.drift_rate_sec_per_day,
                drift_summary=drift_result.to_dict(),
                limitations=run_limitations,
                actor=cleaned_actor,
                started_at=started_at,
                completed_at=completed_at,
            )

            # Persist run + windows + boundaries + anomalies + segments transactionally
            conn.execute(
                """
                INSERT INTO temporal_analysis_runs (
                    run_id, investigation_id, window_duration_seconds, overlap_seconds,
                    min_anchor_count, offset_change_threshold_seconds, uncertainty_threshold_seconds,
                    drift_rate_threshold_sec_per_hour, window_count, supported_window_count,
                    boundary_count, anomaly_count, segment_count, drift_classification,
                    drift_rate_sec_per_hour, drift_rate_sec_per_day, drift_summary_json,
                    limitations, actor, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_record.run_id,
                    run_record.investigation_id,
                    run_record.window_duration_seconds,
                    run_record.overlap_seconds,
                    run_record.min_anchor_count,
                    run_record.offset_change_threshold_seconds,
                    run_record.uncertainty_threshold_seconds,
                    run_record.drift_rate_threshold_sec_per_hour,
                    run_record.window_count,
                    run_record.supported_window_count,
                    run_record.boundary_count,
                    run_record.anomaly_count,
                    run_record.segment_count,
                    run_record.drift_classification,
                    run_record.drift_rate_sec_per_hour,
                    run_record.drift_rate_sec_per_day,
                    json.dumps(run_record.drift_summary, sort_keys=True),
                    run_record.limitations,
                    run_record.actor,
                    run_record.started_at,
                    run_record.completed_at,
                ),
            )

            if win_result.windows:
                conn.executemany(
                    """
                    INSERT INTO temporal_windows (
                        window_id, run_id, investigation_id, window_index, window_mode,
                        window_start_utc, window_end_utc, window_duration_seconds, overlap_seconds,
                        anchor_count, valid_anchor_count, mean_offset_seconds, median_offset_seconds,
                        weighted_offset_seconds, standard_deviation_seconds, mad_seconds,
                        uncertainty_seconds, offset_min_seconds, offset_max_seconds,
                        confidence_level, coverage_status, measurement_basis,
                        supporting_anchor_ids_json, warnings_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            w.window_id,
                            w.run_id,
                            w.investigation_id,
                            w.window_index,
                            w.window_mode,
                            w.window_start_utc,
                            w.window_end_utc,
                            w.window_duration_seconds,
                            w.overlap_seconds,
                            w.anchor_count,
                            w.valid_anchor_count,
                            w.mean_offset_seconds,
                            w.median_offset_seconds,
                            w.weighted_offset_seconds,
                            w.standard_deviation_seconds,
                            w.mad_seconds,
                            w.uncertainty_seconds,
                            w.offset_min_seconds,
                            w.offset_max_seconds,
                            w.confidence_level,
                            w.coverage_status,
                            w.measurement_basis,
                            json.dumps(w.supporting_anchor_ids),
                            json.dumps(w.warnings),
                            w.created_at,
                        )
                        for w in win_result.windows
                    ],
                )

            if boundaries:
                conn.executemany(
                    """
                    INSERT INTO temporal_boundaries (
                        boundary_id, run_id, investigation_id, boundary_type,
                        boundary_start_utc, boundary_end_utc, earliest_possible_time,
                        latest_possible_time, estimated_transition_time,
                        transition_time_uncertainty, is_observed_system_event,
                        previous_offset_seconds, next_offset_seconds, offset_change_seconds,
                        uncertainty_seconds, confidence_level, detection_method,
                        supporting_event_ids_json, supporting_anchor_ids_json,
                        explanation, explanation_json, limitations, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            b.boundary_id,
                            b.run_id,
                            b.investigation_id,
                            b.boundary_type,
                            b.boundary_start_utc,
                            b.boundary_end_utc,
                            b.earliest_possible_time,
                            b.latest_possible_time,
                            b.estimated_transition_time,
                            b.transition_time_uncertainty,
                            1 if b.is_observed_system_event else 0,
                            b.previous_offset_seconds,
                            b.next_offset_seconds,
                            b.offset_change_seconds,
                            b.uncertainty_seconds,
                            b.confidence_level,
                            b.detection_method,
                            json.dumps(b.supporting_event_ids),
                            json.dumps(b.supporting_anchor_ids),
                            b.explanation,
                            json.dumps(b.explanation_details, sort_keys=True),
                            b.limitations,
                            b.created_at,
                        )
                        for b in boundaries
                    ],
                )

            if anomalies:
                conn.executemany(
                    """
                    INSERT INTO temporal_anomalies (
                        anomaly_id, run_id, investigation_id, anomaly_type, severity,
                        confidence_level, window_id, boundary_id, observed_start_utc,
                        observed_end_utc, affected_event_ids_json, supporting_anchor_ids_json,
                        observed_value, expected_value, threshold_used, uncertainty_seconds,
                        explanation, explanation_json, alternative_explanations_json,
                        limitations, review_status, review_notes, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            a.anomaly_id,
                            a.run_id,
                            a.investigation_id,
                            a.anomaly_type,
                            a.severity,
                            a.confidence_level,
                            a.window_id,
                            a.boundary_id,
                            a.observed_start_utc,
                            a.observed_end_utc,
                            json.dumps(a.affected_event_ids),
                            json.dumps(a.supporting_anchor_ids),
                            a.observed_value,
                            a.expected_value,
                            a.threshold_used,
                            a.uncertainty_seconds,
                            a.explanation,
                            json.dumps(a.explanation_details, sort_keys=True),
                            json.dumps(a.alternative_explanations),
                            a.limitations,
                            a.review_status,
                            a.review_notes,
                            a.created_at,
                        )
                        for a in anomalies
                    ],
                )

            if segments:
                conn.executemany(
                    """
                    INSERT INTO clock_model_segments (
                        segment_id, run_id, investigation_id, segment_index,
                        segment_start_utc, segment_end_utc, segment_type,
                        base_offset_seconds, drift_rate_sec_per_hour, drift_rate_sec_per_day,
                        reference_epoch_utc, uncertainty_seconds, confidence_level,
                        is_supported, extrapolation_warning, supporting_anchor_ids_json,
                        supporting_window_ids_json, limitations, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            s.segment_id,
                            s.run_id,
                            s.investigation_id,
                            s.segment_index,
                            s.segment_start_utc,
                            s.segment_end_utc,
                            s.segment_type,
                            s.base_offset_seconds,
                            s.drift_rate_sec_per_hour,
                            s.drift_rate_sec_per_day,
                            s.reference_epoch_utc,
                            s.uncertainty_seconds,
                            s.confidence_level,
                            1 if s.is_supported else 0,
                            s.extrapolation_warning,
                            json.dumps(s.supporting_anchor_ids),
                            json.dumps(s.supporting_window_ids),
                            s.limitations,
                            s.created_at,
                        )
                        for s in segments
                    ],
                )

            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    "temporal_analysis_executed",
                    (
                        f"Phase 6 temporal analysis run {run_id} completed for {case_id}: "
                        f"{len(win_result.windows)} window(s) ({win_result.supported_window_count} supported), "
                        f"{len(boundaries)} boundary(ies), {len(anomalies)} anomaly(ies), "
                        f"{len(segments)} clock-model segment(s); drift={drift_result.classification}."
                    ),
                    cleaned_actor,
                    "database.temporal_repository",
                    json.dumps(
                        {
                            "run_id": run_id,
                            "window_duration_seconds": win_dur,
                            "overlap_seconds": ovl,
                            "min_anchor_count": min_a,
                            "offset_change_threshold_seconds": off_th,
                            "uncertainty_threshold_seconds": unc_th,
                            "drift_rate_threshold_sec_per_hour": drift_th,
                            "window_count": len(win_result.windows),
                            "supported_window_count": win_result.supported_window_count,
                            "boundary_count": len(boundaries),
                            "anomaly_count": len(anomalies),
                            "segment_count": len(segments),
                            "drift_classification": drift_result.classification,
                        },
                        sort_keys=True,
                    ),
                    completed_at,
                    completed_at,
                ),
            )

        event_estimates = estimate_corrected_events(segments=segments, forensic_events=events, limit=200)
        return {
            "investigation_id": case_id,
            "run": run_record.to_dict(),
            "drift_summary": drift_result.to_dict(),
            "windows": [w.to_dict() for w in win_result.windows],
            "boundaries": [b.to_dict() for b in boundaries],
            "anomalies": [a.to_dict() for a in anomalies],
            "segments": [s.to_dict() for s in segments],
            "event_estimates_summary": {
                "total_events_evaluated": event_estimates["total_events_evaluated"],
                "supported_events_count": event_estimates["supported_events_count"],
                "unsupported_events_count": event_estimates["unsupported_events_count"],
            },
            "warnings": win_result.warnings,
        }

    def list_runs(
        self,
        investigation_id: Optional[str] = None,
        limit: int = 25,
    ) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit or 25), 100))
        with self.db.connect() as conn:
            if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
                rows = conn.execute(
                    """
                    SELECT * FROM temporal_analysis_runs
                    WHERE investigation_id = ?
                    ORDER BY completed_at DESC, run_id DESC
                    LIMIT ?
                    """,
                    (investigation_id.strip().upper(), safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM temporal_analysis_runs
                    ORDER BY completed_at DESC, run_id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        return [self._row_to_run(r).to_dict() for r in rows]

    def get_summary(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.db.connect() as conn:
            target_run = self._resolve_target_run(conn, investigation_id, run_id)
            if target_run is None:
                return {
                    "has_run": False,
                    "investigation_id": investigation_id,
                    "run": None,
                    "drift_summary": None,
                    "counts": {
                        "total_windows": 0,
                        "supported_windows": 0,
                        "insufficient_windows": 0,
                        "conflicting_windows": 0,
                        "total_boundaries": 0,
                        "observed_system_boundaries": 0,
                        "algorithmic_boundaries": 0,
                        "total_anomalies": 0,
                        "unreviewed_anomalies": 0,
                        "total_segments": 0,
                        "supported_segments": 0,
                    },
                    "anomaly_breakdown": [],
                    "boundary_breakdown": [],
                    "anchor_points": [],
                    "labels": {
                        "boundary_types": BOUNDARY_TYPE_LABELS,
                        "anomaly_types": TEMPORAL_ANOMALY_TYPE_LABELS,
                        "drift_classifications": DRIFT_CLASSIFICATION_LABELS,
                        "segment_types": SEGMENT_TYPE_LABELS,
                    },
                }

            rid = target_run.run_id
            cid = target_run.investigation_id

            win_rows = conn.execute(
                "SELECT coverage_status, measurement_basis FROM temporal_windows WHERE run_id = ?",
                (rid,),
            ).fetchall()
            supported_w = sum(1 for r in win_rows if str(r["coverage_status"]) in {"sufficient_stable", "sufficient_unstable"})
            conflicting_w = sum(1 for r in win_rows if str(r["coverage_status"]) == "conflicting")
            insuff_w = sum(1 for r in win_rows if str(r["measurement_basis"]) == "insufficient")

            bnd_rows = conn.execute(
                "SELECT boundary_type, is_observed_system_event FROM temporal_boundaries WHERE run_id = ?",
                (rid,),
            ).fetchall()
            obs_b = sum(1 for r in bnd_rows if bool(r["is_observed_system_event"]))
            alg_b = len(bnd_rows) - obs_b

            bnd_breakdown = [
                {
                    "boundary_type": str(r["boundary_type"]),
                    "label": BOUNDARY_TYPE_LABELS.get(str(r["boundary_type"]), str(r["boundary_type"])),
                    "count": int(r["cnt"]),
                }
                for r in conn.execute(
                    """
                    SELECT boundary_type, COUNT(*) AS cnt
                    FROM temporal_boundaries
                    WHERE run_id = ?
                    GROUP BY boundary_type
                    ORDER BY cnt DESC, boundary_type ASC
                    """,
                    (rid,),
                ).fetchall()
            ]

            anom_breakdown = [
                {
                    "anomaly_type": str(r["anomaly_type"]),
                    "label": TEMPORAL_ANOMALY_TYPE_LABELS.get(
                        str(r["anomaly_type"]), str(r["anomaly_type"])
                    ),
                    "count": int(r["cnt"]),
                }
                for r in conn.execute(
                    """
                    SELECT anomaly_type, COUNT(*) AS cnt
                    FROM temporal_anomalies
                    WHERE run_id = ?
                    GROUP BY anomaly_type
                    ORDER BY cnt DESC, anomaly_type ASC
                    """,
                    (rid,),
                ).fetchall()
            ]

            unreviewed_a = int(
                conn.execute(
                    "SELECT COUNT(*) FROM temporal_anomalies WHERE run_id = ? AND review_status = 'unreviewed'",
                    (rid,),
                ).fetchone()[0]
            )

            seg_rows = conn.execute(
                "SELECT is_supported FROM clock_model_segments WHERE run_id = ?",
                (rid,),
            ).fetchall()
            supp_segs = sum(1 for r in seg_rows if bool(r["is_supported"]))

            # Return validated anchor points for plotting alongside windows & drift trend
            anchor_rows = conn.execute(
                """
                SELECT anchor_id, anchor_type, reference_source, system_timestamp_utc,
                       external_timestamp_utc, calculated_offset_seconds, uncertainty_seconds,
                       confidence_level, confidence_score, detection_status
                FROM time_anchors
                WHERE investigation_id = ?
                  AND calculated_offset_seconds IS NOT NULL
                  AND detection_status NOT IN ('rejected', 'insufficient_reference')
                  AND UPPER(COALESCE(reference_timezone, 'UNKNOWN')) != 'UNKNOWN'
                ORDER BY system_timestamp_utc ASC
                """,
                (cid,),
            ).fetchall()
            anchor_points = [dict(r) for r in anchor_rows]

        return {
            "has_run": True,
            "investigation_id": target_run.investigation_id,
            "run": target_run.to_dict(),
            "drift_summary": target_run.drift_summary,
            "counts": {
                "total_windows": len(win_rows),
                "supported_windows": supported_w,
                "insufficient_windows": insuff_w,
                "conflicting_windows": conflicting_w,
                "total_boundaries": len(bnd_rows),
                "observed_system_boundaries": obs_b,
                "algorithmic_boundaries": alg_b,
                "total_anomalies": target_run.anomaly_count,
                "unreviewed_anomalies": unreviewed_a,
                "total_segments": len(seg_rows),
                "supported_segments": supp_segs,
            },
            "anomaly_breakdown": anom_breakdown,
            "boundary_breakdown": bnd_breakdown,
            "anchor_points": anchor_points,
            "labels": {
                "boundary_types": BOUNDARY_TYPE_LABELS,
                "anomaly_types": TEMPORAL_ANOMALY_TYPE_LABELS,
                "drift_classifications": DRIFT_CLASSIFICATION_LABELS,
                "segment_types": SEGMENT_TYPE_LABELS,
            },
        }

    def list_windows(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
        coverage_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.db.connect() as conn:
            target_run = self._resolve_target_run(conn, investigation_id, run_id)
            if target_run is None:
                return {"run_id": None, "investigation_id": investigation_id, "windows": []}

            clauses = ["run_id = ?"]
            params: List[Any] = [target_run.run_id]
            if coverage_status and coverage_status.strip().lower() not in {"all", ""}:
                clauses.append("coverage_status = ?")
                params.append(coverage_status.strip().lower())

            rows = conn.execute(
                f"""
                SELECT * FROM temporal_windows
                WHERE {' AND '.join(clauses)}
                ORDER BY window_index ASC
                """,
                tuple(params),
            ).fetchall()
        return {
            "run_id": target_run.run_id,
            "investigation_id": target_run.investigation_id,
            "windows": [self._row_to_window(r).to_dict() for r in rows],
        }

    def list_boundaries(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
        boundary_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.db.connect() as conn:
            target_run = self._resolve_target_run(conn, investigation_id, run_id)
            if target_run is None:
                return {"run_id": None, "investigation_id": investigation_id, "boundaries": []}

            clauses = ["run_id = ?"]
            params: List[Any] = [target_run.run_id]
            if boundary_type and boundary_type.strip().lower() not in {"all", ""}:
                cleaned_bt = boundary_type.strip().lower()
                if cleaned_bt not in VALID_BOUNDARY_TYPES:
                    raise ValidationError(f"Invalid boundary_type filter '{boundary_type}'.")
                clauses.append("boundary_type = ?")
                params.append(cleaned_bt)

            rows = conn.execute(
                f"""
                SELECT * FROM temporal_boundaries
                WHERE {' AND '.join(clauses)}
                ORDER BY earliest_possible_time ASC, boundary_id ASC
                """,
                tuple(params),
            ).fetchall()
        return {
            "run_id": target_run.run_id,
            "investigation_id": target_run.investigation_id,
            "boundaries": [self._row_to_boundary(r).to_dict() for r in rows],
        }

    def list_anomalies(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
        anomaly_type: Optional[str] = None,
        severity: Optional[str] = None,
        review_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.db.connect() as conn:
            target_run = self._resolve_target_run(conn, investigation_id, run_id)
            if target_run is None:
                return {"run_id": None, "investigation_id": investigation_id, "anomalies": []}

            clauses = ["run_id = ?"]
            params: List[Any] = [target_run.run_id]
            if anomaly_type and anomaly_type.strip().lower() not in {"all", ""}:
                cleaned_at = anomaly_type.strip().lower()
                if cleaned_at not in VALID_TEMPORAL_ANOMALY_TYPES:
                    raise ValidationError(f"Invalid anomaly_type filter '{anomaly_type}'.")
                clauses.append("anomaly_type = ?")
                params.append(cleaned_at)

            if severity and severity.strip().lower() not in {"all", ""}:
                cleaned_sev = severity.strip().lower()
                if cleaned_sev not in VALID_ANOMALY_SEVERITIES:
                    raise ValidationError(f"Invalid severity filter '{severity}'.")
                clauses.append("severity = ?")
                params.append(cleaned_sev)

            if review_status and review_status.strip().lower() not in {"all", ""}:
                cleaned_rev = review_status.strip().lower()
                if cleaned_rev not in VALID_REVIEW_STATUSES:
                    raise ValidationError(f"Invalid review_status filter '{review_status}'.")
                clauses.append("review_status = ?")
                params.append(cleaned_rev)

            rows = conn.execute(
                f"""
                SELECT * FROM temporal_anomalies
                WHERE {' AND '.join(clauses)}
                ORDER BY
                    CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END ASC,
                    observed_start_utc ASC,
                    anomaly_id ASC
                """,
                tuple(params),
            ).fetchall()
        return {
            "run_id": target_run.run_id,
            "investigation_id": target_run.investigation_id,
            "anomalies": [self._row_to_anomaly(r).to_dict() for r in rows],
        }

    def update_anomaly_review(
        self,
        anomaly_id: str,
        review_status: str,
        review_notes: str = "",
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        cleaned_id = (anomaly_id or "").strip().upper()
        if not cleaned_id:
            raise ValidationError("anomaly_id is required.")
        cleaned_status = (review_status or "").strip().lower()
        if cleaned_status not in VALID_REVIEW_STATUSES:
            raise ValidationError(
                f"Invalid review_status '{review_status}'. Expected one of: {', '.join(VALID_REVIEW_STATUSES)}."
            )
        cleaned_notes = (review_notes or "").strip()[:1000]
        cleaned_actor = (actor or "investigator").strip()[:120]

        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM temporal_anomalies WHERE anomaly_id = ?",
                (cleaned_id,),
            ).fetchone()
            if row is None:
                raise TemporalRecordNotFoundError(f"Temporal anomaly '{cleaned_id}' was not found.")
            case_id = str(row["investigation_id"])
            conn.execute(
                """
                UPDATE temporal_anomalies
                SET review_status = ?, review_notes = ?
                WHERE anomaly_id = ?
                """,
                (cleaned_status, cleaned_notes, cleaned_id),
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
                    "temporal_anomaly_reviewed",
                    f"Temporal anomaly {cleaned_id} review status set to '{cleaned_status}'.",
                    cleaned_actor,
                    "database.temporal_repository",
                    json.dumps(
                        {
                            "anomaly_id": cleaned_id,
                            "review_status": cleaned_status,
                            "has_notes": bool(cleaned_notes),
                        },
                        sort_keys=True,
                    ),
                    now,
                    now,
                ),
            )
            updated_row = conn.execute(
                "SELECT * FROM temporal_anomalies WHERE anomaly_id = ?",
                (cleaned_id,),
            ).fetchone()
        return {"anomaly": self._row_to_anomaly(updated_row).to_dict()}

    def get_clock_model(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
        include_event_estimates: bool = True,
        event_limit: int = 200,
    ) -> Dict[str, Any]:
        with self.db.connect() as conn:
            target_run = self._resolve_target_run(conn, investigation_id, run_id)
            if target_run is None:
                return {
                    "run_id": None,
                    "investigation_id": investigation_id,
                    "segments": [],
                    "event_corrections": {
                        "total_events_evaluated": 0,
                        "supported_events_count": 0,
                        "unsupported_events_count": 0,
                        "event_estimates": [],
                        "note": "Run Phase 6 temporal analysis to build a piecewise clock model.",
                    },
                }

            seg_rows = conn.execute(
                """
                SELECT * FROM clock_model_segments
                WHERE run_id = ?
                ORDER BY segment_index ASC
                """,
                (target_run.run_id,),
            ).fetchall()
            segments = [self._row_to_segment(r) for r in seg_rows]

            event_corrections: Dict[str, Any] = {
                "total_events_evaluated": 0,
                "supported_events_count": 0,
                "unsupported_events_count": 0,
                "event_estimates": [],
                "note": "Event estimates omitted by request.",
            }
            if include_event_estimates:
                ev_rows = conn.execute(
                    """
                    SELECT * FROM forensic_events
                    WHERE investigation_id = ?
                    ORDER BY COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) ASC, event_id ASC
                    """,
                    (target_run.investigation_id,),
                ).fetchall()
                events = [EventRepository._row_to_event(r).to_dict() for r in ev_rows]
                event_corrections = estimate_corrected_events(
                    segments=segments,
                    forensic_events=events,
                    limit=event_limit,
                )

        return {
            "run_id": target_run.run_id,
            "investigation_id": target_run.investigation_id,
            "run": target_run.to_dict(),
            "segments": [s.to_dict() for s in segments],
            "event_corrections": event_corrections,
        }
