"""Transactional Phase 8 ML Temporal Anomaly Detection Repository.

Manages explicit investigator-authorized Isolation Forest model training,
safe SHA-256-verified JSON model persistence, anomaly prediction scoring,
8-section analytical explainability, cross-module forensic correlation,
and auditable investigator review workflows.

Preserves strict investigation isolation, never exposes raw model artifact
filesystem paths in API responses, never alters Phase 3 evidence files or
Phase 4 observed timestamps, and never uses Phase 7 rule labels as ML
training targets.
"""

from __future__ import annotations

import json
import math
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.models import (
    ML_CLASSIFICATION_LABELS,
    ML_CORRELATION_LABELS,
    ML_REVIEW_STATUS_LABELS,
    ML_RUN_TYPE_LABELS,
    VALID_ML_CLASSIFICATIONS,
    VALID_ML_CORRELATIONS,
    VALID_ML_REVIEW_STATUSES,
    VALID_ML_RUN_TYPES,
    InvestigationNotFoundError,
    MLAnalysisRunRecord,
    MLAnomalyExplanationRecord,
    MLFeatureSnapshotRecord,
    MLForensicCorrelationRecord,
    MLModelRecord,
    TemporalAnomalyPredictionRecord,
    ValidationError,
    utc_now_iso,
)
from database.repository import INVESTIGATION_ID_PATTERN
from forensic_engine.anomaly_scoring import (
    SCORE_METHODOLOGY_DOC,
    ScoringConfig,
    score_and_classify_records,
)
from forensic_engine.isolation_forest import (
    IsolationForestConfig,
    ModelCompatibilityError,
    ModelSecurityError,
    TemporalIsolationForestModel,
)
from forensic_engine.ml_explainer import explain_prediction
from forensic_engine.ml_forensic_correlator import correlate_ml_with_forensics
from forensic_engine.temporal_features import (
    FEATURE_CATALOG,
    FEATURE_SCHEMA_VERSION,
    ExtractedFeatureRecord,
    extract_temporal_features,
    validate_selected_features,
)


class MLRecordNotFoundError(ValidationError):
    """Raised when a requested ML model, run, or anomaly prediction ID is not found."""


class MLAnalysisRepository:
    """SQLite persistence and orchestration layer for Phase 8 ML temporal anomaly detection."""

    def __init__(
        self,
        db: Optional[DatabaseManager] = None,
        models_dir: Optional[Path] = None,
    ) -> None:
        settings: AppSettings = get_settings()
        self.db = db or get_database_manager(settings)
        self.db.initialize()
        self.models_dir = (models_dir or settings.ml_models_dir).resolve()
        self.models_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Validation & helpers
    # ------------------------------------------------------------------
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
    def _generate_run_id(prefix: str = "MLRUN") -> str:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        return f"{prefix}-{date_part}-{secrets.token_hex(3).upper()}"

    @staticmethod
    def _generate_model_id() -> str:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        return f"MLMOD-{date_part}-{secrets.token_hex(3).upper()}"

    @staticmethod
    def _generate_snapshot_id() -> str:
        return f"MLFS-{secrets.token_hex(4).upper()}"

    @staticmethod
    def _generate_explanation_id() -> str:
        return f"MLEX-{secrets.token_hex(4).upper()}"

    @staticmethod
    def _safe_json_loads(raw: Any, default: Any) -> Any:
        try:
            parsed = json.loads(raw or "")
            return parsed if isinstance(parsed, type(default)) else default
        except (TypeError, json.JSONDecodeError):
            return default

    def _log_audit(
        self,
        conn: sqlite3.Connection,
        investigation_id: Optional[str],
        action: str,
        description: str,
        actor: str,
        details: Dict[str, Any],
    ) -> None:
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO audit_logs (
                investigation_id, action, description, actor, module, details_json, timestamp, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                investigation_id,
                action,
                description,
                (actor or "investigator").strip() or "investigator",
                "ml_analysis",
                json.dumps(details, sort_keys=True),
                now,
                now,
            ),
        )

    # ------------------------------------------------------------------
    # Row mappers
    # ------------------------------------------------------------------
    def _row_to_run(self, row: sqlite3.Row) -> MLAnalysisRunRecord:
        return MLAnalysisRunRecord(
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            run_type=str(row["run_type"]),
            status=str(row["status"] or "completed"),
            model_id=str(row["model_id"]) if row["model_id"] is not None else None,
            model_version=str(row["model_version"] or ""),
            training_run_id=str(row["training_run_id"]) if row["training_run_id"] is not None else None,
            feature_schema_version=str(row["feature_schema_version"] or FEATURE_SCHEMA_VERSION),
            records_analyzed=int(row["records_analyzed"] or 0),
            feature_count=int(row["feature_count"] or 0),
            anomalies_detected=int(row["anomalies_detected"] or 0),
            high_anomaly_count=int(row["high_anomaly_count"] or 0),
            unusual_pattern_count=int(row["unusual_pattern_count"] or 0),
            normal_pattern_count=int(row["normal_pattern_count"] or 0),
            insufficient_coverage_count=int(row["insufficient_coverage_count"] or 0),
            prediction_error_count=int(row["prediction_error_count"] or 0),
            correlations_count=int(row["correlations_count"] or 0),
            config=self._safe_json_loads(row["config_json"], {}),
            summary=self._safe_json_loads(row["summary_json"], {}),
            limitations=str(row["limitations"] or ""),
            actor=str(row["actor"] or "investigator"),
            started_at=str(row["started_at"]),
            completed_at=str(row["completed_at"]),
        )

    def _row_to_model(self, row: sqlite3.Row) -> MLModelRecord:
        return MLModelRecord(
            model_id=str(row["model_id"]),
            investigation_id=str(row["investigation_id"]),
            training_run_id=str(row["training_run_id"]),
            model_version=str(row["model_version"]),
            backend=str(row["backend"]),
            feature_schema_version=str(row["feature_schema_version"] or FEATURE_SCHEMA_VERSION),
            selected_features=self._safe_json_loads(row["selected_features_json"], []),
            config=self._safe_json_loads(row["config_json"], {}),
            preprocessing=self._safe_json_loads(row["preprocessing_json"], {}),
            baseline_stats=self._safe_json_loads(row["baseline_stats_json"], {}),
            training_sample_count=int(row["training_sample_count"] or 0),
            feature_count=int(row["feature_count"] or 0),
            artifact_filename=str(row["artifact_filename"]),
            artifact_sha256=str(row["artifact_sha256"]),
            status=str(row["status"] or "trained"),
            is_active=bool(row["is_active"]),
            created_by=str(row["created_by"] or "investigator"),
            created_at=str(row["created_at"]),
        )

    def _row_to_prediction(self, row: sqlite3.Row) -> TemporalAnomalyPredictionRecord:
        return TemporalAnomalyPredictionRecord(
            prediction_id=str(row["prediction_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            model_id=str(row["model_id"]),
            model_version=str(row["model_version"]),
            record_key=str(row["record_key"]),
            primary_event_id=str(row["primary_event_id"]) if row["primary_event_id"] is not None else None,
            observed_timestamp_utc=str(row["observed_timestamp_utc"] or ""),
            source_artifact=str(row["source_artifact"] or ""),
            object_name=str(row["object_name"] or ""),
            anomaly_score=float(row["anomaly_score"]) if row["anomaly_score"] is not None else None,
            raw_decision_score=(
                float(row["raw_decision_score"]) if row["raw_decision_score"] is not None else None
            ),
            anomaly_rank=int(row["anomaly_rank"]) if row["anomaly_rank"] is not None else None,
            anomaly_classification=str(row["anomaly_classification"]),
            feature_coverage_ratio=float(row["feature_coverage_ratio"] or 0.0),
            missing_feature_count=int(row["missing_feature_count"] or 0),
            feature_contributions=self._safe_json_loads(row["feature_contributions_json"], []),
            related_event_ids=self._safe_json_loads(row["related_event_ids_json"], []),
            related_evidence_ids=self._safe_json_loads(row["related_evidence_ids_json"], []),
            related_anchor_ids=self._safe_json_loads(row["related_anchor_ids_json"], []),
            related_ntfs_finding_ids=self._safe_json_loads(row["related_ntfs_finding_ids_json"], []),
            review_status=str(row["review_status"] or "pending_review"),
            reviewer_name=str(row["reviewer_name"] or ""),
            reviewer_notes=str(row["reviewer_notes"] or ""),
            reviewed_at=str(row["reviewed_at"]) if row["reviewed_at"] is not None else None,
            created_at=str(row["created_at"]),
        )

    def _row_to_snapshot(self, row: sqlite3.Row) -> MLFeatureSnapshotRecord:
        return MLFeatureSnapshotRecord(
            snapshot_id=str(row["snapshot_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            record_key=str(row["record_key"]),
            primary_event_id=str(row["primary_event_id"]) if row["primary_event_id"] is not None else None,
            feature_schema_version=str(row["feature_schema_version"] or FEATURE_SCHEMA_VERSION),
            observed_timestamp_utc=str(row["observed_timestamp_utc"] or ""),
            feature_values=self._safe_json_loads(row["feature_values_json"], {}),
            missing_flags=self._safe_json_loads(row["missing_flags_json"], {}),
            feature_coverage_ratio=float(row["feature_coverage_ratio"] or 0.0),
            source_metadata=self._safe_json_loads(row["source_metadata_json"], {}),
            created_at=str(row["created_at"]),
        )

    def _row_to_explanation(self, row: sqlite3.Row) -> MLAnomalyExplanationRecord:
        return MLAnomalyExplanationRecord(
            explanation_id=str(row["explanation_id"]),
            prediction_id=str(row["prediction_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            model_id=str(row["model_id"]),
            unusual_features=self._safe_json_loads(row["unusual_features_json"], []),
            baseline_comparison=self._safe_json_loads(row["baseline_comparison_json"], []),
            perturbation_sensitivity=self._safe_json_loads(row["perturbation_sensitivity_json"], []),
            explanation=self._safe_json_loads(row["explanation_json"], {}),
            created_at=str(row["created_at"]),
        )

    def _row_to_correlation(self, row: sqlite3.Row) -> MLForensicCorrelationRecord:
        return MLForensicCorrelationRecord(
            correlation_id=str(row["correlation_id"]),
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            prediction_id=str(row["prediction_id"]) if row["prediction_id"] is not None else None,
            correlation_type=str(row["correlation_type"]),
            ml_classification=str(row["ml_classification"] or "not_evaluated"),
            rule_classification=str(row["rule_classification"] or "none"),
            related_event_ids=self._safe_json_loads(row["related_event_ids_json"], []),
            related_anchor_ids=self._safe_json_loads(row["related_anchor_ids_json"], []),
            related_boundary_ids=self._safe_json_loads(row["related_boundary_ids_json"], []),
            related_ntfs_finding_ids=self._safe_json_loads(row["related_ntfs_finding_ids_json"], []),
            independent_evidence_count=int(row["independent_evidence_count"] or 0),
            summary=str(row["summary"] or ""),
            limitations=str(row["limitations"] or ""),
            created_at=str(row["created_at"]),
        )

    # ------------------------------------------------------------------
    # Read-only loaders for Phase 4–7 forensic evidence (strictly scoped)
    # ------------------------------------------------------------------
    def _load_investigation_inputs(
        self,
        conn: sqlite3.Connection,
        investigation_id: str,
    ) -> Dict[str, List[Dict[str, Any]]]:
        events_rows = conn.execute(
            """
            SELECT event_id, evidence_id, source_artifact, event_type, object_name, object_path,
                   original_timestamp, normalized_utc, normalized_timestamp_utc, timezone_assumption,
                   timestamp_type, source_record_id, extraction_status, metadata_json
            FROM forensic_events
            WHERE investigation_id = ?
            ORDER BY normalized_utc ASC, event_id ASC
            """,
            (investigation_id,),
        ).fetchall()
        events = [dict(r) for r in events_rows]

        anchors_rows = conn.execute(
            """
            SELECT anchor_id, system_timestamp_utc, system_timestamp, external_timestamp_utc,
                   reference_timezone, calculated_offset_seconds, clock_skew_seconds,
                   uncertainty_seconds, confidence_level, source_name
            FROM time_anchors
            WHERE investigation_id = ?
            ORDER BY system_timestamp_utc ASC, anchor_id ASC
            """,
            (investigation_id,),
        ).fetchall()
        anchors = [dict(r) for r in anchors_rows]

        # Latest Phase 6 temporal run (if any)
        latest_t_run = conn.execute(
            """
            SELECT run_id FROM temporal_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC, started_at DESC
            LIMIT 1
            """,
            (investigation_id,),
        ).fetchone()

        windows: List[Dict[str, Any]] = []
        boundaries: List[Dict[str, Any]] = []
        segments: List[Dict[str, Any]] = []
        if latest_t_run is not None:
            t_run_id = str(latest_t_run["run_id"])
            w_rows = conn.execute(
                """
                SELECT window_id, window_start_utc, window_end_utc, weighted_offset_seconds,
                       mean_offset_seconds, standard_deviation_seconds, offset_min_seconds,
                       offset_max_seconds, uncertainty_seconds, coverage_status
                FROM temporal_windows
                WHERE investigation_id = ? AND run_id = ?
                ORDER BY window_start_utc ASC
                """,
                (investigation_id, t_run_id),
            ).fetchall()
            for r in w_rows:
                omin = r["offset_min_seconds"]
                omax = r["offset_max_seconds"]
                variation = (
                    abs(float(omax) - float(omin))
                    if omin is not None and omax is not None
                    else None
                )
                windows.append(
                    {
                        "window_id": str(r["window_id"]),
                        "window_start_utc": str(r["window_start_utc"]),
                        "window_end_utc": str(r["window_end_utc"]),
                        "weighted_mean_offset_seconds": r["weighted_offset_seconds"],
                        "mean_offset_seconds": r["mean_offset_seconds"],
                        "std_dev_seconds": r["standard_deviation_seconds"],
                        "offset_variation_seconds": variation,
                        "propagated_uncertainty_seconds": r["uncertainty_seconds"],
                        "has_conflicts": str(r["coverage_status"] or "").lower() == "conflicting",
                    }
                )

            b_rows = conn.execute(
                """
                SELECT boundary_id, boundary_type, boundary_start_utc, boundary_end_utc,
                       earliest_possible_time, latest_possible_time, estimated_transition_time,
                       offset_change_seconds, uncertainty_seconds, confidence_level
                FROM temporal_boundaries
                WHERE investigation_id = ? AND run_id = ?
                ORDER BY boundary_start_utc ASC
                """,
                (investigation_id, t_run_id),
            ).fetchall()
            boundaries = [dict(r) for r in b_rows]

            s_rows = conn.execute(
                """
                SELECT segment_id, segment_start_utc, segment_end_utc, segment_type,
                       base_offset_seconds, drift_rate_sec_per_hour, uncertainty_seconds
                FROM clock_model_segments
                WHERE investigation_id = ? AND run_id = ?
                ORDER BY segment_start_utc ASC
                """,
                (investigation_id, t_run_id),
            ).fetchall()
            segments = [dict(r) for r in s_rows]

        # Latest Phase 7 NTFS analysis run (used ONLY for read-only correlation & record linkage, NEVER for ML training labels!)
        latest_n_run = conn.execute(
            """
            SELECT run_id FROM ntfs_analysis_runs
            WHERE investigation_id = ?
            ORDER BY completed_at DESC, started_at DESC
            LIMIT 1
            """,
            (investigation_id,),
        ).fetchone()
        ntfs_findings: List[Dict[str, Any]] = []
        ntfs_correlations: List[Dict[str, Any]] = []
        if latest_n_run is not None:
            n_run_id = str(latest_n_run["run_id"])
            nf_rows = conn.execute(
                """
                SELECT finding_id, rule_id, rule_name, classification, severity, confidence_level,
                       file_name, file_path, file_reference, sequence_number, summary,
                       supporting_event_ids_json, supporting_record_ids_json
                FROM ntfs_detection_findings
                WHERE investigation_id = ? AND run_id = ?
                ORDER BY created_at ASC
                """,
                (investigation_id, n_run_id),
            ).fetchall()
            for r in nf_rows:
                d = dict(r)
                d["supporting_event_ids"] = self._safe_json_loads(d.pop("supporting_event_ids_json", "[]"), [])
                d["supporting_record_ids"] = self._safe_json_loads(d.pop("supporting_record_ids_json", "[]"), [])
                ntfs_findings.append(d)

            nc_rows = conn.execute(
                """
                SELECT correlation_id, file_name, file_reference, sequence_number,
                       source_artifact_a, source_record_a, source_artifact_b, source_record_b,
                       correlation_method, time_delta_seconds, confidence_level, independent_sources_count
                FROM ntfs_record_correlations
                WHERE investigation_id = ? AND run_id = ?
                ORDER BY created_at ASC
                """,
                (investigation_id, n_run_id),
            ).fetchall()
            ntfs_correlations = [dict(r) for r in nc_rows]

        return {
            "forensic_events": events,
            "time_anchors": anchors,
            "temporal_windows": windows,
            "temporal_boundaries": boundaries,
            "clock_model_segments": segments,
            "ntfs_findings": ntfs_findings,
            "ntfs_correlations": ntfs_correlations,
        }

    # ------------------------------------------------------------------
    # Explicit Investigator-Authorized Model Training
    # ------------------------------------------------------------------
    def train_model(
        self,
        investigation_id: str,
        *,
        contamination: float = 0.05,
        n_estimators: int = 100,
        random_state: int = 42,
        max_samples: Any = "auto",
        selected_features: Optional[Sequence[str]] = None,
        confirm_training: bool = False,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Trains and persists a reproducible Isolation Forest model after explicit confirmation."""
        if confirm_training is not True:
            raise ValidationError(
                "Explicit investigator confirmation (confirm_training=true) is required before training an ML model."
            )

        try:
            chosen_features = validate_selected_features(selected_features)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc

        try:
            if isinstance(max_samples, str) and max_samples.strip().lower() == "auto":
                parsed_max_samples: Any = "auto"
            elif max_samples is None:
                parsed_max_samples = "auto"
            else:
                parsed_max_samples = int(max_samples)
            cfg = IsolationForestConfig(
                n_estimators=int(n_estimators),
                contamination=float(contamination),
                max_samples=parsed_max_samples,
                random_state=int(random_state),
            )
            cfg.validate()
        except (ValueError, TypeError) as exc:
            raise ValidationError(f"Invalid Isolation Forest configuration: {exc}") from exc

        started_at = utc_now_iso()
        run_id = self._generate_run_id("MLTRN")
        model_id = self._generate_model_id()

        with self.db.connect() as conn:
            inv_id = self._assert_investigation_exists(conn, investigation_id)
            inputs = self._load_investigation_inputs(conn, inv_id)

            # Determine next version number for this investigation
            ver_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM ml_models WHERE investigation_id = ?",
                (inv_id,),
            ).fetchone()
            next_version_num = int(ver_row["cnt"] if ver_row is not None else 0) + 1
            model_version = f"v{next_version_num}.0"

            # Extract unsupervised features (NEVER passing Phase 7 detection labels!)
            extraction = extract_temporal_features(
                forensic_events=inputs["forensic_events"],
                time_anchors=inputs["time_anchors"],
                temporal_windows=inputs["temporal_windows"],
                temporal_boundaries=inputs["temporal_boundaries"],
                clock_model_segments=inputs["clock_model_segments"],
                ntfs_correlations=inputs["ntfs_correlations"],
                ntfs_findings=None,  # Strict unsupervised boundary: never read detection labels during training
                selected_features=chosen_features,
            )

            if len(extraction.records) < 3:
                raise ValidationError(
                    f"Insufficient temporal records for unsupervised training: found {len(extraction.records)} "
                    f"normalized record(s) for investigation '{inv_id}', but at least 3 records are required. "
                    "Extract forensic artifacts in Phase 4 first."
                )

            try:
                model = TemporalIsolationForestModel.train(
                    records=extraction.records,
                    model_id=model_id,
                    model_version=model_version,
                    selected_features=chosen_features,
                    config=cfg,
                )
            except Exception as exc:
                raise ValidationError(f"Model training failed: {exc}") from exc

            # Save JSON-only artifact inside confined ml_models_dir with SHA-256 verification
            artifact_filename, artifact_sha256 = model.save_artifact(self.models_dir)
            completed_at = utc_now_iso()

            limitations_text = (
                "Unsupervised Isolation Forest trained strictly on observed temporal features from "
                f"investigation {inv_id} ({len(extraction.records)} records, zero ground-truth labels). "
                "If historical anomalies exist within this training baseline, similar anomalies may receive "
                "lower isolation scores. Model scores represent statistical isolation rarity, not proof of tampering."
            )
            run_summary = {
                "backend": model.backend,
                "model_id": model.model_id,
                "model_version": model.model_version,
                "artifact_sha256": artifact_sha256,
                "training_sample_count": len(extraction.records),
                "feature_count": len(chosen_features),
                "offset_": round(model.offset_, 6),
                "training_score_summary": model.training_score_summary,
                "extraction_summary": extraction.to_dict(),
                "score_methodology": SCORE_METHODOLOGY_DOC,
            }

            # Persist training run
            conn.execute(
                """
                INSERT INTO ml_analysis_runs (
                    run_id, investigation_id, run_type, status, model_id, model_version,
                    training_run_id, feature_schema_version, records_analyzed, feature_count,
                    anomalies_detected, high_anomaly_count, unusual_pattern_count,
                    normal_pattern_count, insufficient_coverage_count, prediction_error_count,
                    correlations_count, config_json, summary_json, limitations, actor,
                    started_at, completed_at
                ) VALUES (?, ?, 'training', 'completed', ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    inv_id,
                    model.model_id,
                    model.model_version,
                    run_id,
                    model.feature_schema_version,
                    len(extraction.records),
                    len(chosen_features),
                    json.dumps(cfg.to_dict(), sort_keys=True),
                    json.dumps(run_summary, sort_keys=True),
                    limitations_text,
                    actor,
                    started_at,
                    completed_at,
                ),
            )

            # Supersede previous active models for this investigation
            conn.execute(
                """
                UPDATE ml_models
                SET is_active = 0, status = 'superseded'
                WHERE investigation_id = ? AND is_active = 1
                """,
                (inv_id,),
            )

            preproc_dict = model.preprocessor.to_dict()
            baseline_stats_dict = {
                "training_score_summary": model.training_score_summary,
                "feature_stats": preproc_dict.get("stats") or preproc_dict.get("feature_stats") or {},
            }

            # Persist model metadata (store basename only; never expose via API)
            conn.execute(
                """
                INSERT INTO ml_models (
                    model_id, investigation_id, training_run_id, model_version, backend,
                    feature_schema_version, selected_features_json, config_json,
                    preprocessing_json, baseline_stats_json, training_sample_count,
                    feature_count, artifact_filename, artifact_sha256, status, is_active,
                    created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'trained', 1, ?, ?)
                """,
                (
                    model.model_id,
                    inv_id,
                    run_id,
                    model.model_version,
                    model.backend,
                    model.feature_schema_version,
                    json.dumps(chosen_features),
                    json.dumps(cfg.to_dict(), sort_keys=True),
                    json.dumps(preproc_dict, sort_keys=True),
                    json.dumps(baseline_stats_dict, sort_keys=True),
                    len(extraction.records),
                    len(chosen_features),
                    artifact_filename,
                    artifact_sha256,
                    actor,
                    completed_at,
                ),
            )

            # Persist reproducible feature snapshots for the training run
            for rec in extraction.records:
                conn.execute(
                    """
                    INSERT INTO ml_feature_snapshots (
                        snapshot_id, run_id, investigation_id, record_key, primary_event_id,
                        feature_schema_version, observed_timestamp_utc, feature_values_json,
                        missing_flags_json, feature_coverage_ratio, source_metadata_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self._generate_snapshot_id(),
                        run_id,
                        inv_id,
                        rec.record_key,
                        rec.primary_event_id or None,
                        extraction.feature_schema_version,
                        rec.observed_timestamp_utc,
                        json.dumps(rec.raw_features, sort_keys=True),
                        json.dumps(rec.missing_flags, sort_keys=True),
                        rec.feature_coverage_ratio,
                        json.dumps(rec.source_metadata, sort_keys=True),
                        completed_at,
                    ),
                )

            self._log_audit(
                conn,
                inv_id,
                "ml_model_trained",
                f"Trained Isolation Forest model {model.model_id} ({model.model_version}, backend={model.backend}) on {len(extraction.records)} records.",
                actor,
                {
                    "run_id": run_id,
                    "model_id": model.model_id,
                    "model_version": model.model_version,
                    "backend": model.backend,
                    "training_sample_count": len(extraction.records),
                    "feature_count": len(chosen_features),
                    "contamination": cfg.contamination,
                    "n_estimators": cfg.n_estimators,
                    "random_state": cfg.random_state,
                    "artifact_sha256": artifact_sha256,
                },
            )

            model_row = conn.execute(
                "SELECT * FROM ml_models WHERE model_id = ?", (model.model_id,)
            ).fetchone()
            run_row = conn.execute(
                "SELECT * FROM ml_analysis_runs WHERE run_id = ?", (run_id,)
            ).fetchone()

        return {
            "run": self._row_to_run(run_row).to_dict(),
            "model": self._row_to_model(model_row).to_dict(include_internal_filename=False),
            "extraction_summary": extraction.to_dict(),
            "score_methodology": SCORE_METHODOLOGY_DOC,
        }

    # ------------------------------------------------------------------
    # Anomaly Prediction, Explainability & Cross-Module Correlation
    # ------------------------------------------------------------------
    def predict_anomalies(
        self,
        investigation_id: str,
        *,
        model_id: Optional[str] = None,
        high_anomaly_threshold: float = 0.62,
        unusual_threshold: float = 0.54,
        min_feature_coverage: float = 0.35,
        use_model_offset: bool = True,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Runs persisted Isolation Forest inference, explainability, and cross-module correlation."""
        try:
            scoring_cfg = ScoringConfig(
                high_anomaly_threshold=float(high_anomaly_threshold),
                unusual_threshold=float(unusual_threshold),
                min_feature_coverage=float(min_feature_coverage),
                use_model_offset=bool(use_model_offset),
            )
            scoring_cfg.validate()
        except (ValueError, TypeError) as exc:
            raise ValidationError(f"Invalid scoring configuration: {exc}") from exc

        started_at = utc_now_iso()
        run_id = self._generate_run_id("MLPRD")

        with self.db.connect() as conn:
            inv_id = self._assert_investigation_exists(conn, investigation_id)

            if model_id and str(model_id).strip():
                model_row = conn.execute(
                    "SELECT * FROM ml_models WHERE model_id = ?",
                    (str(model_id).strip(),),
                ).fetchone()
                if model_row is None:
                    raise MLRecordNotFoundError(f"ML model '{model_id}' not found.")
            else:
                model_row = conn.execute(
                    """
                    SELECT * FROM ml_models
                    WHERE investigation_id = ? AND is_active = 1 AND status = 'trained'
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (inv_id,),
                ).fetchone()
                if model_row is None:
                    raise ValidationError(
                        f"No trained Isolation Forest model exists for investigation '{inv_id}'. "
                        "Explicitly authorize and train a model first, or specify a compatible model_id."
                    )

            model_rec = self._row_to_model(model_row)
            try:
                loaded_model = TemporalIsolationForestModel.load_artifact(
                    self.models_dir,
                    model_rec.artifact_filename,
                    expected_sha256=model_rec.artifact_sha256,
                )
            except ModelSecurityError as exc:
                raise ValidationError(f"Model integrity check failed: {exc}") from exc

            # Load investigation inputs (read-only)
            inputs = self._load_investigation_inputs(conn, inv_id)

            # Extract features using the model's exact selected feature schema
            extraction = extract_temporal_features(
                forensic_events=inputs["forensic_events"],
                time_anchors=inputs["time_anchors"],
                temporal_windows=inputs["temporal_windows"],
                temporal_boundaries=inputs["temporal_boundaries"],
                clock_model_segments=inputs["clock_model_segments"],
                ntfs_correlations=inputs["ntfs_correlations"],
                ntfs_findings=inputs["ntfs_findings"],
                selected_features=loaded_model.selected_features,
            )

            try:
                loaded_model.assert_compatible(
                    extraction.feature_schema_version,
                    extraction.feature_names,
                )
            except ModelCompatibilityError as exc:
                raise ValidationError(str(exc)) from exc

            # Score records cleanly (even if extraction.records is empty -> 0 predictions with clean warning)
            scored_predictions = score_and_classify_records(
                model=loaded_model,
                records=extraction.records,
                analysis_run_id=run_id,
                scoring_config=scoring_cfg,
                feature_schema_version=extraction.feature_schema_version,
                available_feature_names=extraction.feature_names,
            )

            records_by_key: Dict[str, ExtractedFeatureRecord] = {
                rec.record_key: rec for rec in extraction.records
            }

            ntfs_by_id = {str(f.get("finding_id")): f for f in inputs["ntfs_findings"] if f.get("finding_id")}
            anchors_by_id = {str(a.get("anchor_id")): a for a in inputs["time_anchors"] if a.get("anchor_id")}
            boundaries_by_id = {
                str(b.get("boundary_id")): b for b in inputs["temporal_boundaries"] if b.get("boundary_id")
            }

            # Generate analytical 8-section explanations for each prediction
            explanations_by_pred_id: Dict[str, Dict[str, Any]] = {}
            for pred in scored_predictions:
                rec = records_by_key.get(pred.record_key)
                if rec is None:
                    continue
                exp = explain_prediction(
                    loaded_model,
                    rec,
                    pred,
                    ntfs_findings_by_id=ntfs_by_id,
                    anchors_by_id=anchors_by_id,
                    boundaries_by_id=boundaries_by_id,
                )
                pred.feature_contributions_or_proxies = exp.perturbation_sensitivity[:8]
                explanations_by_pred_id[pred.prediction_id] = {
                    "explanation_id": self._generate_explanation_id(),
                    "record": exp,
                }

            # Cross-module forensic correlation (keeps ML and rule classifications strictly separate)
            correlations = correlate_ml_with_forensics(
                run_id=run_id,
                predictions=scored_predictions,
                feature_records=extraction.records,
                ntfs_findings=inputs["ntfs_findings"],
                temporal_boundaries=inputs["temporal_boundaries"],
                time_anchors=inputs["time_anchors"],
            )

            high_count = sum(1 for p in scored_predictions if p.anomaly_classification == "high_anomaly_score")
            unusual_count = sum(1 for p in scored_predictions if p.anomaly_classification == "unusual_pattern")
            normal_count = sum(1 for p in scored_predictions if p.anomaly_classification == "normal_pattern")
            insuff_count = sum(
                1 for p in scored_predictions if p.anomaly_classification == "insufficient_feature_coverage"
            )
            err_count = sum(1 for p in scored_predictions if p.anomaly_classification == "prediction_error")
            anomalies_detected = high_count + unusual_count

            cross_case_reused = model_rec.investigation_id != inv_id
            status_val = "completed"
            warnings_list: List[str] = []
            if not extraction.records:
                status_val = "completed_with_warnings"
                warnings_list.append(
                    "No normalized forensic events were available for this investigation; zero predictions generated."
                )
            if insuff_count > 0:
                warnings_list.append(
                    f"{insuff_count} record(s) had feature coverage below {scoring_cfg.min_feature_coverage:.0%} "
                    "and were withheld as 'insufficient_feature_coverage'."
                )
            if cross_case_reused:
                warnings_list.append(
                    f"Cross-investigation model reuse: model {model_rec.model_id} was trained on "
                    f"investigation {model_rec.investigation_id}. Baseline feature distributions may differ."
                )

            completed_at = utc_now_iso()
            limitations_text = (
                "Isolation Forest anomaly scores quantify statistical isolation relative to the training baseline "
                f"(model {model_rec.model_id}, {model_rec.model_version}, backend={loaded_model.backend}). "
                "Scores are NOT probabilities and do NOT prove malicious timestamp manipulation. "
                "Correlate with deterministic Phase 5–7 artifacts and conduct independent investigator review."
            )
            run_summary = {
                "model_id": model_rec.model_id,
                "model_version": model_rec.model_version,
                "model_source_investigation_id": model_rec.investigation_id,
                "cross_investigation_model_reuse": cross_case_reused,
                "backend": loaded_model.backend,
                "records_analyzed": len(scored_predictions),
                "anomalies_detected": anomalies_detected,
                "high_anomaly_count": high_count,
                "unusual_pattern_count": unusual_count,
                "normal_pattern_count": normal_count,
                "insufficient_coverage_count": insuff_count,
                "prediction_error_count": err_count,
                "correlations_count": len(correlations),
                "warnings": warnings_list,
                "score_methodology": SCORE_METHODOLOGY_DOC,
            }

            conn.execute(
                """
                INSERT INTO ml_analysis_runs (
                    run_id, investigation_id, run_type, status, model_id, model_version,
                    training_run_id, feature_schema_version, records_analyzed, feature_count,
                    anomalies_detected, high_anomaly_count, unusual_pattern_count,
                    normal_pattern_count, insufficient_coverage_count, prediction_error_count,
                    correlations_count, config_json, summary_json, limitations, actor,
                    started_at, completed_at
                ) VALUES (?, ?, 'prediction', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    inv_id,
                    status_val,
                    model_rec.model_id,
                    model_rec.model_version,
                    model_rec.training_run_id,
                    extraction.feature_schema_version,
                    len(scored_predictions),
                    len(loaded_model.selected_features),
                    anomalies_detected,
                    high_count,
                    unusual_count,
                    normal_count,
                    insuff_count,
                    err_count,
                    len(correlations),
                    json.dumps(scoring_cfg.to_dict(), sort_keys=True),
                    json.dumps(run_summary, sort_keys=True),
                    limitations_text,
                    actor,
                    started_at,
                    completed_at,
                ),
            )

            # Persist feature snapshots for this prediction run
            for rec in extraction.records:
                conn.execute(
                    """
                    INSERT INTO ml_feature_snapshots (
                        snapshot_id, run_id, investigation_id, record_key, primary_event_id,
                        feature_schema_version, observed_timestamp_utc, feature_values_json,
                        missing_flags_json, feature_coverage_ratio, source_metadata_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self._generate_snapshot_id(),
                        run_id,
                        inv_id,
                        rec.record_key,
                        rec.primary_event_id or None,
                        extraction.feature_schema_version,
                        rec.observed_timestamp_utc,
                        json.dumps(rec.raw_features, sort_keys=True),
                        json.dumps(rec.missing_flags, sort_keys=True),
                        rec.feature_coverage_ratio,
                        json.dumps(rec.source_metadata, sort_keys=True),
                        completed_at,
                    ),
                )

            # Persist predictions and explanations
            for pred in scored_predictions:
                conn.execute(
                    """
                    INSERT INTO temporal_anomaly_predictions (
                        prediction_id, run_id, investigation_id, model_id, model_version,
                        record_key, primary_event_id, observed_timestamp_utc, source_artifact,
                        object_name, anomaly_score, raw_decision_score, anomaly_rank,
                        anomaly_classification, feature_coverage_ratio, missing_feature_count,
                        feature_contributions_json, related_event_ids_json, related_evidence_ids_json,
                        related_anchor_ids_json, related_ntfs_finding_ids_json,
                        review_status, reviewer_name, reviewer_notes, reviewed_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', '', '', NULL, ?)
                    """,
                    (
                        pred.prediction_id,
                        run_id,
                        inv_id,
                        pred.model_id,
                        pred.model_version,
                        pred.record_key,
                        pred.primary_event_id or None,
                        pred.observed_timestamp_utc,
                        pred.source_artifact,
                        pred.object_name,
                        pred.anomaly_score,
                        pred.raw_decision_score,
                        pred.anomaly_rank,
                        pred.anomaly_classification,
                        pred.feature_coverage_ratio,
                        pred.missing_feature_count,
                        json.dumps(pred.feature_contributions_or_proxies, sort_keys=True),
                        json.dumps(pred.related_event_ids),
                        json.dumps(pred.related_evidence_ids),
                        json.dumps(pred.related_anchor_ids),
                        json.dumps(pred.related_ntfs_finding_ids),
                        completed_at,
                    ),
                )

                exp_bundle = explanations_by_pred_id.get(pred.prediction_id)
                if exp_bundle is not None:
                    exp_obj = exp_bundle["record"]
                    conn.execute(
                        """
                        INSERT INTO ml_anomaly_explanations (
                            explanation_id, prediction_id, run_id, investigation_id, model_id,
                            unusual_features_json, baseline_comparison_json,
                            perturbation_sensitivity_json, explanation_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            exp_bundle["explanation_id"],
                            pred.prediction_id,
                            run_id,
                            inv_id,
                            pred.model_id,
                            json.dumps(exp_obj.unusual_features, sort_keys=True),
                            json.dumps(exp_obj.baseline_comparison, sort_keys=True),
                            json.dumps(exp_obj.perturbation_sensitivity, sort_keys=True),
                            json.dumps(exp_obj.explanation, sort_keys=True),
                            completed_at,
                        ),
                    )

            # Persist cross-module correlations
            for corr in correlations:
                conn.execute(
                    """
                    INSERT INTO ml_forensic_correlations (
                        correlation_id, run_id, investigation_id, prediction_id,
                        correlation_type, ml_classification, rule_classification,
                        related_event_ids_json, related_anchor_ids_json,
                        related_boundary_ids_json, related_ntfs_finding_ids_json,
                        independent_evidence_count, summary, limitations, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        corr.correlation_id,
                        run_id,
                        inv_id,
                        corr.prediction_id,
                        corr.correlation_type,
                        corr.ml_classification,
                        corr.rule_classification,
                        json.dumps(corr.related_event_ids),
                        json.dumps(corr.related_anchor_ids),
                        json.dumps(corr.related_boundary_ids),
                        json.dumps(corr.related_ntfs_finding_ids),
                        corr.independent_evidence_count,
                        corr.summary,
                        corr.limitations,
                        completed_at,
                    ),
                )

            self._log_audit(
                conn,
                inv_id,
                "ml_prediction_executed",
                f"Executed ML temporal anomaly prediction run {run_id} using model {model_rec.model_id} ({anomalies_detected} unusual/high out of {len(scored_predictions)} records).",
                actor,
                {
                    "run_id": run_id,
                    "model_id": model_rec.model_id,
                    "model_version": model_rec.model_version,
                    "cross_investigation_model_reuse": cross_case_reused,
                    "records_analyzed": len(scored_predictions),
                    "anomalies_detected": anomalies_detected,
                    "high_anomaly_count": high_count,
                    "unusual_pattern_count": unusual_count,
                    "insufficient_coverage_count": insuff_count,
                    "correlations_count": len(correlations),
                },
            )

            run_row = conn.execute(
                "SELECT * FROM ml_analysis_runs WHERE run_id = ?", (run_id,)
            ).fetchone()

        return {
            "run": self._row_to_run(run_row).to_dict(),
            "model": model_rec.to_dict(include_internal_filename=False),
            "predictions_count": len(scored_predictions),
            "anomalies_detected": anomalies_detected,
            "correlations_count": len(correlations),
            "warnings": warnings_list,
        }

    # ------------------------------------------------------------------
    # Query & Summary APIs
    # ------------------------------------------------------------------
    def _resolve_prediction_run(
        self,
        conn: sqlite3.Connection,
        investigation_id: str,
        run_id: Optional[str] = None,
    ) -> Optional[sqlite3.Row]:
        if run_id and str(run_id).strip():
            row = conn.execute(
                """
                SELECT * FROM ml_analysis_runs
                WHERE run_id = ? AND investigation_id = ?
                """,
                (str(run_id).strip(), investigation_id),
            ).fetchone()
            if row is None:
                raise MLRecordNotFoundError(
                    f"ML analysis run '{run_id}' not found for investigation '{investigation_id}'."
                )
            return row
        return conn.execute(
            """
            SELECT * FROM ml_analysis_runs
            WHERE investigation_id = ? AND run_type = 'prediction'
            ORDER BY completed_at DESC, started_at DESC
            LIMIT 1
            """,
            (investigation_id,),
        ).fetchone()

    def get_summary(
        self,
        investigation_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.db.connect() as conn:
            if not investigation_id:
                return {
                    "has_investigation": False,
                    "feature_schema_version": FEATURE_SCHEMA_VERSION,
                    "feature_catalog_count": len(FEATURE_CATALOG),
                    "classification_labels": ML_CLASSIFICATION_LABELS,
                    "correlation_labels": ML_CORRELATION_LABELS,
                    "review_status_labels": ML_REVIEW_STATUS_LABELS,
                    "score_methodology": SCORE_METHODOLOGY_DOC,
                }

            inv_id = self._assert_investigation_exists(conn, investigation_id)

            active_model_row = conn.execute(
                """
                SELECT * FROM ml_models
                WHERE investigation_id = ? AND is_active = 1 AND status = 'trained'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (inv_id,),
            ).fetchone()

            latest_train_row = conn.execute(
                """
                SELECT * FROM ml_analysis_runs
                WHERE investigation_id = ? AND run_type = 'training'
                ORDER BY completed_at DESC, started_at DESC
                LIMIT 1
                """,
                (inv_id,),
            ).fetchone()

            pred_run_row = self._resolve_prediction_run(conn, inv_id, run_id)

            event_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM forensic_events WHERE investigation_id = ?",
                    (inv_id,),
                ).fetchone()["cnt"]
            )
            models_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM ml_models WHERE investigation_id = ?",
                    (inv_id,),
                ).fetchone()["cnt"]
            )

            classification_counts: Dict[str, int] = {k: 0 for k in VALID_ML_CLASSIFICATIONS}
            review_counts: Dict[str, int] = {k: 0 for k in VALID_ML_REVIEW_STATUSES}
            correlation_counts: Dict[str, int] = {k: 0 for k in VALID_ML_CORRELATIONS}
            score_histogram: List[Dict[str, Any]] = []
            avg_coverage = 0.0
            top_anomalies: List[Dict[str, Any]] = []

            if pred_run_row is not None:
                active_run_id = str(pred_run_row["run_id"])
                pred_rows = conn.execute(
                    """
                    SELECT * FROM temporal_anomaly_predictions
                    WHERE investigation_id = ? AND run_id = ?
                    ORDER BY CASE WHEN anomaly_rank IS NULL THEN 1 ELSE 0 END, anomaly_rank ASC, created_at ASC
                    """,
                    (inv_id, active_run_id),
                ).fetchall()

                scores: List[float] = []
                covs: List[float] = []
                for r in pred_rows:
                    cls = str(r["anomaly_classification"])
                    if cls in classification_counts:
                        classification_counts[cls] += 1
                    rev = str(r["review_status"] or "pending_review")
                    if rev in review_counts:
                        review_counts[rev] += 1
                    covs.append(float(r["feature_coverage_ratio"] or 0.0))
                    if r["anomaly_score"] is not None:
                        scores.append(float(r["anomaly_score"]))
                avg_coverage = round(sum(covs) / len(covs), 4) if covs else 0.0

                # Build 10 fixed bins in [0.0, 1.0] for transparent SVG distribution visualization
                bins = [
                    {"bin_start": round(i * 0.1, 1), "bin_end": round((i + 1) * 0.1, 1), "count": 0}
                    for i in range(10)
                ]
                for s in scores:
                    idx = min(9, max(0, int(math.floor(s * 10.0))))
                    bins[idx]["count"] += 1
                score_histogram = bins

                for r in pred_rows[:10]:
                    top_anomalies.append(self._row_to_prediction(r).to_dict())

                corr_rows = conn.execute(
                    """
                    SELECT correlation_type, COUNT(*) AS cnt
                    FROM ml_forensic_correlations
                    WHERE investigation_id = ? AND run_id = ?
                    GROUP BY correlation_type
                    """,
                    (inv_id, active_run_id),
                ).fetchall()
                for cr in corr_rows:
                    ct = str(cr["correlation_type"])
                    if ct in correlation_counts:
                        correlation_counts[ct] = int(cr["cnt"])

        return {
            "has_investigation": True,
            "investigation_id": inv_id,
            "forensic_events_available": event_count,
            "models_trained_count": models_count,
            "active_model": (
                self._row_to_model(active_model_row).to_dict(include_internal_filename=False)
                if active_model_row is not None
                else None
            ),
            "latest_training_run": (
                self._row_to_run(latest_train_row).to_dict() if latest_train_row is not None else None
            ),
            "latest_prediction_run": (
                self._row_to_run(pred_run_row).to_dict() if pred_run_row is not None else None
            ),
            "classification_counts": classification_counts,
            "review_counts": review_counts,
            "correlation_counts": correlation_counts,
            "average_feature_coverage": avg_coverage,
            "score_histogram": score_histogram,
            "top_predictions": top_anomalies,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "feature_catalog_count": len(FEATURE_CATALOG),
            "classification_labels": ML_CLASSIFICATION_LABELS,
            "correlation_labels": ML_CORRELATION_LABELS,
            "review_status_labels": ML_REVIEW_STATUS_LABELS,
            "run_type_labels": ML_RUN_TYPE_LABELS,
            "score_methodology": SCORE_METHODOLOGY_DOC,
        }

    def list_predictions(
        self,
        investigation_id: Optional[str] = None,
        *,
        run_id: Optional[str] = None,
        classification: Optional[str] = None,
        review_status: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        capped_limit = max(1, min(int(limit or 200), 1000))
        if classification and classification not in VALID_ML_CLASSIFICATIONS:
            raise ValidationError(f"Unsupported anomaly classification filter '{classification}'.")
        if review_status and review_status not in VALID_ML_REVIEW_STATUSES:
            raise ValidationError(f"Unsupported review status filter '{review_status}'.")

        with self.db.connect() as conn:
            if not investigation_id:
                return {"run_id": None, "predictions": [], "total": 0}
            inv_id = self._assert_investigation_exists(conn, investigation_id)
            run_row = self._resolve_prediction_run(conn, inv_id, run_id)
            if run_row is None:
                return {"run_id": None, "predictions": [], "total": 0}

            active_run_id = str(run_row["run_id"])
            clauses = ["investigation_id = ?", "run_id = ?"]
            params: List[Any] = [inv_id, active_run_id]

            if classification:
                clauses.append("anomaly_classification = ?")
                params.append(classification)
            if review_status:
                clauses.append("review_status = ?")
                params.append(review_status)
            if search and search.strip():
                like_q = f"%{search.strip()}%"
                clauses.append(
                    "(object_name LIKE ? OR source_artifact LIKE ? OR record_key LIKE ? OR prediction_id LIKE ?)"
                )
                params.extend([like_q, like_q, like_q, like_q])

            where_sql = " AND ".join(clauses)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM temporal_anomaly_predictions WHERE {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM temporal_anomaly_predictions
                WHERE {where_sql}
                ORDER BY CASE WHEN anomaly_rank IS NULL THEN 1 ELSE 0 END, anomaly_rank ASC,
                         COALESCE(anomaly_score, -1.0) DESC, prediction_id ASC
                LIMIT ?
                """,
                (*params, capped_limit),
            ).fetchall()

        return {
            "run_id": active_run_id,
            "investigation_id": inv_id,
            "total": total,
            "predictions": [self._row_to_prediction(r).to_dict() for r in rows],
        }

    def get_prediction_detail(
        self,
        prediction_id: str,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        pid = (prediction_id or "").strip()
        if not pid:
            raise ValidationError("prediction_id is required.")

        with self.db.connect() as conn:
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                pred_row = conn.execute(
                    "SELECT * FROM temporal_anomaly_predictions WHERE prediction_id = ? AND investigation_id = ?",
                    (pid, inv_id),
                ).fetchone()
            else:
                pred_row = conn.execute(
                    "SELECT * FROM temporal_anomaly_predictions WHERE prediction_id = ?",
                    (pid,),
                ).fetchone()

            if pred_row is None:
                raise MLRecordNotFoundError(f"ML anomaly prediction '{pid}' not found.")

            pred = self._row_to_prediction(pred_row)
            exp_row = conn.execute(
                "SELECT * FROM ml_anomaly_explanations WHERE prediction_id = ? LIMIT 1",
                (pred.prediction_id,),
            ).fetchone()
            snap_row = conn.execute(
                """
                SELECT * FROM ml_feature_snapshots
                WHERE run_id = ? AND record_key = ?
                LIMIT 1
                """,
                (pred.run_id, pred.record_key),
            ).fetchone()
            model_row = conn.execute(
                "SELECT * FROM ml_models WHERE model_id = ?",
                (pred.model_id,),
            ).fetchone()
            corr_rows = conn.execute(
                """
                SELECT * FROM ml_forensic_correlations
                WHERE run_id = ? AND prediction_id = ?
                ORDER BY created_at ASC
                """,
                (pred.run_id, pred.prediction_id),
            ).fetchall()

        return {
            "prediction": pred.to_dict(),
            "explanation": self._row_to_explanation(exp_row).to_dict() if exp_row is not None else None,
            "feature_snapshot": self._row_to_snapshot(snap_row).to_dict() if snap_row is not None else None,
            "model": (
                self._row_to_model(model_row).to_dict(include_internal_filename=False)
                if model_row is not None
                else None
            ),
            "correlations": [self._row_to_correlation(r).to_dict() for r in corr_rows],
            "score_methodology": SCORE_METHODOLOGY_DOC,
        }

    def review_prediction(
        self,
        prediction_id: str,
        review_status: str,
        reason: str = "",
        reviewer: str = "investigator",
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        pid = (prediction_id or "").strip()
        status_clean = (review_status or "").strip()
        reason_clean = (reason or "").strip()
        reviewer_clean = (reviewer or "investigator").strip() or "investigator"

        if not pid:
            raise ValidationError("prediction_id is required.")
        if status_clean not in VALID_ML_REVIEW_STATUSES:
            raise ValidationError(
                f"Invalid review_status '{status_clean}'. Expected one of: {', '.join(VALID_ML_REVIEW_STATUSES)}."
            )
        if status_clean in {"accepted_indicator", "rejected_indicator"} and not reason_clean:
            raise ValidationError(
                f"A non-empty forensic rationale is required when setting review_status to '{status_clean}'."
            )

        now = utc_now_iso()
        with self.db.connect() as conn:
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                pred_row = conn.execute(
                    "SELECT * FROM temporal_anomaly_predictions WHERE prediction_id = ? AND investigation_id = ?",
                    (pid, inv_id),
                ).fetchone()
            else:
                pred_row = conn.execute(
                    "SELECT * FROM temporal_anomaly_predictions WHERE prediction_id = ?",
                    (pid,),
                ).fetchone()

            if pred_row is None:
                raise MLRecordNotFoundError(f"ML anomaly prediction '{pid}' not found.")

            prev_status = str(pred_row["review_status"] or "pending_review")
            target_inv_id = str(pred_row["investigation_id"])

            conn.execute(
                """
                UPDATE temporal_anomaly_predictions
                SET review_status = ?, reviewer_name = ?, reviewer_notes = ?, reviewed_at = ?
                WHERE prediction_id = ?
                """,
                (status_clean, reviewer_clean, reason_clean, now, pid),
            )

            self._log_audit(
                conn,
                target_inv_id,
                "ml_prediction_reviewed",
                f"Investigator '{reviewer_clean}' updated ML prediction {pid} review status from {prev_status} to {status_clean}.",
                reviewer_clean,
                {
                    "prediction_id": pid,
                    "previous_status": prev_status,
                    "new_status": status_clean,
                    "reason": reason_clean,
                },
            )

            updated_row = conn.execute(
                "SELECT * FROM temporal_anomaly_predictions WHERE prediction_id = ?",
                (pid,),
            ).fetchone()

        return {
            "prediction": self._row_to_prediction(updated_row).to_dict(),
            "previous_status": prev_status,
            "new_status": status_clean,
        }

    def list_models(
        self,
        investigation_id: Optional[str] = None,
        *,
        include_all_compatible: bool = False,
        limit: int = 50,
    ) -> Dict[str, Any]:
        capped_limit = max(1, min(int(limit or 50), 200))
        with self.db.connect() as conn:
            if investigation_id and not include_all_compatible:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                rows = conn.execute(
                    """
                    SELECT * FROM ml_models
                    WHERE investigation_id = ?
                    ORDER BY is_active DESC, created_at DESC
                    LIMIT ?
                    """,
                    (inv_id, capped_limit),
                ).fetchall()
            else:
                if investigation_id:
                    self._assert_investigation_exists(conn, investigation_id)
                rows = conn.execute(
                    """
                    SELECT * FROM ml_models
                    ORDER BY is_active DESC, created_at DESC
                    LIMIT ?
                    """,
                    (capped_limit,),
                ).fetchall()

        return {
            "models": [
                self._row_to_model(r).to_dict(include_internal_filename=False)
                for r in rows
            ]
        }

    def list_runs(
        self,
        investigation_id: Optional[str] = None,
        *,
        run_type: Optional[str] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        capped_limit = max(1, min(int(limit or 25), 200))
        if run_type and run_type not in VALID_ML_RUN_TYPES:
            raise ValidationError(f"Unsupported run_type '{run_type}'.")

        with self.db.connect() as conn:
            clauses: List[str] = []
            params: List[Any] = []
            if investigation_id:
                inv_id = self._assert_investigation_exists(conn, investigation_id)
                clauses.append("investigation_id = ?")
                params.append(inv_id)
            if run_type:
                clauses.append("run_type = ?")
                params.append(run_type)

            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""
                SELECT * FROM ml_analysis_runs
                {where_sql}
                ORDER BY completed_at DESC, started_at DESC
                LIMIT ?
                """,
                (*params, capped_limit),
            ).fetchall()

        return {"runs": [self._row_to_run(r).to_dict() for r in rows]}

    def get_feature_overview(
        self,
        investigation_id: Optional[str] = None,
        *,
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        catalog = [
            {
                **spec.to_dict(),
                "label": spec.name.replace("_", " ").title(),
                "scaling": spec.scaling_strategy,
            }
            for spec in FEATURE_CATALOG
        ]
        if not investigation_id:
            return {
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "catalog": catalog,
                "records_inspected": 0,
                "feature_stats": [],
            }

        with self.db.connect() as conn:
            inv_id = self._assert_investigation_exists(conn, investigation_id)
            target_run_id: Optional[str] = None
            if run_id and str(run_id).strip():
                r_row = conn.execute(
                    "SELECT run_id FROM ml_analysis_runs WHERE run_id = ? AND investigation_id = ?",
                    (str(run_id).strip(), inv_id),
                ).fetchone()
                if r_row is None:
                    raise MLRecordNotFoundError(f"ML run '{run_id}' not found.")
                target_run_id = str(r_row["run_id"])
            else:
                r_row = conn.execute(
                    """
                    SELECT run_id FROM ml_analysis_runs
                    WHERE investigation_id = ?
                    ORDER BY completed_at DESC, started_at DESC
                    LIMIT 1
                    """,
                    (inv_id,),
                ).fetchone()
                if r_row is not None:
                    target_run_id = str(r_row["run_id"])

            snapshot_rows: List[Dict[str, Any]] = []
            source_mode = "persisted_snapshot"
            if target_run_id is not None:
                s_rows = conn.execute(
                    """
                    SELECT feature_values_json, missing_flags_json, feature_coverage_ratio
                    FROM ml_feature_snapshots
                    WHERE investigation_id = ? AND run_id = ?
                    """,
                    (inv_id, target_run_id),
                ).fetchall()
                for sr in s_rows:
                    snapshot_rows.append(
                        {
                            "values": self._safe_json_loads(sr["feature_values_json"], {}),
                            "missing": self._safe_json_loads(sr["missing_flags_json"], {}),
                            "coverage": float(sr["feature_coverage_ratio"] or 0.0),
                        }
                    )
            else:
                # Non-destructive live preview extraction (no model training, no DB mutation)
                source_mode = "live_preview"
                inputs = self._load_investigation_inputs(conn, inv_id)
                ext = extract_temporal_features(
                    forensic_events=inputs["forensic_events"],
                    time_anchors=inputs["time_anchors"],
                    temporal_windows=inputs["temporal_windows"],
                    temporal_boundaries=inputs["temporal_boundaries"],
                    clock_model_segments=inputs["clock_model_segments"],
                    ntfs_correlations=inputs["ntfs_correlations"],
                )
                for rec in ext.records:
                    snapshot_rows.append(
                        {
                            "values": rec.raw_features,
                            "missing": rec.missing_flags,
                            "coverage": rec.feature_coverage_ratio,
                        }
                    )

        total_n = len(snapshot_rows)
        stats_list: List[Dict[str, Any]] = []
        for spec in catalog:
            fname = spec["name"]
            vals = sorted(
                float(row["values"][fname])
                for row in snapshot_rows
                if row["values"].get(fname) is not None
            )
            non_null = len(vals)
            missing_cnt = total_n - non_null
            if vals:
                mid = vals[non_null // 2] if non_null % 2 == 1 else 0.5 * (vals[non_null // 2 - 1] + vals[non_null // 2])
                fmin = vals[0]
                fmax = vals[-1]
            else:
                mid = None
                fmin = None
                fmax = None
            stats_list.append(
                {
                    **spec,
                    "non_null_count": non_null,
                    "missing_count": missing_cnt,
                    "coverage_ratio": round(non_null / total_n, 4) if total_n > 0 else 0.0,
                    "min_value": round(fmin, 4) if fmin is not None else None,
                    "median_value": round(mid, 4) if mid is not None else None,
                    "max_value": round(fmax, 4) if fmax is not None else None,
                }
            )

        return {
            "investigation_id": inv_id,
            "run_id": target_run_id,
            "source_mode": source_mode,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "records_inspected": total_n,
            "catalog": catalog,
            "feature_stats": stats_list,
        }

    def list_correlations(
        self,
        investigation_id: Optional[str] = None,
        *,
        run_id: Optional[str] = None,
        correlation_type: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        capped_limit = max(1, min(int(limit or 200), 1000))
        if correlation_type and correlation_type not in VALID_ML_CORRELATIONS:
            raise ValidationError(f"Unsupported correlation_type '{correlation_type}'.")

        with self.db.connect() as conn:
            if not investigation_id:
                return {"run_id": None, "correlations": [], "total": 0}
            inv_id = self._assert_investigation_exists(conn, investigation_id)
            run_row = self._resolve_prediction_run(conn, inv_id, run_id)
            if run_row is None:
                return {"run_id": None, "correlations": [], "total": 0}

            active_run_id = str(run_row["run_id"])
            clauses = ["investigation_id = ?", "run_id = ?"]
            params: List[Any] = [inv_id, active_run_id]
            if correlation_type:
                clauses.append("correlation_type = ?")
                params.append(correlation_type)

            where_sql = " AND ".join(clauses)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM ml_forensic_correlations WHERE {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM ml_forensic_correlations
                WHERE {where_sql}
                ORDER BY independent_evidence_count DESC, created_at ASC
                LIMIT ?
                """,
                (*params, capped_limit),
            ).fetchall()

        return {
            "run_id": active_run_id,
            "investigation_id": inv_id,
            "total": total,
            "correlations": [self._row_to_correlation(r).to_dict() for r in rows],
        }
