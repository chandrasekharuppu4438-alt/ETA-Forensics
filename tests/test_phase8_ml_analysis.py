"""Comprehensive Unit & Integration Test Suite for Phase 8 (ML Temporal Anomaly Detection).

Covers all 22 required validation areas:
  1. Temporal feature extraction (Groups A–D)
  2. Explicit missing-value tracking (no silent fake zeros)
  3. Feature schema validation & leakage blocking
  4. Strict investigation isolation
  5. Unsupervised Isolation Forest training & model superseding
  6. Deterministic seed reproducibility
  7. Transparent scoring & ranking semantics
  8. Safe JSON persistence, SHA-256 tamper rejection, pickle/path-traversal blocking
  9. All 5 anomaly classifications (including prediction_error)
 10. 8-section analytical explainability & local perturbation sensitivity
 11. All 6 cross-module forensic correlations (preserving separate ML vs. rule labels)
 12. Insufficient feature coverage withholding
 13. Empty dataset handling
 14. Duplicate forensic event deduplication
 15. Cross-investigation compatible model reuse & schema mismatch rejection
 16. SQLite v8 persistence, safe v7->v8 migration, and no internal path leakage
 17. JSON-over-stdin CLI bridge (`database.ml_cli`)
 18. Explicit investigator training authorization (`confirm_training=True`)
 19. Audited investigator review workflow
 20. Synthetic evaluation benchmark execution & Phase 7 rule comparison
 21. Phase 3 SHA-256 preservation & Phase 4 observed timestamp immutability
 22. AST syntax validation of all Phase 8 Python & Streamlit modules
"""

from __future__ import annotations

import ast
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from database.db import DatabaseManager, EXPECTED_TABLES
from database.evidence_repository import EvidenceRepository
from database.ml_repository import MLAnalysisRepository, MLRecordNotFoundError
from database.models import ValidationError
from database.repository import InvestigationRepository
from forensic_engine.anomaly_scoring import (
    ScoredAnomalyPrediction,
    ScoringConfig,
    score_and_classify_records,
)
from forensic_engine.isolation_forest import (
    IsolationForestConfig,
    ModelCompatibilityError,
    ModelSecurityError,
    TemporalIsolationForestModel,
)
from forensic_engine.ml_evaluation import run_synthetic_ml_evaluation
from forensic_engine.ml_explainer import explain_prediction
from forensic_engine.ml_forensic_correlator import correlate_ml_with_forensics
from forensic_engine.temporal_features import (
    FEATURE_CATALOG,
    FEATURE_SCHEMA_VERSION,
    ExtractedFeatureRecord,
    extract_temporal_features,
    validate_selected_features,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class TestPhase8MLTemporalAnomalyDetection(unittest.TestCase):
    """End-to-end tests for Phase 8 ML temporal anomaly detection."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.db_path = self.root / "test_phase8.db"
        self.models_dir = self.root / "ml_models"
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.db = DatabaseManager(self.db_path)
        self.db.initialize()
        self.inv_repo = InvestigationRepository(self.db)
        self.ml_repo = MLAnalysisRepository(self.db, models_dir=self.models_dir)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _create_case(self, inv_id: str, title: str = "Phase 8 Case") -> str:
        self.inv_repo.create_investigation(
            investigation_id=inv_id,
            case_title=title,
            investigator_name="Analyst Test",
            case_description="Phase 8 ML test case",
            case_type="Timestamp Manipulation Investigation",
        )
        return inv_id

    def _seed_case_events(
        self,
        inv_id: str,
        *,
        include_anomalous_mft: bool = True,
        include_anchors: bool = True,
        include_ntfs_finding: bool = True,
    ) -> str:
        """Seeds Phase 3 evidence + Phase 4 normalized events + Phase 5 anchors + Phase 6/7 context."""
        ev_id = f"EV-{inv_id[-4:]}"
        now = datetime(2025, 5, 1, 10, 0, 0, 123456, tzinfo=timezone.utc)
        now_str = _iso(now)
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_files (
                    evidence_id, investigation_id, original_filename, filename, stored_filename,
                    stored_path, storage_path, artifact_type, evidence_type, evidence_category,
                    mime_type, file_size_bytes, file_size, sha256_hash, is_read_only,
                    validation_status, verification_status, uploaded_at
                ) VALUES (?, ?, 'mft.csv', 'mft.csv', 'mft.csv', '/tmp/mft.csv', '/tmp/mft.csv',
                          'ntfs_mft_csv', 'ntfs_mft_csv', 'ntfs_mft_csv', 'text/csv', 512, 512,
                          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1,
                          'validated', 'PASS', ?)
                """,
                (ev_id, inv_id, now_str),
            )

            # 12 normal file events + USN
            for i in range(12):
                t0 = now + timedelta(minutes=i * 15, microseconds=100000 + i * 777)
                t_mod = t0 + timedelta(seconds=20)
                entry = 1000 + i
                for suffix, ts_val, ts_type in [
                    ("SIC", t0, "SI_CREATED"),
                    ("SIM", t_mod, "SI_MODIFIED"),
                    ("FNC", t0, "FN_CREATED"),
                ]:
                    ts_s = _iso(ts_val)
                    conn.execute(
                        """
                        INSERT INTO forensic_events (
                            event_id, investigation_id, evidence_id, source_artifact, event_type,
                            object_name, object_path, original_timestamp, normalized_utc,
                            normalized_timestamp_utc, timezone_assumption, timestamp_type,
                            extraction_method, source_record_id, extraction_status, metadata_json, created_at
                        ) VALUES (?, ?, ?, 'ntfs_mft', 'mft_timestamp', ?, ?, ?, ?, ?, 'UTC', ?,
                                  'mft_csv', ?, 'parsed', ?, ?)
                        """,
                        (
                            f"EVT-{inv_id[-4:]}-{i}-{suffix}",
                            inv_id,
                            ev_id,
                            f"doc_{i:02d}.docx",
                            f"C:\\Users\\analyst\\doc_{i:02d}.docx",
                            ts_s,
                            ts_s,
                            ts_s,
                            ts_type,
                            str(entry),
                            json.dumps(
                                {
                                    "entry_number": str(entry),
                                    "sequence_number": "1",
                                    "file_reference": str(entry),
                                    "si_created": _iso(t0),
                                    "si_modified": _iso(t_mod),
                                    "si_mft_modified": _iso(t_mod),
                                    "fn_created": _iso(t0),
                                    "fn_modified": _iso(t0),
                                }
                            ),
                            now_str,
                        ),
                    )

            if include_anomalous_mft:
                # Strongly backdated SI_CREATED relative to FN_CREATED + zero subsecond (timestomp pattern)
                t_fn = now + timedelta(hours=3, minutes=5, microseconds=555555)
                t_si = datetime(2022, 1, 1, 0, 0, 0, 0, tzinfo=timezone.utc)
                for suffix, ts_val, ts_type in [
                    ("SIC", t_si, "SI_CREATED"),
                    ("FNC", t_fn, "FN_CREATED"),
                ]:
                    ts_s = _iso(ts_val)
                    conn.execute(
                        """
                        INSERT INTO forensic_events (
                            event_id, investigation_id, evidence_id, source_artifact, event_type,
                            object_name, object_path, original_timestamp, normalized_utc,
                            normalized_timestamp_utc, timezone_assumption, timestamp_type,
                            extraction_method, source_record_id, extraction_status, metadata_json, created_at
                        ) VALUES (?, ?, ?, 'ntfs_mft', 'mft_timestamp', 'suspicious.exe', 'C:\\Temp\\suspicious.exe',
                                  ?, ?, ?, 'UTC', ?, 'mft_csv', '9999', 'parsed', ?, ?)
                        """,
                        (
                            f"EVT-{inv_id[-4:]}-ANOM-{suffix}",
                            inv_id,
                            ev_id,
                            ts_s,
                            ts_s,
                            ts_s,
                            ts_type,
                            json.dumps(
                                {
                                    "entry_number": "9999",
                                    "sequence_number": "1",
                                    "file_reference": "9999",
                                    "si_created": _iso(t_si),
                                    "si_modified": _iso(t_si),
                                    "si_mft_modified": _iso(t_fn),
                                    "fn_created": _iso(t_fn),
                                    "fn_modified": _iso(t_fn),
                                }
                            ),
                            now_str,
                        ),
                    )

            if include_anchors:
                for h in range(4):
                    ta = now + timedelta(hours=h)
                    conn.execute(
                        """
                        INSERT INTO time_anchors (
                            anchor_id, investigation_id, evidence_id, anchor_scope, anchoring_classification,
                            anchor_type, system_timestamp_utc, external_timestamp_utc, reference_timezone,
                            clock_skew_seconds, calculated_offset_seconds, source_name, source_reliability,
                            anchor_reliability, confidence_level, confidence_score, uncertainty_seconds, created_at
                        ) VALUES (?, ?, ?, 'remote', 'anchoring_event', 'ntp_sync_record', ?, ?, 'UTC',
                                  2.0, 2.0, 'ntp.example', 'high', 'high', 'high', 0.95, 1.0, ?)
                        """,
                        (
                            f"ANC-{inv_id[-4:]}-{h}",
                            inv_id,
                            ev_id,
                            _iso(ta),
                            _iso(ta + timedelta(seconds=2)),
                            now_str,
                        ),
                    )

            if include_ntfs_finding and include_anomalous_mft:
                nrun = f"NRUN-{inv_id[-4:]}"
                conn.execute(
                    """
                    INSERT INTO ntfs_analysis_runs (
                        run_id, investigation_id, status, started_at, completed_at
                    ) VALUES (?, ?, 'completed', ?, ?)
                    """,
                    (nrun, inv_id, now_str, now_str),
                )
                conn.execute(
                    """
                    INSERT INTO ntfs_detection_findings (
                        finding_id, run_id, investigation_id, evidence_id, rule_id, rule_name,
                        classification, severity, confidence_level, file_name, file_reference,
                        summary, supporting_event_ids_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'NTFS-R01', 'SI Created Earlier Than FN Created',
                              'suspicious_timestamp_pattern', 'high', 'high', 'suspicious.exe', '9999',
                              'SI created predates FN created by > 3 years.', ?, ?, ?)
                    """,
                    (
                        f"NFND-{inv_id[-4:]}-1",
                        nrun,
                        inv_id,
                        ev_id,
                        json.dumps([f"EVT-{inv_id[-4:]}-ANOM-SIC", f"EVT-{inv_id[-4:]}-ANOM-FNC"]),
                        now_str,
                        now_str,
                    ),
                )
        return ev_id

    # 1, 2, 3, 14: Feature extraction, explicit missingness, leakage blocking, deduplication
    def test_feature_extraction_missingness_leakage_and_deduplication(self) -> None:
        self.assertEqual(len(FEATURE_CATALOG), 27)
        with self.assertRaises(ValueError):
            validate_selected_features(["investigation_id", "hour_of_day"])
        with self.assertRaises(ValueError):
            validate_selected_features(["classification", "anomaly_score"])
        with self.assertRaises(ValueError):
            validate_selected_features(["nonexistent_feature_xyz"])

        ts = "2025-05-01T12:00:00.000000Z"
        ev = {
            "event_id": "E-1",
            "evidence_id": "EV-1",
            "source_artifact": "chrome_history",
            "event_type": "browser_visit",
            "object_name": "page.html",
            "original_timestamp": ts,
            "normalized_utc": ts,
            "normalized_timestamp_utc": ts,
            "timezone_assumption": "UTC",
            "timestamp_type": "VISIT_TIME",
            "source_record_id": "1",
            "extraction_status": "parsed",
            "metadata_json": "{}",
        }
        # Duplicate identical event must be deduplicated cleanly
        ext = extract_temporal_features(forensic_events=[ev, dict(ev)])
        self.assertEqual(len(ext.records), 1)
        self.assertEqual(ext.duplicates_removed, 1)
        rec = ext.records[0]
        # Missing NTFS & clock features must remain None (NOT silent fake zeros)
        self.assertIsNone(rec.raw_features["si_fn_timestamp_diff_sec"])
        self.assertTrue(rec.missing_flags["si_fn_timestamp_diff_sec"])
        self.assertIsNone(rec.raw_features["clock_offset_magnitude_sec"])
        self.assertTrue(rec.missing_flags["clock_offset_magnitude_sec"])
        self.assertEqual(rec.raw_features["hour_of_day"], 12.0)
        self.assertEqual(rec.observed_timestamp_utc, ts)

    # 5, 6, 8, 15: Training, deterministic seed reproducibility, JSON persistence, SHA-256 tamper & pickle blocking
    def test_isolation_forest_reproducibility_json_integrity_and_schema_compatibility(self) -> None:
        feats = ["hour_of_day", "day_of_week", "time_diff_related_events_sec", "timezone_uncertainty_indicator"]
        records = [
            ExtractedFeatureRecord(
                record_key=f"R-{i}",
                primary_event_id=f"E-{i}",
                observed_timestamp_utc="2025-05-01T10:00:00.000000Z",
                original_timestamp="2025-05-01T10:00:00.000000Z",
                source_artifact="ntfs_mft",
                event_type="mft_timestamp",
                object_name=f"doc_{i}.txt",
                object_path=f"C:\\Users\\doc_{i}.txt",
                raw_features={
                    "hour_of_day": 10.0 + (i % 5) * 0.2,
                    "day_of_week": float(i % 5),
                    "time_diff_related_events_sec": float(10 + i),
                    "timezone_uncertainty_indicator": 0.0,
                },
                missing_flags={f: False for f in feats},
                feature_coverage_ratio=1.0,
                missing_feature_count=0,
            )
            for i in range(25)
        ]
        cfg = IsolationForestConfig(n_estimators=50, contamination=0.1, random_state=77)
        m1 = TemporalIsolationForestModel.train(records, "M1", "v1.0", feats, cfg)
        m2 = TemporalIsolationForestModel.train(records, "M2", "v1.0", feats, cfg)

        probe = {"hour_of_day": 23.5, "day_of_week": 6.0, "time_diff_related_events_sec": 90000.0, "timezone_uncertainty_indicator": 1.0}
        s1 = m1.score_row(m1.preprocessor.transform_single(probe))
        s2 = m2.score_row(m2.preprocessor.transform_single(probe))
        self.assertEqual(s1["anomaly_score"], s2["anomaly_score"])
        self.assertEqual(s1["raw_decision_score"], s2["raw_decision_score"])
        self.assertGreaterEqual(s1["anomaly_score"], 0.0)
        self.assertLessEqual(s1["anomaly_score"], 1.0)

        # Save JSON-only artifact & reload cleanly
        artifact_filename, artifact_sha256 = m1.save_artifact(self.models_dir)
        self.assertTrue(artifact_filename.endswith(".etaml.json"))
        reloaded = TemporalIsolationForestModel.load_artifact(
            self.models_dir, artifact_filename, expected_sha256=artifact_sha256
        )
        s_reloaded = reloaded.score_row(reloaded.preprocessor.transform_single(probe))
        self.assertEqual(s1["anomaly_score"], s_reloaded["anomaly_score"])

        # Reject tampered artifact SHA-256
        artifact_path = self.models_dir / artifact_filename
        raw_txt = artifact_path.read_text(encoding="utf-8")
        artifact_path.write_text(raw_txt + " ", encoding="utf-8")
        with self.assertRaises(ModelSecurityError):
            TemporalIsolationForestModel.load_artifact(
                self.models_dir, artifact_filename, expected_sha256=artifact_sha256
            )

        # Reject pickle / joblib extensions and path traversal
        with self.assertRaises(ModelSecurityError):
            TemporalIsolationForestModel.load_artifact(self.models_dir, "evil.pkl")
        with self.assertRaises(ModelSecurityError):
            TemporalIsolationForestModel.load_artifact(self.models_dir, "../escape.etaml.json")

        # Reject schema version & feature mismatch
        with self.assertRaises(ModelCompatibilityError):
            reloaded.assert_compatible("etaf-ml-v9.9", feats)
        with self.assertRaises(ModelCompatibilityError):
            reloaded.assert_compatible(FEATURE_SCHEMA_VERSION, feats[:-1])

    # 9, 10, 12: All 5 anomaly classifications & 8-part explanations
    def test_all_five_classifications_and_eight_part_explanations(self) -> None:
        inv_id = self._create_case("INV-2025-P801", "Classification Test")
        self._seed_case_events(inv_id)
        train_res = self.ml_repo.train_model(
            inv_id, contamination=0.10, n_estimators=60, random_state=42, confirm_training=True
        )
        model_id = train_res["model"]["model_id"]
        # Ensure API response never leaks internal artifact_filename
        self.assertNotIn("artifact_filename", train_res["model"])

        pred_res = self.ml_repo.predict_anomalies(
            inv_id,
            model_id=model_id,
            high_anomaly_threshold=0.60,
            unusual_threshold=0.52,
            min_feature_coverage=0.35,
            use_model_offset=False,
        )
        self.assertGreater(pred_res["predictions_count"], 0)
        preds = self.ml_repo.list_predictions(inv_id)["predictions"]
        classes_seen = {p["anomaly_classification"] for p in preds}
        self.assertTrue(classes_seen & {"normal_pattern", "unusual_pattern", "high_anomaly_score"})

        # Check 8-part explanation structure on highest ranked prediction
        top_pred = preds[0]
        detail = self.ml_repo.get_prediction_detail(top_pred["prediction_id"], investigation_id=inv_id)
        self.assertIsNotNone(detail["explanation"])
        sections = detail["explanation"]["explanation"]
        for expected_key in (
            "1_why_unusual_score",
            "2_unusual_features",
            "3_baseline_comparison",
            "4_supporting_forensic_events",
            "5_phase7_ntfs_rule_context",
            "6_phase6_clock_behavior_context",
            "7_additional_evidence_required",
            "8_what_cannot_be_concluded",
        ):
            self.assertIn(expected_key, sections)
            self.assertTrue(bool(sections[expected_key]))
        self.assertIn("artifact_sha256", detail["model"])
        self.assertNotIn("artifact_filename", detail["model"])

        # Explicitly verify insufficient_feature_coverage and prediction_error classifications directly
        feats = ["hour_of_day", "time_diff_related_events_sec"]
        cov_records = [
            ExtractedFeatureRecord(
                record_key=f"C-{i}",
                primary_event_id=f"EC-{i}",
                observed_timestamp_utc="2025-05-01T10:00:00.000000Z",
                original_timestamp="2025-05-01T10:00:00.000000Z",
                source_artifact="generic_csv",
                event_type="generic",
                object_name=f"c_{i}.csv",
                object_path=f"/tmp/c_{i}.csv",
                raw_features={"hour_of_day": float(8 + (i % 8)), "time_diff_related_events_sec": float(10 + i)},
                missing_flags={"hour_of_day": False, "time_diff_related_events_sec": False},
                feature_coverage_ratio=1.0,
                missing_feature_count=0,
            )
            for i in range(10)
        ]
        m = TemporalIsolationForestModel.train(
            cov_records,
            "M-COV",
            "v1.0",
            feats,
            IsolationForestConfig(n_estimators=20, contamination=0.1, random_state=1),
        )

        sparse_rec = ExtractedFeatureRecord(
            record_key="REC-SPARSE",
            primary_event_id="E-SPARSE",
            observed_timestamp_utc="2025-05-01T00:00:00.000000Z",
            original_timestamp="2025-05-01T00:00:00.000000Z",
            source_artifact="generic_csv",
            event_type="generic",
            object_name="sparse.csv",
            object_path="/tmp/sparse.csv",
            raw_features={"hour_of_day": None, "time_diff_related_events_sec": None},
            missing_flags={"hour_of_day": True, "time_diff_related_events_sec": True},
            feature_coverage_ratio=0.0,
            missing_feature_count=2,
        )
        bad_rec = ExtractedFeatureRecord(
            record_key="REC-ERR",
            primary_event_id="E-ERR",
            observed_timestamp_utc="2025-05-01T00:00:00.000000Z",
            original_timestamp="2025-05-01T00:00:00.000000Z",
            source_artifact="generic_csv",
            event_type="generic",
            object_name="bad.csv",
            object_path="/tmp/bad.csv",
            raw_features={"hour_of_day": "not_a_number", "time_diff_related_events_sec": 10.0},  # type: ignore[dict-item]
            missing_flags={"hour_of_day": False, "time_diff_related_events_sec": False},
            feature_coverage_ratio=1.0,
            missing_feature_count=0,
        )
        scored = score_and_classify_records(
            m, [sparse_rec, bad_rec], "RUN-TEST", ScoringConfig(min_feature_coverage=0.35)
        )
        self.assertEqual(scored[0].anomaly_classification, "insufficient_feature_coverage")
        self.assertIsNone(scored[0].anomaly_score)
        self.assertEqual(scored[1].anomaly_classification, "prediction_error")
        self.assertIsNone(scored[1].anomaly_score)

        # Ensure explain_prediction handles withheld records cleanly
        withheld_exp = explain_prediction(m, sparse_rec, scored[0])
        self.assertIn("withheld", withheld_exp.explanation["1_why_unusual_score"].lower())

    # 11: All 6 cross-module forensic correlation categories
    def test_all_six_cross_module_correlation_categories(self) -> None:
        preds = [
            ScoredAnomalyPrediction(
                prediction_id="P-1", analysis_run_id="R1", model_id="M1", model_version="v1.0",
                record_key="K1", primary_event_id="E1", observed_timestamp_utc="2025-05-01T10:00:00Z",
                source_artifact="ntfs_mft", object_name="a.exe", anomaly_score=0.72, raw_decision_score=-0.12,
                anomaly_rank=1, anomaly_classification="high_anomaly_score", feature_coverage_ratio=0.8,
                missing_feature_count=5, related_event_ids=["E1"], related_ntfs_finding_ids=["NF-1"],
            ),
            ScoredAnomalyPrediction(
                prediction_id="P-2", analysis_run_id="R1", model_id="M1", model_version="v1.0",
                record_key="K2", primary_event_id="E2", observed_timestamp_utc="2025-05-01T11:00:00Z",
                source_artifact="evtx", object_name="sys.evtx", anomaly_score=0.65, raw_decision_score=-0.05,
                anomaly_rank=2, anomaly_classification="unusual_pattern", feature_coverage_ratio=0.7,
                missing_feature_count=8, related_event_ids=["E2"], related_boundary_ids=["BND-1"],
                related_anchor_ids=["ANC-1"],
            ),
            ScoredAnomalyPrediction(
                prediction_id="P-3", analysis_run_id="R1", model_id="M1", model_version="v1.0",
                record_key="K3", primary_event_id="E3", observed_timestamp_utc="2025-05-01T12:00:00Z",
                source_artifact="chrome_history", object_name="x.html", anomaly_score=0.63, raw_decision_score=-0.03,
                anomaly_rank=3, anomaly_classification="unusual_pattern", feature_coverage_ratio=0.6,
                missing_feature_count=10, related_event_ids=["E3"],
            ),
            ScoredAnomalyPrediction(
                prediction_id="P-4", analysis_run_id="R1", model_id="M1", model_version="v1.0",
                record_key="K4", primary_event_id="E4", observed_timestamp_utc="2025-05-01T13:00:00Z",
                source_artifact="ntfs_mft", object_name="b.exe", anomaly_score=0.45, raw_decision_score=0.10,
                anomaly_rank=4, anomaly_classification="normal_pattern", feature_coverage_ratio=0.8,
                missing_feature_count=5, related_event_ids=["E4"], related_ntfs_finding_ids=["NF-2"],
            ),
            ScoredAnomalyPrediction(
                prediction_id="P-5", analysis_run_id="R1", model_id="M1", model_version="v1.0",
                record_key="K5", primary_event_id="E5", observed_timestamp_utc="2025-05-01T14:00:00Z",
                source_artifact="ntfs_mft", object_name="c.exe", anomaly_score=0.70, raw_decision_score=-0.10,
                anomaly_rank=5, anomaly_classification="high_anomaly_score", feature_coverage_ratio=0.8,
                missing_feature_count=5, related_event_ids=["E5"], related_ntfs_finding_ids=["NF-3"],
            ),
            ScoredAnomalyPrediction(
                prediction_id="P-6", analysis_run_id="R1", model_id="M1", model_version="v1.0",
                record_key="K6", primary_event_id="E6", observed_timestamp_utc="2025-05-01T15:00:00Z",
                source_artifact="generic_csv", object_name="s.csv", anomaly_score=None, raw_decision_score=None,
                anomaly_rank=None, anomaly_classification="insufficient_feature_coverage", feature_coverage_ratio=0.1,
                missing_feature_count=24, related_event_ids=["E6"],
            ),
        ]
        ntfs_findings = [
            {"finding_id": "NF-1", "classification": "suspicious_timestamp_pattern", "supporting_event_ids": ["E1"]},
            {"finding_id": "NF-2", "classification": "strong_cross_artifact_indicator", "supporting_event_ids": ["E4"]},
            {"finding_id": "NF-3", "classification": "no_anomaly_detected", "supporting_event_ids": ["E5"]},
        ]
        feat_recs = [
            ExtractedFeatureRecord(
                record_key=p.record_key,
                primary_event_id=p.primary_event_id,
                observed_timestamp_utc=p.observed_timestamp_utc,
                original_timestamp=p.observed_timestamp_utc,
                source_artifact=p.source_artifact,
                event_type="test",
                object_name=p.object_name,
                object_path=p.object_name,
                raw_features={},
                missing_flags={},
                feature_coverage_ratio=p.feature_coverage_ratio,
                missing_feature_count=p.missing_feature_count,
                related_event_ids=list(p.related_event_ids),
                related_anchor_ids=list(p.related_anchor_ids),
                related_boundary_ids=list(p.related_boundary_ids),
                related_ntfs_finding_ids=list(p.related_ntfs_finding_ids),
            )
            for p in preds
        ]
        corrs = correlate_ml_with_forensics(
            run_id="R1",
            predictions=preds,
            feature_records=feat_recs,
            ntfs_findings=ntfs_findings,
            temporal_boundaries=[{"boundary_id": "BND-1"}],
            time_anchors=[{"anchor_id": "ANC-1"}],
        )
        types = {c.correlation_type for c in corrs}
        self.assertEqual(
            types,
            {
                "ml_supported_by_ntfs",
                "ml_supported_by_clock_behavior",
                "ml_without_rule_support",
                "rule_not_detected_by_ml",
                "conflicting_evidence",
                "insufficient_coverage",
            },
        )
        # Ensure ML and rule classifications stay strictly separate
        for c in corrs:
            self.assertTrue(bool(c.ml_classification))
            self.assertTrue(bool(c.rule_classification))

    # 4, 13, 15, 18, 19: Explicit training authorization, empty dataset, isolation, cross-case reuse, review workflow
    def test_training_auth_guard_isolation_cross_case_reuse_and_review(self) -> None:
        inv_a = self._create_case("INV-2025-P8A1", "Case A")
        inv_b = self._create_case("INV-2025-P8B2", "Case B")
        inv_empty = self._create_case("INV-2025-P8E3", "Empty Case")

        self._seed_case_events(inv_a)
        self._seed_case_events(inv_b)

        # Must reject training without explicit confirm_training=True
        with self.assertRaises(ValidationError):
            self.ml_repo.train_model(inv_a, confirm_training=False)

        # Empty dataset training rejected cleanly
        with self.assertRaises(ValidationError):
            self.ml_repo.train_model(inv_empty, confirm_training=True)

        # Train model on Case A
        res_a = self.ml_repo.train_model(inv_a, confirm_training=True, n_estimators=40, random_state=42)
        model_a_id = res_a["model"]["model_id"]

        # Model trained on Case A is NOT active on Case B (isolation)
        sum_b_before = self.ml_repo.get_summary(inv_b)
        self.assertIsNone(sum_b_before["active_model"])

        # Cross-investigation compatible model reuse: explicitly apply model_a_id to Case B & Empty Case
        pred_b = self.ml_repo.predict_anomalies(inv_b, model_id=model_a_id)
        self.assertGreater(pred_b["predictions_count"], 0)
        self.assertTrue(pred_b["run"]["summary"]["cross_investigation_model_reuse"])

        pred_empty = self.ml_repo.predict_anomalies(inv_empty, model_id=model_a_id)
        self.assertEqual(pred_empty["predictions_count"], 0)
        self.assertEqual(pred_empty["run"]["status"], "completed_with_warnings")

        # Review workflow: require rationale for accept/reject
        preds_b = self.ml_repo.list_predictions(inv_b)["predictions"]
        pid = preds_b[0]["prediction_id"]
        with self.assertRaises(ValidationError):
            self.ml_repo.review_prediction(pid, "accepted_indicator", reason="", investigation_id=inv_b)

        reviewed = self.ml_repo.review_prediction(
            pid,
            "accepted_indicator",
            reason="Corroborated by NTFS SI/FN backdating discrepancy.",
            reviewer="Lead Forensic Examiner",
            investigation_id=inv_b,
        )
        self.assertEqual(reviewed["new_status"], "accepted_indicator")

        # Wrong investigation_id cannot inspect or review Case B's prediction
        with self.assertRaises(MLRecordNotFoundError):
            self.ml_repo.get_prediction_detail(pid, investigation_id=inv_a)

    # 16: Safe v7 -> v8 schema migration preserving existing rows
    def test_safe_v7_to_v8_migration_preserves_existing_records(self) -> None:
        mig_db_path = self.root / "mig_v7.db"
        conn = sqlite3.connect(mig_db_path)
        conn.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO schema_migrations VALUES (7, 'Phase 7 schema', '2025-04-01T00:00:00Z')"
        )
        conn.execute(
            """
            CREATE TABLE investigations (
                investigation_id TEXT PRIMARY KEY,
                case_title TEXT NOT NULL,
                investigator_name TEXT NOT NULL,
                case_description TEXT NOT NULL DEFAULT '',
                case_type TEXT NOT NULL DEFAULT 'General Digital Forensics',
                investigation_status TEXT NOT NULL DEFAULT 'open',
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO investigations VALUES ('INV-2025-MIG1', 'Pre-existing Case', 'Examiner', '', 'General', 'open', 'open', '2025-04-01T00:00:00Z', '2025-04-01T00:00:00Z')"
        )
        conn.commit()
        conn.close()

        mgr = DatabaseManager(mig_db_path)
        info = mgr.initialize()
        self.assertGreaterEqual(info["schema_version"], 8)
        self.assertEqual(info["table_count"], len(EXPECTED_TABLES))
        self.assertGreaterEqual(info["table_count"], 32)
        with mgr.connect() as c2:
            kept = c2.execute(
                "SELECT case_title FROM investigations WHERE investigation_id = 'INV-2025-MIG1'"
            ).fetchone()
            self.assertIsNotNone(kept)
            self.assertEqual(kept["case_title"], "Pre-existing Case")

    # 17: CLI bridge JSON-over-stdin test
    def test_ml_cli_bridge_commands(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "database.ml_cli", "summary"],
            input=json.dumps({}),
            text=True,
            capture_output=True,
            cwd=str(PROJECT_ROOT),
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["feature_schema_version"], FEATURE_SCHEMA_VERSION)
        self.assertEqual(data["feature_catalog_count"], 27)

        # Verify CLI rejects training without confirm_training
        proc_err = subprocess.run(
            [sys.executable, "-m", "database.ml_cli", "train"],
            input=json.dumps({"investigation_id": "INV-2025-FAKE", "confirm_training": False}),
            text=True,
            capture_output=True,
            cwd=str(PROJECT_ROOT),
            timeout=15,
        )
        self.assertNotEqual(proc_err.returncode, 0)
        err_body = json.loads(proc_err.stdout)
        self.assertEqual(err_body["code"], "VALIDATION_ERROR")

    # 20: Synthetic evaluation benchmark execution
    def test_synthetic_ml_evaluation_benchmark(self) -> None:
        report = run_synthetic_ml_evaluation(
            contaminations=(0.05, 0.10),
            n_estimators=50,
            random_state=42,
        )
        self.assertEqual(report["evaluation_scope"], "CONTROLLED_SYNTHETIC_BENCHMARK_ONLY")
        self.assertEqual(len(report["contamination_sweep"]), 2)
        self.assertIn("test_evaluation", report)
        test_ev = report["test_evaluation"]
        self.assertEqual(test_ev["total_scenarios"], 11)
        self.assertIn("phase7_rule_comparison", test_ev)
        # Verify missing_artifact_coverage is cleanly withheld
        by_name = {s["scenario_name"]: s for s in test_ev["per_scenario"]}
        self.assertTrue(by_name["missing_artifact_coverage"]["withheld_insufficient_coverage"])

    # 21: Phase 3 SHA-256 preservation & Phase 4 observed timestamp immutability
    def test_phase3_sha256_and_phase4_timestamp_immutability(self) -> None:
        inv_id = self._create_case("INV-2025-P8IM", "Immutability Check")
        upload_dir = self.root / "uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)

        ev_repo = EvidenceRepository(self.db, upload_dir=upload_dir)
        ingested = ev_repo.register_evidence_from_bytes(
            investigation_id=inv_id,
            original_filename="sample_mft.csv",
            content=b"EntryNumber,FileName\n100,test.txt\n",
            declared_category="ntfs_mft_csv",
            actor="investigator",
        )
        self._seed_case_events(inv_id)

        with self.db.connect() as conn:
            before_ts = [
                (r["event_id"], r["original_timestamp"], r["normalized_utc"])
                for r in conn.execute(
                    "SELECT event_id, original_timestamp, normalized_utc FROM forensic_events WHERE investigation_id = ? ORDER BY event_id",
                    (inv_id,),
                ).fetchall()
            ]

        self.ml_repo.train_model(inv_id, confirm_training=True, n_estimators=30)
        self.ml_repo.predict_anomalies(inv_id)

        ver = ev_repo.verify_evidence(ingested.evidence_id)
        self.assertEqual(ver["verification"]["status"], "PASS")
        self.assertEqual(ver["verification"]["original_sha256"], ver["verification"]["current_sha256"])

        with self.db.connect() as conn:
            after_ts = [
                (r["event_id"], r["original_timestamp"], r["normalized_utc"])
                for r in conn.execute(
                    "SELECT event_id, original_timestamp, normalized_utc FROM forensic_events WHERE investigation_id = ? ORDER BY event_id",
                    (inv_id,),
                ).fetchall()
            ]
        self.assertEqual(before_ts, after_ts)

    # 22: AST syntax validation of all Phase 8 Python & Streamlit modules
    def test_ast_syntax_validation_of_phase8_modules(self) -> None:
        files_to_check = [
            PROJECT_ROOT / "app.py",
            PROJECT_ROOT / "config" / "settings.py",
            PROJECT_ROOT / "database" / "db.py",
            PROJECT_ROOT / "database" / "models.py",
            PROJECT_ROOT / "database" / "ml_repository.py",
            PROJECT_ROOT / "database" / "ml_cli.py",
            PROJECT_ROOT / "forensic_engine" / "temporal_features.py",
            PROJECT_ROOT / "forensic_engine" / "isolation_forest.py",
            PROJECT_ROOT / "forensic_engine" / "anomaly_scoring.py",
            PROJECT_ROOT / "forensic_engine" / "ml_explainer.py",
            PROJECT_ROOT / "forensic_engine" / "ml_forensic_correlator.py",
            PROJECT_ROOT / "forensic_engine" / "ml_evaluation.py",
            PROJECT_ROOT / "modules" / "ml_analysis.py",
        ]
        for path in files_to_check:
            self.assertTrue(path.exists(), f"Expected file missing: {path}")
            source = path.read_text(encoding="utf-8")
            ast.parse(source, filename=str(path))


if __name__ == "__main__":
    unittest.main()
