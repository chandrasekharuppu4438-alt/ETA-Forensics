"""Phase 12 Automated Forensic Report Generation test suite."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from config.settings import AppSettings
from database.db import DatabaseManager
from database.models import (
    REPORT_DISCLAIMER_TEXT,
    ReportNotFoundError,
    ReportSecurityError,
    ValidationError,
    utc_now_iso,
)
from database.report_repository import ReportRepository
from database.repository import InvestigationRepository
from reporting.report_exporter import neutralize_csv_cell
from reporting.report_integrity import resolve_confined_report_path


class Phase12ForensicReportsTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "eta_test.db"
        self.reports_dir = self.root / "reports"
        self.settings = AppSettings(
            data_dir=self.root,
            db_path=self.db_path,
            upload_dir=self.root / "uploads",
            processed_dir=self.root / "processed",
            ml_models_dir=self.root / "processed" / "ml_models",
            synthetic_dir=self.root / "synthetic",
            knowledge_base_dir=self.root / "kb",
            knowledge_docs_dir=self.root / "kb" / "docs",
            rag_index_dir=self.root / "processed" / "rag_index",
            reports_dir=self.reports_dir,
        )
        self.settings.ensure_directories()
        self.db_manager = DatabaseManager(db_path=self.db_path, schema_version=12)
        self.db_manager.initialize()
        self.inv_repo = InvestigationRepository(db=self.db_manager)
        self.rep_repo = ReportRepository(db_manager=self.db_manager, settings=self.settings)

        self.inv_a = self.inv_repo.create_investigation(
            case_title="Case Alpha <script>alert(1)</script>",
            investigator_name="Alice Examiner",
            case_type="Timestamp Manipulation Investigation",
            case_description="Investigate suspected NTFS timestomping.",
        )
        self.inv_b = self.inv_repo.create_investigation(
            case_title="Case Beta Isolated",
            investigator_name="Bob Examiner",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_full_case_data(self, inv_id: str) -> None:
        now = utc_now_iso()
        with self.db_manager.connect() as conn:
            # Phase 3 Evidence + Verification
            conn.execute(
                """
                INSERT INTO evidence_files (
                    evidence_id, investigation_id, original_filename, filename, stored_filename,
                    stored_path, storage_path, artifact_type, evidence_type, evidence_category,
                    file_size_bytes, file_size, sha256_hash, validation_status, verification_status,
                    uploaded_at, verification_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "EV-001",
                    inv_id,
                    "=CMD|' /C calc'!A0_mft.csv",
                    "=CMD|' /C calc'!A0_mft.csv",
                    "ev001.csv",
                    "C:\\secret\\server\\uploads\\ev001.csv",
                    "C:\\secret\\server\\uploads\\ev001.csv",
                    "ntfs_mft_csv",
                    "ntfs_mft_csv",
                    "ntfs_mft_csv",
                    2048,
                    2048,
                    "a" * 64,
                    "validated",
                    "verified",
                    now,
                    1,
                ),
            )
            conn.execute(
                """
                INSERT INTO evidence_verifications (
                    evidence_id, investigation_id, expected_sha256,
                    computed_sha256, status, verified_by, verified_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("EV-001", inv_id, "a" * 64, "a" * 64, "PASS", "Alice", now, "OK"),
            )

            # Phase 4 Extraction & Events (including Chrome cookie with secret to test stripping)
            conn.execute(
                """
                INSERT INTO extraction_runs (
                    run_id, investigation_id, evidence_id, parser_name, status,
                    events_extracted, warnings_json, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("EXT-001", inv_id, "EV-001", "mft_parser", "completed", 2, "[]", now, now),
            )
            conn.execute(
                """
                INSERT INTO forensic_events (
                    event_id, investigation_id, evidence_id, source_artifact, event_type,
                    original_timestamp, normalized_utc, timestamp_type, extraction_method,
                    raw_payload_json, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "EVT-COOKIE-1",
                    inv_id,
                    "EV-001",
                    "chrome_cookies_sqlite",
                    "cookie_created",
                    "2026-01-01T10:00:00Z",
                    "2026-01-01T10:00:00Z",
                    "creation",
                    "chrome_parser",
                    json.dumps({"host_key": "example.com", "encrypted_value": "TOP_SECRET_BLOB"}),
                    json.dumps({"host_key": "example.com", "encrypted_value": "TOP_SECRET_BLOB"}),
                    now,
                ),
            )

            # Phase 5 Time Anchors
            conn.execute(
                """
                INSERT INTO time_anchors (
                    anchor_id, investigation_id, evidence_id, anchor_scope, anchoring_classification,
                    anchor_type, reference_source, external_timestamp_utc, system_timestamp_utc,
                    reference_timezone, clock_skew_seconds, calculated_offset_seconds,
                    source_name, source_reliability, anchor_reliability, confidence_score,
                    uncertainty_seconds, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "ANC-001",
                    inv_id,
                    "EV-001",
                    "remote",
                    "anchoring_event",
                    "ntp_sync_record",
                    "time.windows.com",
                    "2026-01-01T12:00:00Z",
                    "2026-01-01T11:59:00Z",
                    "UTC",
                    60.0,
                    60.0,
                    "W32Time",
                    "high",
                    "high",
                    0.95,
                    0.5,
                    now,
                ),
            )

            # Phase 6 Temporal Run & Clock Model Segment
            conn.execute(
                """
                INSERT INTO temporal_analysis_runs (
                    run_id, investigation_id, window_duration_seconds, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                ("TRUN-001", inv_id, 3600.0, now, now),
            )
            conn.execute(
                """
                INSERT INTO clock_model_segments (
                    segment_id, investigation_id, run_id, segment_index,
                    segment_start_utc, segment_end_utc, segment_type, base_offset_seconds,
                    drift_rate_sec_per_day, uncertainty_seconds, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "SEG-001",
                    inv_id,
                    "TRUN-001",
                    1,
                    "2026-01-01T00:00:00Z",
                    "2026-01-02T00:00:00Z",
                    "constant_offset",
                    60.0,
                    0.1,
                    1.0,
                    now,
                ),
            )

            # Phase 7 NTFS Run & Finding
            conn.execute(
                """
                INSERT INTO ntfs_analysis_runs (
                    run_id, investigation_id, status, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                ("NRUN-001", inv_id, "completed", now, now),
            )
            conn.execute(
                """
                INSERT INTO ntfs_detection_findings (
                    finding_id, investigation_id, run_id, rule_id, rule_name, file_name,
                    classification, severity, timestamps_compared_json,
                    summary, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "NTFS-F-001",
                    inv_id,
                    "NRUN-001",
                    "NTFS-001",
                    "SI precedes FN",
                    "payload.exe",
                    "suspicious_timestamp_pattern",
                    "high",
                    json.dumps({"si_created_utc": "2025-01-01T00:00:00Z", "fn_created_utc": "2026-01-01T12:00:00Z"}),
                    "$SI Created precedes $FN Created",
                    now,
                    now,
                ),
            )

            # Phase 8 ML Run, Model & Prediction
            conn.execute(
                """
                INSERT INTO ml_analysis_runs (
                    run_id, investigation_id, run_type, status, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("MLR-001", inv_id, "prediction", "completed", now, now),
            )
            conn.execute(
                """
                INSERT INTO ml_models (
                    model_id, investigation_id, training_run_id, model_version, backend,
                    config_json, training_sample_count, feature_schema_version,
                    artifact_filename, artifact_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "MLM-001",
                    inv_id,
                    "MLR-001",
                    "1.0",
                    "pure_python_liu2008",
                    json.dumps({"contamination": 0.05}),
                    100,
                    "etaf-ml-v1.0",
                    "m.etaml.json",
                    "c" * 64,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO temporal_anomaly_predictions (
                    prediction_id, investigation_id, run_id, model_id, model_version,
                    record_key, primary_event_id, anomaly_score, anomaly_classification,
                    review_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("MLP-001", inv_id, "MLR-001", "MLM-001", "1.0", "rk-1", "EVT-COOKIE-1", 0.78, "unusual_pattern", "pending_review", now),
            )

            # Phase 9 Timeline Snapshot & Event
            conn.execute(
                """
                INSERT INTO timeline_snapshots (
                    investigation_id, source_fingerprint, event_count, built_at
                ) VALUES (?, ?, ?, ?)
                """,
                (inv_id, "fp-1", 1, now),
            )
            conn.execute(
                """
                INSERT INTO timeline_events_cache (
                    timeline_event_id, investigation_id, source_type, source_artifact,
                    source_evidence_id, event_type, observed_timestamp_utc,
                    estimated_corrected_timestamp_utc, timestamp_status,
                    anomaly_classification, object_name, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "TL-001",
                    inv_id,
                    "forensic_event",
                    "ntfs_mft_csv",
                    "EV-001",
                    "mft_si_fn_mismatch",
                    "2026-01-01T11:59:00Z",
                    "2026-01-01T12:00:00Z",
                    "estimated",
                    "unusual_pattern",
                    "payload.exe",
                    now,
                ),
            )

            # Phase 10 Knowledge Doc (valid) + Phase 11 AI Explanation (with 1 valid + 1 fake citation)
            conn.execute(
                """
                INSERT INTO knowledge_documents (
                    document_id, document_title, original_filename, file_format,
                    category_slug, verification_status, index_status,
                    file_size_bytes, sha256_hash, storage_path, ingestion_timestamp,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("KDOC-VALID", "NTFS Forensics Guide", "guide.txt", "txt", "ntfs", "verified_authoritative", "indexed", 100, "b" * 64, "k.txt", now, now, now),
            )
            cites = [
                {"document_id": "KDOC-VALID", "citation_code": "KDOC-VALID", "section_title": "Timestomping", "excerpt": "SI/FN rules."},
                {"document_id": "KDOC-FAKE-999", "citation_code": "FAKE", "section_title": "Fake", "excerpt": "Hallucinated"},
            ]
            conn.execute(
                """
                INSERT INTO ai_investigation_explanations (
                    explanation_id, investigation_id, question_text, question_category,
                    generation_mode, model_used, knowledge_citations_json,
                    explanation_structure_json, review_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "AIX-001",
                    inv_id,
                    "Why does SI precede FN?",
                    "ntfs_analysis",
                    "local_deterministic",
                    "local_deterministic_explainer",
                    json.dumps(cites),
                    json.dumps({"bounded_conclusion": {"content": "Advisory: SI precedes FN; corroborate with USN."}}),
                    "pending_review",
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO ai_recommendations (
                    recommendation_id, investigation_id, gap_code, category,
                    priority, title, rationale, suggested_action, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "REC-001",
                    inv_id,
                    "GAP-USN",
                    "ntfs",
                    "high",
                    "Acquire $UsnJrnl",
                    "Corroborates $SI updates",
                    "Extract $J from volume",
                    "open",
                    now,
                ),
            )

    def test_01_schema_v12_and_v11_preservation(self) -> None:
        v11_db = self.root / "v11_legacy.db"
        mgr11 = DatabaseManager(db_path=v11_db, schema_version=11)
        mgr11.initialize()
        inv11 = InvestigationRepository(db=mgr11).create_investigation(
            case_title="Legacy v11 Case",
            investigator_name="Legacy Examiner",
        )
        mgr12 = DatabaseManager(db_path=v11_db, schema_version=12)
        info = mgr12.initialize()
        self.assertEqual(info["schema_version"], 12)
        for tbl in (
            "forensic_reports",
            "forensic_report_sections",
            "forensic_report_generations",
            "forensic_report_integrity",
            "forensic_report_reviews",
            "forensic_report_exports",
        ):
            self.assertIn(tbl, info["tables"])

        with mgr12.connect() as conn:
            row = conn.execute(
                "SELECT case_title FROM investigations WHERE investigation_id = ?",
                (inv11.investigation_id,),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["case_title"], "Legacy v11 Case")

    def test_02_missing_evidence_allowed_and_flagged(self) -> None:
        val = self.rep_repo.validate_report(self.inv_b.investigation_id)
        self.assertTrue(val["validation"]["can_generate"])
        self.assertIn("evidence_inventory", val["validation"]["missing_sections"])

        details = self.rep_repo.generate_report(
            investigation_id=self.inv_b.investigation_id,
            export_formats=["pdf", "html"],
        )
        self.assertEqual(details["report"]["version_number"], 1)
        self.assertEqual(details["report"]["review_status"], "pending")
        self.assertIn("evidence_inventory", details["report"]["missing_sections"])

    def test_03_full_report_generation_exports_security_and_citations(self) -> None:
        inv_id = self.inv_a.investigation_id
        self._seed_full_case_data(inv_id)

        preview = self.rep_repo.preview_report(inv_id)
        doc = preview["report_document"]
        html_prev = preview["html_preview"]

        # Cookie secret stripped & server path redacted
        self.assertNotIn("TOP_SECRET_BLOB", json.dumps(doc))
        self.assertNotIn("C:\\secret\\server", json.dumps(doc))
        # XSS escaped in HTML
        self.assertNotIn("<script>alert(1)</script>", html_prev)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_prev)
        # Only validated RAG citation included
        rag_refs = doc["sections"]["rag_knowledge_references"]["data"]["references"]
        self.assertEqual(len(rag_refs), 1)
        self.assertEqual(rag_refs[0]["knowledge_source_id"], "KDOC-VALID")
        # Observed vs estimated timestamps separate
        tl_ev = doc["sections"]["timeline_reconstruction"]["data"]["events"][0]
        self.assertEqual(tl_ev["observed_timestamp_utc"], "2026-01-01T11:59:00Z")
        self.assertEqual(tl_ev["estimated_corrected_timestamp_utc"], "2026-01-01T12:00:00Z")
        # Mandatory disclaimer
        self.assertEqual(doc["disclaimer"], REPORT_DISCLAIMER_TEXT)

        # Generate PDF, HTML, CSV
        details = self.rep_repo.generate_report(
            investigation_id=inv_id,
            export_formats=["pdf", "html", "csv"],
            generated_by="Alice Examiner",
        )
        rep_id = details["report"]["report_id"]

        pdf_info = self.rep_repo.get_download_info(rep_id, "pdf", investigation_id=inv_id)
        pdf_bytes = Path(pdf_info["resolved_path"]).read_bytes()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

        csv_info = self.rep_repo.get_download_info(
            rep_id, "csv", csv_section="evidence_inventory", investigation_id=inv_id
        )
        csv_text = Path(csv_info["resolved_path"]).read_text(encoding="utf-8")
        # CSV formula injection neutralized
        self.assertIn("'=CMD|' /C calc'!A0_mft.csv", csv_text)

    def test_04_integrity_verification_and_tamper_detection(self) -> None:
        inv_id = self.inv_a.investigation_id
        self._seed_full_case_data(inv_id)
        details = self.rep_repo.generate_report(inv_id, export_formats=["html"])
        rep_id = details["report"]["report_id"]

        ok_res = self.rep_repo.verify_report_integrity(rep_id, investigation_id=inv_id)
        self.assertEqual(ok_res["overall_status"], "PASS")
        self.assertFalse(ok_res["tamper_detected"])

        # Tamper with HTML file on disk
        html_info = self.rep_repo.get_download_info(rep_id, "html", investigation_id=inv_id)
        Path(html_info["resolved_path"]).write_text("TAMPERED", encoding="utf-8")

        fail_res = self.rep_repo.verify_report_integrity(rep_id, investigation_id=inv_id)
        self.assertEqual(fail_res["overall_status"], "FAIL")
        self.assertTrue(fail_res["tamper_detected"])
        self.assertEqual(fail_res["report_status"], "tampered")

    def test_05_version_history_review_and_isolation(self) -> None:
        inv_id = self.inv_a.investigation_id
        r1 = self.rep_repo.generate_report(inv_id, export_formats=["html"])
        r2 = self.rep_repo.generate_report(inv_id, export_formats=["html"])
        self.assertEqual(r1["report"]["version_number"], 1)
        self.assertEqual(r2["report"]["version_number"], 2)

        listed = self.rep_repo.list_reports(inv_id)
        self.assertEqual(listed["total"], 2)

        # Cross-case isolation
        with self.assertRaises(ReportSecurityError):
            self.rep_repo.get_report_details(
                r1["report"]["report_id"], investigation_id=self.inv_b.investigation_id
            )

        # Path traversal protection
        with self.assertRaises(ReportSecurityError):
            resolve_confined_report_path(self.reports_dir, "../../etc/passwd")

        # Investigator review
        rev = self.rep_repo.submit_review(
            report_id=r2["report"]["report_id"],
            review_status="needs_corroboration",
            reviewer_name="Alice Examiner",
            rationale="Need $UsnJrnl corroboration.",
            accepted_findings=["NTFS-F-001"],
            investigation_id=inv_id,
        )
        self.assertEqual(rev["review_status"], "needs_corroboration")

        # Invalid format / review status
        with self.assertRaises(ValidationError):
            self.rep_repo.generate_report(inv_id, export_formats=["exe"])
        with self.assertRaises(ValidationError):
            self.rep_repo.submit_review(r2["report"]["report_id"], "auto_approved", "Bot")

        # CSV neutralization edge cases
        self.assertEqual(neutralize_csv_cell("=1+1"), "'=1+1")
        self.assertEqual(neutralize_csv_cell(" +SUM(A1)"), "' +SUM(A1)")
        self.assertEqual(neutralize_csv_cell("@cmd"), "'@cmd")
        self.assertEqual(neutralize_csv_cell("-2+3"), "'-2+3")


if __name__ == "__main__":
    unittest.main()
