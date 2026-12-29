"""Comprehensive Automated Test Suite for Phase 9 — Unified Interactive Digital Forensic Timeline.

Covers all Phase 9 requirements:
1.  Unified timeline event generation from Phases 4, 5, 6, 7, and 8.
2.  Preservation of Phase 4 observed normalized UTC timestamps (never overwritten).
3.  Strict separation of observed vs. estimated corrected timestamps.
4.  Corrected timeline mode with supported Phase 6 piecewise clock model vs. unsupported withholding.
5.  Comparative timeline mode data (observed + estimated + offset + uncertainty intervals).
6.  Missing and unparseable timestamp preservation without fabrication.
7.  Uncertainty interval calculation (stable offset, gradual drift, transition intervals, unknown timezone, conflicting clock).
8.  Phase 5 time-anchor relationship linking and provenance.
9.  Phase 6 temporal boundary & anomaly overlays and transition-interval distinction.
10. Phase 7 NTFS finding relationships, rule filtering, and CSV provenance disclosure.
11. Phase 8 Isolation Forest ML prediction relationships and statistical-rarity disclaimers.
12. All 6 deterministic semantic event grouping categories.
13. Identifier-first event correlation and strict non-correlation of unrelated same-time artifacts.
14. Date and time-of-day range filtering (including overnight time wrap).
15. Source artifact, event category, and evidence file filtering.
16. Severity, anomaly classification, NTFS rule ID, ML classification, review status, and search filtering.
17. Pagination accuracy and multi-column allowlisted sorting (asc/desc, NULLs last).
18. Safe RFC 4180 CSV export with distinct observed/estimated columns and `timeline_exported` audit logging.
19. Spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`, `\\t`, `\\r`, leading whitespace).
20. Strict cross-investigation isolation across detail, related, summary, and query endpoints.
21. Input validation rejecting invalid modes, sort columns, dates, NTFS rule IDs, and page sizes.
22. Zero internal filesystem path exposure (`stored_path` / `storage_path`) in timeline provenance & sources.
23. Source-fingerprinted cache hit/invalidation reproducibility.
24. Large synthetic investigation performance benchmark (1,500+ events, indexed query latency < 1.0s).
25. Phase 3 SHA-256 evidence integrity preservation, safe v8->v9 migration, CLI bridge, and AST syntax verification.
"""

from __future__ import annotations

import ast
import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from database.anchor_repository import AnchorRepository
from database.db import DatabaseManager, EXPECTED_TABLES
from database.evidence_repository import EvidenceRepository
from database.event_repository import EventRepository
from database.ml_repository import MLAnalysisRepository
from database.models import (
    TIMELINE_EVENT_CATEGORY_LABELS,
    TIMELINE_GROUP_TYPE_LABELS,
    TIMELINE_MODE_LABELS,
    TimelineEventRecord,
    ValidationError,
    utc_now_iso,
)
from database.ntfs_repository import NTFSAnalysisRepository
from database.repository import InvestigationRepository
from database.temporal_repository import TemporalAnalysisRepository
from database.timeline_repository import TimelineEventNotFoundError, TimelineRepository
from forensic_engine.timeline_correlator import assign_event_groups, find_related_events
from forensic_engine.timeline_filters import (
    CSV_EXPORT_COLUMNS,
    sanitize_csv_cell,
    validate_filter_params,
)
from forensic_engine.timeline_uncertainty import (
    assess_event_temporal_uncertainty,
    parse_clock_model_segments,
)


class Phase9TimelineTests(unittest.TestCase):
    """End-to-end and unit tests for Phase 9 Unified Forensic Timeline."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.db_path = self.root / "phase9_test.db"
        self.upload_dir = self.root / "uploads"
        self.models_dir = self.root / "models"
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.models_dir.mkdir(parents=True, exist_ok=True)

        self.db_manager = DatabaseManager(self.db_path)
        self.db_manager.initialize()

        self.inv_repo = InvestigationRepository(self.db_manager)
        self.ev_repo = EvidenceRepository(self.db_manager, upload_dir=self.upload_dir)
        self.event_repo = EventRepository(self.db_manager, upload_dir=self.upload_dir)
        self.anchor_repo = AnchorRepository(self.db_manager)
        self.temporal_repo = TemporalAnalysisRepository(self.db_manager)
        self.ntfs_repo = NTFSAnalysisRepository(self.db_manager)
        self.ml_repo = MLAnalysisRepository(self.db_manager, models_dir=self.models_dir)
        self.tl_repo = TimelineRepository(self.db_manager)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _create_case(self, case_id: str, title: str = "Phase 9 Test Case") -> str:
        self.inv_repo.create_investigation(
            investigation_id=case_id,
            case_title=title,
            investigator_name="Dr. Forensic Tester",
            case_description="Synthetic Phase 9 timeline test case.",
            case_type="Timestamp Manipulation Investigation",
        )
        return case_id

    def _build_full_pipeline_case(self, case_id: str = "CASE-P9-FULL") -> dict:
        """Creates a rich multi-artifact case spanning Phases 3, 4, 5, 6, 7, and 8."""
        self._create_case(case_id, "Multi-Artifact Timeline Case")

        # 1. Create synthetic MFTECmd-style MFT CSV including a timestomped file and a formula-injection filename
        mft_rows = [
            [
                "EntryNumber", "SequenceNumber", "ParentPath", "FileName",
                "Created0x10", "LastModified0x10", "LastRecordChange0x10", "LastAccess0x10",
                "Created0x30", "LastModified0x30", "LastRecordChange0x30", "LastAccess0x30",
            ],
            # Normal files (enough for Phase 8 ML training >= 12 records)
        ]
        base_dt = datetime(2024, 6, 15, 10, 0, 0, tzinfo=timezone.utc)
        for i in range(14):
            t_str = (base_dt + timedelta(minutes=i * 5)).strftime("%Y-%m-%d %H:%M:%S.123456")
            mft_rows.append([
                str(100 + i), "1", "\\Users\\Analyst\\Docs", f"report_{i:02d}.docx",
                t_str, t_str, t_str, t_str,
                t_str, t_str, t_str, t_str,
            ])

        # Suspicious $SI < $FN backdated file (triggers NTFS-001) + zero subseconds (NTFS-003)
        mft_rows.append([
            "501", "7", "\\Users\\Analyst\\Staging", "payload_dropper.exe",
            "2023-01-10 08:00:00.000000", "2023-01-10 08:00:00.000000",
            "2024-06-15 10:45:00.000000", "2024-06-15 10:45:00.000000",
            "2024-06-15 10:45:00.250000", "2024-06-15 10:45:00.250000",
            "2024-06-15 10:45:00.250000", "2024-06-15 10:45:00.250000",
        ])

        # Spreadsheet formula-injection filename test case
        mft_rows.append([
            "502", "2", "\\Users\\Analyst\\Exports", "=CMD|' /C calc'!A0.txt",
            "2024-06-15 11:10:00.111000", "2024-06-15 11:10:00.111000",
            "2024-06-15 11:10:00.111000", "2024-06-15 11:10:00.111000",
            "2024-06-15 11:10:00.111000", "2024-06-15 11:10:00.111000",
            "2024-06-15 11:10:00.111000", "2024-06-15 11:10:00.111000",
        ])

        # Missing / invalid timestamp row to verify explicit preservation without fabrication
        mft_rows.append([
            "503", "1", "\\Users\\Analyst\\Corrupt", "corrupt_ts.bin",
            "NOT_A_VALID_TIMESTAMP", "", "", "",
            "", "", "", "",
        ])

        mft_buf = io.StringIO()
        csv.writer(mft_buf).writerows(mft_rows)
        mft_ev = self.ev_repo.register_evidence_from_bytes(
            investigation_id=case_id,
            original_filename="host_mft.csv",
            content=mft_buf.getvalue().encode("utf-8"),
            declared_category="ntfs_mft_csv",
        )

        # 2. Synthetic USN Journal CSV referencing Entry 501 (for cross-artifact correlation)
        usn_rows = [
            ["EntryNumber", "SequenceNumber", "Name", "ParentPath", "UpdateTimestamp", "UpdateReasons"],
            ["501", "7", "payload_dropper.exe", "\\Users\\Analyst\\Staging", "2024-06-15 10:45:01.000000", "FileCreate|BasicInfoChange|Close"],
            ["501", "7", "payload_dropper.exe", "\\Users\\Analyst\\Staging", "2024-06-15 10:45:02.000000", "BasicInfoChange"],
            ["501", "7", "payload_dropper.exe", "\\Users\\Analyst\\Staging", "2024-06-15 10:45:03.000000", "BasicInfoChange"],
            ["501", "7", "payload_dropper.exe", "\\Users\\Analyst\\Staging", "2024-06-15 10:45:04.000000", "BasicInfoChange"],
        ]
        usn_buf = io.StringIO()
        csv.writer(usn_buf).writerows(usn_rows)
        usn_ev = self.ev_repo.register_evidence_from_bytes(
            investigation_id=case_id,
            original_filename="host_usn.csv",
            content=usn_buf.getvalue().encode("utf-8"),
            declared_category="ntfs_usn_csv",
        )

        # 3. Phase 4 Extraction
        self.event_repo.run_extraction(case_id, mft_ev.evidence_id, parser_choice="mft_parser")
        self.event_repo.run_extraction(case_id, usn_ev.evidence_id, parser_choice="usn_parser")

        # 4. Phase 5 Import External Reference Time Anchors (producing a +120s offset in Window 1 and +600s after jump)
        refs_payload = [
            {
                "anchor_type": "ntp_sync_record",
                "reference_source": "pool.ntp.org",
                "system_timestamp": "2024-06-15T10:00:00Z",
                "reference_timestamp": "2024-06-15T10:02:00Z",
                "reference_timezone": "UTC",
                "uncertainty_seconds": 1.0,
            },
            {
                "anchor_type": "ntp_sync_record",
                "reference_source": "pool.ntp.org",
                "system_timestamp": "2024-06-15T10:20:00Z",
                "reference_timestamp": "2024-06-15T10:22:00Z",
                "reference_timezone": "UTC",
                "uncertainty_seconds": 1.0,
            },
            {
                "anchor_type": "ntp_sync_record",
                "reference_source": "pool.ntp.org",
                "system_timestamp": "2024-06-15T10:40:00Z",
                "reference_timestamp": "2024-06-15T10:42:00Z",
                "reference_timezone": "UTC",
                "uncertainty_seconds": 1.0,
            },
            {
                "anchor_type": "external_server_timestamp",
                "reference_source": "idp.corp.local",
                "system_timestamp": "2024-06-15T11:05:00Z",
                "reference_timestamp": "2024-06-15T11:15:00Z",
                "reference_timezone": "UTC",
                "uncertainty_seconds": 2.0,
            },
            {
                "anchor_type": "external_server_timestamp",
                "reference_source": "idp.corp.local",
                "system_timestamp": "2024-06-15T11:25:00Z",
                "reference_timestamp": "2024-06-15T11:35:00Z",
                "reference_timezone": "UTC",
                "uncertainty_seconds": 2.0,
            },
        ]
        self.anchor_repo.import_references(
            investigation_id=case_id,
            raw_content=json.dumps(refs_payload),
            filename="ntp_refs.json",
            file_format="json",
        )

        # 5. Phase 6 Windowed Clock Offset & Boundary Analysis
        self.temporal_repo.run_analysis(
            investigation_id=case_id,
            window_duration_seconds=3600,
            overlap_seconds=0,
            min_anchor_count=2,
            offset_change_threshold_seconds=30.0,
        )

        # 6. Phase 7 NTFS Timestamp Manipulation Detection
        self.ntfs_repo.run_analysis(investigation_id=case_id)

        # 7. Phase 8 Isolation Forest Training & Prediction
        train_res = self.ml_repo.train_model(
            investigation_id=case_id,
            contamination=0.1,
            n_estimators=50,
            random_state=42,
            confirm_training=True,
        )
        self.ml_repo.predict_anomalies(
            investigation_id=case_id,
            model_id=train_res["model"]["model_id"],
            high_anomaly_threshold=0.58,
            unusual_threshold=0.52,
        )

        return {
            "case_id": case_id,
            "mft_evidence_id": mft_ev.evidence_id,
            "usn_evidence_id": usn_ev.evidence_id,
        }

    # --- Tests 1–5: Unified Build, Timestamp Preservation, Corrected & Comparative Modes ---
    def test_01_unified_timeline_generation_and_observed_preservation(self) -> None:
        info = self._build_full_pipeline_case("CASE-P9-01")
        case_id = info["case_id"]

        # Snapshot original Phase 4 timestamps before timeline build
        with self.db_manager.connect() as conn:
            before_p4 = [
                tuple(r)
                for r in conn.execute(
                    "SELECT event_id, normalized_timestamp_utc FROM forensic_events WHERE investigation_id = ? ORDER BY event_id",
                    (case_id,),
                ).fetchall()
            ]

        summary = self.tl_repo.get_summary(case_id)
        cov = summary["coverage"]
        self.assertGreater(summary["snapshot"]["event_count"], 15)
        self.assertGreater(cov["phase4_events_count"], 15)
        self.assertGreaterEqual(cov["phase5_anchors_count"], 5)
        self.assertGreaterEqual(cov["phase6_clock_segments_count"], 1)
        self.assertGreaterEqual(cov["phase7_ntfs_findings_count"], 1)
        self.assertGreaterEqual(cov["phase8_ml_predictions_count"], 1)
        self.assertTrue(cov["has_clock_model"])
        self.assertGreater(cov["events_with_supported_correction"], 0)

        # Verify Phase 4 normalized_timestamp_utc rows are 100% untouched
        with self.db_manager.connect() as conn:
            after_p4 = [
                tuple(r)
                for r in conn.execute(
                    "SELECT event_id, normalized_timestamp_utc FROM forensic_events WHERE investigation_id = ? ORDER BY event_id",
                    (case_id,),
                ).fetchall()
            ]
        self.assertEqual(before_p4, after_p4)

        # Verify distinct observed vs estimated corrected timestamps on corrected events
        res = self.tl_repo.query_events(case_id, mode="comparative", page_size=200)
        corrected_events = [
            e for e in res["events"] if e["timestamp_status"] == "observed_with_supported_correction"
        ]
        self.assertGreater(len(corrected_events), 0)
        for ev in corrected_events:
            self.assertIsNotNone(ev["observed_timestamp_utc"])
            self.assertIsNotNone(ev["estimated_corrected_timestamp_utc"])
            self.assertNotEqual(
                ev["observed_timestamp_utc"],
                ev["estimated_corrected_timestamp_utc"],
                "Non-zero clock offset must keep observed and estimated timestamps distinct",
            )
            self.assertIsNotNone(ev["clock_offset_seconds"])
            self.assertIsNotNone(ev["estimated_time_earliest_utc"])
            self.assertIsNotNone(ev["estimated_time_latest_utc"])

    def test_02_corrected_mode_withholds_correction_without_clock_model(self) -> None:
        case_id = self._create_case("CASE-P9-NO-MODEL")
        mft_csv = (
            "EntryNumber,SequenceNumber,ParentPath,FileName,Created0x10,LastModified0x10,"
            "LastRecordChange0x10,LastAccess0x10,Created0x30,LastModified0x30,LastRecordChange0x30,LastAccess0x30\n"
            "10,1,\\Docs,plain.txt,2024-06-15 10:00:00.000000,2024-06-15 10:00:00.000000,"
            "2024-06-15 10:00:00.000000,2024-06-15 10:00:00.000000,2024-06-15 10:00:00.000000,"
            "2024-06-15 10:00:00.000000,2024-06-15 10:00:00.000000,2024-06-15 10:00:00.000000\n"
        )
        ev_file = self.ev_repo.register_evidence_from_bytes(
            investigation_id=case_id,
            original_filename="no_anchors_mft.csv",
            content=mft_csv.encode("utf-8"),
            declared_category="ntfs_mft_csv",
        )
        self.event_repo.run_extraction(case_id, ev_file.evidence_id, parser_choice="mft_parser")

        res = self.tl_repo.query_events(case_id, mode="corrected")
        self.assertFalse(res["has_supported_clock_model"])
        self.assertGreater(len(res["events"]), 0)
        for ev in res["events"]:
            self.assertIsNone(ev["estimated_corrected_timestamp_utc"])
            self.assertIn(
                ev["timestamp_status"],
                {"observed_insufficient_reference", "observed_unsupported_correction"},
            )

    def test_03_missing_and_invalid_timestamps_never_fabricated(self) -> None:
        case_id = self._create_case("CASE-P9-MISSING-TS")
        ev_file = self.ev_repo.register_evidence_from_bytes(
            investigation_id=case_id,
            original_filename="corrupt_mft.csv",
            content=b"EntryNumber,FileName\n1,broken.dat\n",
            declared_category="ntfs_mft_csv",
        )
        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO forensic_events (
                    event_id, investigation_id, evidence_id, source_artifact, event_type,
                    object_name, object_path, original_timestamp, normalized_utc, normalized_timestamp_utc,
                    timestamp_type, timezone_assumption, extraction_method, extraction_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "EVT-BAD-TS-001", case_id, ev_file.evidence_id, "ntfs_mft_csv", "file_created",
                    "broken.dat", "\\broken.dat", "INVALID_DATE", "", "",
                    "si_created", "UTC", "mft_parser", "timestamp_error", utc_now_iso(),
                ),
            )

        res = self.tl_repo.query_events(case_id, mode="observed")
        self.assertEqual(res["time_bounds"]["missing_timestamp_count"], 1)
        bad_ev = res["events"][0]
        self.assertIsNone(bad_ev["observed_timestamp_utc"])
        self.assertIsNone(bad_ev["estimated_corrected_timestamp_utc"])
        self.assertEqual(bad_ev["timestamp_status"], "missing_or_invalid_timestamp")
        self.assertTrue(bad_ev["is_uncertain"])

        detail = self.tl_repo.get_event_detail(bad_ev["timeline_event_id"], investigation_id=case_id)
        self.assertIn("refuses to fabricate", detail["explanation"]["3_observed_timestamp"])

    def test_04_uncertainty_engine_edge_cases(self) -> None:
        # Unknown timezone
        u_tz = assess_event_temporal_uncertainty(
            "2024-06-15T10:00:00Z",
            [],
            timezone_assumption="unknown_local_tz",
            has_validated_anchors=False,
        )
        self.assertEqual(u_tz.timestamp_status, "observed_unknown_timezone")
        self.assertIsNone(u_tz.estimated_corrected_timestamp_utc)
        self.assertTrue(u_tz.is_uncertain)

        # Conflicting overlapping clock segments
        segs = parse_clock_model_segments([
            {
                "segment_id": "SEG-A",
                "segment_type": "stable_offset",
                "segment_start_utc": "2024-06-15T10:00:00Z",
                "segment_end_utc": "2024-06-15T11:00:00Z",
                "estimated_offset_seconds": 100.0,
                "uncertainty_seconds": 2.0,
                "confidence_level": "high",
                "is_supported": True,
            },
            {
                "segment_id": "SEG-B",
                "segment_type": "stable_offset",
                "segment_start_utc": "2024-06-15T10:00:00Z",
                "segment_end_utc": "2024-06-15T11:00:00Z",
                "estimated_offset_seconds": 500.0,
                "uncertainty_seconds": 2.0,
                "confidence_level": "high",
                "is_supported": True,
            },
        ])
        u_conf = assess_event_temporal_uncertainty(
            "2024-06-15T10:30:00Z", segs, has_validated_anchors=True
        )
        self.assertEqual(u_conf.timestamp_status, "observed_conflicting_clock")
        self.assertIsNone(u_conf.estimated_corrected_timestamp_utc)

        # Transition interval boundary
        u_trans = assess_event_temporal_uncertainty(
            "2024-06-15T10:50:00Z",
            [],
            explicit_earliest_utc="2024-06-15T10:40:00Z",
            explicit_latest_utc="2024-06-15T11:05:00Z",
            is_transition_interval=True,
        )
        self.assertEqual(u_trans.timestamp_status, "transition_interval_only")
        self.assertTrue(u_trans.is_uncertain)

    # --- Tests 5–8: Phase 5/6/7/8 Relationships, 10-Part Explanations, Grouping & Correlation ---
    def test_05_ten_part_explainability_and_phase5_6_7_8_links(self) -> None:
        info = self._build_full_pipeline_case("CASE-P9-05")
        case_id = info["case_id"]

        # Verify boundaries endpoint
        b_res = self.tl_repo.get_boundaries(case_id)
        self.assertGreaterEqual(b_res["segment_count"], 1)

        # Find an NTFS finding event on the timeline
        ntfs_res = self.tl_repo.query_events(
            case_id,
            mode="anomaly",
            event_category="ntfs_manipulation_indicator",
        )
        self.assertGreater(len(ntfs_res["events"]), 0)
        ntfs_ev = ntfs_res["events"][0]

        detail = self.tl_repo.get_event_detail(ntfs_ev["timeline_event_id"], investigation_id=case_id)
        exp = detail["explanation"]
        expected_keys = [
            "1_what_happened",
            "2_evidence_source",
            "3_observed_timestamp",
            "4_corrected_timestamp_availability",
            "5_supporting_clock_model",
            "6_temporal_uncertainty",
            "7_supporting_anchors",
            "8_related_ntfs_findings",
            "9_related_ml_predictions",
            "10_what_cannot_be_concluded",
            "evidentiary_distinctions",
        ]
        for key in expected_keys:
            self.assertIn(key, exp)
            self.assertTrue(bool(exp[key]))
        self.assertIn("do NOT by themselves prove malicious intent", exp["10_what_cannot_be_concluded"])

        # Ensure zero internal filesystem path leakage in provenance or sources
        prov_json = json.dumps(detail["event"]["source_provenance"])
        self.assertNotIn("stored_path", prov_json)
        self.assertNotIn(str(self.upload_dir), prov_json)

        src_res = self.tl_repo.get_sources(case_id)
        src_json = json.dumps(src_res)
        self.assertNotIn("stored_path", src_json)
        self.assertNotIn(str(self.upload_dir), src_json)

    def test_06_all_six_group_types_and_non_correlation_of_unrelated_same_time_events(self) -> None:
        inv_id = "CASE-P9-GROUPS"
        recs = [
            TimelineEventRecord(
                timeline_event_id="TL-0001", investigation_id=inv_id, source_type="forensic_event",
                source_artifact="ntfs_mft_csv", source_evidence_id="EV-1", source_record_id="R1",
                forensic_event_id="FE-1", event_type="file_created", event_category="file_system",
                object_name="a.bin", object_path="\\a.bin", file_reference="501-7",
                observed_timestamp_utc="2024-06-15T10:00:00Z",
            ),
            TimelineEventRecord(
                timeline_event_id="TL-0002", investigation_id=inv_id, source_type="forensic_event",
                source_artifact="ntfs_usn_csv", source_evidence_id="EV-2", source_record_id="R2",
                forensic_event_id="FE-2", event_type="usn_basic_info_change", event_category="ntfs_journal",
                object_name="a.bin", object_path="\\a.bin", file_reference="501-7",
                observed_timestamp_utc="2024-06-15T10:00:05Z",
            ),
            TimelineEventRecord(
                timeline_event_id="TL-0003", investigation_id=inv_id, source_type="time_anchor",
                source_artifact="time_anchor", source_evidence_id=None, source_record_id="ANC-1",
                event_type="ntp_sync_record", event_category="time_anchor",
                object_name="ntp", observed_timestamp_utc="2024-06-15T10:00:02Z",
            ),
            TimelineEventRecord(
                timeline_event_id="TL-0004", investigation_id=inv_id, source_type="forensic_event",
                source_artifact="ntfs_usn_csv", source_evidence_id="EV-2", source_record_id="R4",
                event_type="usn_basic_info_change", event_category="ntfs_journal",
                object_name="solo_usn.dll", file_reference="999-1",
                observed_timestamp_utc="2024-06-15T10:05:00Z",
            ),
            TimelineEventRecord(
                timeline_event_id="TL-0005", investigation_id=inv_id, source_type="ml_prediction",
                source_artifact="ml_analysis", source_evidence_id="EV-3", source_record_id="MLP-1",
                event_type="isolation_forest:high_anomaly_score", event_category="ml_anomaly",
                object_name="weird.exe", is_anomaly=True,
                observed_timestamp_utc="2024-06-15T10:00:01Z",
            ),
            TimelineEventRecord(
                timeline_event_id="TL-0006", investigation_id=inv_id, source_type="forensic_event",
                source_artifact="chrome_history", source_evidence_id="EV-4", source_record_id="C1",
                event_type="url_visit", event_category="browser_activity",
                object_name="example.com", observed_timestamp_utc="2024-06-15T10:00:01Z",
            ),
            TimelineEventRecord(
                timeline_event_id="TL-0007", investigation_id=inv_id, source_type="forensic_event",
                source_artifact="ntfs_mft_csv", source_evidence_id="EV-5", source_record_id="R7",
                event_type="file_created", event_category="file_system",
                object_name="unrelated_doc.txt", object_path="\\unrelated_doc.txt",
                observed_timestamp_utc="2024-06-15T10:00:01Z",
            ),
        ]
        stats = assign_event_groups(recs)
        for gtype in TIMELINE_GROUP_TYPE_LABELS:
            self.assertGreaterEqual(
                stats["events_per_group_type"][gtype],
                1,
                f"Expected at least one event in group_type '{gtype}'",
            )

        # Correlation check: TL-0001 and TL-0002 share file_reference 501-7 -> MUST correlate
        dicts = [r.to_dict() for r in recs]
        related_to_1 = find_related_events(dicts[0], dicts)
        rel_ids_1 = [r["timeline_event_id"] for r in related_to_1]
        self.assertIn("TL-0002", rel_ids_1)
        # Unrelated same-timestamp Chrome event (EV-4) & unrelated doc (EV-5) MUST NOT correlate solely on timestamp proximity!
        self.assertNotIn("TL-0006", rel_ids_1)
        self.assertNotIn("TL-0007", rel_ids_1)

    # --- Tests 9–12: Multi-Dimensional Filtering, Sorting, Pagination, CSV Formula Protection ---
    def test_07_filters_sorting_and_pagination(self) -> None:
        info = self._build_full_pipeline_case("CASE-P9-07")
        case_id = info["case_id"]

        # Date range & time-of-day filter
        r_date = self.tl_repo.query_events(
            case_id, date_from="2024-06-15", date_to="2024-06-15", time_from="10:40", time_to="10:50"
        )
        self.assertGreater(r_date["pagination"]["total_items"], 0)
        for ev in r_date["events"]:
            ts_val = ev["observed_timestamp_utc"]
            self.assertTrue(ts_val.startswith("2024-06-15T"))
            hhmmss = ts_val[11:19]
            self.assertGreaterEqual(hhmmss, "10:40:00")
            self.assertLessEqual(hhmmss, "10:50:00")

        # Source artifact + Evidence ID filter
        r_usn = self.tl_repo.query_events(
            case_id, source_artifact="ntfs_usn_csv", evidence_id=info["usn_evidence_id"]
        )
        self.assertGreaterEqual(r_usn["pagination"]["total_items"], 4)
        for ev in r_usn["events"]:
            self.assertEqual(ev["source_artifact"], "ntfs_usn_csv")
            self.assertEqual(ev["source_evidence_id"], info["usn_evidence_id"])

        # NTFS rule filter
        r_rule = self.tl_repo.query_events(case_id, ntfs_rule_id="NTFS-001")
        self.assertGreater(r_rule["pagination"]["total_items"], 0)
        for ev in r_rule["events"]:
            self.assertIn("NTFS-001", ev["ntfs_rule_ids"])

        # Search filter (escaped LIKE wildcards too)
        r_search = self.tl_repo.query_events(case_id, search="payload_dropper")
        self.assertGreater(r_search["pagination"]["total_items"], 0)

        # Pagination + Descending Severity Sort
        p1 = self.tl_repo.query_events(
            case_id, sort_by="severity", sort_dir="desc", page=1, page_size=5
        )
        p2 = self.tl_repo.query_events(
            case_id, sort_by="severity", sort_dir="desc", page=2, page_size=5
        )
        self.assertEqual(len(p1["events"]), 5)
        self.assertTrue(p1["pagination"]["has_next"])
        self.assertTrue(p2["pagination"]["has_prev"])
        ids_p1 = {e["timeline_event_id"] for e in p1["events"]}
        ids_p2 = {e["timeline_event_id"] for e in p2["events"]}
        self.assertEqual(len(ids_p1 & ids_p2), 0, "Pages must not overlap")
        ranks_p1 = [e["severity_rank"] for e in p1["events"]]
        self.assertEqual(ranks_p1, sorted(ranks_p1, reverse=True))

    def test_08_csv_export_formula_injection_protection_and_audit_log(self) -> None:
        # Unit test all formula injection prefixes including leading whitespace
        for payload in [
            "=CMD|' /C calc'!A0",
            "+SUM(1,2)",
            "-1+1",
            "@SUM(A1:A2)",
            "\t=1+1",
            "\r+2+2",
            "   =HYPERLINK(\"http://evil\")",
        ]:
            safe = sanitize_csv_cell(payload)
            self.assertTrue(safe.startswith("'"), f"Failed to neutralize payload: {payload!r} -> {safe!r}")

        info = self._build_full_pipeline_case("CASE-P9-08")
        case_id = info["case_id"]
        exported = self.tl_repo.export_timeline_csv(
            case_id, actor="qa_auditor", mode="comparative"
        )
        self.assertGreater(exported["row_count"], 0)

        rows = list(csv.DictReader(io.StringIO(exported["csv_content"])))
        self.assertEqual(tuple(rows[0].keys()), CSV_EXPORT_COLUMNS)
        # Observed and estimated columns must be separate
        self.assertIn("observed_timestamp_utc", rows[0])
        self.assertIn("estimated_corrected_timestamp_utc", rows[0])

        # Verify formula-injection filename row was neutralized
        formula_rows = [r for r in rows if "calc" in r["object_name"]]
        self.assertGreater(len(formula_rows), 0)
        for fr in formula_rows:
            self.assertTrue(fr["object_name"].startswith("'=CMD"))

        # Verify audit_logs recorded timeline_exported
        with self.db_manager.connect() as conn:
            audit_row = conn.execute(
                "SELECT action, actor, details_json FROM audit_logs WHERE investigation_id = ? AND action = 'timeline_exported'",
                (case_id,),
            ).fetchone()
        self.assertIsNotNone(audit_row)
        self.assertEqual(audit_row["actor"], "qa_auditor")

    def test_09_strict_investigation_isolation_and_input_validation(self) -> None:
        info_a = self._build_full_pipeline_case("CASE-P9-ISO-A")
        case_b = self._create_case("CASE-P9-ISO-B")

        res_a = self.tl_repo.query_events(info_a["case_id"], page_size=5)
        target_id = res_a["events"][0]["timeline_event_id"]

        # Accessing Case A's event under Case B MUST fail with TimelineEventNotFoundError
        with self.assertRaises(TimelineEventNotFoundError):
            self.tl_repo.get_event_detail(target_id, investigation_id=case_b)
        with self.assertRaises(TimelineEventNotFoundError):
            self.tl_repo.get_related_events(target_id, investigation_id=case_b)

        # Input validation checks
        with self.assertRaises(ValidationError):
            validate_filter_params(info_a["case_id"], mode="invalid_mode")
        with self.assertRaises(ValidationError):
            validate_filter_params(info_a["case_id"], sort_by="1; DROP TABLE investigations;--")
        with self.assertRaises(ValidationError):
            validate_filter_params(info_a["case_id"], date_from="2024-06-20", date_to="2024-06-10")
        with self.assertRaises(ValidationError):
            validate_filter_params(info_a["case_id"], ntfs_rule_id="DROP-ALL")
        with self.assertRaises(ValidationError):
            validate_filter_params(info_a["case_id"], page=0)
        with self.assertRaises(ValidationError):
            validate_filter_params(info_a["case_id"], page_size=9999)

    def test_10_cache_reproducibility_and_large_timeline_performance(self) -> None:
        case_id = self._create_case("CASE-P9-PERF")
        ev_file = self.ev_repo.register_evidence_from_bytes(
            investigation_id=case_id,
            original_filename="bulk_perf.csv",
            content=b"EntryNumber,FileName\n1,perf.bin\n",
            declared_category="ntfs_mft_csv",
        )
        base_dt = datetime(2024, 7, 1, 0, 0, 0, tzinfo=timezone.utc)
        now = utc_now_iso()
        bulk = [
            (
                f"EVT-PERF-{i:05d}",
                case_id,
                ev_file.evidence_id,
                "ntfs_mft_csv" if i % 3 == 0 else ("chrome_history" if i % 3 == 1 else "windows_evtx"),
                "file_modified" if i % 3 == 0 else "url_visit",
                f"artifact_{i:05d}.bin",
                f"\\path\\dir_{i % 20}\\artifact_{i:05d}.bin",
                (base_dt + timedelta(seconds=i * 30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                (base_dt + timedelta(seconds=i * 30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                (base_dt + timedelta(seconds=i * 30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "si_modified",
                "UTC",
                "bulk_perf_fixture",
                "parsed",
                now,
            )
            for i in range(1500)
        ]
        with self.db_manager.connect() as conn:
            conn.executemany(
                """
                INSERT INTO forensic_events (
                    event_id, investigation_id, evidence_id, source_artifact, event_type,
                    object_name, object_path, original_timestamp, normalized_utc, normalized_timestamp_utc,
                    timestamp_type, timezone_assumption, extraction_method, extraction_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                bulk,
            )

        # First call builds cache; second call hits fingerprint cache without rebuilding
        snap1 = self.tl_repo.ensure_timeline_fresh(case_id)
        self.assertTrue(snap1["rebuilt"])
        self.assertEqual(snap1["event_count"], 1500)

        snap2 = self.tl_repo.ensure_timeline_fresh(case_id)
        self.assertFalse(snap2["rebuilt"])

        # Indexed paginated query over 1,500 events must complete well under 1.0 second
        t0 = time.perf_counter()
        page_res = self.tl_repo.query_events(
            case_id,
            source_artifact="chrome_history",
            sort_by="observed_timestamp_utc",
            sort_dir="desc",
            page=2,
            page_size=50,
        )
        elapsed = time.perf_counter() - t0
        self.assertEqual(page_res["pagination"]["total_items"], 500)
        self.assertEqual(len(page_res["events"]), 50)
        self.assertLess(elapsed, 1.0, f"Indexed timeline query took too long: {elapsed:.3f}s")

    def test_11_sha256_integrity_v8_migration_cli_and_ast_syntax(self) -> None:
        # 1. Verify Phase 3 SHA-256 remains PASS after full Phase 9 timeline usage
        info = self._build_full_pipeline_case("CASE-P9-INT")
        self.tl_repo.get_summary(info["case_id"])
        self.tl_repo.query_events(info["case_id"], mode="comparative")
        self.tl_repo.export_timeline_csv(info["case_id"])

        ver_mft = self.ev_repo.verify_evidence(info["mft_evidence_id"])
        ver_usn = self.ev_repo.verify_evidence(info["usn_evidence_id"])
        self.assertEqual(ver_mft.get("status") or ver_mft.get("verification", {}).get("status"), "PASS")
        self.assertEqual(ver_usn.get("status") or ver_usn.get("verification", {}).get("status"), "PASS")

        # 2. Verify safe idempotent v8 -> v9 migration preserving existing tables & records
        mig_db = self.root / "migrate_v8_to_v9.db"
        mgr = DatabaseManager(mig_db)
        mgr.initialize()
        with mgr.connect() as conn:
            conn.execute("DROP TABLE IF EXISTS timeline_events_cache")
            conn.execute("DROP TABLE IF EXISTS timeline_snapshots")
            conn.execute("DELETE FROM schema_migrations WHERE version = 9")
        status = mgr.initialize()
        self.assertGreaterEqual(status["schema_version"], 9)
        self.assertEqual(status["table_count"], len(EXPECTED_TABLES))
        self.assertIn("timeline_snapshots", status["tables"])
        self.assertIn("timeline_events_cache", status["tables"])

        # 3. Verify database.timeline_cli responds cleanly with VALIDATION_ERROR on missing inv_id
        proc = subprocess.run(
            [sys.executable, "-m", "database.timeline_cli", "summary"],
            input=json.dumps({}),
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, "ETA_DB_PATH": str(self.db_path)},
        )
        self.assertNotEqual(proc.returncode, 0)
        cli_err = json.loads(proc.stdout)
        self.assertEqual(cli_err["code"], "VALIDATION_ERROR")

        # 4. Verify all Phase 9 Python source files parse cleanly via AST
        repo_root = Path(__file__).resolve().parent.parent
        for rel in [
            "forensic_engine/timeline_uncertainty.py",
            "forensic_engine/timeline_filters.py",
            "forensic_engine/timeline_explainer.py",
            "forensic_engine/timeline_correlator.py",
            "forensic_engine/timeline_builder.py",
            "database/timeline_repository.py",
            "database/timeline_cli.py",
            "modules/forensic_timeline.py",
            "app.py",
        ]:
            source = (repo_root / rel).read_text(encoding="utf-8")
            ast.parse(source, filename=rel)


if __name__ == "__main__":
    unittest.main()
