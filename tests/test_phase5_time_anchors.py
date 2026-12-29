"""Phase 5 Automated Verification Suite — Time-Anchor Identification & External Reference Correlation.

Tests all Phase 5 requirements with synthetic fixtures only:
1. Valid anchor identification (EVTX 4616, W32Time/NTP, embedded external metadata, third-party imports).
2. Rejection of invalid reference timestamps.
3. Strict rejection of missing or unknown timezones (never silently assumes UTC).
4. Independent CSV & JSON external reference validation and timezone conversions.
5. Exact offset calculation: Clock Offset = Reference Timestamp - System Timestamp.
6. Positive (+ system behind reference) and negative (- system ahead of reference) offsets.
7. Multiple anchor comparison (mean, median, min, max, std dev, variation, weighted mean).
8. Conflicting references detection and flagging.
9. Duplicate anchor and reference detection.
10. Uncertainty propagation (individual quadrature + aggregate RMS & dispersion).
11. Confidence scoring and robust MAD outlier identification.
12. Correlation with Phase 4 forensic events across all 7 classifications.
13. Strict exclusion of ordinary local file timestamps ($MFT, $UsnJrnl, $LogFile) as external anchors.
14. SQLite persistence (time_anchors, clock_offset_estimates, anchor_correlations, audit_logs, v4->v5 migration).
15. Strict investigation isolation (no cross-case event/evidence references or leakage).
16. CLI/API payload validation error handling via database.anchor_cli.
17. Strict preservation of Phase 4 observed normalized timestamps and Phase 3 SHA-256 evidence hashes.
18. AST syntax verification for all Phase 5 Python modules.
"""

from __future__ import annotations

import ast
import json
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from database.anchor_repository import AnchorNotFoundError, AnchorRepository
from database.db import EXPECTED_TABLES, DatabaseManager, get_dashboard_metrics
from database.event_repository import EventRepository
from database.evidence_repository import EvidenceRepository
from database.models import ValidationError
from database.repository import InvestigationRepository
from forensic_engine.anchor_correlator import correlate_anchors_with_events
from forensic_engine.clock_offset import (
    apply_estimated_offset,
    calculate_individual_offset,
    compute_aggregate_offsets,
)
from forensic_engine.evidence_hasher import compute_file_sha256
from forensic_engine.reference_validator import (
    parse_and_validate_reference_file,
    parse_timestamp_strict_tz,
)
from forensic_engine.time_anchor_detector import detect_anchors_from_events

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _pack_evtx_record(record_id: int, filetime: int, payload: bytes) -> bytes:
    total_size = 24 + len(payload) + 4
    return (
        b"\x2a\x2a\x00\x00"
        + struct.pack("<IQQ", total_size, record_id, filetime)
        + payload
        + struct.pack("<I", total_size)
    )


def _synthetic_evtx_xml_bundle() -> bytes:
    """Valid synthetic EVTX binary (ElfFile + ElfChnk) containing Security 4616, W32Time 35 (NTP), and W32Time 129."""
    file_header = bytearray(4096)
    file_header[0:8] = b"ElfFile\x00"

    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"

    ev_4616 = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Security-Auditing" />'
        "<EventID>4616</EventID>"
        '<TimeCreated SystemTime="2024-06-15T14:28:30.000000Z" />'
        "<EventRecordID>9001</EventRecordID>"
        "<Channel>Security</Channel>"
        "<Computer>LAB-HOST-01</Computer>"
        "</System>"
        "<EventData>"
        '<Data Name="PreviousTime">2024-06-15T14:28:30Z</Data>'
        '<Data Name="NewTime">2024-06-15T14:30:00Z</Data>'
        "</EventData>"
        "</Event>"
    ).encode("utf-8")

    ev_ntp35 = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Time-Service" />'
        "<EventID>35</EventID>"
        '<TimeCreated SystemTime="2024-06-15T14:35:00.000000Z" />'
        "<EventRecordID>9002</EventRecordID>"
        "<Channel>System</Channel>"
        "<Computer>LAB-HOST-01</Computer>"
        "</System>"
        "<EventData>"
        '<Data Name="TimeSource">time.windows.com,0x9</Data>'
        '<Data Name="ntp_reference_time">2024-06-15T14:36:30Z</Data>'
        "</EventData>"
        "</Event>"
    ).encode("utf-8")

    ev_w32_129 = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Time-Service" />'
        "<EventID>129</EventID>"
        '<TimeCreated SystemTime="2024-06-15T14:40:00.000000Z" />'
        "<EventRecordID>9003</EventRecordID>"
        "<Channel>System</Channel>"
        "<Computer>LAB-HOST-01</Computer>"
        "</System>"
        "<EventData>"
        '<Data Name="Status">NtpClient provider active</Data>'
        "</EventData>"
        "</Event>"
    ).encode("utf-8")

    cursor = 512
    for rid, ft, payload in (
        (9001, 133629353100000000, ev_4616),
        (9002, 133629357000000000, ev_ntp35),
        (9003, 133629360000000000, ev_w32_129),
    ):
        rec = _pack_evtx_record(rid, ft, payload)
        chunk[cursor : cursor + len(rec)] = rec
        cursor += len(rec)

    return bytes(file_header) + bytes(chunk)


def _synthetic_mft_csv() -> bytes:
    """Synthetic MFTECmd-style NTFS $MFT CSV (ordinary local file timestamps)."""
    return (
        "EntryNumber,SequenceNumber,ParentPath,FileName,Extension,FileSize,"
        "Created0x10,LastModified0x10,LastRecordChange0x10,LastAccess0x10,"
        "Created0x30,LastModified0x30,LastRecordChange0x30,LastAccess0x30\n"
        "101,1,.\\Users\\analyst\\Documents,budget.docx,.docx,24576,"
        "2024-06-15 14:29:00.0000000,2024-06-15 14:29:15.0000000,"
        "2024-06-15 14:29:15.0000000,2024-06-15 14:29:20.0000000,"
        "2024-06-15 14:29:00.0000000,2024-06-15 14:29:15.0000000,"
        "2024-06-15 14:29:15.0000000,2024-06-15 14:29:20.0000000\n"
    ).encode("utf-8")


class Phase5TimeAnchorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.db_path = self.tmp_path / "phase5_test.db"
        self.uploads_dir = self.tmp_path / "uploads"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.db = DatabaseManager(self.db_path)
        self.db.initialize()
        self.inv_repo = InvestigationRepository(db=self.db)
        self.ev_repo = EvidenceRepository(db=self.db, upload_dir=self.uploads_dir)
        self.event_repo = EventRepository(db=self.db, upload_dir=self.uploads_dir)
        self.anchor_repo = AnchorRepository(db=self.db)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_case_with_events(self, title: str = "Phase 5 Clock Study") -> tuple[str, str, str]:
        inv = self.inv_repo.create_investigation(
            case_title=title,
            investigator_name="Dr. Forensic Analyst",
            case_type="Clock Skew & Timeline Reconstruction",
            case_description="Synthetic controlled time-anchor study.",
        )
        evtx_rec = self.ev_repo.register_evidence_from_bytes(
            investigation_id=inv.investigation_id,
            original_filename="system_time.evtx",
            content=_synthetic_evtx_xml_bundle(),
            declared_category="windows_evtx",
        )
        mft_rec = self.ev_repo.register_evidence_from_bytes(
            investigation_id=inv.investigation_id,
            original_filename="mft_export.csv",
            content=_synthetic_mft_csv(),
            declared_category="ntfs_mft_csv",
        )
        self.event_repo.run_extraction(
            investigation_id=inv.investigation_id,
            evidence_id=evtx_rec.evidence_id,
        )
        self.event_repo.run_extraction(
            investigation_id=inv.investigation_id,
            evidence_id=mft_rec.evidence_id,
        )
        return inv.investigation_id, evtx_rec.evidence_id, mft_rec.evidence_id

    # 1 & 13. Valid anchor detection + ordinary local file timestamps NEVER external anchors
    def test_01_valid_anchor_detection_and_local_mft_exclusion(self) -> None:
        case_id, evtx_id, mft_id = self._create_case_with_events()
        res = self.anchor_repo.detect_anchors(investigation_id=case_id)

        self.assertGreaterEqual(res["events_scanned"], 4)
        self.assertGreaterEqual(res["new_anchors_added"], 3)

        anchors = res["anchors"]
        anchor_types = {a["anchor_type"] for a in anchors}
        self.assertIn("system_clock_sync", anchor_types)
        self.assertIn("ntp_sync_record", anchor_types)
        self.assertIn("windows_time_service", anchor_types)

        # Ensure zero anchors originated from ordinary NTFS $MFT file timestamps
        mft_anchors = [a for a in anchors if a["evidence_id"] == mft_id]
        self.assertEqual(len(mft_anchors), 0)

        # Verify all 18 fields + 7-part explainability keys exist
        for a in anchors:
            self.assertEqual(a["investigation_id"], case_id)
            self.assertEqual(a["evidence_id"], evtx_id)
            self.assertIn("why_candidate", a["explanation"])
            self.assertIn("supporting_evidence", a["explanation"])
            self.assertIn("reference_timestamp_used", a["explanation"])
            self.assertIn("offset_calculation", a["explanation"])
            self.assertIn("assumptions", a["explanation"])
            self.assertIn("remaining_uncertainty", a["explanation"])
            self.assertIn("unreliability_factors", a["explanation"])

    # 2 & 3. Strict timezone enforcement & invalid timestamp rejection
    def test_02_strict_timezone_and_invalid_timestamp_rejection(self) -> None:
        # Missing timezone MUST fail — never silently assumed UTC
        ts_missing, _, _, err_missing = parse_timestamp_strict_tz("2024-06-15 14:30:00", None)
        self.assertIsNone(ts_missing)
        self.assertIsNotNone(err_missing)

        # Unknown timezone name MUST fail
        ts_unknown, _, _, err_unknown = parse_timestamp_strict_tz("2024-06-15 14:30:00", "Mars/Olympus_Mons")
        self.assertIsNone(ts_unknown)
        self.assertIsNotNone(err_unknown)

        # Malformed timestamp MUST fail
        ts_bad, _, _, err_bad = parse_timestamp_strict_tz("not-a-real-date", "UTC")
        self.assertIsNone(ts_bad)
        self.assertIsNotNone(err_bad)

        # Valid explicit timezone conversion (+05:30 -> UTC)
        ts_ist, tz_ist, _, err_ist = parse_timestamp_strict_tz("2024-06-15T20:00:00+05:30", "Asia/Kolkata")
        self.assertIsNone(err_ist)
        self.assertEqual(ts_ist, "2024-06-15T14:30:00.000000Z")
        self.assertIn(tz_ist, ("+05:30", "Asia/Kolkata"))

    # 4, 9 & 13. Independent CSV/JSON reference validation, duplicate detection, local file rejection
    def test_03_csv_and_json_reference_validation_duplicates_and_local_rejection(self) -> None:
        csv_payload = (
            "reference_timestamp,reference_timezone,reference_source,source_description,"
            "system_timestamp,system_timezone,source_reliability,uncertainty_seconds,anchor_type\n"
            # Valid UTC record (+90s offset)
            "2024-06-15T14:30:00Z,UTC,NIST NTP Server,Stratum-1 query,2024-06-15T14:28:30Z,UTC,high,1.0,ntp_sync_record\n"
            # Exact duplicate of row 1
            "2024-06-15T14:30:00Z,UTC,NIST NTP Server,Stratum-1 query,2024-06-15T14:28:30Z,UTC,high,1.0,ntp_sync_record\n"
            # Missing timezone -> rejected
            "2024-06-15 14:30:00,,Cloud Proxy,No TZ provided,2024-06-15T14:28:30Z,UTC,high,1.0,external_server_timestamp\n"
            # Invalid timestamp -> rejected
            "2024-99-99T99:99:99Z,UTC,Bad Clock,Malformed date,2024-06-15T14:28:30Z,UTC,low,2.0,trusted_third_party_record\n"
            # Local filesystem timestamp masquerading as external reference -> rejected
            "2024-06-15T14:30:00Z,UTC,Local NTFS $MFT File,Ordinary file creation,2024-06-15T14:28:30Z,UTC,medium,1.0,trusted_third_party_record\n"
        )
        batch = parse_and_validate_reference_file(csv_payload, filename="refs.csv", file_format="csv")
        self.assertEqual(batch.total_rows_scanned, 5)
        self.assertEqual(len(batch.valid_records), 1)
        self.assertEqual(len(batch.rejected_records), 4)
        self.assertEqual(batch.duplicate_count, 1)

        reason_codes = {r.reason_code for r in batch.rejected_records}
        self.assertIn("duplicate_reference", reason_codes)
        self.assertIn("missing_or_unknown_timezone", reason_codes)
        self.assertIn("uncorroborated_local_file_timestamp", reason_codes)

        # JSON validation with IANA timezone
        json_payload = json.dumps(
            [
                {
                    "reference_timestamp": "2024-06-15T10:30:00",
                    "reference_timezone": "America/New_York",
                    "reference_source": "Authenticated Identity Provider",
                    "source_description": "SSO SAML assertion timestamp",
                    "system_timestamp": "2024-06-15T14:28:30Z",
                    "system_timezone": "UTC",
                    "source_reliability": "high",
                    "uncertainty_seconds": 1.5,
                    "anchor_type": "authenticated_service_log",
                }
            ]
        )
        jbatch = parse_and_validate_reference_file(json_payload, filename="sso.json", file_format="json")
        self.assertEqual(len(jbatch.valid_records), 1)
        self.assertEqual(jbatch.valid_records[0].reference_timestamp_utc, "2024-06-15T14:30:00.000000Z")

    # 5, 6 & 10. Positive/negative offset math, quadrature uncertainty propagation, non-destructive correction
    def test_04_positive_negative_offsets_and_uncertainty_propagation(self) -> None:
        # Positive offset: Reference (14:30:00) - System (14:28:30) = +90.0s (system behind reference)
        pos = calculate_individual_offset(
            system_timestamp_utc="2024-06-15T14:28:30.000000Z",
            reference_timestamp_utc="2024-06-15T14:30:00.000000Z",
            system_uncertainty_seconds=1.5,
            reference_uncertainty_seconds=2.0,
        )
        self.assertAlmostEqual(pos.clock_offset_seconds, 90.0, places=4)
        self.assertEqual(pos.direction, "system_behind_reference")
        # Quadrature: sqrt(1.5^2 + 2.0^2) = 2.5s
        self.assertAlmostEqual(pos.uncertainty_seconds, 2.5, places=4)
        self.assertEqual(pos.estimated_corrected_timestamp_utc, "2024-06-15T14:30:00.000000Z")

        # Negative offset: Reference (14:25:00) - System (14:28:30) = -210.0s (system ahead of reference)
        neg = calculate_individual_offset(
            system_timestamp_utc="2024-06-15T14:28:30.000000Z",
            reference_timestamp_utc="2024-06-15T14:25:00.000000Z",
            system_uncertainty_seconds=0.5,
            reference_uncertainty_seconds=0.5,
        )
        self.assertAlmostEqual(neg.clock_offset_seconds, -210.0, places=4)
        self.assertEqual(neg.direction, "system_ahead_of_reference")
        self.assertEqual(neg.estimated_corrected_timestamp_utc, "2024-06-15T14:25:00.000000Z")

        # Non-destructive apply_estimated_offset preserves input string
        observed = "2024-06-15T14:29:00.000000Z"
        corrected = apply_estimated_offset(observed, 90.0)
        self.assertEqual(corrected, "2024-06-15T14:30:30.000000Z")
        self.assertEqual(observed, "2024-06-15T14:29:00.000000Z")

    # 7, 8, 10 & 11. Multi-anchor stats, conflict detection, confidence scoring, MAD outlier detection
    def test_05_multi_anchor_aggregation_conflicts_and_outliers(self) -> None:
        consistent_anchors = [
            {
                "anchor_id": "ANC-1",
                "calculated_offset_seconds": 90.0,
                "uncertainty_seconds": 1.0,
                "confidence_score": 0.9,
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
            {
                "anchor_id": "ANC-2",
                "calculated_offset_seconds": 92.0,
                "uncertainty_seconds": 1.5,
                "confidence_score": 0.85,
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
            {
                "anchor_id": "ANC-3",
                "calculated_offset_seconds": 91.0,
                "uncertainty_seconds": 1.0,
                "confidence_score": 0.9,
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
        ]
        agg = compute_aggregate_offsets(consistent_anchors, conflict_threshold_seconds=15.0)
        self.assertEqual(agg.valid_anchor_count, 3)
        self.assertAlmostEqual(agg.mean_offset_seconds or 0.0, 91.0, places=3)
        self.assertAlmostEqual(agg.median_offset_seconds or 0.0, 91.0, places=3)
        self.assertAlmostEqual(agg.min_offset_seconds or 0.0, 90.0, places=3)
        self.assertAlmostEqual(agg.max_offset_seconds or 0.0, 92.0, places=3)
        self.assertAlmostEqual(agg.offset_variation_seconds or 0.0, 2.0, places=3)
        self.assertIsNotNone(agg.std_dev_seconds)
        self.assertIsNotNone(agg.weighted_mean_offset_seconds)
        self.assertFalse(agg.has_conflicts)
        self.assertEqual(agg.outlier_anchor_ids, [])
        self.assertEqual(agg.confidence_level, "high")

        # Add a strongly conflicting outlier anchor (+600s)
        conflicting_anchors = consistent_anchors + [
            {
                "anchor_id": "ANC-OUTLIER",
                "calculated_offset_seconds": 600.0,
                "uncertainty_seconds": 2.0,
                "confidence_score": 0.8,
                "reference_timezone": "UTC",
                "detection_status": "verified",
            }
        ]
        agg_conflict = compute_aggregate_offsets(conflicting_anchors, conflict_threshold_seconds=15.0)
        self.assertTrue(agg_conflict.has_conflicts)
        self.assertIn("ANC-OUTLIER", agg_conflict.outlier_anchor_ids)
        self.assertEqual(agg_conflict.confidence_level, "low")

    # 12. Correlation across all 7 required classifications
    def test_06_correlation_classifications_coverage(self) -> None:
        events = [
            {
                "event_id": "EVT-MATCH",
                "normalized_timestamp_utc": "2024-06-15T14:29:00.000000Z",
                "timezone_assumption": "UTC",
                "extraction_status": "parsed",
                "source_artifact": "ntfs_mft_csv",
            },
            {
                "event_id": "EVT-POTENTIAL",
                "normalized_timestamp_utc": "2024-06-15T15:10:00.000000Z",
                "timezone_assumption": "UTC",
                "extraction_status": "parsed",
                "source_artifact": "windows_evtx",
            },
            {
                "event_id": "EVT-NONANCHOR",
                "normalized_timestamp_utc": "2024-06-15T20:00:00.000000Z",
                "timezone_assumption": "UTC",
                "extraction_status": "parsed",
                "source_artifact": "ntfs_mft_csv",
            },
            {
                "event_id": "EVT-TZUNC",
                "normalized_timestamp_utc": "2024-06-15T14:29:05.000000Z",
                "timezone_assumption": "Unknown local timezone",
                "extraction_status": "parsed",
                "source_artifact": "general_csv",
            },
            {
                "event_id": "EVT-UNREL",
                "normalized_timestamp_utc": "2024-06-15T16:00:00.000000Z",
                "timezone_assumption": "UTC",
                "extraction_status": "parsed",
                "source_artifact": "chrome_history_sqlite",
            },
            {
                "event_id": "EVT-CONFLICT",
                "normalized_timestamp_utc": "2024-06-15T17:00:00.000000Z",
                "timezone_assumption": "UTC",
                "extraction_status": "parsed",
                "source_artifact": "chrome_history_sqlite",
            },
        ]
        anchors = [
            {
                "anchor_id": "ANC-GOOD",
                "forensic_event_id": None,
                "system_timestamp_utc": "2024-06-15T14:28:30.000000Z",
                "external_timestamp_utc": "2024-06-15T14:30:00.000000Z",
                "calculated_offset_seconds": 90.0,
                "uncertainty_seconds": 1.0,
                "confidence_level": "high",
                "confidence_score": 0.9,
                "source_reliability": "high",
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
            {
                "anchor_id": "ANC-DIRECT",
                "forensic_event_id": "EVT-POTENTIAL",
                "system_timestamp_utc": "2024-06-15T15:10:00.000000Z",
                "external_timestamp_utc": "2024-06-15T15:11:30.000000Z",
                "calculated_offset_seconds": 90.0,
                "uncertainty_seconds": 1.5,
                "confidence_level": "high",
                "confidence_score": 0.85,
                "source_reliability": "high",
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
            {
                "anchor_id": "ANC-UNREL",
                "forensic_event_id": None,
                "system_timestamp_utc": "2024-06-15T16:00:00.000000Z",
                "external_timestamp_utc": "2024-06-15T16:01:00.000000Z",
                "calculated_offset_seconds": 60.0,
                "uncertainty_seconds": 120.0,  # exceeds max_reliable_uncertainty_seconds=30
                "confidence_level": "low",
                "confidence_score": 0.35,
                "source_reliability": "low",
                "reference_timezone": "UTC",
                "detection_status": "candidate",
            },
            {
                "anchor_id": "ANC-CONF-A",
                "forensic_event_id": None,
                "system_timestamp_utc": "2024-06-15T17:00:00.000000Z",
                "external_timestamp_utc": "2024-06-15T17:00:10.000000Z",
                "calculated_offset_seconds": 10.0,
                "uncertainty_seconds": 1.0,
                "confidence_level": "high",
                "confidence_score": 0.85,
                "source_reliability": "high",
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
            {
                "anchor_id": "ANC-CONF-B",
                "forensic_event_id": None,
                "system_timestamp_utc": "2024-06-15T17:00:02.000000Z",
                "external_timestamp_utc": "2024-06-15T17:02:02.000000Z",
                "calculated_offset_seconds": 120.0,
                "uncertainty_seconds": 1.0,
                "confidence_level": "high",
                "confidence_score": 0.85,
                "source_reliability": "high",
                "reference_timezone": "UTC",
                "detection_status": "verified",
            },
        ]

        corrs, status_updates = correlate_anchors_with_events(
            investigation_id="INV-TEST-001",
            anchors=anchors,
            forensic_events=events,
            matching_tolerance_seconds=300.0,
            conflict_threshold_seconds=15.0,
        )
        by_ev = {c.forensic_event_id: c for c in corrs}
        self.assertEqual(by_ev["EVT-MATCH"].classification, "matching_event")
        self.assertEqual(by_ev["EVT-MATCH"].estimated_corrected_timestamp_utc, "2024-06-15T14:30:30.000000Z")
        self.assertEqual(by_ev["EVT-POTENTIAL"].classification, "potential_anchoring_event")
        self.assertEqual(by_ev["EVT-NONANCHOR"].classification, "non_anchoring_event")
        self.assertEqual(by_ev["EVT-TZUNC"].classification, "timezone_uncertainty")
        self.assertEqual(by_ev["EVT-UNREL"].classification, "unreliable_anchor")
        self.assertEqual(by_ev["EVT-CONFLICT"].classification, "conflicting_references")
        self.assertEqual(status_updates.get("ANC-CONF-A"), "conflicting")
        self.assertEqual(status_updates.get("ANC-CONF-B"), "conflicting")

        # Also test insufficient_reference_evidence when zero anchors exist
        no_anchor_corrs, _ = correlate_anchors_with_events(
            investigation_id="INV-TEST-001",
            anchors=[],
            forensic_events=[events[0]],
        )
        self.assertEqual(no_anchor_corrs[0].classification, "insufficient_reference_evidence")

    # 14 & 17. Persistence, audit logging, non-destructive Phase 4 timestamps & Phase 3 SHA-256 preservation
    def test_07_persistence_audit_and_immutability_of_evidence_and_events(self) -> None:
        case_id, evtx_id, mft_id = self._create_case_with_events()

        # Snapshot original Phase 3 SHA-256 hashes & Phase 4 observed timestamps
        evtx_before = self.ev_repo.get_evidence(evtx_id)
        mft_before = self.ev_repo.get_evidence(mft_id)
        events_before = self.event_repo.list_events(investigation_id=case_id)["events"]
        obs_ts_before = {e["event_id"]: e["normalized_timestamp_utc"] for e in events_before}

        # Run detection + import external reference
        det = self.anchor_repo.detect_anchors(investigation_id=case_id)
        self.assertGreaterEqual(det["new_anchors_added"], 2)

        # Re-running detection skips duplicates cleanly
        det2 = self.anchor_repo.detect_anchors(investigation_id=case_id)
        self.assertEqual(det2["new_anchors_added"], 0)
        self.assertGreaterEqual(det2["duplicates_skipped"], 2)

        imp = self.anchor_repo.import_references(
            investigation_id=case_id,
            raw_content=json.dumps(
                [
                    {
                        "reference_timestamp": "2024-06-15T14:30:00Z",
                        "reference_timezone": "UTC",
                        "reference_source": "External Trusted TSA",
                        "source_description": "RFC 3161 trusted timestamp receipt",
                        "system_timestamp": "2024-06-15T14:28:30Z",
                        "system_timezone": "UTC",
                        "source_reliability": "high",
                        "uncertainty_seconds": 0.5,
                        "anchor_type": "trusted_third_party_record",
                    }
                ]
            ),
            filename="tsa.json",
            file_format="json",
        )
        self.assertEqual(imp["imported_count"], 1)
        self.assertGreater(imp["correlations_count"], 0)

        # Verify SQLite persistence across all 3 Phase 5 tables + audit_logs
        with self.db.connect() as conn:
            ta_cnt = conn.execute(
                "SELECT COUNT(*) FROM time_anchors WHERE investigation_id = ?", (case_id,)
            ).fetchone()[0]
            est_cnt = conn.execute(
                "SELECT COUNT(*) FROM clock_offset_estimates WHERE investigation_id = ?", (case_id,)
            ).fetchone()[0]
            corr_cnt = conn.execute(
                "SELECT COUNT(*) FROM anchor_correlations WHERE investigation_id = ?", (case_id,)
            ).fetchone()[0]
            audit_actions = {
                r[0]
                for r in conn.execute(
                    "SELECT action FROM audit_logs WHERE investigation_id = ?", (case_id,)
                ).fetchall()
            }
        self.assertGreaterEqual(ta_cnt, 3)
        self.assertGreaterEqual(est_cnt, 3)
        self.assertGreater(corr_cnt, 0)
        self.assertIn("time_anchors_detected", audit_actions)
        self.assertIn("external_references_imported", audit_actions)

        # Verify Phase 3 SHA-256 digests unchanged on disk
        self.assertEqual(compute_file_sha256(Path(evtx_before.stored_path)), evtx_before.sha256_hash)
        self.assertEqual(compute_file_sha256(Path(mft_before.stored_path)), mft_before.sha256_hash)

        # Verify Phase 4 normalized observed timestamps are 100% unchanged
        events_after = self.event_repo.list_events(investigation_id=case_id)["events"]
        obs_ts_after = {e["event_id"]: e["normalized_timestamp_utc"] for e in events_after}
        self.assertEqual(obs_ts_before, obs_ts_after)

        # Verify anchor detail lookup & not-found error
        first_id = imp["imported_anchors"][0]["anchor_id"]
        detail = self.anchor_repo.get_anchor(first_id)
        self.assertEqual(detail["anchor"]["anchor_id"], first_id)
        with self.assertRaises(AnchorNotFoundError):
            self.anchor_repo.get_anchor("ANC-99999999-DEADBE")

    # 15. Strict investigation isolation
    def test_08_investigation_isolation(self) -> None:
        case_a, evtx_a, _ = self._create_case_with_events("Case Alpha")
        case_b, _, _ = self._create_case_with_events("Case Beta")

        self.anchor_repo.detect_anchors(investigation_id=case_a)
        self.assertGreater(len(self.anchor_repo.list_anchors(investigation_id=case_a)), 0)
        self.assertEqual(len(self.anchor_repo.list_anchors(investigation_id=case_b)), 0)

        # Attempting to import a reference into Case B referencing Case A's evidence_id MUST be rejected
        imp = self.anchor_repo.import_references(
            investigation_id=case_b,
            raw_content=json.dumps(
                [
                    {
                        "reference_timestamp": "2024-06-15T14:30:00Z",
                        "reference_timezone": "UTC",
                        "reference_source": "External Proxy",
                        "evidence_id": evtx_a,
                        "system_timestamp": "2024-06-15T14:28:30Z",
                        "system_timezone": "UTC",
                    }
                ]
            ),
            filename="cross_case.json",
            file_format="json",
        )
        self.assertEqual(imp["imported_count"], 0)
        self.assertEqual(imp["rejected_count"], 1)
        self.assertEqual(imp["rejected_records"][0]["reason_code"], "evidence_not_in_investigation")

    # 14b. Safe idempotent v4 -> v5 migration preserving existing rows
    def test_09_safe_v4_to_v5_migration(self) -> None:
        mig_db_path = self.tmp_path / "v4_legacy.db"
        conn = sqlite3.connect(str(mig_db_path))
        try:
            # Simulate a minimal v4 schema containing an existing time_anchors table without Phase 5 columns
            conn.executescript(
                """
                CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    description TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                INSERT INTO schema_migrations VALUES (4, 'v4 baseline', '2024-01-01T00:00:00Z');
                CREATE TABLE investigations (
                    investigation_id TEXT PRIMARY KEY,
                    case_title TEXT NOT NULL,
                    investigator_name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'Open',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO investigations VALUES (
                    'INV-20240615-AA11BB', 'Legacy v4 Case', 'Analyst', '', 'Open',
                    '2024-06-15T00:00:00Z', '2024-06-15T00:00:00Z'
                );
                CREATE TABLE time_anchors (
                    anchor_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    evidence_id TEXT,
                    event_id TEXT,
                    anchor_scope TEXT NOT NULL,
                    anchoring_classification TEXT NOT NULL,
                    system_timestamp_utc TEXT NOT NULL,
                    external_timestamp_utc TEXT NOT NULL,
                    clock_skew_seconds REAL NOT NULL,
                    source_name TEXT NOT NULL,
                    source_reliability TEXT NOT NULL,
                    anchor_reliability TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    provenance TEXT NOT NULL DEFAULT '',
                    retrieved_at_utc TEXT,
                    evidence_reference TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        mgr = DatabaseManager(mig_db_path)
        mgr.initialize()
        status = get_dashboard_metrics(mig_db_path)
        self.assertGreaterEqual(status["database"]["schema_version"], 5)
        self.assertEqual(status["database"]["table_count"], len(EXPECTED_TABLES))
        self.assertIn("clock_offset_estimates", status["database"]["tables"])
        self.assertIn("anchor_correlations", status["database"]["tables"])

        with mgr.connect() as c2:
            cols = {row["name"] for row in c2.execute("PRAGMA table_info(time_anchors)").fetchall()}
            inv_cnt = c2.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        self.assertEqual(inv_cnt, 1)
        for expected_col in (
            "forensic_event_id",
            "anchor_type",
            "calculated_offset_seconds",
            "estimated_corrected_timestamp",
            "explanation_json",
            "detection_status",
            "reference_fingerprint",
        ):
            self.assertIn(expected_col, cols)

    # 16. CLI validation & error handling
    def test_10_anchor_cli_validation(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "database.anchor_cli", "detect"],
            input=json.dumps({"investigation_id": "bad!!"}),
            text=True,
            capture_output=True,
            cwd=str(PROJECT_ROOT),
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        body = json.loads(proc.stdout)
        self.assertEqual(body["code"], "VALIDATION_ERROR")

    # 18. AST syntax verification of all Phase 5 Python files
    def test_11_phase5_python_modules_parse_cleanly(self) -> None:
        phase5_files = [
            PROJECT_ROOT / "forensic_engine" / "reference_validator.py",
            PROJECT_ROOT / "forensic_engine" / "clock_offset.py",
            PROJECT_ROOT / "forensic_engine" / "time_anchor_detector.py",
            PROJECT_ROOT / "forensic_engine" / "anchor_correlator.py",
            PROJECT_ROOT / "database" / "anchor_repository.py",
            PROJECT_ROOT / "database" / "anchor_cli.py",
            PROJECT_ROOT / "modules" / "time_anchors.py",
            PROJECT_ROOT / "app.py",
        ]
        for path in phase5_files:
            self.assertTrue(path.exists(), f"Missing Phase 5 file: {path}")
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


if __name__ == "__main__":
    unittest.main()
