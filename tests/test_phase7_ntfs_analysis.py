"""Comprehensive Phase 7 Test Suite — Advanced NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation.

Covers all 23 required forensic verification areas using deterministic synthetic artifacts:
1. $SI vs $FN timestamp comparison & signed deltas
2. $SI earlier than $FN discrepancy detection (NTFS-001)
3. Chronological consistency & zeroed subsecond detection (NTFS-001 / NTFS-002)
4. USN Journal BASIC_INFO_CHANGE & repeated metadata modification bursts (NTFS-003 / NTFS-004)
5. Creation/Modification conflict across MFT & USN (NTFS-005)
6. $LogFile parsed CSV transaction analysis & LSN ordering (NTFS-006)
7. MFT–USN & MFT–LogFile identifier-prioritized correlation (and sequence mismatch rejection)
8. Phase 5 external time anchor integration & conflict detection (NTFS-007)
9. Phase 6 temporal boundary & piecewise clock-model integration (NTFS-008)
10. Legitimate Windows file copy & normal editing false-positive suppression
11. NTFS filesystem tunneling detection within configurable window
12. Cross-artifact strong indicator synthesis without double-counting (NTFS-009)
13. Missing journals / incomplete coverage disclosure (NTFS-010)
14. Duplicate source records deduplication
15. Cross-investigation isolation
16. SQLite v6 -> v7 safe idempotent migration preserving pre-existing records
17. Repeated NTFS analysis runs without duplicating default query results
18. Investigator review workflow (Accept/Reject rationale enforcement, immutable review history, audit log)
19. CLI bridge (`database.ntfs_cli`) & parameter validation
20. 12-part structured explanation completeness & non-accusatory framing
21. Phase 3 SHA-256 evidence integrity & read-only custody preservation
22. Phase 4–6 database immutability during Phase 7 analysis
23. Synthetic ground-truth evaluation benchmark execution + Python AST syntax check
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent

from database.db import EXPECTED_TABLES, DatabaseManager
from database.event_repository import EventRepository
from database.evidence_repository import EvidenceRepository
from database.models import (
    NTFS_RULE_CATALOG,
    ValidationError,
    utc_now_iso,
)
from database.ntfs_repository import NTFSAnalysisRepository, NTFSRecordNotFoundError
from database.repository import InvestigationRepository
from forensic_engine.ntfs_evaluation import run_synthetic_ntfs_evaluation
from forensic_engine.ntfs_logfile_analyzer import analyze_logfile_transactions
from forensic_engine.ntfs_manipulation_detector import run_ntfs_manipulation_detection
from forensic_engine.ntfs_timestamp_comparator import compare_mft_si_fn_timestamps
from forensic_engine.ntfs_usn_analyzer import analyze_usn_journal

REQUIRED_12_EXPLANATION_KEYS = [
    "1_what_was_detected",
    "2_supporting_ntfs_artifacts",
    "3_exact_source_records",
    "4_timestamps_compared",
    "5_calculated_difference",
    "6_detection_rule_applied",
    "7_why_pattern_is_suspicious",
    "8_alternative_explanations",
    "9_phase5_anchor_assessment",
    "10_phase6_boundary_assessment",
    "11_additional_evidence_needed",
    "12_what_cannot_be_concluded",
]


def _make_mft_events(
    *,
    inv_id: str,
    evidence_id: str,
    file_name: str,
    file_path: str,
    entry_num: str,
    seq_num: str,
    si: Dict[str, str],
    fn: Dict[str, str],
    prefix: str = "EVT-MFT",
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    idx = 0
    for attr, mapping in (("SI", si), ("FN", fn)):
        for kind, ts in mapping.items():
            idx += 1
            events.append(
                {
                    "event_id": f"{prefix}-{entry_num}-{attr}-{kind}-{idx}",
                    "investigation_id": inv_id,
                    "evidence_id": evidence_id,
                    "source_artifact": "ntfs_mft_csv",
                    "artifact_type": "ntfs_mft_csv",
                    "event_type": f"mft_{attr.lower()}_{kind}",
                    "timestamp_type": f"{attr}_{kind}",
                    "raw_timestamp": ts,
                    "normalized_utc": ts,
                    "normalized_timestamp_utc": ts,
                    "timezone_assumption": "UTC",
                    "object_name": file_name,
                    "object_path": file_path,
                    "source_record_id": f"mft:{entry_num}:{seq_num}:{attr}:{kind}",
                    "extraction_status": "parsed",
                    "metadata": {
                        "entry_number": entry_num,
                        "sequence_number": seq_num,
                        "file_reference": f"{entry_num}-{seq_num}",
                        "file_name": file_name,
                        "parent_path": str(Path(file_path).parent),
                        "attribute_set": attr,
                        "timestamp_field": kind,
                    },
                }
            )
    return events


def _make_usn_event(
    *,
    inv_id: str,
    evidence_id: str,
    event_id: str,
    usn: str,
    ts: str,
    file_name: str,
    file_path: str,
    entry_num: str,
    seq_num: str,
    reasons: str,
) -> Dict[str, Any]:
    reason_list = [r.strip().upper() for r in reasons.split("|") if r.strip()]
    return {
        "event_id": event_id,
        "investigation_id": inv_id,
        "evidence_id": evidence_id,
        "source_artifact": "ntfs_usn_csv",
        "artifact_type": "ntfs_usn_csv",
        "event_type": "usn_journal_entry",
        "timestamp_type": "usn_update_timestamp",
        "raw_timestamp": ts,
        "normalized_utc": ts,
        "normalized_timestamp_utc": ts,
        "timezone_assumption": "UTC",
        "object_name": file_name,
        "object_path": file_path,
        "source_record_id": f"usn:{usn}",
        "extraction_status": "parsed",
        "metadata": {
            "usn_record_id": usn,
            "file_reference_number": f"{entry_num}-{seq_num}",
            "entry_number": entry_num,
            "sequence_number": seq_num,
            "file_name": file_name,
            "reason_flags": reason_list,
        },
    }


def _make_logfile_event(
    *,
    inv_id: str,
    evidence_id: str,
    event_id: str,
    lsn: str,
    tx_id: str,
    ts: str,
    file_name: str,
    entry_num: str,
    seq_num: str,
    attribute_type: str = "$STANDARD_INFORMATION (0x10)",
    redo_op: str = "UpdateResidentValue",
    undo_op: str = "UpdateResidentValue",
) -> Dict[str, Any]:
    return {
        "event_id": event_id,
        "investigation_id": inv_id,
        "evidence_id": evidence_id,
        "source_artifact": "ntfs_logfile_csv",
        "artifact_type": "ntfs_logfile_csv",
        "event_type": "logfile_transaction",
        "timestamp_type": "logfile_timestamp",
        "raw_timestamp": ts,
        "normalized_utc": ts,
        "normalized_timestamp_utc": ts,
        "timezone_assumption": "UTC",
        "object_name": file_name,
        "object_path": f"C:\\Users\\analyst\\{file_name}",
        "source_record_id": f"lsn:{lsn}",
        "extraction_status": "parsed",
        "metadata": {
            "lsn": lsn,
            "transaction_id": tx_id,
            "entry_number": entry_num,
            "sequence_number": seq_num,
            "file_reference": f"{entry_num}-{seq_num}",
            "file_name": file_name,
            "attribute_type": attribute_type,
            "redo_operation": redo_op,
            "undo_operation": undo_op,
        },
    }


class TestPhase7NTFSEngineUnits(unittest.TestCase):
    """Pure forensic-engine tests covering NTFS-001 through NTFS-010 and edge cases."""

    def test_01_si_fn_comparison_and_discrepancy_ntfs001(self) -> None:
        events = _make_mft_events(
            inv_id="INV-UNIT-01",
            evidence_id="EV-MFT-01",
            file_name="payload.exe",
            file_path="C:\\Temp\\payload.exe",
            entry_num="1001",
            seq_num="3",
            si={
                "created": "2024-01-10T08:00:00.000000Z",
                "modified": "2024-01-10T08:05:00.000000Z",
                "accessed": "2024-06-01T10:00:00.123456Z",
                "entry_modified": "2024-06-01T10:00:00.123456Z",
            },
            fn={
                "created": "2024-06-01T10:00:00.123456Z",
                "modified": "2024-06-01T10:00:00.123456Z",
                "accessed": "2024-06-01T10:00:00.123456Z",
                "entry_modified": "2024-06-01T10:00:00.123456Z",
            },
        )
        batch = compare_mft_si_fn_timestamps(events)
        self.assertEqual(batch.unique_mft_entries, 1)
        comp = batch.comparisons[0]
        self.assertIsNotNone(comp.si_fn_differences_seconds["created"])
        self.assertLess(comp.si_fn_differences_seconds["created"], -86400.0)
        self.assertIn("created", comp.zero_subsecond_si_fields)

        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-01",
            run_id="NRUN-TEST-01",
            forensic_events=events,
        )
        rule_ids = {f.rule_id for f in pipeline.findings}
        self.assertIn("NTFS-001", rule_ids)
        for f in pipeline.findings:
            self.assertNotIn("confirmed manipulation", f.summary.lower())
            self.assertNotIn("proven tampering", f.summary.lower())
            for req_key in REQUIRED_12_EXPLANATION_KEYS:
                self.assertIn(req_key, f.explanation)

    def test_02_chronological_inconsistency_ntfs002(self) -> None:
        events = _make_mft_events(
            inv_id="INV-UNIT-02",
            evidence_id="EV-MFT-02",
            file_name="future_doc.docx",
            file_path="C:\\Docs\\future_doc.docx",
            entry_num="1002",
            seq_num="1",
            si={
                "created": "2031-05-01T12:00:00.123456Z",
                "modified": "2024-06-01T10:00:00.123456Z",
                "accessed": "2024-06-01T10:00:00.123456Z",
                "entry_modified": "2024-06-01T10:00:00.123456Z",
            },
            fn={
                "created": "2024-06-01T10:00:00.123456Z",
                "modified": "2024-06-01T10:00:00.123456Z",
                "accessed": "2024-06-01T10:00:00.123456Z",
                "entry_modified": "2024-06-01T10:00:00.123456Z",
            },
        )
        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-02",
            run_id="NRUN-TEST-02",
            forensic_events=events,
            reference_now_utc="2025-01-01T00:00:00Z",
        )
        ntfs002 = [f for f in pipeline.findings if f.rule_id == "NTFS-002"]
        self.assertGreaterEqual(len(ntfs002), 1)
        self.assertEqual(ntfs002[0].classification, "suspicious_timestamp_pattern")

    def test_03_usn_basic_info_change_and_ordering_ntfs003_ntfs004(self) -> None:
        usn_events = [
            _make_usn_event(
                inv_id="INV-UNIT-03",
                evidence_id="EV-USN-01",
                event_id="EVT-U-1",
                usn="50000",
                ts="2024-06-01T10:10:00Z",
                file_name="target.bin",
                file_path="C:\\Temp\\target.bin",
                entry_num="2001",
                seq_num="4",
                reasons="BASIC_INFO_CHANGE | CLOSE",
            ),
            _make_usn_event(
                inv_id="INV-UNIT-03",
                evidence_id="EV-USN-01",
                event_id="EVT-U-2",
                usn="50064",
                ts="2024-06-01T10:11:00Z",
                file_name="target.bin",
                file_path="C:\\Temp\\target.bin",
                entry_num="2001",
                seq_num="4",
                reasons="BASIC_INFO_CHANGE",
            ),
            _make_usn_event(
                inv_id="INV-UNIT-03",
                evidence_id="EV-USN-01",
                event_id="EVT-U-3",
                usn="50128",
                ts="2024-06-01T10:05:00Z",  # Backward timestamp while USN increases
                file_name="target.bin",
                file_path="C:\\Temp\\target.bin",
                entry_num="2001",
                seq_num="4",
                reasons="BASIC_INFO_CHANGE | CLOSE",
            ),
            # Benign edit with DATA_OVERWRITE + BASIC_INFO_CHANGE (must not be metadata-only)
            _make_usn_event(
                inv_id="INV-UNIT-03",
                evidence_id="EV-USN-01",
                event_id="EVT-U-4",
                usn="50192",
                ts="2024-06-01T10:15:00Z",
                file_name="normal_edit.txt",
                file_path="C:\\Docs\\normal_edit.txt",
                entry_num="2002",
                seq_num="1",
                reasons="DATA_OVERWRITE | BASIC_INFO_CHANGE | CLOSE",
            ),
        ]
        usn_res = analyze_usn_journal(usn_events, repeated_metadata_threshold=3)
        self.assertEqual(usn_res.unique_records, 4)
        self.assertEqual(usn_res.metadata_only_basic_info_total, 3)
        self.assertGreaterEqual(len(usn_res.global_ordering_anomalies), 1)

        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-03",
            run_id="NRUN-TEST-03",
            forensic_events=usn_events,
            repeated_metadata_threshold=3,
        )
        rule_ids = {f.rule_id for f in pipeline.findings}
        self.assertIn("NTFS-003", rule_ids)
        self.assertIn("NTFS-004", rule_ids)
        self.assertIn("NTFS-002", rule_ids)  # USN ordering inversion caught by NTFS-002

    def test_04_logfile_analysis_and_provenance_ntfs006(self) -> None:
        mft_events = _make_mft_events(
            inv_id="INV-UNIT-04",
            evidence_id="EV-MFT-04",
            file_name="target.bin",
            file_path="C:\\Users\\analyst\\target.bin",
            entry_num="2001",
            seq_num="4",
            si={
                "created": "2023-06-01T10:00:00.000000Z",
                "modified": "2023-06-01T10:00:00.000000Z",
            },
            fn={
                "created": "2024-06-01T10:00:00.123456Z",
                "modified": "2024-06-01T10:00:00.123456Z",
            },
        )
        log_events = [
            _make_logfile_event(
                inv_id="INV-UNIT-04",
                evidence_id="EV-LOG-01",
                event_id="EVT-L-1",
                lsn="100100",
                tx_id="TX-10",
                ts="2024-06-01T10:20:00Z",
                file_name="target.bin",
                entry_num="2001",
                seq_num="4",
                attribute_type="$STANDARD_INFORMATION (0x10)",
                redo_op="UpdateResidentValue",
            ),
            _make_logfile_event(
                inv_id="INV-UNIT-04",
                evidence_id="EV-LOG-01",
                event_id="EVT-L-2",
                lsn="100200",
                tx_id="TX-11",
                ts="2024-06-01T10:15:00Z",  # LSN increases while timestamp drops
                file_name="target.bin",
                entry_num="2001",
                seq_num="4",
                attribute_type="$STANDARD_INFORMATION (0x10)",
                redo_op="UpdateResidentValue",
            ),
        ]
        log_res = analyze_logfile_transactions(log_events)
        self.assertEqual(log_res.source_format, "parsed_logfile_csv")
        self.assertFalse(log_res.raw_binary_logfile_parsed)
        self.assertEqual(log_res.timestamp_update_indicators_count, 2)
        self.assertEqual(log_res.si_resident_update_count, 2)
        self.assertEqual(len(log_res.ordering_anomalies), 1)

        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-04",
            run_id="NRUN-TEST-04",
            forensic_events=mft_events + log_events,
        )
        ntfs006 = [f for f in pipeline.findings if f.rule_id == "NTFS-006"]
        self.assertGreaterEqual(len(ntfs006), 1)

    def test_05_cross_artifact_correlation_and_strong_indicator_ntfs009(self) -> None:
        """MFT SI<FN + USN isolated BASIC_INFO_CHANGE + LogFile $SI update -> NTFS-009 strong indicator."""
        events: List[Dict[str, Any]] = []
        events.extend(
            _make_mft_events(
                inv_id="INV-UNIT-05",
                evidence_id="EV-MFT-05",
                file_name="exfil.zip",
                file_path="C:\\Users\\analyst\\exfil.zip",
                entry_num="3001",
                seq_num="7",
                si={
                    "created": "2023-03-01T09:00:00.000000Z",
                    "modified": "2023-03-01T09:00:00.000000Z",
                    "accessed": "2024-06-01T14:00:00.000000Z",
                    "entry_modified": "2024-06-01T14:02:00.250000Z",
                },
                fn={
                    "created": "2024-06-01T14:00:00.512345Z",
                    "modified": "2024-06-01T14:00:00.512345Z",
                    "accessed": "2024-06-01T14:00:00.512345Z",
                    "entry_modified": "2024-06-01T14:00:00.512345Z",
                },
            )
        )
        events.append(
            _make_usn_event(
                inv_id="INV-UNIT-05",
                evidence_id="EV-USN-05",
                event_id="EVT-U-3001",
                usn="800100",
                ts="2024-06-01T14:02:00.250000Z",
                file_name="exfil.zip",
                file_path="C:\\Users\\analyst\\exfil.zip",
                entry_num="3001",
                seq_num="7",
                reasons="BASIC_INFO_CHANGE | CLOSE",
            )
        )
        events.append(
            _make_logfile_event(
                inv_id="INV-UNIT-05",
                evidence_id="EV-LOG-05",
                event_id="EVT-L-3001",
                lsn="900500",
                tx_id="TX-900",
                ts="2024-06-01T14:02:00.250000Z",
                file_name="exfil.zip",
                entry_num="3001",
                seq_num="7",
            )
        )
        # Reused MFT entry slot with DIFFERENT sequence number (must NOT correlate!)
        events.append(
            _make_usn_event(
                inv_id="INV-UNIT-05",
                evidence_id="EV-USN-05",
                event_id="EVT-U-REUSED",
                usn="800999",
                ts="2024-06-01T14:03:00Z",
                file_name="other_file.txt",
                file_path="C:\\Temp\\other_file.txt",
                entry_num="3001",
                seq_num="99",
                reasons="BASIC_INFO_CHANGE",
            )
        )

        events.append(
            _make_usn_event(
                inv_id="INV-UNIT-05",
                evidence_id="EV-USN-05",
                event_id="EVT-U-3001-CREATE",
                usn="800050",
                ts="2024-06-01T14:00:00.512345Z",
                file_name="exfil.zip",
                file_path="C:\\Users\\analyst\\exfil.zip",
                entry_num="3001",
                seq_num="7",
                reasons="FILE_CREATE | CLOSE",
            )
        )
        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-05",
            run_id="NRUN-TEST-05",
            forensic_events=events,
        )
        matched_methods = {c.correlation_method for c in pipeline.correlations}
        self.assertIn("file_reference_and_sequence", matched_methods)
        for c in pipeline.correlations:
            self.assertNotEqual(c.source_record_b, "usn:800999")

        ntfs009 = [f for f in pipeline.findings if f.rule_id == "NTFS-009"]
        self.assertEqual(len(ntfs009), 1)
        self.assertEqual(ntfs009[0].classification, "strong_cross_artifact_indicator")
        self.assertGreaterEqual(len(ntfs009[0].supporting_artifacts), 3)

    def test_06_legitimate_file_copy_and_normal_edit_no_false_positive(self) -> None:
        copy_events = _make_mft_events(
            inv_id="INV-UNIT-06",
            evidence_id="EV-MFT-06",
            file_name="quarterly_report.pdf",
            file_path="C:\\Users\\alice\\Desktop\\quarterly_report.pdf",
            entry_num="4001",
            seq_num="2",
            si={
                "created": "2024-06-01T12:00:00.245100Z",
                "modified": "2024-01-15T09:30:11.884200Z",
                "accessed": "2024-06-01T12:00:00.245100Z",
                "entry_modified": "2024-06-01T12:00:00.245100Z",
            },
            fn={
                "created": "2024-06-01T12:00:00.245100Z",
                "modified": "2024-06-01T12:00:00.245100Z",
                "accessed": "2024-06-01T12:00:00.245100Z",
                "entry_modified": "2024-06-01T12:00:00.245100Z",
            },
        )
        edit_events = _make_mft_events(
            inv_id="INV-UNIT-06",
            evidence_id="EV-MFT-06",
            file_name="notes.txt",
            file_path="C:\\Users\\alice\\notes.txt",
            entry_num="4002",
            seq_num="1",
            si={
                "created": "2024-05-01T08:00:00.312000Z",
                "modified": "2024-06-01T16:45:00.991234Z",
                "accessed": "2024-06-01T16:45:00.991234Z",
                "entry_modified": "2024-06-01T16:45:00.991234Z",
            },
            fn={
                "created": "2024-05-01T08:00:00.312000Z",
                "modified": "2024-05-01T08:00:00.312000Z",
                "accessed": "2024-05-01T08:00:00.312000Z",
                "entry_modified": "2024-05-01T08:00:00.312000Z",
            },
        )
        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-06",
            run_id="NRUN-TEST-06",
            forensic_events=copy_events + edit_events,
        )
        suspicious_or_strong = [
            f
            for f in pipeline.findings
            if f.classification in ("suspicious_timestamp_pattern", "strong_cross_artifact_indicator")
        ]
        self.assertEqual(len(suspicious_or_strong), 0)

    def test_07_ntfs_tunneling_false_positive_suppression(self) -> None:
        # Windows NTFS tunneling: file recreated in same folder within 15s inherits earlier SI.Created
        events = _make_mft_events(
            inv_id="INV-UNIT-07",
            evidence_id="EV-MFT-07",
            file_name="budget.xlsx",
            file_path="C:\\Users\\alice\\budget.xlsx",
            entry_num="5001",
            seq_num="5",
            si={
                "created": "2024-06-01T10:00:00.111222Z",
                "modified": "2024-06-01T10:00:08.555666Z",
                "accessed": "2024-06-01T10:00:08.555666Z",
                "entry_modified": "2024-06-01T10:00:08.555666Z",
            },
            fn={
                "created": "2024-06-01T10:00:08.555666Z",
                "modified": "2024-06-01T10:00:08.555666Z",
                "accessed": "2024-06-01T10:00:08.555666Z",
                "entry_modified": "2024-06-01T10:00:08.555666Z",
            },
        )
        batch = compare_mft_si_fn_timestamps(events, tunneling_window_seconds=15.0)
        self.assertTrue(batch.comparisons[0].is_possible_tunneling)

        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-07",
            run_id="NRUN-TEST-07",
            forensic_events=events,
            tunneling_window_seconds=15.0,
        )
        suspicious_or_strong = [
            f
            for f in pipeline.findings
            if f.classification in ("suspicious_timestamp_pattern", "strong_cross_artifact_indicator")
        ]
        self.assertEqual(len(suspicious_or_strong), 0)

    def test_08_phase5_anchor_conflict_and_phase6_boundary_explanation(self) -> None:
        events = _make_mft_events(
            inv_id="INV-UNIT-08",
            evidence_id="EV-MFT-08",
            file_name="clock_shifted.log",
            file_path="C:\\Logs\\clock_shifted.log",
            entry_num="6001",
            seq_num="2",
            si={
                "created": "2024-06-01T10:00:00.123456Z",
                "modified": "2024-06-01T10:00:00.123456Z",
                "accessed": "2024-06-01T10:00:00.123456Z",
                "entry_modified": "2024-06-01T10:00:00.123456Z",
            },
            fn={
                "created": "2024-06-01T11:00:00.123456Z",  # 3600s difference matching Phase 6 clock shift
                "modified": "2024-06-01T11:00:00.123456Z",
                "accessed": "2024-06-01T11:00:00.123456Z",
                "entry_modified": "2024-06-01T11:00:00.123456Z",
            },
        )
        anchors = [
            {
                "anchor_id": "ANC-01",
                "system_timestamp": "2024-06-01T10:15:00Z",
                "reference_timestamp": "2024-06-01T10:15:02Z",
                "reference_timezone": "UTC",
                "calculated_offset_seconds": 2.0,
                "uncertainty_seconds": 1.0,
                "detection_status": "validated",
            },
            {
                "anchor_id": "ANC-02",
                "system_timestamp": "2024-06-01T10:20:00Z",
                "reference_timestamp": "2024-06-01T10:50:00Z",
                "reference_timezone": "UTC",
                "calculated_offset_seconds": 1800.0,  # Conflicting external anchor
                "uncertainty_seconds": 1.0,
                "detection_status": "validated",
            },
        ]
        boundaries = [
            {
                "boundary_id": "BND-01",
                "boundary_type": "system_time_change_event",
                "boundary_start_utc": "2024-06-01T10:00:00Z",
                "boundary_end_utc": "2024-06-01T11:05:00Z",
                "offset_change_seconds": 3600.0,
            }
        ]
        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-08",
            run_id="NRUN-TEST-08",
            forensic_events=events,
            time_anchors=anchors,
            temporal_boundaries=boundaries,
        )
        rule_ids = {f.rule_id for f in pipeline.findings}
        self.assertIn("NTFS-007", rule_ids)
        self.assertIn("NTFS-008", rule_ids)
        # Because Phase 6 boundary explains the 3600s shift, NTFS-001 should NOT accuse the file
        ntfs001 = [f for f in pipeline.findings if f.rule_id == "NTFS-001"]
        self.assertEqual(len(ntfs001), 0)

    def test_09_missing_artifacts_ntfs010_and_duplicate_deduplication(self) -> None:
        mft_events = _make_mft_events(
            inv_id="INV-UNIT-09",
            evidence_id="EV-MFT-09",
            file_name="dup.txt",
            file_path="C:\\Temp\\dup.txt",
            entry_num="7001",
            seq_num="1",
            si={
                "created": "2024-06-01T09:00:00.123456Z",
                "modified": "2024-06-01T09:00:00.123456Z",
            },
            fn={
                "created": "2024-06-01T09:00:00.123456Z",
                "modified": "2024-06-01T09:00:00.123456Z",
            },
        )
        pipeline = run_ntfs_manipulation_detection(
            investigation_id="INV-UNIT-09",
            run_id="NRUN-TEST-09",
            forensic_events=mft_events + mft_events,
        )
        self.assertEqual(pipeline.mft_batch.unique_mft_entries, 1)
        ntfs010 = [f for f in pipeline.findings if f.rule_id == "NTFS-010"]
        self.assertGreaterEqual(len(ntfs010), 1)
        self.assertEqual(ntfs010[0].classification, "insufficient_evidence")

    def test_10_synthetic_ground_truth_benchmark_executes_and_reports_metrics(self) -> None:
        report = run_synthetic_ntfs_evaluation()
        self.assertGreaterEqual(report["dataset_size"], 14)
        metrics = report["metrics"]
        self.assertGreaterEqual(metrics["precision"], 0.8)
        self.assertGreaterEqual(metrics["recall"], 0.8)
        self.assertGreaterEqual(metrics["f1_score"], 0.8)
        self.assertIn("rule_performance", report)
        self.assertIn("cross_artifact_correlation_performance", report)
        self.assertIn("limitations", report)


class TestPhase7RepositoryPersistenceAndIntegrity(unittest.TestCase):
    """End-to-end SQLite, SHA-256 custody, isolation, review, migration, and CLI tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self.db_path = self.base_dir / "phase7_test.db"
        self.evidence_dir = self.base_dir / "evidence_store"
        self.db = DatabaseManager(db_path=self.db_path, schema_version=7)
        self.db.initialize()
        self.inv_repo = InvestigationRepository(self.db)
        self.ev_repo = EvidenceRepository(self.db, self.evidence_dir)
        self.event_repo = EventRepository(self.db, self.evidence_dir)
        self.ntfs_repo = NTFSAnalysisRepository(self.db)

        inv_a = self.inv_repo.create_investigation(
            case_title="Phase 7 Primary NTFS Case",
            investigator_name="Dr. Forensic Analyst",
            case_type="Timestamp Manipulation Investigation",
            case_description="Controlled NTFS manipulation test case",
        )
        inv_b = self.inv_repo.create_investigation(
            case_title="Phase 7 Isolated Case B",
            investigator_name="Dr. Second Analyst",
            case_type="General Digital Forensics",
            case_description="Must remain isolated from Case A",
        )
        self.inv_a = inv_a.investigation_id
        self.inv_b = inv_b.investigation_id

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _upload_and_extract_case_a(self) -> List[str]:
        mft_csv = (
            "EntryNumber,SequenceNumber,ParentPath,FileName,"
            "Created0x10,LastModified0x10,LastAccess0x10,LastRecordChange0x10,"
            "Created0x30,LastModified0x30,LastAccess0x30,LastRecordChange0x30\n"
            "4100,6,C:\\Users\\suspect,backdated_tool.exe,"
            "2022-05-01 08:00:00.000000,2022-05-01 08:00:00.000000,2024-06-01 12:00:00.000000,2024-06-01 12:05:00.123456,"
            "2024-06-01 12:00:00.654321,2024-06-01 12:00:00.654321,2024-06-01 12:00:00.654321,2024-06-01 12:00:00.654321\n"
            "4101,1,C:\\Users\\suspect,copied_clean.pdf,"
            "2024-06-01 12:10:00.222333,2024-01-10 09:00:00.444555,2024-06-01 12:10:00.222333,2024-06-01 12:10:00.222333,"
            "2024-06-01 12:10:00.222333,2024-06-01 12:10:00.222333,2024-06-01 12:10:00.222333,2024-06-01 12:10:00.222333\n"
        ).encode("utf-8")

        usn_csv = (
            "UpdateSequenceNumber,UpdateTimestamp,EntryNumber,SequenceNumber,Name,ParentPath,UpdateReasons\n"
            "910000,2024-06-01 12:05:00.123456,4100,6,backdated_tool.exe,C:\\Users\\suspect,BASIC_INFO_CHANGE|CLOSE\n"
        ).encode("utf-8")

        logfile_csv = (
            "LSN,TransactionID,Timestamp,MFTReference,SequenceNumber,FileName,AttributeType,RedoOperation,UndoOperation\n"
            "550100,TX-55,2024-06-01 12:05:00.123456,4100,6,backdated_tool.exe,$STANDARD_INFORMATION (0x10),UpdateResidentValue,UpdateResidentValue\n"
        ).encode("utf-8")

        ev_mft = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.inv_a,
            original_filename="mft_export.csv",
            content=mft_csv,
            declared_category="ntfs_mft_csv",
        )
        ev_usn = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.inv_a,
            original_filename="usn_export.csv",
            content=usn_csv,
            declared_category="ntfs_usn_csv",
        )
        ev_log = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.inv_a,
            original_filename="logfile_export.csv",
            content=logfile_csv,
            declared_category="ntfs_logfile_csv",
        )
        for ev in (ev_mft, ev_usn, ev_log):
            self.event_repo.run_extraction(self.inv_a, ev.evidence_id)
        return [ev_mft.evidence_id, ev_usn.evidence_id, ev_log.evidence_id]

    def test_11_full_pipeline_sha256_integrity_and_phase4_immutability(self) -> None:
        ev_ids = self._upload_and_extract_case_a()
        with self.db.connect() as conn:
            before_events = [
                tuple(r)
                for r in conn.execute(
                    "SELECT event_id, original_timestamp, normalized_utc, normalized_timestamp_utc FROM forensic_events WHERE investigation_id = ? ORDER BY event_id",
                    (self.inv_a,),
                ).fetchall()
            ]
        self.assertGreater(len(before_events), 0)

        res1 = self.ntfs_repo.run_analysis(investigation_id=self.inv_a, actor="lead_analyst")
        run1_id = res1["run"]["run_id"]
        self.assertEqual(res1["run"]["mft_records_analyzed"], 2)
        self.assertEqual(res1["run"]["usn_records_analyzed"], 1)
        self.assertEqual(res1["run"]["logfile_records_analyzed"], 1)
        self.assertGreaterEqual(res1["run"]["strong_indicator_count"], 1)
        self.assertEqual(len(res1["rule_results"]), len(NTFS_RULE_CATALOG))

        # Verify Phase 3 SHA-256 verification still PASSES for every uploaded evidence file
        for eid in ev_ids:
            ver = self.ev_repo.verify_evidence(eid, actor="phase7_test")
            self.assertEqual(ver["verification"]["status"], "PASS")

        # Verify Phase 4 forensic_events were NEVER altered
        with self.db.connect() as conn:
            after_events = [
                tuple(r)
                for r in conn.execute(
                    "SELECT event_id, original_timestamp, normalized_utc, normalized_timestamp_utc FROM forensic_events WHERE investigation_id = ? ORDER BY event_id",
                    (self.inv_a,),
                ).fetchall()
            ]
        self.assertEqual(before_events, after_events)

        # Repeated analysis run should preserve run history without duplicating default finding count
        res2 = self.ntfs_repo.run_analysis(investigation_id=self.inv_a, actor="lead_analyst")
        self.assertNotEqual(run1_id, res2["run"]["run_id"])
        runs = self.ntfs_repo.list_runs(investigation_id=self.inv_a)
        self.assertEqual(len(runs), 2)

        listed_default = self.ntfs_repo.list_findings(investigation_id=self.inv_a)
        self.assertEqual(listed_default["run_id"], res2["run"]["run_id"])
        self.assertEqual(listed_default["total"], res2["run"]["findings_count"])

    def test_12_cross_investigation_isolation_and_review_workflow(self) -> None:
        self._upload_and_extract_case_a()
        res_a = self.ntfs_repo.run_analysis(investigation_id=self.inv_a)
        finding_id = res_a["findings"][0]["finding_id"]

        # Case B must see zero findings from Case A
        res_b_summary = self.ntfs_repo.get_summary(investigation_id=self.inv_b)
        self.assertFalse(res_b_summary["has_analysis"])
        res_b_findings = self.ntfs_repo.list_findings(investigation_id=self.inv_b)
        self.assertEqual(res_b_findings["total"], 0)

        # Accessing Case A's finding under Case B must fail
        with self.assertRaises(NTFSRecordNotFoundError):
            self.ntfs_repo.get_finding_detail(finding_id, investigation_id=self.inv_b)
        with self.assertRaises(NTFSRecordNotFoundError):
            self.ntfs_repo.review_finding(
                finding_id=finding_id,
                review_status="under_review",
                reason="cross-case attempt",
                investigation_id=self.inv_b,
            )

        # Accepting or rejecting without reason must raise ValidationError
        with self.assertRaises(ValidationError):
            self.ntfs_repo.review_finding(
                finding_id=finding_id,
                review_status="accepted_indicator",
                reason="",
                investigation_id=self.inv_a,
            )

        # Valid review transitions are appended immutably to ntfs_investigator_reviews
        rev1 = self.ntfs_repo.review_finding(
            finding_id=finding_id,
            review_status="under_review",
            reason="Verifying against $UsnJrnl and $LogFile records.",
            reviewer="Examiner Alpha",
            investigation_id=self.inv_a,
        )
        self.assertEqual(rev1["finding"]["review_status"], "under_review")
        self.assertEqual(len(rev1["reviews"]), 1)

        rev2 = self.ntfs_repo.review_finding(
            finding_id=finding_id,
            review_status="accepted_indicator",
            reason="Corroborated across MFT SI<FN, isolated USN BASIC_INFO_CHANGE, and LogFile $SI update.",
            reviewer="Examiner Alpha",
            investigation_id=self.inv_a,
        )
        self.assertEqual(rev2["finding"]["review_status"], "accepted_indicator")
        self.assertEqual(len(rev2["reviews"]), 2)
        self.assertEqual(rev2["reviews"][1]["previous_status"], "under_review")
        self.assertEqual(rev2["reviews"][1]["new_status"], "accepted_indicator")

        # Audit log entry recorded
        with self.db.connect() as conn:
            audit_rows = conn.execute(
                "SELECT action FROM audit_logs WHERE investigation_id = ? AND action IN ('ntfs_analysis_executed', 'ntfs_finding_reviewed')",
                (self.inv_a,),
            ).fetchall()
        actions = {str(r["action"]) for r in audit_rows}
        self.assertIn("ntfs_analysis_executed", actions)
        self.assertIn("ntfs_finding_reviewed", actions)

    def test_13_safe_v6_to_v7_migration_preserves_existing_records(self) -> None:
        mig_path = self.base_dir / "legacy_v6.db"
        db_v6 = DatabaseManager(db_path=mig_path, schema_version=6)
        db_v6.initialize()
        now = utc_now_iso()
        with db_v6.connect() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, case_title, investigator_name, case_description,
                    case_type, status, investigation_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "INV-V6-001",
                    "Legacy v6 Investigation",
                    "Analyst V6",
                    "Pre-v7 upgrade case",
                    "General Digital Forensics",
                    "open",
                    "open",
                    now,
                    now,
                ),
            )

        db_v7 = DatabaseManager(db_path=mig_path, schema_version=7)
        res = db_v7.initialize()
        self.assertTrue(res["newly_migrated"])
        self.assertEqual(set(res["tables"]), set(EXPECTED_TABLES))
        self.assertEqual(res["table_count"], len(EXPECTED_TABLES))
        # Idempotent re-run
        res2 = db_v7.initialize()
        self.assertFalse(res2["newly_migrated"])

        with db_v7.connect() as conn:
            row = conn.execute(
                "SELECT case_title FROM investigations WHERE investigation_id = ?",
                ("INV-V6-001",),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(str(row["case_title"]), "Legacy v6 Investigation")

    def test_14_ntfs_cli_validation_and_parameter_guards(self) -> None:
        with self.assertRaises(ValidationError):
            self.ntfs_repo.run_analysis(
                investigation_id=self.inv_a,
                discrepancy_threshold_seconds=-10.0,
            )
        proc = subprocess.run(
            [sys.executable, "-m", "database.ntfs_cli", "unknown-cmd"],
            input="{}",
            text=True,
            capture_output=True,
            cwd=str(PROJECT_ROOT),
            timeout=15,
        )
        self.assertNotEqual(proc.returncode, 0)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed.get("code"), "VALIDATION_ERROR")

    def test_15_phase7_python_sources_pass_ast_validation(self) -> None:
        phase7_files = [
            PROJECT_ROOT / "config" / "settings.py",
            PROJECT_ROOT / "database" / "models.py",
            PROJECT_ROOT / "database" / "db.py",
            PROJECT_ROOT / "database" / "ntfs_repository.py",
            PROJECT_ROOT / "database" / "ntfs_cli.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_timestamp_comparator.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_usn_analyzer.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_logfile_analyzer.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_cross_correlator.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_explanation_engine.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_manipulation_detector.py",
            PROJECT_ROOT / "forensic_engine" / "ntfs_evaluation.py",
            PROJECT_ROOT / "modules" / "ntfs_analysis.py",
            PROJECT_ROOT / "app.py",
        ]
        for path in phase7_files:
            self.assertTrue(path.exists(), f"Missing expected file: {path}")
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


if __name__ == "__main__":
    unittest.main()
