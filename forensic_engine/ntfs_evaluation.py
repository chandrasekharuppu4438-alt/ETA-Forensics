"""Reproducible Synthetic Ground-Truth Evaluation Suite for Phase 7 NTFS Detection.

Builds a controlled, deterministic synthetic benchmark dataset covering realistic
benign and suspicious NTFS forensic scenarios (normal activity, legitimate copy,
rename, NTFS tunneling, isolated BASIC_INFO_CHANGE, clock-offset-explained jump,
missing journal coverage, conflicting external anchors, single-artifact backdating,
corroborated MFT+USN backdating, full MFT+USN+LogFile+Anchor timestomping,
chronological inversion, and repeated metadata modification bursts).

Measures:
- Precision, Recall, F1-score, False-Positive Rate (FPR), False-Negative Rate (FNR)
- Per-rule detection performance (NTFS-001 through NTFS-010)
- Cross-artifact correlation coverage & strong-indicator precision

Scientific Integrity Disclosure:
All scenarios are synthetic ground-truth simulations designed to validate the
deterministic detection logic, false-positive controls, and correlation rules.
Synthetic benchmark scores MUST NOT be claimed as real-world forensic accuracy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from forensic_engine.ntfs_manipulation_detector import run_ntfs_manipulation_detection


def _mk_mft_events(
    *,
    entry: str,
    seq: str,
    file_name: str,
    si: Dict[str, str],
    fn: Dict[str, str],
    parent_path: str = "C:\\Users\\analyst\\Documents",
    evidence_id: str = "EVID-EVAL-MFT",
) -> List[Dict[str, Any]]:
    mapping = [
        ("created", "mft_si_created", "$SI_CREATED", "si"),
        ("modified", "mft_si_modified", "$SI_MODIFIED", "si"),
        ("mft_changed", "mft_si_mft_changed", "$SI_MFT_CHANGED", "si"),
        ("accessed", "mft_si_accessed", "$SI_ACCESSED", "si"),
        ("created", "mft_fn_created", "$FN_CREATED", "fn"),
        ("modified", "mft_fn_modified", "$FN_MODIFIED", "fn"),
        ("mft_changed", "mft_fn_mft_changed", "$FN_MFT_CHANGED", "fn"),
        ("accessed", "mft_fn_accessed", "$FN_ACCESSED", "fn"),
    ]
    events: List[Dict[str, Any]] = []
    for idx, (mace_key, ev_type, ts_type, grp) in enumerate(mapping, start=1):
        ts_val = (si if grp == "si" else fn).get(mace_key, "")
        if not ts_val:
            continue
        events.append(
            {
                "event_id": f"EVT-MFT-{entry}-{idx}",
                "evidence_id": evidence_id,
                "source_artifact": "ntfs_mft_csv",
                "event_type": ev_type,
                "object_name": file_name,
                "object_path": f"{parent_path}\\{file_name}",
                "original_timestamp": ts_val,
                "normalized_timestamp_utc": ts_val,
                "normalized_utc": ts_val,
                "timestamp_type": ts_type,
                "extraction_status": "parsed",
                "source_record_id": f"mft:{entry}:{seq}:{ts_type}",
                "evidence_reference": f"mft_eval.csv#entry:{entry}:{ts_type}",
                "metadata": {
                    "entry_number": entry,
                    "sequence_number": seq,
                    "parent_path": parent_path,
                    "file_name": file_name,
                    "si_timestamps": si,
                    "fn_timestamps": fn,
                    "source_format": "mftecmd_csv",
                    "raw_binary_mft_parsed": False,
                },
            }
        )
    return events


def _mk_usn_event(
    *,
    usn_id: str,
    entry: str,
    seq: str,
    file_name: str,
    ts_utc: str,
    reasons: List[str],
    parent_path: str = "C:\\Users\\analyst\\Documents",
    evidence_id: str = "EVID-EVAL-USN",
) -> Dict[str, Any]:
    has_bic = "BASIC_INFO_CHANGE" in reasons
    return {
        "event_id": f"EVT-USN-{usn_id}",
        "evidence_id": evidence_id,
        "source_artifact": "ntfs_usn_csv",
        "event_type": "usn_basic_info_change" if has_bic else "usn_journal_entry",
        "object_name": file_name,
        "object_path": f"{parent_path}\\{file_name}",
        "original_timestamp": ts_utc,
        "normalized_timestamp_utc": ts_utc,
        "normalized_utc": ts_utc,
        "timestamp_type": "usn_update_timestamp",
        "extraction_status": "parsed",
        "source_record_id": f"usn:{usn_id}",
        "evidence_reference": f"usn_eval.csv#usn:{usn_id}",
        "metadata": {
            "file_reference_number": entry,
            "sequence_number": seq,
            "file_name": file_name,
            "parent_path": parent_path,
            "usn_record_id": usn_id,
            "reason_flags": reasons,
            "basic_info_change_indicator": has_bic,
            "source_format": "parsed_usn_csv",
            "raw_binary_usn_parsed": False,
        },
    }


def _mk_logfile_event(
    *,
    lsn: str,
    tx_id: str,
    entry: str,
    file_name: str,
    ts_utc: str,
    redo_op: str = "UpdateResidentValue",
    attr_type: str = "$STANDARD_INFORMATION (0x10)",
    evidence_id: str = "EVID-EVAL-LF",
) -> Dict[str, Any]:
    return {
        "event_id": f"EVT-LF-{lsn}",
        "evidence_id": evidence_id,
        "source_artifact": "ntfs_logfile_csv",
        "event_type": "logfile_timestamp_update_indicator",
        "object_name": file_name,
        "object_path": f"C:\\Users\\analyst\\Documents\\{file_name}",
        "original_timestamp": ts_utc,
        "normalized_timestamp_utc": ts_utc,
        "normalized_utc": ts_utc,
        "timestamp_type": "logfile_transaction_timestamp",
        "extraction_status": "parsed",
        "source_record_id": f"logfile:{lsn}",
        "evidence_reference": f"logfile_eval.csv#lsn:{lsn}",
        "metadata": {
            "lsn": lsn,
            "transaction_id": tx_id,
            "redo_operation": redo_op,
            "undo_operation": "UpdateResidentValue",
            "file_reference": entry,
            "file_name": file_name,
            "attribute_type": attr_type,
            "is_mft_operation": True,
            "is_timestamp_modification_indicator": True,
            "source_format": "parsed_logfile_csv",
            "raw_binary_logfile_parsed": False,
        },
    }


@dataclass
class EvaluationScenario:
    scenario_id: str
    category: str
    ground_truth_positive: bool
    expected_rules: List[str]
    expect_strong_cross_artifact: bool
    forensic_events: List[Dict[str, Any]]
    time_anchors: List[Dict[str, Any]] = field(default_factory=list)
    temporal_boundaries: List[Dict[str, Any]] = field(default_factory=list)
    clock_segments: List[Dict[str, Any]] = field(default_factory=list)


def build_synthetic_evaluation_dataset() -> List[EvaluationScenario]:
    """Constructs 14 deterministic synthetic ground-truth NTFS forensic scenarios."""
    scenarios: List[EvaluationScenario] = []

    # 1. Benign: Normal file creation and subsequent edit ($SI Modified > $FN Modified, $SI Created == $FN Created)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-01",
            category="normal_file_activity",
            ground_truth_positive=False,
            expected_rules=[],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1001",
                seq="1",
                file_name="notes.txt",
                si={
                    "created": "2026-03-10T10:00:00.123456Z",
                    "modified": "2026-03-10T11:30:00.654321Z",
                    "mft_changed": "2026-03-10T11:30:00.654321Z",
                    "accessed": "2026-03-10T11:30:00.654321Z",
                },
                fn={
                    "created": "2026-03-10T10:00:00.123456Z",
                    "modified": "2026-03-10T10:00:00.123456Z",
                    "mft_changed": "2026-03-10T10:00:00.123456Z",
                    "accessed": "2026-03-10T10:00:00.123456Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="100",
                    entry="1001",
                    seq="1",
                    file_name="notes.txt",
                    ts_utc="2026-03-10T10:00:00.123456Z",
                    reasons=["FILE_CREATE", "DATA_EXTEND", "CLOSE"],
                ),
                _mk_usn_event(
                    usn_id="104",
                    entry="1001",
                    seq="1",
                    file_name="notes.txt",
                    ts_utc="2026-03-10T11:30:00.654321Z",
                    reasons=["DATA_OVERWRITE", "BASIC_INFO_CHANGE", "CLOSE"],
                ),
            ],
        )
    )

    # 2. Benign: Legitimate Windows file copy ($SI Modified < $SI Created, $SI Created == $FN Created)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-02",
            category="legitimate_file_copy",
            ground_truth_positive=False,
            expected_rules=[],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1002",
                seq="1",
                file_name="quarterly_report.pdf",
                si={
                    "created": "2026-03-10T12:00:00.451200Z",
                    "modified": "2025-11-01T08:15:22.112233Z",
                    "mft_changed": "2026-03-10T12:00:00.451200Z",
                    "accessed": "2026-03-10T12:00:00.451200Z",
                },
                fn={
                    "created": "2026-03-10T12:00:00.451200Z",
                    "modified": "2026-03-10T12:00:00.451200Z",
                    "mft_changed": "2026-03-10T12:00:00.451200Z",
                    "accessed": "2026-03-10T12:00:00.451200Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="200",
                    entry="1002",
                    seq="1",
                    file_name="quarterly_report.pdf",
                    ts_utc="2026-03-10T12:00:00.451200Z",
                    reasons=["FILE_CREATE", "DATA_EXTEND", "BASIC_INFO_CHANGE", "CLOSE"],
                )
            ],
        )
    )

    # 3. Benign: Legitimate file rename
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-03",
            category="legitimate_file_rename",
            ground_truth_positive=False,
            expected_rules=[],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1003",
                seq="2",
                file_name="invoice_final.docx",
                si={
                    "created": "2026-03-10T09:00:00.222111Z",
                    "modified": "2026-03-10T09:05:00.333222Z",
                    "mft_changed": "2026-03-10T09:10:00.444333Z",
                    "accessed": "2026-03-10T09:10:00.444333Z",
                },
                fn={
                    "created": "2026-03-10T09:00:00.222111Z",
                    "modified": "2026-03-10T09:05:00.333222Z",
                    "mft_changed": "2026-03-10T09:10:00.444333Z",
                    "accessed": "2026-03-10T09:10:00.444333Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="300",
                    entry="1003",
                    seq="2",
                    file_name="invoice_draft.docx",
                    ts_utc="2026-03-10T09:10:00.444333Z",
                    reasons=["RENAME_OLD_NAME"],
                ),
                _mk_usn_event(
                    usn_id="301",
                    entry="1003",
                    seq="2",
                    file_name="invoice_final.docx",
                    ts_utc="2026-03-10T09:10:00.444333Z",
                    reasons=["RENAME_NEW_NAME", "CLOSE"],
                ),
            ],
        )
    )

    # 4. Benign: NTFS Filesystem Tunneling (recreated within 8 seconds -> $SI Created inherited)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-04",
            category="ntfs_filesystem_tunneling",
            ground_truth_positive=False,
            expected_rules=[],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1004",
                seq="3",
                file_name="temp_config.ini",
                si={
                    "created": "2026-03-10T13:00:00.111111Z",
                    "modified": "2026-03-10T13:00:08.555555Z",
                    "mft_changed": "2026-03-10T13:00:08.555555Z",
                    "accessed": "2026-03-10T13:00:08.555555Z",
                },
                fn={
                    "created": "2026-03-10T13:00:08.555555Z",
                    "modified": "2026-03-10T13:00:08.555555Z",
                    "mft_changed": "2026-03-10T13:00:08.555555Z",
                    "accessed": "2026-03-10T13:00:08.555555Z",
                },
            ),
        )
    )

    # 5. Benign: Isolated BASIC_INFO_CHANGE without MFT discrepancy (e.g., ReadOnly/Hidden attribute toggle)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-05",
            category="benign_basic_info_change_only",
            ground_truth_positive=False,
            expected_rules=["NTFS-003"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1005",
                seq="1",
                file_name="budget.xlsx",
                si={
                    "created": "2026-03-10T14:00:00.250000Z",
                    "modified": "2026-03-10T14:05:00.250000Z",
                    "mft_changed": "2026-03-10T14:10:00.250000Z",
                    "accessed": "2026-03-10T14:10:00.250000Z",
                },
                fn={
                    "created": "2026-03-10T14:00:00.250000Z",
                    "modified": "2026-03-10T14:00:00.250000Z",
                    "mft_changed": "2026-03-10T14:00:00.250000Z",
                    "accessed": "2026-03-10T14:00:00.250000Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="500",
                    entry="1005",
                    seq="1",
                    file_name="budget.xlsx",
                    ts_utc="2026-03-10T14:10:00.250000Z",
                    reasons=["BASIC_INFO_CHANGE", "CLOSE"],
                )
            ],
        )
    )

    # 6. Benign: Clock offset change (Phase 6 boundary) explains apparent +3600s SI/FN discrepancy
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-06",
            category="clock_boundary_explained_discrepancy",
            ground_truth_positive=False,
            expected_rules=["NTFS-008"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1006",
                seq="1",
                file_name="sync_log.txt",
                si={
                    "created": "2026-03-10T15:00:00.123456Z",
                    "modified": "2026-03-10T15:00:00.123456Z",
                    "mft_changed": "2026-03-10T16:00:00.123456Z",
                    "accessed": "2026-03-10T16:00:00.123456Z",
                },
                fn={
                    "created": "2026-03-10T16:00:00.123456Z",
                    "modified": "2026-03-10T16:00:00.123456Z",
                    "mft_changed": "2026-03-10T16:00:00.123456Z",
                    "accessed": "2026-03-10T16:00:00.123456Z",
                },
            ),
            temporal_boundaries=[
                {
                    "boundary_id": "BND-EVAL-01",
                    "boundary_type": "abrupt_offset_transition",
                    "boundary_start_utc": "2026-03-10T15:30:00.000000Z",
                    "boundary_end_utc": "2026-03-10T15:45:00.000000Z",
                    "earliest_possible_time": "2026-03-10T15:30:00.000000Z",
                    "latest_possible_time": "2026-03-10T15:45:00.000000Z",
                    "offset_change_seconds": -3600.0,
                    "uncertainty_seconds": 15.0,
                }
            ],
        )
    )

    # 7. Benign/Inconclusive: Missing journal coverage + normal MFT timestamps
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-07",
            category="missing_journal_coverage",
            ground_truth_positive=False,
            expected_rules=["NTFS-010"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1007",
                seq="1",
                file_name="archive_only.dat",
                si={
                    "created": "2026-03-10T10:00:00.100000Z",
                    "modified": "2026-03-10T10:05:00.200000Z",
                    "mft_changed": "2026-03-10T10:05:00.200000Z",
                    "accessed": "2026-03-10T10:05:00.200000Z",
                },
                fn={
                    "created": "2026-03-10T10:00:00.100000Z",
                    "modified": "2026-03-10T10:00:00.100000Z",
                    "mft_changed": "2026-03-10T10:00:00.100000Z",
                    "accessed": "2026-03-10T10:00:00.100000Z",
                },
            ),
        )
    )

    # 8. Benign/Inconclusive: Conflicting external time anchors on normal file
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-08",
            category="conflicting_external_anchors",
            ground_truth_positive=False,
            expected_rules=["NTFS-007"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="1008",
                seq="1",
                file_name="conflict_case.log",
                si={
                    "created": "2026-03-10T11:00:00.111000Z",
                    "modified": "2026-03-10T11:02:00.222000Z",
                    "mft_changed": "2026-03-10T11:02:00.222000Z",
                    "accessed": "2026-03-10T11:02:00.222000Z",
                },
                fn={
                    "created": "2026-03-10T11:00:00.111000Z",
                    "modified": "2026-03-10T11:00:00.111000Z",
                    "mft_changed": "2026-03-10T11:00:00.111000Z",
                    "accessed": "2026-03-10T11:00:00.111000Z",
                },
            ),
            time_anchors=[
                {
                    "anchor_id": "ANC-CON-1",
                    "system_timestamp_utc": "2026-03-10T11:05:00.000000Z",
                    "calculated_offset_seconds": 10.0,
                    "uncertainty_seconds": 2.0,
                    "reference_timezone": "UTC",
                    "detection_status": "validated",
                },
                {
                    "anchor_id": "ANC-CON-2",
                    "system_timestamp_utc": "2026-03-10T11:10:00.000000Z",
                    "calculated_offset_seconds": 450.0,
                    "uncertainty_seconds": 2.0,
                    "reference_timezone": "UTC",
                    "detection_status": "validated",
                },
            ],
        )
    )

    # 9. Positive: Classic MFT-only SI/FN backdating with zeroed subseconds
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-09",
            category="mft_si_fn_backdating_single_artifact",
            ground_truth_positive=True,
            expected_rules=["NTFS-001"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="2001",
                seq="4",
                file_name="payload_stage1.exe",
                si={
                    "created": "2024-01-15T08:00:00.000000Z",
                    "modified": "2024-01-15T08:00:00.000000Z",
                    "mft_changed": "2026-03-10T16:10:00.412890Z",
                    "accessed": "2024-01-15T08:00:00.000000Z",
                },
                fn={
                    "created": "2026-03-10T16:05:12.884210Z",
                    "modified": "2026-03-10T16:05:12.884210Z",
                    "mft_changed": "2026-03-10T16:05:12.884210Z",
                    "accessed": "2026-03-10T16:05:12.884210Z",
                },
            ),
        )
    )

    # 10. Positive: Corroborated MFT + USN backdating (NTFS-001 + NTFS-003 + NTFS-005 + NTFS-009)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-10",
            category="corroborated_mft_usn_backdating",
            ground_truth_positive=True,
            expected_rules=["NTFS-001", "NTFS-003", "NTFS-005", "NTFS-009"],
            expect_strong_cross_artifact=True,
            forensic_events=_mk_mft_events(
                entry="2002",
                seq="7",
                file_name="exfil_tool.dll",
                si={
                    "created": "2025-02-01T00:00:00.000000Z",
                    "modified": "2025-02-01T00:00:00.000000Z",
                    "mft_changed": "2026-03-10T17:05:00.123456Z",
                    "accessed": "2025-02-01T00:00:00.000000Z",
                },
                fn={
                    "created": "2026-03-10T17:00:00.456789Z",
                    "modified": "2026-03-10T17:00:00.456789Z",
                    "mft_changed": "2026-03-10T17:00:00.456789Z",
                    "accessed": "2026-03-10T17:00:00.456789Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="900",
                    entry="2002",
                    seq="7",
                    file_name="exfil_tool.dll",
                    ts_utc="2026-03-10T17:00:00.456789Z",
                    reasons=["FILE_CREATE", "DATA_EXTEND", "CLOSE"],
                ),
                _mk_usn_event(
                    usn_id="905",
                    entry="2002",
                    seq="7",
                    file_name="exfil_tool.dll",
                    ts_utc="2026-03-10T17:05:00.123456Z",
                    reasons=["BASIC_INFO_CHANGE", "CLOSE"],
                ),
            ],
        )
    )

    # 11. Positive: Full 4-source multi-artifact timestomping (MFT + USN + LogFile + Phase 5 Anchor)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-11",
            category="full_cross_artifact_timestomping",
            ground_truth_positive=True,
            expected_rules=["NTFS-001", "NTFS-003", "NTFS-005", "NTFS-006", "NTFS-007", "NTFS-009"],
            expect_strong_cross_artifact=True,
            forensic_events=_mk_mft_events(
                entry="2003",
                seq="9",
                file_name="svchost_helper.exe",
                si={
                    "created": "2023-06-15T12:00:00.000000Z",
                    "modified": "2023-06-15T12:00:00.000000Z",
                    "mft_changed": "2026-03-10T18:10:00.555111Z",
                    "accessed": "2023-06-15T12:00:00.000000Z",
                },
                fn={
                    "created": "2026-03-10T18:00:00.999111Z",
                    "modified": "2026-03-10T18:00:00.999111Z",
                    "mft_changed": "2026-03-10T18:00:00.999111Z",
                    "accessed": "2026-03-10T18:00:00.999111Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="1100",
                    entry="2003",
                    seq="9",
                    file_name="svchost_helper.exe",
                    ts_utc="2026-03-10T18:00:00.999111Z",
                    reasons=["FILE_CREATE", "DATA_EXTEND", "CLOSE"],
                ),
                _mk_usn_event(
                    usn_id="1108",
                    entry="2003",
                    seq="9",
                    file_name="svchost_helper.exe",
                    ts_utc="2026-03-10T18:10:00.555111Z",
                    reasons=["BASIC_INFO_CHANGE", "CLOSE"],
                ),
                _mk_logfile_event(
                    lsn="880012",
                    tx_id="TX-991",
                    entry="2003",
                    file_name="svchost_helper.exe",
                    ts_utc="2026-03-10T18:10:00.555111Z",
                ),
            ],
            time_anchors=[
                {
                    "anchor_id": "ANC-VAL-11",
                    "system_timestamp_utc": "2026-03-10T18:05:00.000000Z",
                    "calculated_offset_seconds": 1.2,
                    "uncertainty_seconds": 1.0,
                    "reference_timezone": "UTC",
                    "detection_status": "validated",
                }
            ],
        )
    )

    # 12. Positive: Chronological inconsistency ($SI MFT Changed precedes $SI Created & $FN Modified < $FN Created)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-12",
            category="chronological_inconsistency",
            ground_truth_positive=True,
            expected_rules=["NTFS-002"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="2004",
                seq="1",
                file_name="inverted_meta.bin",
                si={
                    "created": "2026-03-10T19:00:00.500000Z",
                    "modified": "2026-03-10T19:00:00.500000Z",
                    "mft_changed": "2026-03-10T18:00:00.500000Z",
                    "accessed": "2026-03-10T19:00:00.500000Z",
                },
                fn={
                    "created": "2026-03-10T19:00:00.500000Z",
                    "modified": "2026-03-10T18:30:00.500000Z",
                    "mft_changed": "2026-03-10T19:00:00.500000Z",
                    "accessed": "2026-03-10T19:00:00.500000Z",
                },
            ),
        )
    )

    # 13. Positive: Repeated metadata-only modification burst in USN Journal (NTFS-004)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-13",
            category="repeated_metadata_modification_burst",
            ground_truth_positive=True,
            expected_rules=["NTFS-004"],
            expect_strong_cross_artifact=False,
            forensic_events=_mk_mft_events(
                entry="2005",
                seq="2",
                file_name="staging_cfg.dat",
                si={
                    "created": "2026-03-10T20:00:00.123456Z",
                    "modified": "2026-03-10T20:00:00.123456Z",
                    "mft_changed": "2026-03-10T20:03:00.123456Z",
                    "accessed": "2026-03-10T20:03:00.123456Z",
                },
                fn={
                    "created": "2026-03-10T20:00:00.123456Z",
                    "modified": "2026-03-10T20:00:00.123456Z",
                    "mft_changed": "2026-03-10T20:00:00.123456Z",
                    "accessed": "2026-03-10T20:00:00.123456Z",
                },
            )
            + [
                _mk_usn_event(
                    usn_id="1301",
                    entry="2005",
                    seq="2",
                    file_name="staging_cfg.dat",
                    ts_utc="2026-03-10T20:01:00.000000Z",
                    reasons=["BASIC_INFO_CHANGE", "CLOSE"],
                ),
                _mk_usn_event(
                    usn_id="1302",
                    entry="2005",
                    seq="2",
                    file_name="staging_cfg.dat",
                    ts_utc="2026-03-10T20:02:00.000000Z",
                    reasons=["BASIC_INFO_CHANGE", "CLOSE"],
                ),
                _mk_usn_event(
                    usn_id="1303",
                    entry="2005",
                    seq="2",
                    file_name="staging_cfg.dat",
                    ts_utc="2026-03-10T20:03:00.000000Z",
                    reasons=["BASIC_INFO_CHANGE", "CLOSE"],
                ),
            ],
        )
    )

    # 14. Positive: MFT + LogFile correlated tampering without USN (NTFS-001 + NTFS-006 + NTFS-009)
    scenarios.append(
        EvaluationScenario(
            scenario_id="SCN-14",
            category="mft_logfile_corroborated_backdating",
            ground_truth_positive=True,
            expected_rules=["NTFS-001", "NTFS-006", "NTFS-009"],
            expect_strong_cross_artifact=True,
            forensic_events=_mk_mft_events(
                entry="2006",
                seq="5",
                file_name="loader_mod.sys",
                si={
                    "created": "2024-05-01T00:00:00.000000Z",
                    "modified": "2024-05-01T00:00:00.000000Z",
                    "mft_changed": "2026-03-10T21:05:00.321000Z",
                    "accessed": "2024-05-01T00:00:00.000000Z",
                },
                fn={
                    "created": "2026-03-10T21:00:00.654000Z",
                    "modified": "2026-03-10T21:00:00.654000Z",
                    "mft_changed": "2026-03-10T21:00:00.654000Z",
                    "accessed": "2026-03-10T21:00:00.654000Z",
                },
            )
            + [
                _mk_logfile_event(
                    lsn="990410",
                    tx_id="TX-410",
                    entry="2006",
                    file_name="loader_mod.sys",
                    ts_utc="2026-03-10T21:05:00.321000Z",
                )
            ],
        )
    )

    return scenarios


def run_synthetic_ntfs_evaluation() -> Dict[str, Any]:
    """Executes the reproducible synthetic benchmark and returns measured evaluation metrics."""
    scenarios = build_synthetic_evaluation_dataset()

    tp = fp = tn = fn = 0
    strong_tp = strong_fp = strong_fn = 0
    rule_stats: Dict[str, Dict[str, int]] = {}
    scenario_results: List[Dict[str, Any]] = []
    total_correlations = 0

    for scn in scenarios:
        out = run_ntfs_manipulation_detection(
            investigation_id=f"INV-EVAL-{scn.scenario_id}",
            run_id=f"NRUN-EVAL-{scn.scenario_id}",
            forensic_events=scn.forensic_events,
            time_anchors=scn.time_anchors,
            temporal_boundaries=scn.temporal_boundaries,
            clock_segments=scn.clock_segments,
            reference_now_utc="2026-03-11T00:00:00.000000Z",
        )
        total_correlations += len(out.correlations)

        flagged_positive = any(
            f.classification in {"suspicious_timestamp_pattern", "strong_cross_artifact_indicator"}
            for f in out.findings
        )
        flagged_strong = any(
            f.classification == "strong_cross_artifact_indicator" for f in out.findings
        )
        triggered_rules = sorted({f.rule_id for f in out.findings})

        if scn.ground_truth_positive and flagged_positive:
            tp += 1
            outcome = "TP"
        elif not scn.ground_truth_positive and not flagged_positive:
            tn += 1
            outcome = "TN"
        elif not scn.ground_truth_positive and flagged_positive:
            fp += 1
            outcome = "FP"
        else:
            fn += 1
            outcome = "FN"

        if scn.expect_strong_cross_artifact and flagged_strong:
            strong_tp += 1
        elif not scn.expect_strong_cross_artifact and flagged_strong:
            strong_fp += 1
        elif scn.expect_strong_cross_artifact and not flagged_strong:
            strong_fn += 1

        for expected_rule in scn.expected_rules:
            st = rule_stats.setdefault(expected_rule, {"expected": 0, "hit": 0})
            st["expected"] += 1
            if expected_rule in triggered_rules:
                st["hit"] += 1

        scenario_results.append(
            {
                "scenario_id": scn.scenario_id,
                "category": scn.category,
                "ground_truth_positive": scn.ground_truth_positive,
                "predicted_positive": flagged_positive,
                "predicted_strong_cross_artifact": flagged_strong,
                "outcome": outcome,
                "expected_rules": scn.expected_rules,
                "triggered_rules": triggered_rules,
                "correlations_found": len(out.correlations),
            }
        )

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    cross_prec = strong_tp / (strong_tp + strong_fp) if (strong_tp + strong_fp) > 0 else 0.0
    cross_rec = strong_tp / (strong_tp + strong_fn) if (strong_tp + strong_fn) > 0 else 0.0

    rule_performance = {
        rid: {
            "expected_triggers": st["expected"],
            "actual_hits": st["hit"],
            "hit_rate": round(st["hit"] / st["expected"], 4) if st["expected"] > 0 else 0.0,
        }
        for rid, st in sorted(rule_stats.items())
    }

    return {
        "dataset_size": len(scenarios),
        "positive_scenarios": sum(1 for s in scenarios if s.ground_truth_positive),
        "benign_or_inconclusive_scenarios": sum(1 for s in scenarios if not s.ground_truth_positive),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
        },
        "cross_artifact_correlation_performance": {
            "total_correlations_generated": total_correlations,
            "strong_indicator_tp": strong_tp,
            "strong_indicator_fp": strong_fp,
            "strong_indicator_fn": strong_fn,
            "strong_indicator_precision": round(cross_prec, 4),
            "strong_indicator_recall": round(cross_rec, 4),
        },
        "rule_performance": rule_performance,
        "scenario_results": scenario_results,
        "limitations": (
            "Measured exclusively on 14 deterministic synthetic ground-truth scenarios with clean parsed "
            "CSV structures. These metrics validate internal rule logic and false-positive suppression "
            "and MUST NOT be extrapolated as real-world forensic detection accuracy."
        ),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_synthetic_ntfs_evaluation(), indent=2))
