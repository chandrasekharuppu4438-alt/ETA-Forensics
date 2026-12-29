"""Controlled Synthetic Dataset & Evaluation Harness for Phase 8 ML Anomaly Detection.

Generates strictly separated Training, Validation, and Test forensic datasets
with zero data leakage and evaluates the unsupervised Isolation Forest pipeline
across all 11 required temporal & NTFS scenario categories, multiple
contamination settings, and side-by-side comparison against Phase 7 rule-based
NTFS detection.

IMPORTANT SCIENTIFIC & FORENSIC CAVEAT:
  - Labels are used EXCLUSIVELY for independent post-hoc evaluation on
    validation/test splits and are NEVER provided to Isolation Forest during
    training (strictly unsupervised).
  - Metrics reported by this module reflect controlled synthetic scenarios only
    and MUST NOT be extrapolated as real-world forensic detection accuracy on
    live systems or disk images.
"""

from __future__ import annotations

import json
import math
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from forensic_engine.anomaly_scoring import ScoringConfig, score_and_classify_records
from forensic_engine.isolation_forest import (
    IsolationForestConfig,
    TemporalIsolationForestModel,
)
from forensic_engine.ntfs_manipulation_detector import run_ntfs_manipulation_detection
from forensic_engine.temporal_features import (
    FEATURE_SCHEMA_VERSION,
    ExtractedFeatureRecord,
    extract_temporal_features,
)

ANOMALOUS_PRED_CLASSES = frozenset({"unusual_pattern", "high_anomaly_score"})
SUSPICIOUS_NTFS_CLASSES = frozenset(
    {
        "suspicious_timestamp_pattern",
        "strong_cross_artifact_indicator",
        "moderate_manipulation_indicator",
        "strong_manipulation_indicator",
    }
)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _make_mft_pair(
    base_id: str,
    entry_num: int,
    seq_num: int,
    file_name: str,
    parent_path: str,
    si_created: datetime,
    si_modified: datetime,
    si_mft: datetime,
    fn_created: datetime,
    fn_modified: datetime,
    evidence_id: str = "EV-SYN-MFT",
) -> List[Dict[str, Any]]:
    meta_base = {
        "mft_entry_number": str(entry_num),
        "entry_number": str(entry_num),
        "file_reference": str(entry_num),
        "sequence_number": str(seq_num),
        "parent_path": parent_path,
        "source_format": "mftecmd_csv",
        "raw_binary_mft_parsed": False,
    }
    full_path = f"{parent_path}\\{file_name}"
    specs = [
        ("mft_si_created", "$SI_CREATED", si_created),
        ("mft_si_modified", "$SI_MODIFIED", si_modified),
        ("mft_si_mft_changed", "$SI_MFT_CHANGED", si_mft),
        ("mft_si_accessed", "$SI_ACCESSED", si_modified),
        ("mft_fn_created", "$FN_CREATED", fn_created),
        ("mft_fn_modified", "$FN_MODIFIED", fn_modified),
        ("mft_fn_mft_changed", "$FN_MFT_CHANGED", fn_created),
        ("mft_fn_accessed", "$FN_ACCESSED", fn_created),
    ]
    rows: List[Dict[str, Any]] = []
    for idx, (etype, ts_type, dt) in enumerate(specs):
        ts_str = _iso(dt)
        rows.append(
            {
                "event_id": f"{base_id}-{idx}",
                "evidence_id": evidence_id,
                "source_artifact": "ntfs_mft_csv",
                "event_type": etype,
                "object_name": file_name,
                "object_path": full_path,
                "original_timestamp": ts_str,
                "normalized_utc": ts_str,
                "normalized_timestamp_utc": ts_str,
                "timezone_assumption": "UTC",
                "timestamp_type": ts_type,
                "extraction_status": "parsed",
                "source_record_id": f"{entry_num}:{seq_num}:{ts_type}",
                "metadata_json": json.dumps(meta_base),
            }
        )
    return rows


def _make_usn_event(
    event_id: str,
    usn: int,
    entry_num: int,
    seq_num: int,
    file_name: str,
    parent_path: str,
    ts: datetime,
    reasons: str,
    evidence_id: str = "EV-SYN-USN",
) -> Dict[str, Any]:
    ts_str = _iso(ts)
    is_bic = "BASIC_INFO_CHANGE" in reasons.upper()
    return {
        "event_id": event_id,
        "evidence_id": evidence_id,
        "source_artifact": "ntfs_usn_csv",
        "event_type": "usn_basic_info_change" if is_bic else "usn_file_update",
        "object_name": file_name,
        "object_path": f"{parent_path}\\{file_name}",
        "original_timestamp": ts_str,
        "normalized_utc": ts_str,
        "normalized_timestamp_utc": ts_str,
        "timezone_assumption": "UTC",
        "timestamp_type": "USN_TIMESTAMP",
        "extraction_status": "parsed",
        "source_record_id": str(usn),
        "metadata_json": json.dumps(
            {
                "usn": usn,
                "update_sequence_number": usn,
                "mft_entry_number": str(entry_num),
                "file_reference": str(entry_num),
                "sequence_number": str(seq_num),
                "update_reasons": reasons,
                "basic_info_change_indicator": is_bic,
            }
        ),
    }


def _make_logfile_event(
    event_id: str,
    lsn: int,
    tx_id: str,
    entry_num: int,
    seq_num: int,
    file_name: str,
    ts: datetime,
    attr: str = "$STANDARD_INFORMATION (0x10)",
    redo: str = "UpdateResidentValue",
    evidence_id: str = "EV-SYN-LOG",
) -> Dict[str, Any]:
    ts_str = _iso(ts)
    return {
        "event_id": event_id,
        "evidence_id": evidence_id,
        "source_artifact": "ntfs_logfile_csv",
        "event_type": "logfile_si_update",
        "object_name": file_name,
        "object_path": f"C:\\Users\\analyst\\{file_name}",
        "original_timestamp": ts_str,
        "normalized_utc": ts_str,
        "normalized_timestamp_utc": ts_str,
        "timezone_assumption": "UTC",
        "timestamp_type": "LOGFILE_TIMESTAMP",
        "extraction_status": "parsed",
        "source_record_id": str(lsn),
        "metadata_json": json.dumps(
            {
                "lsn": lsn,
                "transaction_id": tx_id,
                "mft_entry_number": str(entry_num),
                "file_reference": str(entry_num),
                "sequence_number": str(seq_num),
                "attribute_type": attr,
                "redo_operation": redo,
                "is_mft_operation": True,
                "is_timestamp_modification_indicator": "$STANDARD_INFORMATION" in attr,
                "raw_binary_logfile_parsed": False,
            }
        ),
    }


def _make_app_event(
    event_id: str,
    file_name: str,
    ts: datetime,
    source_artifact: str = "chrome_history",
    event_type: str = "browser_visit",
    extraction_status: str = "parsed",
    tz: str = "UTC",
) -> Dict[str, Any]:
    ts_str = _iso(ts)
    return {
        "event_id": event_id,
        "evidence_id": "EV-SYN-APP",
        "source_artifact": source_artifact,
        "event_type": event_type,
        "object_name": file_name,
        "object_path": f"https://intranet.example.local/{file_name}",
        "original_timestamp": ts_str,
        "normalized_utc": ts_str,
        "normalized_timestamp_utc": ts_str,
        "timezone_assumption": tz,
        "timestamp_type": "VISIT_TIME",
        "extraction_status": extraction_status,
        "source_record_id": event_id,
        "metadata_json": "{}",
    }


def _build_training_baseline(seed: int = 101) -> Tuple[List[ExtractedFeatureRecord], Dict[str, Any]]:
    """Builds strictly unlabeled normal baseline training records across 7 days (no anomalous contamination)."""
    rng = random.Random(seed)
    start_dt = datetime(2025, 3, 10, 9, 0, 0, 123456, tzinfo=timezone.utc)
    events: List[Dict[str, Any]] = []
    anchors: List[Dict[str, Any]] = []
    windows: List[Dict[str, Any]] = []
    segments: List[Dict[str, Any]] = []

    entry_counter = 1000
    usn_counter = 10000
    lsn_counter = 50000

    # 7 full days of normal baseline activity so day_of_week and normal artifact mixtures are represented
    for day in range(7):
        day_base = start_dt + timedelta(days=day)
        # Stable clock anchors (+/- 0.8s jitter around +2.0s offset) across morning & afternoon
        for h in range(0, 6):
            t_anc = day_base + timedelta(hours=h)
            off = round(2.0 + rng.uniform(-0.7, 0.7), 3)
            anchors.append(
                {
                    "anchor_id": f"ANC-TRN-D{day}-H{h}",
                    "system_timestamp_utc": _iso(t_anc),
                    "external_timestamp_utc": _iso(t_anc + timedelta(seconds=off)),
                    "calculated_offset_seconds": off,
                    "uncertainty_seconds": 1.0,
                    "reference_timezone": "UTC",
                }
            )
            if h < 5:
                windows.append(
                    {
                        "window_id": f"WIN-TRN-D{day}-H{h}",
                        "window_start_utc": _iso(t_anc),
                        "window_end_utc": _iso(t_anc + timedelta(hours=1)),
                        "weighted_mean_offset_seconds": off,
                        "std_dev_seconds": 0.4,
                        "offset_variation_seconds": 1.0,
                        "propagated_uncertainty_seconds": 1.0,
                        "has_conflicts": False,
                    }
                )
        segments.append(
            {
                "segment_id": f"SEG-TRN-D{day}",
                "segment_start_utc": _iso(day_base - timedelta(minutes=30)),
                "segment_end_utc": _iso(day_base + timedelta(hours=6)),
                "segment_type": "stable_offset",
                "base_offset_seconds": 2.0,
                "drift_rate_sec_per_hour": 0.0,
                "uncertainty_seconds": 1.0,
            }
        )

        # Normal file activity (MFT + USN + benign LogFile)
        for i in range(4):
            t_file = day_base + timedelta(hours=1, minutes=i * 18 + rng.randint(0, 4), microseconds=rng.randint(1000, 999000))
            entry_counter += 1
            usn_counter += 10
            lsn_counter += 10
            fname = f"report_d{day}_{i:02d}.docx"
            events.extend(
                _make_mft_pair(
                    f"TRN-MFT-D{day}-{i}",
                    entry_counter,
                    1,
                    fname,
                    "C:\\Users\\analyst\\Documents",
                    si_created=t_file,
                    si_modified=t_file + timedelta(seconds=rng.randint(10, 45)),
                    si_mft=t_file + timedelta(seconds=rng.randint(12, 50)),
                    fn_created=t_file,
                    fn_modified=t_file,
                )
            )
            events.append(
                _make_usn_event(
                    f"TRN-USN-D{day}-{i}",
                    usn_counter,
                    entry_counter,
                    1,
                    fname,
                    "C:\\Users\\analyst\\Documents",
                    t_file + timedelta(seconds=2),
                    "FILE_CREATE|DATA_EXTEND|CLOSE",
                )
            )
            events.append(
                _make_logfile_event(
                    f"TRN-LOG-D{day}-{i}",
                    lsn_counter,
                    f"TX-TRN-D{day}-{i}",
                    entry_counter,
                    1,
                    fname,
                    t_file + timedelta(seconds=2),
                    attr="$DATA",
                    redo="WriteEndOfFileRecordSegment",
                )
            )

        # Normal browser/application activity (in its own dedicated hour so single-artifact app bursts are normal)
        for j in range(4):
            t_app = day_base + timedelta(hours=3, minutes=j * 6, microseconds=rng.randint(1000, 999000))
            events.append(_make_app_event(f"TRN-APP-D{day}-{j}", f"page_d{day}_{j}.html", t_app))

        # Legitimate file copies & renames (SI_Modified older than SI_Created while SI_Created == FN_Created)
        for k in range(2):
            t_copy = day_base + timedelta(hours=2, minutes=10 + k * 25, microseconds=rng.randint(1000, 999000))
            entry_counter += 1
            usn_counter += 10
            fname = f"copied_archive_d{day}_{k}.pdf"
            events.extend(
                _make_mft_pair(
                    f"TRN-COPY-D{day}-{k}",
                    entry_counter,
                    1,
                    fname,
                    "C:\\Users\\analyst\\Downloads",
                    si_created=t_copy,
                    si_modified=t_copy - timedelta(days=3),
                    si_mft=t_copy,
                    fn_created=t_copy,
                    fn_modified=t_copy,
                )
            )
            events.append(
                _make_usn_event(
                    f"TRN-COPY-USN-D{day}-{k}",
                    usn_counter,
                    entry_counter,
                    1,
                    fname,
                    "C:\\Users\\analyst\\Downloads",
                    t_copy,
                    "FILE_CREATE|RENAME_NEW_NAME|CLOSE",
                )
            )

    ext = extract_temporal_features(
        forensic_events=events,
        time_anchors=anchors,
        temporal_windows=windows,
        clock_model_segments=segments,
    )
    return ext.records, {
        "split": "training",
        "record_count": len(ext.records),
        "raw_event_count": len(events),
        "composition": "Unlabeled 7-day normal baseline: normal file activity (MFT/USN/LogFile), normal browser/application activity, stable clock offset, and legitimate file copy/rename behavior.",
    }


def _build_scenario_bundle(scenario_name: str, split_tag: str, offset_days: int) -> Dict[str, Any]:
    """Builds one self-contained synthetic scenario for Validation or Test evaluation."""
    base = datetime(2025, 4, 1, 10, 0, 0, 234567, tzinfo=timezone.utc) + timedelta(days=offset_days)
    events: List[Dict[str, Any]] = []
    anchors: List[Dict[str, Any]] = []
    windows: List[Dict[str, Any]] = []
    boundaries: List[Dict[str, Any]] = []
    segments: List[Dict[str, Any]] = []

    # Default benign stable clock context
    def _add_stable_clock(offset_sec: float = 2.0) -> None:
        for idx, m in enumerate((-30, 0, 30)):
            t_a = base + timedelta(minutes=m)
            anchors.append(
                {
                    "anchor_id": f"ANC-{split_tag}-{scenario_name}-{idx}",
                    "system_timestamp_utc": _iso(t_a),
                    "external_timestamp_utc": _iso(t_a + timedelta(seconds=offset_sec)),
                    "calculated_offset_seconds": offset_sec,
                    "uncertainty_seconds": 1.0,
                    "reference_timezone": "UTC",
                }
            )
        windows.append(
            {
                "window_id": f"WIN-{split_tag}-{scenario_name}",
                "window_start_utc": _iso(base - timedelta(hours=1)),
                "window_end_utc": _iso(base + timedelta(hours=1)),
                "weighted_mean_offset_seconds": offset_sec,
                "std_dev_seconds": 0.4,
                "offset_variation_seconds": 1.0,
                "propagated_uncertainty_seconds": 1.0,
                "has_conflicts": False,
            }
        )
        segments.append(
            {
                "segment_id": f"SEG-{split_tag}-{scenario_name}",
                "segment_start_utc": _iso(base - timedelta(hours=1)),
                "segment_end_utc": _iso(base + timedelta(hours=1)),
                "segment_type": "stable_offset",
                "base_offset_seconds": offset_sec,
                "drift_rate_sec_per_hour": 0.0,
                "uncertainty_seconds": 1.0,
            }
        )

    expected_anomaly: Optional[bool] = False
    expected_insufficient = False

    if scenario_name == "normal_file_activity":
        _add_stable_clock(2.0)
        events.extend(
            _make_mft_pair(
                f"{split_tag}-NF", 5001, 1, "notes.txt", "C:\\Users\\analyst\\Docs",
                base, base + timedelta(seconds=20), base + timedelta(seconds=22), base, base
            )
        )
        events.append(_make_usn_event(f"{split_tag}-NF-U", 60001, 5001, 1, "notes.txt", "C:\\Users\\analyst\\Docs", base + timedelta(seconds=2), "FILE_CREATE|DATA_EXTEND|CLOSE"))
        events.append(_make_logfile_event(f"{split_tag}-NF-L", 70001, "TX-NF", 5001, 1, "notes.txt", base + timedelta(seconds=2), attr="$DATA", redo="WriteEndOfFileRecordSegment"))
        expected_anomaly = False

    elif scenario_name == "normal_application_activity":
        _add_stable_clock(1.8)
        for i in range(4):
            events.append(_make_app_event(f"{split_tag}-NA-{i}", f"dashboard_{i}.html", base + timedelta(minutes=i * 6)))
        expected_anomaly = False

    elif scenario_name == "stable_clock_offset":
        _add_stable_clock(2.2)
        events.extend(
            _make_mft_pair(
                f"{split_tag}-SC", 5002, 1, "invoice.xlsx", "C:\\Users\\analyst\\Docs",
                base + timedelta(minutes=2), base + timedelta(minutes=3), base + timedelta(minutes=3),
                base + timedelta(minutes=2), base + timedelta(minutes=2),
            )
        )
        events.append(_make_usn_event(f"{split_tag}-SC-U", 60002, 5002, 1, "invoice.xlsx", "C:\\Users\\analyst\\Docs", base + timedelta(minutes=2), "FILE_CREATE|CLOSE"))
        expected_anomaly = False

    elif scenario_name == "legitimate_file_copy_and_rename":
        _add_stable_clock(2.1)
        events.extend(
            _make_mft_pair(
                f"{split_tag}-CP", 5003, 1, "renamed_manual.pdf", "C:\\Users\\analyst\\Downloads",
                si_created=base, si_modified=base - timedelta(days=3), si_mft=base,
                fn_created=base, fn_modified=base,
            )
        )
        events.append(_make_usn_event(f"{split_tag}-CP-U", 60003, 5003, 1, "renamed_manual.pdf", "C:\\Users\\analyst\\Downloads", base, "FILE_CREATE|RENAME_NEW_NAME|CLOSE"))
        expected_anomaly = False

    elif scenario_name == "gradual_clock_drift":
        # Significant gradual drift (+180s/hr) and growing offset magnitude
        for idx, (m, off) in enumerate([(-30, 110.0), (0, 200.0), (30, 290.0)]):
            t_a = base + timedelta(minutes=m)
            anchors.append(
                {
                    "anchor_id": f"ANC-{split_tag}-GD-{idx}",
                    "system_timestamp_utc": _iso(t_a),
                    "external_timestamp_utc": _iso(t_a + timedelta(seconds=off)),
                    "calculated_offset_seconds": off,
                    "uncertainty_seconds": 8.0,
                    "reference_timezone": "UTC",
                }
            )
        windows.append(
            {
                "window_id": f"WIN-{split_tag}-GD",
                "window_start_utc": _iso(base - timedelta(hours=1)),
                "window_end_utc": _iso(base + timedelta(hours=1)),
                "weighted_mean_offset_seconds": 200.0,
                "std_dev_seconds": 73.5,
                "offset_variation_seconds": 180.0,
                "propagated_uncertainty_seconds": 45.0,
                "has_conflicts": False,
            }
        )
        segments.append(
            {
                "segment_id": f"SEG-{split_tag}-GD",
                "segment_start_utc": _iso(base - timedelta(hours=1)),
                "segment_end_utc": _iso(base + timedelta(hours=1)),
                "segment_type": "gradual_drift",
                "base_offset_seconds": 200.0,
                "drift_rate_sec_per_hour": 180.0,
                "uncertainty_seconds": 45.0,
            }
        )
        boundaries.append(
            {
                "boundary_id": f"BND-{split_tag}-GD",
                "boundary_type": "gradual_drift_transition",
                "estimated_transition_time": _iso(base),
            }
        )
        events.extend(
            _make_mft_pair(
                f"{split_tag}-GD", 5004, 1, "drifted_log.txt", "C:\\Users\\analyst\\Logs",
                base, base + timedelta(seconds=10), base + timedelta(seconds=10), base, base
            )
        )
        expected_anomaly = True

    elif scenario_name == "abrupt_clock_adjustment":
        # Sudden 3600s clock shift boundary right next to file operation
        for idx, (m, off) in enumerate([(-20, 2.0), (5, 3605.0)]):
            t_a = base + timedelta(minutes=m)
            anchors.append(
                {
                    "anchor_id": f"ANC-{split_tag}-AC-{idx}",
                    "system_timestamp_utc": _iso(t_a),
                    "external_timestamp_utc": _iso(t_a + timedelta(seconds=off)),
                    "calculated_offset_seconds": off,
                    "uncertainty_seconds": 2.0,
                    "reference_timezone": "UTC",
                }
            )
        windows.append(
            {
                "window_id": f"WIN-{split_tag}-AC",
                "window_start_utc": _iso(base - timedelta(hours=1)),
                "window_end_utc": _iso(base + timedelta(hours=1)),
                "weighted_mean_offset_seconds": 1803.5,
                "std_dev_seconds": 1801.5,
                "offset_variation_seconds": 3603.0,
                "propagated_uncertainty_seconds": 900.0,
                "has_conflicts": True,
            }
        )
        boundaries.append(
            {
                "boundary_id": f"BND-{split_tag}-AC",
                "boundary_type": "abrupt_offset_transition",
                "estimated_transition_time": _iso(base + timedelta(seconds=30)),
            }
        )
        segments.append(
            {
                "segment_id": f"SEG-{split_tag}-AC",
                "segment_start_utc": _iso(base - timedelta(hours=1)),
                "segment_end_utc": _iso(base + timedelta(hours=1)),
                "segment_type": "conflicting_period",
                "base_offset_seconds": 3605.0,
                "drift_rate_sec_per_hour": 0.0,
                "uncertainty_seconds": 900.0,
            }
        )
        events.extend(
            _make_mft_pair(
                f"{split_tag}-AC", 5005, 1, "shifted_exec.exe", "C:\\Temp",
                base, base + timedelta(seconds=15), base + timedelta(seconds=15), base, base
            )
        )
        expected_anomaly = True

    elif scenario_name == "repeated_metadata_changes":
        _add_stable_clock(2.0)
        events.extend(
            _make_mft_pair(
                f"{split_tag}-RM", 5006, 2, "tampered_cfg.ini", "C:\\ProgramData",
                base.replace(microsecond=0), base.replace(microsecond=0), base + timedelta(seconds=40),
                base, base
            )
        )
        for rep in range(6):
            events.append(
                _make_usn_event(
                    f"{split_tag}-RM-U-{rep}",
                    61000 + rep * 10,
                    5006,
                    2,
                    "tampered_cfg.ini",
                    "C:\\ProgramData",
                    base + timedelta(seconds=5 * rep),
                    "BASIC_INFO_CHANGE|CLOSE",
                )
            )
        events.append(
            _make_logfile_event(
                f"{split_tag}-RM-L-0", 71001, "TX-RM-1", 5006, 2, "tampered_cfg.ini",
                base + timedelta(seconds=15)
            )
        )
        events.append(
            _make_logfile_event(
                f"{split_tag}-RM-L-1", 71002, "TX-RM-2", 5006, 2, "tampered_cfg.ini",
                base + timedelta(seconds=25)
            )
        )
        expected_anomaly = True

    elif scenario_name == "si_fn_timestamp_discrepancy":
        _add_stable_clock(2.0)
        backdated = (base - timedelta(days=420)).replace(microsecond=0)
        events.extend(
            _make_mft_pair(
                f"{split_tag}-SF", 5007, 4, "backdated_dropper.exe", "C:\\Users\\suspect\\AppData",
                si_created=backdated, si_modified=backdated, si_mft=base + timedelta(seconds=12),
                fn_created=base, fn_modified=base,
            )
        )
        events.append(
            _make_usn_event(
                f"{split_tag}-SF-U", 62001, 5007, 4, "backdated_dropper.exe", "C:\\Users\\suspect\\AppData",
                base + timedelta(seconds=12), "BASIC_INFO_CHANGE|CLOSE"
            )
        )
        events.append(
            _make_logfile_event(
                f"{split_tag}-SF-L", 72001, "TX-SF-1", 5007, 4, "backdated_dropper.exe",
                base + timedelta(seconds=12)
            )
        )
        expected_anomaly = True

    elif scenario_name == "conflicting_anchors":
        for idx, off in enumerate((-540.0, 620.0, -480.0, 590.0)):
            t_a = base + timedelta(minutes=idx * 4)
            anchors.append(
                {
                    "anchor_id": f"ANC-{split_tag}-CF-{idx}",
                    "system_timestamp_utc": _iso(t_a),
                    "external_timestamp_utc": _iso(t_a + timedelta(seconds=off)),
                    "calculated_offset_seconds": off,
                    "uncertainty_seconds": 120.0,
                    "reference_timezone": "unknown",
                }
            )
        windows.append(
            {
                "window_id": f"WIN-{split_tag}-CF",
                "window_start_utc": _iso(base - timedelta(hours=1)),
                "window_end_utc": _iso(base + timedelta(hours=1)),
                "weighted_mean_offset_seconds": 47.5,
                "std_dev_seconds": 560.0,
                "offset_variation_seconds": 1160.0,
                "propagated_uncertainty_seconds": 420.0,
                "has_conflicts": True,
            }
        )
        events.append(_make_app_event(f"{split_tag}-CF-0", "auth_session.json", base, tz="unknown"))
        expected_anomaly = True

    elif scenario_name == "unusual_event_sequence":
        _add_stable_clock(2.0)
        # Future-dated / timestamp_error + out-of-order USN sequence
        future_dt = datetime(2034, 1, 15, 3, 0, 0, tzinfo=timezone.utc)
        events.append(
            _make_app_event(
                f"{split_tag}-SEQ-0", "corrupt_event.bin", future_dt,
                extraction_status="timestamp_error", tz="unknown"
            )
        )
        events.append(_make_usn_event(f"{split_tag}-SEQ-U1", 65001, 5009, 1, "seq_file.dat", "C:\\Temp", base + timedelta(minutes=10), "BASIC_INFO_CHANGE|CLOSE"))
        events.append(_make_usn_event(f"{split_tag}-SEQ-U2", 65002, 5009, 1, "seq_file.dat", "C:\\Temp", base - timedelta(minutes=30), "BASIC_INFO_CHANGE|CLOSE"))
        expected_anomaly = True

    elif scenario_name == "missing_artifact_coverage":
        # Deliberately sparse single event with missing timestamp, no NTFS, no anchors, no temporal analysis
        events.append(
            {
                "event_id": f"{split_tag}-MISS-0",
                "evidence_id": "EV-SYN-SPARSE",
                "source_artifact": "general_csv",
                "event_type": "generic_row",
                "object_name": "sparse_entry.csv",
                "object_path": "",
                "original_timestamp": "NOT-A-DATE",
                "normalized_utc": "",
                "normalized_timestamp_utc": "",
                "timezone_assumption": "",
                "timestamp_type": "UNKNOWN",
                "extraction_status": "timestamp_error",
                "source_record_id": "row-1",
                "metadata_json": "{}",
            }
        )
        expected_anomaly = None
        expected_insufficient = True

    return {
        "scenario_name": scenario_name,
        "split": split_tag,
        "expected_anomaly": expected_anomaly,
        "expected_insufficient": expected_insufficient,
        "events": events,
        "anchors": anchors,
        "windows": windows,
        "boundaries": boundaries,
        "segments": segments,
    }


def _compute_binary_metrics(
    labels: Sequence[bool],
    predicted_anomalies: Sequence[bool],
    scores: Sequence[float],
) -> Dict[str, Any]:
    tp = sum(1 for y, p in zip(labels, predicted_anomalies) if y and p)
    fp = sum(1 for y, p in zip(labels, predicted_anomalies) if (not y) and p)
    tn = sum(1 for y, p in zip(labels, predicted_anomalies) if (not y) and (not p))
    fn = sum(1 for y, p in zip(labels, predicted_anomalies) if y and (not p))

    precision = tp / float(tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / float(tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / float(fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / float(fn + tp) if (fn + tp) > 0 else 0.0

    # Exact ROC-AUC and PR-AUC (Average Precision) when both classes exist
    n_pos = sum(1 for y in labels if y)
    n_neg = sum(1 for y in labels if not y)
    roc_auc: Optional[float] = None
    pr_auc: Optional[float] = None
    if n_pos > 0 and n_neg > 0 and len(scores) == len(labels):
        paired = sorted(zip(scores, labels), key=lambda x: -x[0])
        tps = 0
        fps = 0
        prev_tpr = 0.0
        prev_fpr = 0.0
        auc_sum = 0.0
        ap_sum = 0.0
        for _, is_pos in paired:
            if is_pos:
                tps += 1
                ap_sum += tps / float(tps + fps)
            else:
                fps += 1
            tpr = tps / float(n_pos)
            cur_fpr = fps / float(n_neg)
            auc_sum += (cur_fpr - prev_fpr) * (tpr + prev_tpr) / 2.0
            prev_tpr = tpr
            prev_fpr = cur_fpr
        roc_auc = round(auc_sum, 4)
        pr_auc = round(ap_sum / float(n_pos), 4)

    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
    }


def _evaluate_split(
    model: TemporalIsolationForestModel,
    scenarios: Sequence[Dict[str, Any]],
    scoring_config: ScoringConfig,
    run_phase7_comparison: bool = False,
) -> Dict[str, Any]:
    labels: List[bool] = []
    preds_bool: List[bool] = []
    scenario_scores: List[float] = []
    per_scenario: List[Dict[str, Any]] = []

    p7_labels: List[bool] = []
    p7_preds: List[bool] = []

    for sc in scenarios:
        ext = extract_temporal_features(
            forensic_events=sc["events"],
            time_anchors=sc["anchors"],
            temporal_windows=sc["windows"],
            temporal_boundaries=sc["boundaries"],
            clock_model_segments=sc["segments"],
        )
        scored = score_and_classify_records(
            model=model,
            records=ext.records,
            analysis_run_id=f"EVAL-{sc['split']}-{sc['scenario_name']}",
            scoring_config=scoring_config,
            feature_schema_version=ext.feature_schema_version,
            available_feature_names=ext.feature_names,
        )
        valid_scores = [float(p.anomaly_score) for p in scored if p.anomaly_score is not None]
        max_score = max(valid_scores) if valid_scores else None
        detected_ml = any(p.anomaly_classification in ANOMALOUS_PRED_CLASSES for p in scored)
        all_insufficient = bool(scored) and all(
            p.anomaly_classification == "insufficient_feature_coverage" for p in scored
        )

        p7_detected: Optional[bool] = None
        if run_phase7_comparison:
            p7_res = run_ntfs_manipulation_detection(
                investigation_id=f"EVAL-{sc['split']}-{sc['scenario_name']}",
                run_id=f"P7-EVAL-{sc['scenario_name']}",
                forensic_events=sc["events"],
                time_anchors=sc["anchors"],
                temporal_boundaries=sc["boundaries"],
            )
            p7_detected = any(f.classification in SUSPICIOUS_NTFS_CLASSES for f in p7_res.findings)

        entry = {
            "scenario_name": sc["scenario_name"],
            "expected_anomaly": sc["expected_anomaly"],
            "expected_insufficient": sc["expected_insufficient"],
            "records_evaluated": len(scored),
            "max_anomaly_score": round(max_score, 4) if max_score is not None else None,
            "ml_detected_anomaly": detected_ml,
            "withheld_insufficient_coverage": all_insufficient,
            "classifications": sorted({p.anomaly_classification for p in scored}),
        }
        if run_phase7_comparison:
            entry["phase7_rule_detected"] = p7_detected

        per_scenario.append(entry)

        if sc["expected_anomaly"] is not None and max_score is not None:
            labels.append(bool(sc["expected_anomaly"]))
            preds_bool.append(bool(detected_ml))
            scenario_scores.append(max_score)
            if run_phase7_comparison and p7_detected is not None:
                p7_labels.append(bool(sc["expected_anomaly"]))
                p7_preds.append(bool(p7_detected))

    metrics = _compute_binary_metrics(labels, preds_bool, scenario_scores)
    out: Dict[str, Any] = {
        "evaluated_binary_scenarios": len(labels),
        "total_scenarios": len(scenarios),
        "metrics": metrics,
        "per_scenario": per_scenario,
    }
    if run_phase7_comparison and p7_labels:
        out["phase7_rule_comparison"] = _compute_binary_metrics(
            p7_labels, p7_preds, [1.0 if p else 0.0 for p in p7_preds]
        )
    return out


ALL_EVAL_SCENARIOS: Tuple[str, ...] = (
    "normal_file_activity",
    "normal_application_activity",
    "stable_clock_offset",
    "legitimate_file_copy_and_rename",
    "gradual_clock_drift",
    "abrupt_clock_adjustment",
    "repeated_metadata_changes",
    "si_fn_timestamp_discrepancy",
    "conflicting_anchors",
    "unusual_event_sequence",
    "missing_artifact_coverage",
)


def run_synthetic_ml_evaluation(
    contaminations: Sequence[float] = (0.05, 0.10, 0.15, 0.20),
    n_estimators: int = 100,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Executes the full Train / Validation / Test synthetic ML benchmark with zero leakage."""
    train_records, train_meta = _build_training_baseline(seed=101)
    validation_scenarios = [
        _build_scenario_bundle(name, "VAL", offset_days=idx * 2)
        for idx, name in enumerate(ALL_EVAL_SCENARIOS)
    ]
    test_scenarios = [
        _build_scenario_bundle(name, "TST", offset_days=50 + idx * 3)
        for idx, name in enumerate(ALL_EVAL_SCENARIOS)
    ]

    scoring_cfg = ScoringConfig(
        high_anomaly_threshold=0.62,
        unusual_threshold=0.54,
        min_feature_coverage=0.35,
        use_model_offset=True,
    )

    contamination_sweep: List[Dict[str, Any]] = []
    best_model: Optional[TemporalIsolationForestModel] = None
    best_contam = float(contaminations[0])
    best_val_f1 = -1.0

    for contam in contaminations:
        cfg = IsolationForestConfig(
            contamination=float(contam),
            n_estimators=int(n_estimators),
            random_state=int(random_state),
        )
        model = TemporalIsolationForestModel.train(
            records=train_records,
            model_id=f"EVAL-IF-C{int(round(contam * 100))}",
            model_version=f"eval-v1-c{contam:.2f}",
            config=cfg,
        )
        val_eval = _evaluate_split(model, validation_scenarios, scoring_cfg, run_phase7_comparison=False)
        val_f1 = float(val_eval["metrics"]["f1_score"])
        contamination_sweep.append(
            {
                "contamination": float(contam),
                "backend": model.backend,
                "offset_": round(model.offset_, 6),
                "validation_metrics": val_eval["metrics"],
            }
        )
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_contam = float(contam)
            best_model = model

    assert best_model is not None
    test_eval = _evaluate_split(best_model, test_scenarios, scoring_cfg, run_phase7_comparison=True)

    return {
        "evaluation_scope": "CONTROLLED_SYNTHETIC_BENCHMARK_ONLY",
        "backend": best_model.backend,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "splits": {
            "training": train_meta,
            "validation": {
                "scenario_count": len(validation_scenarios),
                "binary_labeled_scenarios": sum(1 for s in validation_scenarios if s["expected_anomaly"] is not None),
                "purpose": "Hyperparameter / contamination sweep only (never used for fitting).",
            },
            "test": {
                "scenario_count": len(test_scenarios),
                "binary_labeled_scenarios": sum(1 for s in test_scenarios if s["expected_anomaly"] is not None),
                "purpose": "Held-out evaluation and comparison with Phase 7 deterministic NTFS rules.",
            },
        },
        "selected_contamination": best_contam,
        "contamination_sweep": contamination_sweep,
        "test_evaluation": test_eval,
        "limitations": [
            "All datasets in this benchmark are synthetically constructed in Python; metrics MUST NOT be generalized to real-world forensic disk images.",
            "Training uses strictly unlabeled baseline normal records; real forensic cases may contain unannotated anomalies inside the training baseline.",
            "Phase 7 rules target NTFS-specific timestamp anomalies ($MFT/$UsnJrnl/$LogFile), whereas Phase 8 ML additionally surfaces clock-drift, abrupt-shift, conflicting-anchor, and sequence anomalies across multi-artifact features.",
            "Isolation Forest anomaly scores represent statistical isolation rarity, never proof of malicious intent.",
        ],
    }


if __name__ == "__main__":
    print(json.dumps(run_synthetic_ml_evaluation(), indent=2))
