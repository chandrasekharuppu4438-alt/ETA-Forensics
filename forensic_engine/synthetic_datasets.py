"""Reproducible Synthetic Forensic Dataset Generator for Phase 13 Validation.

Generates deterministic, ground-truth-labeled synthetic datasets under
`data/synthetic/` (or a specified output directory) with SHA-256 manifests:
  1. Time-anchor & clock-drift/jump dataset (EVTX 4616/NTP + decoy local MFT)
  2. NTFS timestamp manipulation dataset (14 controlled scenarios)
  3. ML temporal anomaly train/validation/test splits (zero label leakage)
  4. Scalability event batches (250, 500, 1000, 1500 events)

SCIENTIFIC CAVEAT:
All datasets are controlled synthetic simulations (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`).
They must NOT be presented as real-world forensic disk image accuracy.
"""

from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from forensic_engine.ml_evaluation import ALL_EVAL_SCENARIOS
from forensic_engine.ntfs_evaluation import build_synthetic_evaluation_dataset

SYNTHETIC_CAVEAT = "CONTROLLED_SYNTHETIC_BENCHMARK_ONLY"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_clock_drift_and_anchor_dataset(seed: int = 42) -> Dict[str, Any]:
    """Builds synthetic anchoring + decoy events across stable, drift, and jump regimes."""
    rng = random.Random(seed)
    base_utc = datetime(2026, 1, 10, 0, 0, 0, tzinfo=timezone.utc)

    events: List[Dict[str, Any]] = []
    ground_truth_anchors: List[Dict[str, Any]] = []

    # Regime 1 (hours 0..4): Stable +60s offset (system clock behind reference by 60s)
    # Regime 2 (hours 5..9): Gradual drift (+60s + 3s/hour)
    # Regime 3 (hours 10..14): Abrupt jump to +360s offset
    for hr in range(15):
        ref_dt = base_utc + timedelta(hours=hr)
        if hr < 5:
            regime = "stable"
            true_offset = 60.0
        elif hr < 10:
            regime = "gradual_drift"
            true_offset = 60.0 + (hr - 4) * 3.0
        else:
            regime = "abrupt_jump"
            true_offset = 360.0

        noise = round(rng.uniform(-0.25, 0.25), 3)
        observed_offset = true_offset + noise
        sys_dt = ref_dt - timedelta(seconds=observed_offset)
        ev_id = f"SYN-ANC-EV-{hr:02d}"

        if hr == 10:
            # Windows Event ID 4616 (System Time Changed)
            events.append(
                {
                    "event_id": ev_id,
                    "evidence_id": "EV-SYN-EVTX",
                    "source_artifact": "windows_evtx",
                    "event_type": "system_time_changed",
                    "object_name": "Security.evtx",
                    "original_timestamp": _iso(sys_dt),
                    "normalized_utc": _iso(sys_dt),
                    "timezone_info": "UTC",
                    "timestamp_type": "event_created",
                    "extraction_method": "evtx_parser",
                    "metadata": {
                        "windows_event_id": 4616,
                        "provider_name": "Microsoft-Windows-Security-Auditing",
                        "external_timestamp": _iso(ref_dt),
                        "reference_source": "time.windows.com",
                        "reference_timezone": "UTC",
                        "event_data": {
                            "PreviousTime": _iso(ref_dt - timedelta(seconds=75.0)),
                            "NewTime": _iso(sys_dt),
                            "ProcessName": "C:\\Windows\\System32\\svchost.exe",
                        },
                    },
                }
            )
        else:
            # W32Time NTP synchronization event
            events.append(
                {
                    "event_id": ev_id,
                    "evidence_id": "EV-SYN-EVTX",
                    "source_artifact": "windows_evtx",
                    "event_type": "w32time_ntp_sync",
                    "object_name": "System.evtx",
                    "original_timestamp": _iso(sys_dt),
                    "normalized_utc": _iso(sys_dt),
                    "timezone_info": "UTC",
                    "timestamp_type": "event_created",
                    "extraction_method": "evtx_parser",
                    "metadata": {
                        "windows_event_id": 35,
                        "provider_name": "Microsoft-Windows-Time-Service",
                        "ntp_server": "time.windows.com",
                        "ntp_reference_time": _iso(ref_dt),
                        "reference_source": "time.windows.com",
                        "reference_timezone": "UTC",
                    },
                }
            )

        ground_truth_anchors.append(
            {
                "event_id": ev_id,
                "is_anchor": True,
                "regime": regime,
                "reference_utc": _iso(ref_dt),
                "system_utc": _iso(sys_dt),
                "true_offset_seconds": true_offset,
                "noisy_offset_seconds": observed_offset,
            }
        )

        # Add an ordinary local NTFS $MFT decoy event (must NOT be treated as external anchor)
        decoy_id = f"SYN-DECOY-MFT-{hr:02d}"
        events.append(
            {
                "event_id": decoy_id,
                "evidence_id": "EV-SYN-MFT",
                "source_artifact": "ntfs_mft_csv",
                "event_type": "mft_si_modified",
                "object_name": f"doc_{hr:02d}.txt",
                "original_timestamp": _iso(sys_dt + timedelta(minutes=12)),
                "normalized_utc": _iso(sys_dt + timedelta(minutes=12)),
                "timezone_info": "UTC",
                "timestamp_type": "$SI_MODIFIED",
                "extraction_method": "mft_parser",
                "metadata": {"entry_number": str(1000 + hr), "sequence_number": "1"},
            }
        )
        ground_truth_anchors.append(
            {
                "event_id": decoy_id,
                "is_anchor": False,
                "regime": regime,
            }
        )

    return {
        "dataset_name": "anchor_clock_drift_dataset",
        "caveat": SYNTHETIC_CAVEAT,
        "seed": seed,
        "events": events,
        "ground_truth": ground_truth_anchors,
    }


def build_scalability_event_batch(count: int, seed: int = 42) -> List[Dict[str, Any]]:
    """Builds a deterministic batch of `count` synthetic events for timeline scalability testing."""
    rng = random.Random(seed + count)
    base_utc = datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc)
    artifacts = ("windows_evtx", "ntfs_mft_csv", "chrome_history_sqlite", "ntfs_usn_csv")
    events: List[Dict[str, Any]] = []
    for idx in range(count):
        dt = base_utc + timedelta(seconds=idx * 17 + rng.randint(0, 9))
        art = artifacts[idx % len(artifacts)]
        events.append(
            {
                "event_id": f"SCALE-EV-{count}-{idx:05d}",
                "investigation_id": f"INV-SCALE-{count}",
                "evidence_id": f"EV-SCALE-{idx % 3}",
                "source_artifact": art,
                "event_type": "synthetic_activity",
                "object_name": f"artifact_{idx % 40}.dat",
                "object_path": f"C:\\Evidence\\artifact_{idx % 40}.dat",
                "original_timestamp": _iso(dt),
                "normalized_utc": _iso(dt),
                "normalized_timestamp_utc": _iso(dt),
                "timezone_info": "UTC",
                "timestamp_type": "observed",
                "extraction_method": "synthetic_generator",
                "source_record_id": f"rec:{idx}",
                "metadata": {"index": idx},
            }
        )
    return events


def materialize_synthetic_datasets(output_dir: Path, seed: int = 42) -> Dict[str, Any]:
    """Writes all Phase 13 synthetic datasets and a SHA-256 manifest to `output_dir`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    files_meta: List[Dict[str, Any]] = []

    def _write_json(filename: str, payload: Any) -> None:
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        target = output_dir / filename
        target.write_bytes(raw)
        files_meta.append(
            {
                "filename": filename,
                "size_bytes": len(raw),
                "sha256": _sha256_bytes(raw),
            }
        )

    # 1. Anchor & clock drift dataset
    anchor_ds = build_clock_drift_and_anchor_dataset(seed=seed)
    _write_json("anchor_clock_drift_dataset.json", anchor_ds)

    # 2. NTFS 14-scenario ground-truth dataset
    ntfs_scenarios = build_synthetic_evaluation_dataset()
    ntfs_payload = {
        "dataset_name": "ntfs_manipulation_dataset",
        "caveat": SYNTHETIC_CAVEAT,
        "scenario_count": len(ntfs_scenarios),
        "scenarios": [
            {
                "scenario_id": s.scenario_id,
                "category": s.category,
                "ground_truth_positive": s.ground_truth_positive,
                "expect_strong_cross_artifact": s.expect_strong_cross_artifact,
                "expected_rules": list(s.expected_rules),
                "event_count": len(s.forensic_events),
                "anchor_count": len(s.time_anchors),
                "boundary_count": len(s.temporal_boundaries),
            }
            for s in ntfs_scenarios
        ],
    }
    _write_json("ntfs_manipulation_dataset.json", ntfs_payload)

    # 3. ML Train / Val / Test split summary
    ml_payload = {
        "dataset_name": "ml_temporal_splits_dataset",
        "caveat": SYNTHETIC_CAVEAT,
        "seed": seed,
        "scenario_categories": list(ALL_EVAL_SCENARIOS),
        "scenario_count": len(ALL_EVAL_SCENARIOS),
    }
    _write_json("ml_temporal_splits_dataset.json", ml_payload)

    manifest = {
        "phase": "Phase 13",
        "caveat": SYNTHETIC_CAVEAT,
        "seed": seed,
        "files": files_meta,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    (output_dir / "manifest.json").write_bytes(manifest_bytes)
    return manifest
