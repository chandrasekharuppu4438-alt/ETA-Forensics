"""Phase 13 Experimental Validation & Benchmark Runner for ETA-Forensics.

Executes reproducible synthetic benchmarks across:
  - Exp 1: Time-Anchor Identification & Clock Offset Accuracy (Phase 5)
  - Exp 2: NTFS Timestamp Manipulation Detection (Phase 7, 14 scenarios)
  - Exp 3: Isolation Forest Anomaly Detection & Rule Comparison (Phase 8)
  - Exp 4: Timeline Scalability (250..1500 events) & Phase 12 Report Latency

All metrics are computed strictly from executed runs.
SCIENTIFIC CAVEAT: Results reflect controlled synthetic datasets only
(`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`) and must not be claimed as real-world
forensic accuracy.
"""

from __future__ import annotations

import json
import math
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Sequence

from config.settings import AppSettings
from database.db import DatabaseManager
from database.models import utc_now_iso
from database.report_repository import ReportRepository
from database.repository import InvestigationRepository
from forensic_engine.ml_evaluation import run_synthetic_ml_evaluation
from forensic_engine.ntfs_evaluation import run_synthetic_ntfs_evaluation
from forensic_engine.synthetic_datasets import (
    SYNTHETIC_CAVEAT,
    build_clock_drift_and_anchor_dataset,
    build_scalability_event_batch,
    materialize_synthetic_datasets,
)
from forensic_engine.time_anchor_detector import detect_anchors_from_events
from forensic_engine.timeline_builder import build_unified_timeline


def run_anchor_and_offset_experiment(seed: int = 42) -> Dict[str, Any]:
    """Evaluates Phase 5 time-anchor detection precision/recall and offset MAE/RMSE."""
    ds = build_clock_drift_and_anchor_dataset(seed=seed)
    events = ds["events"]
    gt_map = {g["event_id"]: g for g in ds["ground_truth"]}

    detected = detect_anchors_from_events("INV-EXP1", events)
    detected_event_ids = {str(a.event_id or "") for a in detected}

    tp = fp = tn = fn = 0
    for ev_id, gt in gt_map.items():
        is_pos = bool(gt["is_anchor"])
        pred_pos = ev_id in detected_event_ids
        if is_pos and pred_pos:
            tp += 1
        elif not is_pos and pred_pos:
            fp += 1
        elif not is_pos and not pred_pos:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    decoy_rejection_rate = tn / (tn + fp) if (tn + fp) else 0.0

    abs_errors: List[float] = []
    sq_errors: List[float] = []
    points: List[Dict[str, Any]] = []

    for idx, a in enumerate(sorted(detected, key=lambda x: str(x.event_id or ""))):
        ev_id = str(a.event_id or "")
        gt = gt_map.get(ev_id)
        if not gt or not gt.get("is_anchor"):
            continue
        est = float(a.calculated_offset_seconds if a.calculated_offset_seconds is not None else a.clock_skew_seconds)
        true_val = float(gt["true_offset_seconds"])
        err = abs(est - true_val)
        abs_errors.append(err)
        sq_errors.append(err * err)
        points.append(
            {
                "index": idx,
                "event_id": ev_id,
                "regime": gt["regime"],
                "true_offset_seconds": true_val,
                "estimated_offset_seconds": round(est, 4),
                "abs_error_seconds": round(err, 4),
            }
        )

    mae = sum(abs_errors) / len(abs_errors) if abs_errors else 0.0
    rmse = math.sqrt(sum(sq_errors) / len(sq_errors)) if sq_errors else 0.0

    return {
        "experiment": "time_anchor_and_offset_estimation",
        "caveat": SYNTHETIC_CAVEAT,
        "seed": seed,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "decoy_rejection_rate": round(decoy_rejection_rate, 4),
        "offset_mae_seconds": round(mae, 4),
        "offset_rmse_seconds": round(rmse, 4),
        "points": points,
    }


def run_scalability_and_report_experiment(
    batch_sizes: Sequence[int] = (250, 500, 1000, 1500),
    seed: int = 42,
) -> Dict[str, Any]:
    """Measures Phase 9 timeline construction and Phase 12 report generation latency."""
    timeline_runs: List[Dict[str, Any]] = []
    for n in batch_sizes:
        events = build_scalability_event_batch(n, seed=seed)
        t0 = time.perf_counter()
        records, _coverage = build_unified_timeline(
            f"INV-SCALE-{n}",
            forensic_events=events,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        timeline_runs.append(
            {
                "event_count": n,
                "timeline_events_built": len(records),
                "elapsed_ms": round(elapsed_ms, 2),
                "events_per_second": round(n / (elapsed_ms / 1000.0), 1) if elapsed_ms > 0 else 0.0,
            }
        )

    # Measure Phase 12 end-to-end report generation + SHA-256 verification in isolated temp DB
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        settings = AppSettings(
            data_dir=root,
            db_path=root / "scale.db",
            upload_dir=root / "uploads",
            processed_dir=root / "processed",
            ml_models_dir=root / "processed" / "ml_models",
            synthetic_dir=root / "synthetic",
            knowledge_base_dir=root / "kb",
            knowledge_docs_dir=root / "kb" / "docs",
            rag_index_dir=root / "processed" / "rag_index",
            reports_dir=root / "reports",
        )
        settings.ensure_directories()
        db_mgr = DatabaseManager(db_path=settings.db_path, schema_version=12)
        db_mgr.initialize()
        inv = InvestigationRepository(db=db_mgr).create_investigation(
            case_title="Phase 13 Latency Benchmark Case",
            investigator_name="Benchmark Runner",
        )
        rep_repo = ReportRepository(db_manager=db_mgr, settings=settings)

        t_gen0 = time.perf_counter()
        details = rep_repo.generate_report(
            inv.investigation_id,
            export_formats=["pdf", "html", "csv"],
        )
        gen_ms = (time.perf_counter() - t_gen0) * 1000.0

        t_ver0 = time.perf_counter()
        ver = rep_repo.verify_report_integrity(
            details["report"]["report_id"],
            investigation_id=inv.investigation_id,
        )
        ver_ms = (time.perf_counter() - t_ver0) * 1000.0

    return {
        "experiment": "pipeline_scalability_and_reporting",
        "caveat": SYNTHETIC_CAVEAT,
        "timeline_benchmarks": timeline_runs,
        "phase12_report_benchmark": {
            "generate_pdf_html_csv_ms": round(gen_ms, 2),
            "verify_sha256_ms": round(ver_ms, 2),
            "verification_status": ver["overall_status"],
            "export_count": len(details["exports"]),
        },
    }


def run_all_phase13_experiments(
    output_dir: Path | None = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """Executes all Phase 13 synthetic datasets & benchmarks and writes `experimental_results.json`."""
    resolved_out = output_dir or (Path(__file__).resolve().parent.parent / "data" / "synthetic")
    manifest = materialize_synthetic_datasets(resolved_out, seed=seed)

    exp1 = run_anchor_and_offset_experiment(seed=seed)
    exp2 = run_synthetic_ntfs_evaluation()
    exp3 = run_synthetic_ml_evaluation()
    exp4 = run_scalability_and_report_experiment(seed=seed)

    results = {
        "phase": "Phase 13",
        "executed_at_utc": utc_now_iso(),
        "caveat": SYNTHETIC_CAVEAT,
        "seed": seed,
        "dataset_manifest": manifest,
        "exp1_time_anchors_and_offsets": exp1,
        "exp2_ntfs_detection": exp2,
        "exp3_ml_anomaly_detection": exp3,
        "exp4_scalability_and_reporting": exp4,
    }
    out_file = resolved_out / "experimental_results.json"
    out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    summary = run_all_phase13_experiments()
    print(json.dumps(
        {
            "exp1": {
                k: summary["exp1_time_anchors_and_offsets"][k]
                for k in ("precision", "recall", "f1", "decoy_rejection_rate", "offset_mae_seconds", "offset_rmse_seconds")
            },
            "exp2": summary["exp2_ntfs_detection"].get("metrics", {}),
            "exp3_backend": summary["exp3_ml_anomaly_detection"].get("backend"),
            "exp4_timeline": summary["exp4_scalability_and_reporting"]["timeline_benchmarks"],
            "exp4_report": summary["exp4_scalability_and_reporting"]["phase12_report_benchmark"],
        },
        indent=2,
    ))
