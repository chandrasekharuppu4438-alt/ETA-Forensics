"""Phase 13 Testing & Experimental Validation automated test suite."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from forensic_engine.experimental_validation import (
    run_all_phase13_experiments,
    run_anchor_and_offset_experiment,
    run_scalability_and_report_experiment,
)
from forensic_engine.research_charts import generate_phase13_charts
from forensic_engine.synthetic_datasets import (
    SYNTHETIC_CAVEAT,
    materialize_synthetic_datasets,
)


class Phase13ValidationTestCase(unittest.TestCase):
    def test_01_reproducible_synthetic_datasets_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            m1 = materialize_synthetic_datasets(Path(t1), seed=42)
            m2 = materialize_synthetic_datasets(Path(t2), seed=42)
            self.assertEqual(m1["caveat"], SYNTHETIC_CAVEAT)
            self.assertEqual(m1["files"], m2["files"])
            self.assertEqual(len(m1["files"]), 3)
            self.assertTrue((Path(t1) / "manifest.json").exists())

    def test_02_anchor_and_offset_experiment_metrics(self) -> None:
        res = run_anchor_and_offset_experiment(seed=42)
        self.assertEqual(res["caveat"], SYNTHETIC_CAVEAT)
        self.assertEqual(res["precision"], 1.0)
        self.assertEqual(res["recall"], 1.0)
        self.assertEqual(res["decoy_rejection_rate"], 1.0)
        self.assertLess(res["offset_mae_seconds"], 1.0)
        self.assertFalse(math.isnan(res["offset_rmse_seconds"]))
        self.assertEqual(len(res["points"]), 15)

    def test_03_scalability_and_report_experiment(self) -> None:
        res = run_scalability_and_report_experiment(batch_sizes=(250, 500), seed=42)
        self.assertEqual(len(res["timeline_benchmarks"]), 2)
        for row in res["timeline_benchmarks"]:
            self.assertEqual(row["timeline_events_built"], row["event_count"])
            self.assertGreater(row["events_per_second"], 0.0)
        rep = res["phase12_report_benchmark"]
        self.assertEqual(rep["verification_status"], "PASS")
        self.assertEqual(rep["export_count"], 9)

    def test_04_end_to_end_experiments_and_charts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "synthetic"
            fig_dir = Path(tmp) / "figures"
            results = run_all_phase13_experiments(output_dir=out_dir, seed=42)
            self.assertTrue((out_dir / "experimental_results.json").exists())
            parsed = json.loads((out_dir / "experimental_results.json").read_text(encoding="utf-8"))
            self.assertEqual(parsed["caveat"], SYNTHETIC_CAVEAT)
            self.assertIn("confusion_matrix", parsed["exp2_ntfs_detection"])
            self.assertIn("contamination_sweep", parsed["exp3_ml_anomaly_detection"])

            charts = generate_phase13_charts(results, figures_dir=fig_dir)
            self.assertEqual(len(charts), 5)
            for p in charts:
                self.assertTrue(p.exists())
                self.assertGreater(p.stat().st_size, 1000)


if __name__ == "__main__":
    unittest.main()
