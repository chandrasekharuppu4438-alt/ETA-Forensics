# Phase 13 — Experimental Validation & Synthetic Benchmark Results

> **Scientific Integrity Disclosure (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`):** All datasets, metrics, and figures in this report were produced from deterministic, controlled synthetic simulations (`seed=42`) executed in the ETA-Forensics Python environment. They validate internal algorithmic correctness, false-positive controls, and pipeline scalability, and **must not** be claimed as real-world forensic accuracy on live systems or seized disk images.

---

## 1. Reproducible Synthetic Datasets (`data/synthetic/`)

Generated deterministically via `python -m forensic_engine.experimental_validation` with SHA-256 verification recorded in `data/synthetic/manifest.json`:

1. `anchor_clock_drift_dataset.json`: 15 EVTX time-anchor events (W32Time NTP Event ID 35 + Security Event ID 4616) spanning stable (`+60s`), gradual drift (`+3s/hr`), and abrupt jump (`+360s`) regimes, paired with 15 ordinary local NTFS `$MFT` decoy events.
2. `ntfs_manipulation_dataset.json`: 14 controlled NTFS scenarios covering benign copies/renames, NTFS tunneling, clock-offset jumps, missing journal coverage, single-artifact backdating, and corroborated cross-artifact timestomping.
3. `ml_temporal_splits_dataset.json`: Strictly separated Train, Validation, and Held-Out Test splits across 11 scenario categories (zero label leakage during unsupervised training).
4. Scalability event batches (`250`, `500`, `1,000`, `1,500` events) generated dynamically via `build_scalability_event_batch`.

---

## 2. Measured Experimental Results

### Experiment 1: Time-Anchor Identification & Clock Offset Estimation (Phase 5)

| Metric | Measured Value |
| :--- | :--- |
| Precision / Recall / F1 | `1.0000` / `1.0000` / `1.0000` (`TP=15, FP=0, TN=15, FN=0`) |
| Decoy Rejection Rate (Local `$MFT`) | `1.0000` |
| Clock Offset MAE | `0.1365 s` |
| Clock Offset RMSE | `0.1542 s` |

![Clock Offset Accuracy](figures/fig5_clock_offset_accuracy.png)

### Experiment 2: NTFS Timestamp Manipulation Detection (Phase 7, 14 Scenarios)

| Metric | Measured Value |
| :--- | :--- |
| Confusion Matrix | `TP=6, FP=0, TN=8, FN=0` |
| Precision / Recall / F1 | `1.0000` / `1.0000` / `1.0000` |
| FPR / FNR | `0.0000` / `0.0000` |
| Rule Hit Rates (`NTFS-001`..`NTFS-010`) | `1.0000` across all 10 rules on targeted synthetic scenarios |

![NTFS Rule Performance](figures/fig1_ntfs_rule_performance.png)

### Experiment 3: Isolation Forest ML Anomaly Detection vs. Phase 7 Rules (Phase 8, `scikit-learn 1.9.0`)

- **Selected Contamination (`0.10`) on Held-Out Test Split (10 binary scenarios + 1 `missing_artifact_coverage` withheld):**
  - **Phase 8 Isolation Forest:** `TP=6, FP=3, TN=1, FN=0`, Precision `0.6667`, Recall `1.0000`, F1 `0.8000`, FPR `0.7500`, ROC-AUC `0.6250`, PR-AUC `0.6829`.
  - **Phase 7 Deterministic Rules:** `TP=2, FP=0, TN=4, FN=4`, Precision `1.0000`, Recall `0.3333`, F1 `0.5000`, FPR `0.0000`, ROC-AUC `0.3333`, PR-AUC `0.6807`.
- **Observation:** Isolation Forest captures broader temporal drift/jump/sequence anomalies (100% synthetic recall) with higher false-positive sensitivity on minority benign patterns, whereas deterministic rules maintain 0% false positives on NTFS-specific indicators—confirming the value of keeping ML scores advisory and separate from rule findings.

![ML Contamination Sweep](figures/fig2_ml_contamination_sweep.png)
![ML vs Rules Comparison](figures/fig3_ml_vs_rules_comparison.png)

### Experiment 4: Timeline Scalability & Phase 12 Report Generation

| Input Event Count | Timeline Build Latency (ms) | Throughput (events/sec) |
| :---: | :---: | :---: |
| `250` | `7.43 ms` | `33,653.3` |
| `500` | `16.03 ms` | `31,200.3` |
| `1,000` | `35.08 ms` | `28,509.9` |
| `1,500` | `47.22 ms` | `31,765.3` |

- **Phase 12 End-to-End Report Generation (PDF + HTML + 7 CSVs = 9 exports):** `131.44 ms`
- **Phase 12 SHA-256 Integrity Verification (all 9 exports):** `37.32 ms` (`PASS`)

![Pipeline Scalability](figures/fig4_pipeline_scalability.png)

---

## 3. Completed vs. Pending Scope

- **Completed:** Synthetic dataset generation with SHA-256 manifest, Exp 1 (Anchors/Offsets), Exp 2 (NTFS Rules), Exp 3 (ML Isolation Forest `scikit-learn` sweep + rule comparison), Exp 4 (Timeline scalability + Phase 12 report/integrity latency), 5 Matplotlib figures, and `tests/test_phase13_validation.py`.
- **Pending / Out of Scope for Synthetic Phase 13:** Evaluation on real-world seized disk images (requires external forensic corpora outside controlled synthetic validation).
