# ETA-Forensics — Final Live Demonstration Guide (10–15 Minutes)

> **Safety Rule:** Use ONLY synthetic demonstration data (`data/synthetic/` or freshly created synthetic test cases). Never use real confidential evidence.

## Pre-Demo Checklist
1. `python -m database --init` (confirms Schema `v12`, 53 tables).
2. `npm run dev` (starts Express + React on `http://localhost:3000`).
3. Keep `streamlit run app.py` ready as a secondary UI demo if requested.

## 15-Step Live Walkthrough (12 Minutes)

| Step | Screen | Action | Expected Output & Talking Point |
| :--- | :--- | :--- | :--- |
| **1** | **Dashboard** | Open `http://localhost:3000` | Live SQLite counts, grouped 5-section sidebar, Dark/Light toggle. |
| **2** | **Investigations** | Create `DEMO-Synthetic Case` | Deterministic `INV-...` ID generated and logged to `audit_logs`. |
| **3** | **Evidence Management** | Upload a synthetic CSV/EVTX | `0o444` read-only lock + SHA-256 computed. |
| **4** | **Evidence Management** | Click **Verify SHA-256** | Explicit `PASS` badge (icon + text). |
| **5** | **Artifact Extraction** | Run `auto` extraction | Normalized UTC events stored; original evidence untouched. |
| **6** | **Time Anchor Analysis** | Run **Detect Anchors** | Identifies W32Time/4616 anchors; excludes local `$MFT` decoys. |
| **7** | **Clock Offset Analysis** | Run temporal analysis | Displays windowed offsets, drift, boundaries, and uncertainty. |
| **8** | **NTFS Analysis** | Run NTFS detection | Shows `NTFS-001`..`NTFS-010`, `$SI`/`$FN` diff, and alternative explanations. |
| **9** | **ML Anomaly Detection** | Train (`confirm_training`) & Score | Shows Isolation Forest scores (`advisory`, not proof of tampering). |
| **10** | **Timeline Reconstruction** | Switch Observed vs. Corrected | Highlights separate `observed_timestamp_utc` and `estimated_corrected_timestamp_utc`. |
| **11** | **Explainable AI Assistant** | Ask case-grounded question | 8-part grounded response with `query_only=ON` & dual-consent privacy notice. |
| **12** | **Investigation Reports** | Validate -> Preview -> Generate | Creates `v1` PDF, HTML, and 7 formula-safe CSVs with SHA-256. |
| **13** | **Investigation Reports** | Click **Verify SHA-256 Integrity** | Returns `PASS`; explain tamper detection if file is modified. |
| **14** | **Investigation Reports** | Submit **Investigator Review** | Records `accepted` / `needs_corroboration` (never auto-approved). |
| **15** | **Experimental Validation** | Open **Benchmark Results** | Displays Phase 13 measured metrics & 5 Matplotlib figures (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`). |

## Backup Strategy
If live server startup is interrupted, run `python -m unittest discover -s tests -q` (117/117 passing) and `python -m forensic_engine.experimental_validation` in terminal to demonstrate reproducible execution, and open generated `docs/figures/*.png` and `docs/PHASE_13_EXPERIMENTAL_VALIDATION.md`.
