# ETA-Forensics: Final Project Technical Documentation

**Full Title:** An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and Temporal Anomaly Analysis in Digital Forensics  
**Version:** `0.12.0-phase12` (Phases 1–15 Complete)  
**Database:** SQLite Schema `v12` (53 tables, WAL mode, `PRAGMA foreign_keys = ON`)  

---

## Chapter 1 — Introduction

### 1.1 Digital Forensics Overview
Digital forensics is the disciplined acquisition, preservation, analysis, and presentation of electronic evidence in a manner that maintains evidentiary integrity and reproducibility. Across incident response, insider threat investigations, and host-based examinations, reconstructing *when* events occurred—and whether recorded timestamps can be trusted—is central to establishing an accurate sequence of events.

### 1.2 Importance of Reliable Timestamps & Evidence Integrity
Timestamps in browser histories, Windows Event Logs (`.evtx`), and NTFS filesystem structures (`$MFT`, `$UsnJrnl`, `$LogFile`) are routinely used to correlate user activity, execution, and file manipulation. However, local system clocks can drift, undergo manual or NTP adjustments, or reflect deliberate timestomping. Preserving original evidence files strictly read-only with cryptographic SHA-256 hashing ensures that analytical conclusions remain auditable and non-destructive.

### 1.3 Motivation, Objectives & Scope
**ETA-Forensics** integrates deterministic temporal forensics, unsupervised machine learning, Retrieval-Augmented Generation (RAG), and automated reporting into a single investigation-isolated workbench:
1. Enforce read-only SHA-256 evidence custody and audit logging.
2. Normalize multi-artifact timestamps to UTC without mutating observed values.
3. Identify genuine external time anchors and model windowed clock offsets/drift/boundaries.
4. Detect NTFS `$SI`/`$FN`, `$UsnJrnl`, and `$LogFile` manipulation indicators while suppressing benign tunneling/copy false positives.
5. Score temporal outliers using Isolation Forest with analytical explainability.
6. Provide grounded RAG and investigation-aware AI explanations with strict anti-hallucination and dual-consent privacy gates.
7. Generate reproducible, SHA-256-verified PDF, HTML, and formula-safe CSV forensic reports.

---

## Chapter 2 — Problem Statement

Digital forensic examiners face interconnected temporal challenges:
- **System Clock Inaccuracies:** Local clocks drift or jump due to NTP synchronization, manual changes (Event ID 4616), or VM snapshots.
- **Timestamp Manipulation:** Tools can modify NTFS `$STANDARD_INFORMATION` (`$SI`) timestamps without altering `$FILE_NAME` (`$FN`) or journal records.
- **Conflicting & Missing References:** External time references may disagree or cover only partial intervals.
- **NTFS Inconsistencies:** Benign OS behaviors (file-system tunneling, legitimate file copies) can mimic manipulation if evaluated naively.
- **Manual Timeline Reconstruction:** Correlating disparate artifact formats across thousands of events is error-prone.
- **Lack of Explainability:** Black-box anomaly scores without feature context, uncertainty intervals, or alternative explanations are unsuitable for investigative review.

An integrated framework is required to preserve observed timestamps separately from estimated clock-corrected UTC projections, combine deterministic rules with advisory ML scoring, and document every conclusion with provenance and human review.

---

## Chapter 3 — Literature and Existing Approaches

ETA-Forensics builds on established digital forensics and machine learning concepts while clearly separating published literature from the framework's own implementation:
- **Digital Evidence Integrity:** Cryptographic hashing (SHA-256) and write-protected custody (`0o444` read-only storage) are standard forensic practice.
- **Time-Anchor Identification & Clock Offset Modeling:** Informed by automated time-anchor concepts (Vanini et al., 2024, referenced in the project roadmap) and signed offset computation ($\text{Offset} = T_{\text{reference}} - T_{\text{system}}$) with uncertainty propagation.
- **NTFS Timestamp Manipulation Detection:** Informed by cross-artifact `$SI`/`$FN`/`$UsnJrnl`/`$LogFile` analysis principles (Oh, Lee & Hwang, 2024, referenced in the project roadmap) and Windows NTFS tunneling behavior.
- **Unsupervised Anomaly Detection:** Isolation Forest (Liu et al., 2008) isolates statistical outliers via random recursive partitioning without requiring labeled attack training data.
- **Grounded RAG & Explainable AI:** Retrieval-Augmented Generation with strict citation verification and prompt-injection isolation (`<UNTRUSTED_RETRIEVED_SOURCE>`, `<UNTRUSTED_EVIDENCE_DATA>`).

*Note: All software modules, database schemas, and synthetic benchmarks in ETA-Forensics are the project's own implementation.*

---

## Chapter 4 — Proposed System

ETA-Forensics implements a 15-phase pipeline:
1. **Investigation Management (Phase 2):** Case lifecycle, deterministic IDs, and immutable `audit_logs`.
2. **Evidence Custody (Phase 3):** 9 validated artifact categories, `0o444` storage lock, streaming SHA-256, `PASS`/`FAIL`/`MISSING` verification.
3. **Artifact Extraction (Phase 4):** Chrome SQLite (1601-01-01 WebKit epoch), Windows EVTX (`python-evtx` + binary/XML fallback), and derived CSV parsers for `$MFT`, `$UsnJrnl`, and `$LogFile` (explicitly marked `raw_binary_*_parsed=False`).
4. **Time-Anchor Analysis (Phase 5):** 7-category anchor detector excluding ordinary local NTFS timestamps; strict CSV/JSON external reference validator; MAD outlier detection.
5. **Clock Offset & Temporal Boundaries (Phase 6):** Fixed/sliding windowed offsets, WLS drift slope, 7-type boundary detection, and piecewise clock model keeping `observed_timestamp_utc` separate from `estimated_corrected_timestamp_utc`.
6. **NTFS Detection (Phase 7):** 10-rule engine (`NTFS-001`..`NTFS-010`) with tunneling/copy suppression and 12-part XAI.
7. **ML Anomaly Detection (Phase 8):** 27 non-leaking temporal features, dual-backend Isolation Forest (`scikit-learn` + `pure_python_liu2008`), JSON-only SHA-256-verified models, 8-part analytical XAI.
8. **Interactive Timeline (Phase 9):** 5 timeline modes, identifier-first correlation, uncertainty overlays, missing-timestamp tray, formula-safe CSV export.
9. **RAG Knowledge Assistant (Phase 10):** PDF/DOCX/TXT/MD/HTML loader, prompt-injection scanner, Sentence-Transformers + deterministic 384d embeddings, FAISS + JSON vector store, citation validator.
10. **Explainable AI Assistant (Phase 11):** `PRAGMA query_only = ON` single-case context, 16-category classifier, dual-consent external Gemini gate, 8-part grounded response, review workflow.
11. **Automated Reporting (Phase 12):** 16-section ReportLab PDF, self-contained HTML, 7-section formula-safe CSVs, monotonic versioning, SHA-256 verification.
12. **Experimental Validation (Phase 13):** Reproducible synthetic datasets, 4 benchmark experiments, and 5 Matplotlib figures.
13. **UI/UX Refinement (Phase 14):** Grouped navigation, Dark/Light design tokens, `React.lazy` splitting, WCAG-oriented accessibility, and Streamlit parity.

---

## Chapter 5 — System Architecture

### 5.1 Overall System Architecture
```mermaid
flowchart LR
  UI["React + Vite / Streamlit UI"] --> API["Express Server (server.ts)"]
  API --> CLI["Python JSON-over-stdin CLIs (database/*_cli.py)"]
  CLI --> REPO["Repositories (database/*_repository.py)"]
  REPO --> ENGINE["Forensic Engine (forensic_engine/* & reporting/*)"]
  REPO --> DB[("SQLite v12 (53 Tables, WAL, FK=ON)")]
  ENGINE --> STORE["Confined Storage (data/uploads, data/reports, data/knowledge)"]
```

### 5.2 Evidence Ingestion & Artifact Extraction
```mermaid
flowchart TD
  UP["Upload Artifact"] --> VAL["Magic-Byte & Structure Validator"]
  VAL --> HASH["Streaming SHA-256 + 0o444 Lock"]
  HASH --> EV["evidence_files + evidence_verifications"]
  EV --> EXT["Chrome / EVTX / MFT CSV / USN CSV / LogFile CSV Parsers"]
  EXT --> NORM["Strict UTC Normalizer (observed preserved)"]
  NORM --> FEV["forensic_events"]
```

### 5.3 Time-Anchor, Clock Offset & Temporal Boundary Pipeline
```mermaid
flowchart LR
  FEV["forensic_events"] --> TAD["Time-Anchor Detector (7 Categories)"]
  EXTREF["External CSV/JSON References"] --> TAD
  TAD --> WIN["Windowed Offset & MAD Outliers"]
  WIN --> DRIFT["WLS Clock Drift & Stability"]
  DRIFT --> BND["7-Type Temporal Boundaries"]
  BND --> PCM["Piecewise Clock Model (Observed vs Estimated UTC)"]
```

### 5.4 NTFS, Isolation Forest ML & Timeline Reconstruction
```mermaid
flowchart TD
  FEV["forensic_events"] --> NTFS["Phase 7: NTFS Rules (NTFS-001..010) + Cross-Correlator"]
  FEV --> FEAT["Phase 8: 27 Temporal Features (No Leakage)"]
  FEAT --> IF["Isolation Forest (sklearn / pure_python_liu2008)"]
  IF --> XAI8["8-Part Analytical XAI (Z-score, Perturbation)"]
  NTFS --> TL["Phase 9: Unified Timeline Builder"]
  XAI8 --> TL
  PCM["Phase 6: Piecewise Clock Model"] --> TL
```

### 5.5 RAG, Explainable AI & Automated Reporting
```mermaid
flowchart LR
  KB["Phase 10: Knowledge Docs (0o444)"] --> VEC["FAISS / JSON Vector Store"]
  VEC --> RAG["Hybrid Retriever + Citation Validator"]
  DB["SQLite Phases 1-10 (query_only=ON)"] --> AI11["Phase 11: Investigation AI (8-Part Grounded + Dual Consent)"]
  RAG --> AI11
  AI11 --> REP["Phase 12: ReportGenerator (PDF / HTML / CSV)"]
  REP --> INT["SHA-256 Integrity & Version History"]
```

---

## Chapter 6 — Technology Stack

Verified directly from [requirements.txt](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/requirements.txt) and [package.json](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/package.json):
- **Backend / Forensic Engine:** Python `3.14.5` (3.11+ compatible), SQLite (`sqlite3`), `pandas`, `numpy`, `scikit-learn` (`1.9.0`), `python-evtx`, `PyMuPDF`, `sentence-transformers`, `faiss-cpu`, `langchain`, `reportlab` (`4.5.1`), `matplotlib` (`3.10.9`), `seaborn` (`0.13.2`), `plotly`, `pytest`/`unittest`.
- **Web API & Frontend:** Node.js `v26.13.1`, TypeScript, Express (`^4.21.2`), React (`^19.0.1`), Vite (`^8.3.0`), Tailwind CSS (`^4.3.3`), `lucide-react`, `@google/genai`.
- **Secondary UI:** Streamlit (`>=1.38.0`).

---

## Chapter 7 — Database Design

SQLite Schema `v12` (`data/eta_forensics.db`, WAL mode, `PRAGMA foreign_keys = ON`) comprises **53 tables** in [db.py](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/database/db.py):
- **Core & Custody (v1–v3):** `schema_migrations`, `investigations`, `evidence_files`, `evidence_verifications`, `audit_logs`.
- **Extraction & Anchors (v4–v5):** `extraction_runs`, `forensic_events`, `time_anchors`, `clock_offset_estimates`, `anchor_correlations`.
- **Temporal & NTFS (v6–v7):** `temporal_analysis_runs`, `temporal_windows`, `temporal_boundaries`, `temporal_anomalies`, `clock_model_segments`, `ntfs_analysis_runs`, `ntfs_detection_findings`, `ntfs_record_correlations`, `ntfs_rule_results`, `ntfs_investigator_reviews`.
- **ML & Timeline (v8–v9):** `ml_analysis_runs`, `ml_models`, `temporal_anomaly_predictions`, `ml_feature_snapshots`, `ml_anomaly_explanations`, `ml_forensic_correlations`, `timeline_snapshots`, `timeline_events_cache`.
- **RAG & Investigation AI (v10–v11):** `knowledge_categories`, `knowledge_documents`, `knowledge_chunks`, `knowledge_index_runs`, `knowledge_conversations`, `knowledge_messages`, `knowledge_retrieval_logs`, `ai_investigation_sessions`, `ai_investigation_messages`, `ai_investigation_explanations`, `ai_evidence_relationships`, `ai_investigation_summaries`, `ai_recommendations`.
- **Automated Reporting (v12):** `forensic_reports`, `forensic_report_sections`, `forensic_report_generations`, `forensic_report_integrity`, `forensic_report_reviews`, `forensic_report_exports` (plus legacy v1 tables `clock_offsets`, `ntfs_findings`, `ml_anomalies`, `rag_documents`, `explanations`, `reports` preserved for backward compatibility).

```mermaid
erDiagram
  investigations ||--o{ evidence_files : "owns"
  investigations ||--o{ forensic_events : "scopes"
  evidence_files ||--o{ evidence_verifications : "verifies"
  evidence_files ||--o{ extraction_runs : "parsed_by"
  investigations ||--o{ time_anchors : "identifies"
  investigations ||--o{ ntfs_detection_findings : "detects"
  investigations ||--o{ temporal_anomaly_predictions : "scores"
  investigations ||--o{ timeline_events_cache : "reconstructs"
  investigations ||--o{ ai_investigation_explanations : "explains"
  investigations ||--o{ forensic_reports : "publishes"
  forensic_reports ||--o{ forensic_report_exports : "exports"
  forensic_reports ||--o{ forensic_report_integrity : "hashes"
  forensic_reports ||--o{ forensic_report_reviews : "reviews"
```

---

## Chapter 8 — Module Implementation

| Phase | Objective | Main Modules | Safeguards & Verification |
| :--- | :--- | :--- | :--- |
| **1** | Foundation & config | `config/settings.py`, `database/db.py`, `app.py` | FK=ON, WAL mode (`test_phase1_foundation.py`) |
| **2** | Investigation CRUD | `database/repository.py`, `modules/investigations.py` | Parameterized SQL, audit logs (`test_phase2_investigations.py`) |
| **3** | Evidence custody | `forensic_engine/evidence_hasher.py`, `database/evidence_repository.py` | `0o444` lock, path confinement, SHA-256 (`test_phase3_evidence.py`) |
| **4** | Artifact extraction | `chrome_parser.py`, `evtx_parser.py`, `mft_parser.py`, `usn_parser.py`, `logfile_parser.py` | Read-only SQLite, XXE guard, CSV distinction (`test_phase4_extraction.py`) |
| **5** | Time anchors | `time_anchor_detector.py`, `clock_offset.py`, `reference_validator.py` | Strict TZ, NTFS decoy exclusion (`test_phase5_time_anchors.py`) |
| **6** | Clock & boundaries | `windowed_offset.py`, `clock_drift.py`, `temporal_boundary.py`, `piecewise_clock_model.py` | Observed vs Estimated UTC separation (`test_phase6_temporal_analysis.py`) |
| **7** | NTFS detection | `ntfs_manipulation_detector.py`, `ntfs_timestamp_comparator.py`, `ntfs_cross_correlator.py` | Tunneling/copy guards, 12-part XAI (`test_phase7_ntfs_analysis.py`) |
| **8** | ML anomaly scoring | `temporal_features.py`, `isolation_forest.py`, `ml_explainer.py` | Zero pickle, SHA-256 JSON models (`test_phase8_ml_analysis.py`) |
| **9** | Timeline | `timeline_builder.py`, `timeline_filters.py`, `timeline_explainer.py` | Formula-safe CSV, 1,500-event perf (`test_phase9_timeline.py`) |
| **10** | RAG assistant | `forensic_engine/rag/*`, `database/knowledge_repository.py` | Injection scan, citation validator (`test_phase10_rag.py`) |
| **11** | Explainable AI | `forensic_engine/ai_investigation/*`, `database/investigation_ai_repository.py` | `query_only=ON`, dual-consent Gemini (`test_phase11_investigation_ai.py`) |
| **12** | Report generation | `reporting/*`, `database/report_repository.py` | SHA-256 tamper check, XSS/CSV guards (`test_phase12_forensic_reports.py`) |
| **13** | Validation & charts | `synthetic_datasets.py`, `experimental_validation.py`, `research_charts.py` | Fixed seed=42, SHA-256 manifest (`test_phase13_validation.py`) |
| **14** | UI/UX refinement | `src/components/ui/*`, `ExperimentalValidationView.tsx`, `modules/experimental_validation.py` | Lazy chunks, WCAG landmarks, Dark/Light tokens (`tsc`, `vite build`) |
| **15** | Academic docs & demo | `docs/FINAL_PROJECT_DOCUMENTATION.md`, `USER_MANUAL.md`, `VIVA_QUESTION_BANK.md`, etc. | Verified links, 117/117 regression suite |

---

## Chapter 9 — Experimental Evaluation (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`)

All measurements below were executed with `seed=42` via `python -m forensic_engine.experimental_validation` and stored in [experimental_results.json](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/data/synthetic/experimental_results.json):

- **Time-Anchor & Clock Offset (Exp 1):** Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, Decoy Rejection `1.0000` (`TP=15, FP=0, TN=15, FN=0`), MAE `0.1365 s`, RMSE `0.1542 s`.
- **NTFS Manipulation Detection (Exp 2, 14 scenarios):** `TP=6, FP=0, TN=8, FN=0`, Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, FPR `0.0000`, FNR `0.0000`.
- **Isolation Forest ML vs. Phase 7 Rules (Exp 3, `scikit-learn 1.9.0`, Held-Out Test Split):**
  - Isolation Forest (`contamination=0.10`): Precision `0.6667`, Recall `1.0000`, F1 `0.8000`, FPR `0.7500`, ROC-AUC `0.6250`, PR-AUC `0.6829`.
  - Phase 7 Deterministic Rules: Precision `1.0000`, Recall `0.3333`, F1 `0.5000`, FPR `0.0000`, ROC-AUC `0.3333`, PR-AUC `0.6807`.
- **Timeline Scalability & Reporting (Exp 4):** Timeline build latency `7.43 ms` (250 events) to `47.22 ms` (1,500 events, `31,765.3` events/sec); Phase 12 PDF+HTML+7 CSV generation `131.44 ms`, SHA-256 verification `37.32 ms` (`PASS`).

Research figures: [fig1](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/docs/figures/fig1_ntfs_rule_performance.png) · [fig2](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/docs/figures/fig2_ml_contamination_sweep.png) · [fig3](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/docs/figures/fig3_ml_vs_rules_comparison.png) · [fig4](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/docs/figures/fig4_pipeline_scalability.png) · [fig5](file:///c:/Users/defaultuser0/RESHMA/ETA-Forensics/docs/figures/fig5_clock_offset_accuracy.png).

---

## Chapter 10 — Security and Privacy

1. **Read-Only Custody:** Uploaded evidence is locked `0o444` and verified via streaming SHA-256 without modifying originals.
2. **Investigation Isolation:** All queries, AI sessions (`InvestigationAIRepository`), and report downloads enforce `investigation_id` scoping.
3. **Database Read-Only Guard:** Context builders (`InvestigationContextBuilder`, `ReportDataCollector`) use `PRAGMA query_only = ON`.
4. **Prompt-Injection & Citation Controls:** Untrusted text is wrapped in `<UNTRUSTED_RETRIEVED_SOURCE>` / `<UNTRUSTED_EVIDENCE_DATA>` tags; citations and record IDs are validated against SQLite before display.
5. **External AI Dual Consent:** External Gemini synthesis requires both `allow_external_ai=true` and `authorize_external_ai_for_case=true`.
6. **Export Hardening:** HTML output is escaped via `html.escape`, CSV cells neutralize formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`), internal disk paths are redacted, and downloads enforce `realpathSync` confinement + `X-Content-Type-Options: nosniff`.

---

## Chapter 11 — Results and Discussion

- **What Experiments Demonstrate:** Deterministic rules (`NTFS-001`..`NTFS-010`) and anchor detectors cleanly suppress known decoys/tunneling under controlled inputs; Isolation Forest generalizes to clock drift/jump/sequence outliers (`Recall=1.0`) while exhibiting higher false positives (`FPR=0.75`) on minority benign patterns; timeline and report pipelines process 1,500 events in under `50 ms`.
- **What Experiments Do Not Demonstrate:** Synthetic benchmarks do **not** measure real-world accuracy on live NTFS disk images or adversarial anti-forensic toolkits. Statistical anomalies never independently prove deliberate tampering; human corroboration is mandatory.

---

## Chapter 12 — Conclusion

ETA-Forensics delivers a reproducible, modular, and explainable temporal digital forensics platform combining cryptographic evidence custody, multi-artifact UTC normalization, external time-anchor correlation, clock drift/boundary modeling, deterministic NTFS rule detection, unsupervised Isolation Forest scoring, grounded RAG/AI assistance, and SHA-256-verified forensic reporting.

---

## Chapter 13 — Future Scope

1. Validation against real-world forensic disk-image corpora.
2. Raw binary `$MFT`, `$UsnJrnl`, and `$LogFile` parsing (complementing derived CSV ingestion).
3. Support for additional filesystems (ext4, APFS) and mobile artifacts.
4. Multi-user authentication and role-based access control (RBAC).
5. Improved ML false-positive calibration on larger heterogeneous baselines.

---

## Chapter 14 — References

1. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest*. IEEE International Conference on Data Mining (ICDM), pp. 413–422.
2. Vanini, C., et al. (2024). *Automated Time-Anchor Identification in Digital Forensics* (referenced in the ETA-Forensics project design baseline).
3. Oh, J., Lee, S., & Hwang, H. (2024). *NTFS Timestamp Manipulation Detection* (referenced in the ETA-Forensics project design baseline).
4. Python `sqlite3`, `reportlab`, `scikit-learn`, `python-evtx`, `PyMuPDF`, `sentence-transformers`, `faiss-cpu` official library documentation.
