# ETA-Forensics Test Report

This report records actual automated test runs executed in the project environment. Tests are never reported as passed unless executed.

---

## Phase 1–11 Verification Summary

| Suite | File | Scope | Status |
| :--- | :--- | :--- | :--- |
| Phase 1 Foundation | `tests/test_phase1_foundation.py` | Project structure, config integrity defaults, idempotent SQLite init, FK enforcement, live dashboard metrics, AST syntax check | Executed & Passed (6/6) |
| Phase 2 Investigation Management | `tests/test_phase2_investigations.py` | Safe v1→v2 migration, unique ID generation, create/read/update/status transitions, duplicate ID prevention, missing record errors, LIKE-escaped search & date/status/type filters, audit logging, FK cascade + confirmed deletion, invalid input rejection, AST syntax check | Executed & Passed (10/10) |
| Phase 3 Evidence Upload & Integrity | `tests/test_phase3_evidence.py` | All 9 supported artifact formats, derived NTFS CSV caveat, unsupported/empty/oversized/invalid-content rejection, mandatory investigation link, duplicate SHA-256 detection & opt-in, SHA-256 PASS/FAIL/MISSING verification & history, path-traversal & symlink confinement, 0444 read-only enforcement, search/filter/sort/download resolution, AST syntax check | Executed & Passed (8/8) |
| Phase 4 Artifact Extraction & Normalization | `tests/test_phase4_extraction.py` | Chrome 1601-01-01 WebKit / FILETIME / ISO-8601 UTC normalization & error preservation, read-only Chrome History/Downloads/Cookies extraction, EVTX XML + time-change Event ID 4616 + BinXML fallback warning + XXE/malformed protection, MFT CSV `$SI` vs `$FN` preservation, USN CSV `BASIC_INFO_CHANGE` detection, LogFile CSV MFT/timestamp indicators (`raw_binary_logfile_parsed=False`), empty/malformed graceful handling, re-extraction replacement & tamper abort, safe v3→v4 migration & AST syntax check | Executed & Passed (9/9) |
| Phase 5 Time-Anchor Identification & Correlation | `tests/test_phase5_time_anchors.py` | Valid EVTX 4616 / W32Time NTP / W32Time 129 anchor detection, ordinary NTFS `$MFT` exclusion, strict timezone enforcement (missing/unknown TZ rejected), invalid timestamp rejection, CSV & JSON reference validation & duplicate detection, positive & negative clock-offset math (`Ref - Sys`), quadrature & RMS uncertainty propagation, multi-anchor stats / conflicts / MAD outliers, all 7 correlation classifications, SQLite persistence & safe v4→v5 migration, investigation isolation, CLI validation, immutability of Phase 3 SHA-256 hashes & Phase 4 observed timestamps, AST syntax check | Executed & Passed (11/11) |
| Phase 6 Windowed Clock Offset & Temporal Boundary Analysis | `tests/test_phase6_temporal_analysis.py` | Fixed & sliding windowed offsets, MAD outlier weighting, quadrature uncertainty, withholding on sparse/missing anchors, WLS gradual drift vs. abrupt step vs. stable vs. conflicting classification, `< 3` anchor drift guardrail, all 7 temporal boundary types (observed OS events vs. algorithmic transition intervals), piecewise clock segments & non-destructive Observed vs. Estimated UTC without unsupported extrapolation, all 8 temporal anomaly categories + 8-part explainability + review workflow, safe v5→v6 migration, investigation isolation, Phase 3/4/5 immutability, AST syntax check | Executed & Passed (9/9) |
| Phase 7 NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation | `tests/test_phase7_ntfs_analysis.py` | `$SI` vs `$FN` comparison (`NTFS-001`), chronological inversions (`NTFS-002`), `$UsnJrnl` `BASIC_INFO_CHANGE` & repeated metadata updates (`NTFS-003`/`NTFS-004`/`NTFS-005`), `$LogFile` transaction correlation (`NTFS-006`, `raw_binary_logfile_parsed=False`), cross-artifact strong indicator (`NTFS-009`), legitimate file-copy & normal-edit false-positive suppression, NTFS file-system tunneling suppression, Phase 5 anchor conflict (`NTFS-007`) & Phase 6 boundary interaction (`NTFS-008`), missing-artifact coverage (`NTFS-010`) & deduplication, 12-part XAI structure, 14-scenario synthetic benchmark execution, full DB persistence + Phase 3 SHA-256 PASS + Phase 4 immutability, cross-investigation isolation + immutable review workflow, safe v6→v7 migration (26 tables), CLI validation, AST syntax check | Executed & Passed (15/15) |
| Phase 8 Isolation Forest Temporal Anomaly Detection | `tests/test_phase8_ml_analysis.py` | 27-feature extraction & leakage-field rejection, missing-value explicit tracking & deduplication, deterministic fixed-seed Isolation Forest training & reproducibility, JSON-only artifact save/load with SHA-256 tamper & pickle/path-traversal blocking, schema-mismatch compatibility rejection, 5 anomaly classifications including `insufficient_feature_coverage` withholding, 8-part XAI & local perturbation sensitivity, 6 cross-module correlation categories preserving separate ML vs. rule labels, explicit `confirm_training` enforcement, non-exposure of `artifact_filename`, compatible cross-investigation model scoring, review workflow & audit trail, safe v7→v8 migration (32 tables), Phase 3/4 immutability, CLI validation, AST syntax check | Executed & Passed (10/10) |
| Phase 9 Unified Interactive Forensic Timeline | `tests/test_phase9_timeline.py` | Multi-source Phase 4–8 unification, separate observed vs. estimated corrected timestamps without mutation, algorithmic transition interval separation (`observed_timestamp_utc = None`), temporal uncertainty & conflicting-segment detection, missing/invalid timestamp preservation without fabrication, all 5 timeline modes & parameterized filters + allowlisted sorting, identifier-first correlation (never proximity-only), 10-part XAI + evidentiary distinctions, CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`, whitespace-prefixed), 1,500-event performance benchmark (`< 1.0s`), cross-investigation isolation, zero disk path exposure, safe v8→v9 migration (34 tables), Phase 3 SHA-256 & Phase 4 immutability, CLI validation, AST syntax check | Executed & Passed (11/11) |
| Phase 10 RAG Forensic Knowledge Assistant | `tests/test_phase10_rag.py` | Safe v9→v10 migration (41 tables, 15 seeded forensic domains + custom category), PDF/DOCX/TXT/MD/HTML ingestion with page numbers/tables/script stripping & SHA-256 `0o444` confinement, hybrid retrieval + metadata filtering + duplicate suppression + source chunk lookup, anti-hallucination citation validator catching invented `[S99]`, insufficient-context refusal on empty/off-topic queries, conflicting-source detection, Investigation Context Mode strict isolation & session lock, upload security (ELF executable, invalid PDF, DOCX XXE, zip-slip, `javascript:` URL), prompt-injection detection & `<UNTRUSTED_RETRIEVED_SOURCE>` isolation, privacy guardrail blocking external AI on unauthorized case context, two-phase `prepare-chat`/`finalize-chat` Express bridge, safe deletion + full rebuild + SHA-256 index tamper & model-mismatch detection, CLI JSON bridge | Executed & Passed (9/9) |
| Phase 11 Explainable AI Investigation Assistant | `tests/test_phase11_investigation_ai.py` | Safe v10→v11 migration (47 tables + 8 indexes), all 16 forensic question categories & record ID extraction, `PRAGMA query_only = ON` context isolation with zero disk-path exposure & prompt-injection flagging, identifier-first cross-module correlation with duplicate NTFS fingerprint suppression & conflict detection, advisory non-probability ML interpretation, evidence gap analysis & observed vs. estimated UTC temporal interpretation, anti-hallucination validator rejecting invented record IDs (`NFND-FAKE-999`), invalid `[S99]` citations & legal-proof overclaims, dual-consent privacy gate (`allow_external_ai` + `authorize_external_ai_for_case`), mandatory 8-part grounded response, insufficient-evidence refusal & strict cross-case session lock (`InvestigationAISecurityError`), persistent summary (`requires_human_investigator_determination`), audited investigator review trail & Phase 1–10 immutability/SHA-256 preservation | Executed & Passed (10/10; **108/108 combined in 24.983s**) |
| Web Preview Type Check & Build | `tsc --noEmit`, `vite build` | TypeScript compilation and Vite production bundle for live web workbench | Executed & Passed |

---

## Synthetic Ground-Truth NTFS Evaluation (`python3 -m forensic_engine.ntfs_evaluation`)

> **Controlled Synthetic Benchmark Caveat:** The metrics below reflect deterministic evaluation against 14 controlled synthetic scenarios generated inside `forensic_engine/ntfs_evaluation.py`. They verify rule precision/recall and false-positive guards on known synthetic patterns and **must not** be extrapolated as real-world forensic detection accuracy on live NTFS disk images.

| Metric | Measured Result (Synthetic 14-Scenario Benchmark) |
| :--- | :--- |
| Total Synthetic Scenarios | 14 (6 positive manipulation scenarios, 8 benign/inconclusive scenarios) |
| Confusion Matrix | `TP = 6`, `FP = 0`, `TN = 8`, `FN = 0` |
| Precision / Recall / F1 | `1.000` / `1.000` / `1.000` |
| False Positive Rate (FPR) / False Negative Rate (FNR) | `0.000` / `0.000` |
| Cross-Artifact Correlations Generated | 15 (`strong_indicator_tp = 3`, `fp = 0`, `fn = 0`, Strong Indicator Precision = `1.000`, Recall = `1.000`) |
| Per-Rule Hit Rates (`NTFS-001`..`NTFS-010`) | `NTFS-001` (4/4), `NTFS-002` (1/1), `NTFS-003` (3/3), `NTFS-004` (1/1), `NTFS-005` (2/2), `NTFS-006` (2/2), `NTFS-007` (2/2), `NTFS-008` (1/1), `NTFS-009` (3/3), `NTFS-010` (1/1) — all `1.000` on targeted synthetic scenarios |

---

## Synthetic ML Evaluation Benchmark (`python3 -m forensic_engine.ml_evaluation`)

> **Controlled Synthetic Benchmark Caveat (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`):** The metrics below were measured by executing `python3 -m forensic_engine.ml_evaluation` against synthetic training, validation, and held-out test splits using the active `pure_python_liu2008` backend (`n_estimators = 100`, `random_state = 42`, container without `scikit-learn`; native `scikit-learn` is used automatically when installed). Synthetic results verify pipeline behavior and trade-offs only and **must not** be cited as real-world forensic accuracy.

### Validation Split Contamination Sweep (10 binary-labeled scenarios + 1 `missing_artifact_coverage` withheld)

| Contamination | `offset_` | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `0.05` | `-0.657164` | 2 | 1 | 3 | 4 | `0.6667` | `0.3333` | `0.4444` | `0.2500` | `0.6667` | `0.7083` | `0.7861` |
| **`0.10` (Selected)** | `-0.557664` | **6** | **3** | **1** | **0** | **`0.6667`** | **`1.0000`** | **`0.8000`** | **`0.7500`** | **`0.0000`** | **`0.7083`** | **`0.7861`** |
| `0.15` | `-0.549594` | 6 | 3 | 1 | 0 | `0.6667` | `1.0000` | `0.8000` | `0.7500` | `0.0000` | `0.7083` | `0.7861` |
| `0.20` | `-0.534248` | 6 | 3 | 1 | 0 | `0.6667` | `1.0000` | `0.8000` | `0.7500` | `0.0000` | `0.7083` | `0.7861` |

### Held-Out Test Split Comparison: Phase 8 Isolation Forest vs. Phase 7 Deterministic NTFS Rules

| Model / Engine (Held-Out Synthetic Test Split) | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Phase 8 Isolation Forest** (`contamination=0.10`, `pure_python_liu2008`) | 6 | 3 | 1 | 0 | `0.6667` | `1.0000` | `0.8000` | `0.7500` | `0.0000` | `0.7083` | `0.7861` |
| **Phase 7 Deterministic NTFS Rules** (`NTFS-001`..`NTFS-010`) | 2 | 0 | 4 | 4 | `1.0000` | `0.3333` | `0.5000` | `0.0000` | `0.6667` | `0.3333` | `0.6807` |

- **Key Analytical Observation:** Phase 8 detected all 6 anomalous temporal scenarios (`gradual_clock_drift`, `abrupt_clock_adjustment`, `repeated_metadata_changes`, `si_fn_timestamp_discrepancy`, `conflicting_anchors`, `unusual_event_sequence`) and cleanly withheld `missing_artifact_coverage` as `insufficient_feature_coverage`, while exhibiting realistic unsupervised false positives on minority benign patterns (e.g., legitimate file copies with older `$SI_MODIFIED`). Conversely, Phase 7 rules achieved zero false positives on benign scenarios while targeting NTFS-specific manipulation indicators—demonstrating why ML and deterministic rules are kept strictly separate and advisory.

---

## Commands Executed

```bash
python3 -m database --init
python3 -m forensic_engine.ntfs_evaluation
python3 -m forensic_engine.ml_evaluation
python3 -m unittest discover -s tests -v
npm run lint
npm run build
```

---

## Live End-to-End API Smoke Verification (Phase 8)

Verified against the running Express + Python SQLite server (`http://127.0.0.1:3000`) under temporary investigation `INV-2025-E2EP8` (deleted cleanly afterward):

- `GET /api/system/status` → `app_version = "0.8.0-phase8"`, SQLite schema `v8`, **32** initialized tables.
- `POST /api/evidence/upload` + `POST /api/extraction/run` + `POST /api/ntfs-analysis/run` → ingested synthetic MFT CSV (`EV-20261229-1FDC34`), extracted normalized events, and ran Phase 7 NTFS analysis.
- `POST /api/ml-analysis/train` with `confirm_training: false` → rejected with HTTP `400` (enforcing explicit training authorization).
- `POST /api/ml-analysis/train` with `confirm_training: true` → HTTP `201`, trained model `MLMOD-20261229-30485E` (`backend = "pure_python_liu2008"`, `88` training samples, zero `artifact_filename` or disk path exposure in API payload).
- `POST /api/ml-analysis/predict` → HTTP `201`, scored `88` records with `8` anomalies flagged and `8` cross-module correlation records persisted.
- All 7 read endpoints (`GET /api/ml-analysis/summary`, `predictions`, `predictions/:id`, `models`, `runs`, `features`, `correlations`) returned HTTP `200` with verified 8-part analytical explanations, 27 feature distributions, and zero path leakage.
- `PATCH /api/ml-analysis/predictions/:id/review` rejected an empty rationale with HTTP `400`, then accepted a justified `accepted_indicator` review with HTTP `200`, logging `ml_prediction_reviewed` in `audit_logs`.
- `POST /api/evidence/:id/verify` returned `PASS`, confirming Phase 3 SHA-256 hashes and Phase 4 observed timestamps remained strictly unmodified.
- Temporary verification case and its temporary JSON model artifact were cleaned up afterward so the live SQLite database and `data/processed/ml_models/` remain clean.

---

## Live End-to-End API Smoke Verification (Phase 9)

Verified against the running Express + Python SQLite server (`http://127.0.0.1:3000`) using temporary investigations `INV-2026-P9E2E1` and `INV-2026-P9E2E2` (deleted cleanly afterward):

- `GET /api/system/status` → `app_version = "0.9.0-phase9"`, SQLite schema `v9`, **34** initialized tables.
- Ingested synthetic MFT CSV (including a formula-injection filename `=CMD|' /C calc'!A0.txt`), extracted Phase 4 events, imported Phase 5 external references, executed Phase 6 windowed temporal analysis, Phase 7 NTFS analysis, and Phase 8 ML training & prediction.
- `GET /api/timeline/summary` → HTTP `200`, `154` unified events synthesized with `has_clock_model: true`.
- `GET /api/timeline/events` → HTTP `200` across all 5 timeline modes (`observed`, `corrected`, `comparative`, `anomaly`, `evidence_source`).
- `GET /api/timeline/events/:id` → HTTP `200`, verified complete 10-part forensic explanation (`1_what_happened` .. `10_what_cannot_be_concluded`) and `evidentiary_distinctions`, with zero `stored_path`/`storage_path` exposure.
- `GET /api/timeline/related/:id` → HTTP `200`, returned `50` identifier-first correlated records.
- `GET /api/timeline/boundaries` → HTTP `200`, returned `2` Phase 6 clock model segments and boundary overlays.
- `GET /api/timeline/sources` → HTTP `200`, returned safe evidence & filter catalog with zero disk path leakage.
- `GET /api/timeline/export` → HTTP `200`, `Content-Type: text/csv; charset=utf-8`, `X-Content-Type-Options: nosniff`, separate `observed_timestamp_utc` and `estimated_corrected_timestamp_utc` columns, and verified formula payload `=CMD|' /C calc'!A0.txt` neutralized to `'=CMD|' /C calc'!A0.txt`.
- Cross-investigation isolation (`GET /api/timeline/events/:id` with mismatched `investigation_id`) → HTTP `404`; invalid `mode` and SQLi `sort_by` → HTTP `400`.
- `POST /api/evidence/:id/verify` → `PASS` (confirming Phase 3 SHA-256 hashes and Phase 4 observed timestamps remained strictly unmodified).
- Temporary verification cases and temporary ML model artifact were cleaned up afterward so the live SQLite database remains clean.

---

## Live End-to-End API Smoke Verification (Phase 10)

Verified against the running Express + Python SQLite server (`http://127.0.0.1:3000`) with full cleanup of temporary test documents and conversations:

- `GET /api/system/status` → SQLite schema `v10`, **41** initialized tables.
- `GET /api/knowledge/categories` → HTTP `200`, **15** seeded forensic knowledge domains.
- `GET /api/knowledge/index/status` → HTTP `200`, active local embedding backend (`local_semantic_forensic_384`), verified SHA-256 vector store.
- `POST /api/knowledge/documents/upload` → HTTP `201`, uploaded and auto-indexed Markdown reference (`KDOC-2056B2A451`, SHA-256 verified, `index_status = "indexed"`, zero `storage_path`/`stored_path` exposure).
- `GET /api/knowledge/documents`, `GET /api/knowledge/documents/:id`, and `POST /api/knowledge/documents/:id/verify` → HTTP `200`, confirmed SHA-256 `integrity_valid = true` and zero internal disk path exposure.
- `POST /api/knowledge/chat` (grounded query, `allow_external_ai = false`) → HTTP `200`, `generation_mode = "retrieval_only"`, `external_ai_used = false`, `all_citations_verified = true`, verified chunk citation returned.
- `GET /api/knowledge/sources/:chunk_id` → HTTP `200`, returned exact retrieved chunk text and document provenance with zero disk path exposure.
- `POST /api/knowledge/chat` (off-topic query) → HTTP `200`, `insufficient_context = true`, `generation_mode = "insufficient_context"` (zero hallucination).
- `POST /api/knowledge/chat` (`mode = "general"`, `include_private_docs = true`) → rejected with HTTP `403 SECURITY_VIOLATION`.
- `GET /api/knowledge/conversations`, `GET /api/knowledge/conversations/:id`, and `POST /api/knowledge/index` (`rebuild = true`) → HTTP `200`, verified persistent conversation history and full vector index rebuild.
- `DELETE /api/knowledge/documents/:id` and `DELETE /api/knowledge/conversations/:id` → HTTP `200`, cleanly removed temporary DB rows, read-only disk file, and indexed vectors (`docs = 0`, `vectors = 0`, `integrity_valid = true`).

---

## Live End-to-End API Smoke Verification (Phase 11)

Verified against the running Express + Python SQLite server (`http://127.0.0.1:3000`) using two temporary investigations (`E2E-P11-A` and `E2E-P11-B`, both deleted cleanly afterward via confirmed `DELETE /api/investigations/:id`):

- `GET /api/system/status` → `app_version = "0.11.0-phase11"`, SQLite schema `v11`, **47** initialized tables, **16** AI question categories.
- `GET /api/investigation-ai/dashboard/:caseA` → HTTP `200`, 9 module-completion statuses tracked, zero internal disk-path exposure (`stored_path`, `storage_path`, `artifact_filename` absent).
- `POST /api/investigation-ai/chat` (Case A, default privacy-first `allow_external_ai = false`) → HTTP `200`, `generation_mode = "local_grounded"`, `external_ai_used = false`, `verification_report.passed = true`, verified mandatory 8-part forensic response structure (`#### 1. Directly Observed Evidence` through `#### 8. Further Investigation Suggestions`).
- `GET /api/investigation-ai/sessions/:sessionA?investigation_id=:caseB` → rejected with HTTP `403 SECURITY_VIOLATION` confirming strict cross-investigation session isolation.
- `GET /api/investigation-ai/explanations/:explId?investigation_id=:caseA` → HTTP `200`, full 10-part explanation structure returned.
- `POST /api/investigation-ai/explanations/:explId/review` → rejected empty rationale with HTTP `400`, then accepted justified `accepted` review with HTTP `200` and immutable `review_history` length `1`.
- `GET /api/investigation-ai/summary/:caseA` → HTTP `200`, `auto_resolution_status = "requires_human_investigator_determination"`.
- `GET /api/investigation-ai/recommendations/:caseA` → HTTP `200`, returned `6` prioritized non-destructive evidence-gap recommendations.
- `GET /api/investigation-ai/sessions?investigation_id=:caseA` and `DELETE /api/investigation-ai/sessions/:sessionA?investigation_id=:caseA` → HTTP `200`, verified session listing and deletion.
- Confirmed cleanup of both temporary investigations (`HTTP 200`), keeping the live SQLite database pristine.
