# ETA-Forensics Module Documentation

## Module 1 — Dashboard (`modules/dashboard.py`, `src/App.tsx`)

- **Status:** Active (Phase 1, enhanced in Phase 2)
- **Purpose:** Displays real-time investigation counts, uploaded evidence totals, extracted event totals, time anchors, anomalies, manipulation indicators, recent investigations, and recent audit activity directly from SQLite (`data/eta_forensics.db`).
- **Guarantee:** Zero hardcoded or static metrics; every number is computed from live database queries (`DatabaseManager.get_dashboard_metrics()`).

---

## Module 2 — Investigation Management (`modules/investigations.py`, `database/repository.py`, `src/components/InvestigationsView.tsx`)

- **Status:** Active (Phase 2)
- **Purpose:** End-to-end forensic case lifecycle management backed by transactional SQLite operations and full auditability.

### Core Capabilities

1. **Unique Investigation ID Generation (`generate_unique_id`)**:
   - Generates collision-checked IDs matching `INV-YYYYMMDD-XXXXXX` using cryptographically secure random hex tokens (`secrets.token_hex(3)`), verified against `investigations.investigation_id`.
2. **Case Creation (`create_investigation`)**:
   - Validates required fields (`case_title`, `investigator_name`), length limits, `case_type`, and allowed `investigation_status` enum values (`open`, `in_progress`, `under_review`, `completed`, `archived`).
   - Enforces primary-key uniqueness and raises `DuplicateInvestigationError` on collision.
   - Atomically writes an `investigation_created` entry into `audit_logs`.
3. **Listing, Search & Filtering (`list_investigations`)**:
   - Parameterized SQL filtering across:
     - Free-text search (`investigation_id`, `case_title`, `investigator_name`, `case_description`, `case_type`) with explicit SQL `LIKE` wildcard escaping (`ESCAPE '\'`).
     - Investigation status (`open`, `in_progress`, `under_review`, `completed`, `archived`).
     - Case type.
     - Creation date range (`date_from` to `date_to`, validated `YYYY-MM-DD`).
4. **Investigation Detail, Updates & Status Transitions (`get_investigation`, `update_investigation`, `update_investigation_status`)**:
   - Displays full case metadata, linked read-only Evidence Registry rows (`evidence_files` foundation for Phase 3), and chronological audit logs.
   - Computes exact field diffs on edits and logs `investigation_updated` or `status_changed` (with optional transition reason).
   - Raises `InvestigationNotFoundError` for missing IDs without silent failures.
5. **Confirmed Deletion (`delete_investigation`)**:
   - Requires exact Investigation ID confirmation (`confirm_id == investigation_id`).
   - Cascades linked child records via foreign-key constraints and records an `investigation_deleted` system audit entry.

---

## Module 3 — Evidence Upload, Validation & Integrity Management (`modules/evidence_upload.py`, `forensic_engine/evidence_hasher.py`, `database/evidence_repository.py`, `src/components/EvidenceUploadView.tsx`)

- **Status:** Active (Phase 3)
- **Purpose:** Provides forensic-grade, read-only evidence ingestion tied to Phase 2 investigations with real SHA-256 hashing, magic-byte & structural validation, duplicate detection, and non-destructive integrity verification.

### Supported Evidence Categories

1. **Chrome History SQLite** (`chrome_history_sqlite`) — Verified SQLite signature + read-only schema check for `urls`/`visits`/`downloads`.
2. **Chrome Cookies SQLite** (`chrome_cookies_sqlite`) — Verified SQLite signature + read-only schema check for `cookies`.
3. **Windows Event Log** (`windows_evtx`) — Verified `ElfFile\x00` binary header.
4. **NTFS `$MFT` Parsed CSV** (`ntfs_mft_csv`) — UTF-8 CSV header inspection (`EntryNumber`, `Created0x10`, `Created0x30`, etc.).
5. **NTFS `$UsnJrnl` Parsed CSV** (`ntfs_usn_csv`) — UTF-8 CSV header inspection (`UpdateTimestamp`, `UpdateReasons`, `Usn`).
6. **NTFS `$LogFile` Parsed CSV** (`ntfs_logfile_csv`) — UTF-8 CSV header inspection (`Lsn`, `RedoOperation`, `UndoOperation`).
7. **General Forensic CSV** (`general_csv`) — UTF-8 text validation (rejects NUL-byte binary payloads) + non-empty header row.
8. **JSON Evidence** (`json_evidence`) — Strict UTF-8 JSON object/array parsing.
9. **PDF Forensic Document** (`pdf_document`) — Verified `%PDF-` signature.

> **Forensic Provenance Note:** Parsed NTFS CSV files (`$MFT`, `$UsnJrnl`, `$LogFile`) are annotated in metadata as derived external-tool exports (e.g., `MFTECmd`) and are never claimed to be equivalent to raw binary NTFS journal artifacts.

### Integrity & Security Controls

- **Mandatory Case Association:** Uploads require a valid existing `investigation_id` enforced by both application validation and SQLite foreign keys.
- **Read-Only Preservation:** Stored files are copied into `data/uploads/<investigation_id>/<evidence_id>_<sanitized_name>`, immediately locked to `0o444`, and verified post-write.
- **Path Traversal Defense:** Filenames containing `..`, `/`, `\`, or NUL bytes raise `PathTraversalError`; storage and download paths are strictly confined inside `data/uploads/`.
- **Non-Destructive SHA-256 Verification:** Recalculates SHA-256 in read-only binary mode, compares against the registered baseline, outputs `PASS`, `FAIL`, or `MISSING`, persists the check to `evidence_verifications`, and appends an audit record to `audit_logs` without logging raw evidence contents.

---

## Module 4 — Automated Forensic Artifact Extraction & Unified Event Normalization (`forensic_engine/`, `database/event_repository.py`, `modules/artifact_extraction.py`, `src/components/ArtifactExtractionView.tsx`)

- **Status:** Active (Phase 4)
- **Purpose:** Extracts forensic timestamp records from uploaded artifacts in strict read-only mode, normalizes them into a unified UTC `forensic_events` schema, proves original evidence integrity before and after extraction via SHA-256, and logs every extraction run.

### Implemented Parsers & Normalizer

1. **Chrome SQLite Parser (`forensic_engine/chrome_parser.py`)**:
   - Opens uploaded Chrome databases via read-only immutable SQLite URI (`?mode=ro&immutable=1`) so original files are untouched and no WAL/SHM sidecars are created.
   - Validates schema tables (`urls`, `visits`, `downloads`, `downloads_url_chains`, `cookies`) prior to querying.
   - Extracts URL records, visit records with titles & `from_visit` referrers, download start/completion timestamps & URL chains, and optional cookie metadata (excluding raw/encrypted cookie secrets). Converts Windows WebKit timestamps from epoch `1601-01-01T00:00:00Z`.
2. **Windows EVTX Parser (`forensic_engine/evtx_parser.py`)**:
   - Uses `python-evtx` when installed; otherwise falls back transparently to a pure-Python `ElfFile`/`ElfChnk` binary record header and embedded XML reader.
   - Extracts Event ID, Provider, Computer, TimeCreated (`SystemTime` / `FILETIME`), EventRecordID, UserID, real `<RenderingInfo><Message>` when present (never invents descriptions), raw XML, and flags authentic Windows system time-change events (`4616`, Kernel-General `1`, W32Time `35/37/129/134/142/144`) strictly from event data.
   - Rejects XML DOCTYPE/ENTITY declarations and handles malformed/truncated EVTX files gracefully.
3. **NTFS `$MFT` CSV Parser (`forensic_engine/mft_parser.py`)**:
   - Supports MFTECmd-compatible CSV exports and emits distinct typed events preserving `$STANDARD_INFORMATION` (`0x10`: `$SI_CREATED`, `$SI_MODIFIED`, `$SI_MFT_CHANGED`, `$SI_ACCESSED`) separately from `$FILE_NAME` (`0x30`: `$FN_CREATED`, `$FN_MODIFIED`, `$FN_MFT_CHANGED`, `$FN_ACCESSED`).
   - Records `source_format: "mftecmd_csv"` and `raw_binary_mft_parsed: false` on every event.
4. **NTFS `$UsnJrnl` CSV Parser (`forensic_engine/usn_parser.py`)**:
   - Extracts file reference numbers, parent references, filenames, update timestamps, reason flags, source info, and USN record IDs.
   - Explicitly flags `BASIC_INFO_CHANGE` records (`basic_info_change_indicator: true`, `event_type: "usn_basic_info_change"`).
5. **NTFS `$LogFile` CSV Parser (`forensic_engine/logfile_parser.py`)**:
   - Extracts LSN, transaction IDs, transaction timestamps, redo/undo operations, MFT file references, and attribute targets.
   - Flags MFT-related operations (`is_mft_operation`) and `$STANDARD_INFORMATION`/timestamp modification indicators (`is_timestamp_modification_indicator`), while explicitly recording `raw_binary_logfile_parsed: false`.
6. **Unified Event Normalizer (`forensic_engine/event_normalizer.py`)**:
   - Converts Chrome WebKit microseconds, Windows FILETIME 100-ns ticks, ISO-8601 (with timezone offsets and 7-digit fractional seconds), and forensic CSV timestamps into `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
   - Always preserves `original_timestamp` verbatim, records `timezone_assumption`, and retains unparseable/out-of-range timestamps with `extraction_status = "timestamp_error"` and diagnostic warnings rather than silently discarding them.

---

## Module 5 — Time-Anchor Identification & External Reference Correlation (`forensic_engine/`, `database/anchor_repository.py`, `modules/time_anchors.py`, `src/components/TimeAnchorView.tsx`)

- **Status:** Active (Phase 5)
- **Purpose:** Detects candidate time anchors across extracted forensic events, validates investigator-supplied CSV/JSON external reference timestamps with strict timezone verification, computes signed clock offsets and propagated uncertainty, correlates anchors against Phase 4 `forensic_events`, and delivers transparent 7-point explainability without altering observed timestamps or original evidence.

### Implemented Phase 5 Components

1. **Time-Anchor Identification Engine (`forensic_engine/time_anchor_detector.py`)**:
   - Classifies candidate anchors across 7 categories: `system_clock_sync`, `ntp_sync_record`, `windows_time_service`, `external_server_timestamp`, `authenticated_service_log`, `network_derived_timestamp`, and `trusted_third_party_record`.
   - Strictly excludes ordinary local filesystem timestamps (`ntfs_mft_csv`, `ntfs_usn_csv`, `ntfs_logfile_csv`) from external anchor classification unless backed by independent corroboration.
   - Attaches a structured 7-point `explanation` object (`why_candidate`, `supporting_evidence`, `reference_timestamp_used`, `offset_calculation`, `assumptions`, `remaining_uncertainty`, `unreliability_factors`) to every anchor.
2. **External Reference Validator (`forensic_engine/reference_validator.py`)**:
   - Parses and validates investigator-supplied CSV and JSON external reference files.
   - Enforces explicit timezone offsets or valid IANA timezone names (via Python 3.11 stdlib `zoneinfo`); **never silently assumes UTC** when timezone metadata is missing or unknown.
   - Rejects malformed timestamps, out-of-range dates, duplicate references (SHA-256 fingerprint), and uncorroborated local filesystem timestamps while reporting exact row-level rejection reason codes and cross-reference consistency warnings.
3. **Clock Offset & Uncertainty Propagation Engine (`forensic_engine/clock_offset.py`)**:
   - Implements Vanini et al. (2024): `Clock Offset = Reference Timestamp (UTC) - System Timestamp (UTC)` (`+` = system behind reference, `-` = system ahead of reference).
   - Computes individual quadrature uncertainty, aggregate mean, median, min, max, standard deviation, offset variation, confidence/inverse-variance weighted mean, RMS+dispersion propagated uncertainty, and robust MAD outlier identification.
   - Generates separate `Estimated Corrected Timestamp = Observed System Timestamp + Offset` without ever overwriting observed Phase 4 timestamps.
4. **Anchor Correlator (`forensic_engine/anchor_correlator.py`)**:
   - Correlates anchors with Phase 4 `forensic_events` using configurable matching tolerance and conflict thresholds across all 7 classifications: `matching_event`, `potential_anchoring_event`, `non_anchoring_event`, `insufficient_reference_evidence`, `conflicting_references`, `timezone_uncertainty`, and `unreliable_anchor`.
5. **Repository, CLI & APIs (`database/anchor_repository.py`, `database/anchor_cli.py`, `server.ts`)**:
   - Exposes 7 Express endpoints (`POST /api/anchors/detect`, `POST /api/anchors/import`, `GET /api/anchors`, `GET /api/anchors/:id`, `GET /api/anchors/summary`, `GET /api/anchors/offsets`, `GET /api/anchors/correlations`) with strict per-investigation isolation and audit logging (`time_anchors_detected`, `external_references_imported`).

---

## Module 6 — Windowed Clock Offset & Temporal Boundary Analysis (`forensic_engine/`, `database/temporal_repository.py`, `modules/temporal_analysis.py`, `src/components/TemporalAnalysisView.tsx`)

- **Status:** Active (Phase 6)
- **Purpose:** Evaluates how system clock offset behaves over time across fixed or sliding chronological windows, distinguishes stable periods from gradual drift, abrupt transitions, and conflicting references, bounds temporal transition intervals vs. observed OS clock events, builds non-destructive piecewise clock models, and flags deterministic 8-category temporal anomalies with full 8-part forensic explainability.

### Implemented Phase 6 Components

1. **Windowed Clock Offset Engine (`forensic_engine/windowed_offset.py`)**:
   - Partitions chronologically ordered Phase 5 anchors into fixed (`overlap_seconds = 0`) or sliding (`0 < overlap_seconds < window_size_seconds`) windows with adaptive sparse-span tiling so sparse anchor histories never allocate excessive empty windows.
   - Deduplicates identical anchor observations, excludes unknown-timezone anchors, downweights MAD outliers, computes weighted/unweighted mean, median, min, max, standard deviation, offset variation, and quadrature uncertainty propagation, and strictly withholds numeric estimates (`status = "insufficient_evidence"`) whenever `valid_anchor_count < min_anchor_count` or no validated external references exist.
2. **Clock Drift & Stability Analyzer (`forensic_engine/clock_drift.py`)**:
   - Fits uncertainty-weighted linear least squares (`WLS`) drift rates (`sec/hour`, `sec/day`) and compares residual SSE against single-step piecewise splits and simultaneous conflict clusters.
   - Classifies investigations across 5 states (`stable_clock_offset`, `gradual_clock_drift`, `abrupt_clock_offset_change`, `conflicting_reference_measurements`, `insufficient_evidence`) and enforces a strict guardrail refusing to infer gradual drift from `< 3` anchors or unreliable measurements.
3. **Temporal Boundary Detector (`forensic_engine/temporal_boundary.py`)**:
   - Detects all 7 boundary types: `stable_period_start`, `stable_period_end`, `abrupt_offset_transition`, `gradual_drift_transition`, `clock_sync_event`, `system_time_change_event`, and `uncertain_transition`.
   - Explicitly separates observed OS clock events (`is_observed_system_event = True`, e.g., EVTX `4616`, Kernel-General `1`, W32Time sync events) from algorithmic transition intervals (`earliest_possible_time`, `latest_possible_time`, `estimated_transition_time`, `transition_time_uncertainty`, `is_observed_system_event = False`), each accompanied by an 8-part explanation payload.
4. **Piecewise Clock Model & Non-Destructive Correction (`forensic_engine/piecewise_clock_model.py`)**:
   - Constructs contiguous `ClockModelSegmentRecord` segments (`stable_offset`, `gradual_drift`, `conflicting_period`, `insufficient_evidence`) partitioned at detected transitions, with explicit leading/trailing unanchored boundaries and `extrapolation_warning` flags.
   - `estimate_corrected_events(...)` compares Observed Normalized UTC against Estimated Corrected UTC (`Observed + Offset`) strictly within supported segments while withholding unsupported extrapolation and never mutating Phase 4 `forensic_events`.
5. **Rule-Based Temporal Anomaly Detector (`forensic_engine/temporal_anomaly.py`)**:
   - Deterministically flags all 8 anomaly categories (`abrupt_clock_offset_change`, `gradual_clock_drift`, `inconsistent_clock_offset`, `conflicting_time_anchors`, `unexpected_timestamp_sequence`, `timestamp_outside_supported_clock_period`, `temporal_boundary_uncertainty`, `insufficient_temporal_evidence`) with 8-part explainability, benign alternative explanations, non-accusatory framing, and investigator review workflow (`unreviewed`, `confirmed`, `dismissed`, `needs_followup`).
6. **Repository, CLI, Express APIs & Dual Workbenches (`database/temporal_repository.py`, `database/temporal_cli.py`, `server.ts`, `modules/temporal_analysis.py`, `src/components/TemporalAnalysisView.tsx`)**:
   - Persists runs atomically across 5 v6 SQLite tables with strict investigation isolation and audit logging (`temporal_analysis_executed`, `temporal_anomaly_reviewed`).
   - Exposes 8 Express endpoints under `/api/temporal-analysis/*` (`run`, `summary`, `windows`, `boundaries`, `anomalies`, `anomalies/:id/review`, `clock-model`, `runs`).

---

## Module 7 — Advanced NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation (`forensic_engine/ntfs_*.py`, `database/ntfs_repository.py`, `modules/ntfs_analysis.py`, `src/components/NTFSAnalysisView.tsx`)

- **Status:** Active (Phase 7)
- **Purpose:** Analyzes parsed NTFS CSV exports (`$MFT`, `$UsnJrnl`, `$LogFile`) alongside Phase 5 validated time anchors and Phase 6 temporal boundaries to surface explainable, non-accusatory timestamp manipulation indicators while controlling for legitimate NTFS behaviors (file copies, normal edits, NTFS file-system tunneling, and volume moves).

### Implemented Phase 7 Components

1. **`$SI` vs `$FN` Timestamp Comparator (`forensic_engine/ntfs_timestamp_comparator.py`)**:
   - Reconstructs per-file MFT records keyed by `(mft_entry_number, sequence_number)` from Phase 4 `forensic_events` (deduplicating identical observations).
   - Evaluates exact timestamp deltas (`$SI_CREATED - $FN_CREATED`, `$SI_MODIFIED - $FN_MODIFIED`, `$SI_MFT_CHANGED - $FN_MFT_CHANGED`, `$SI_ACCESSED - $FN_ACCESSED`), detects zeroed subsecond patterns (`000000` fractional seconds), chronological inversions, legitimate file-copy signatures (`$SI_MODIFIED < $SI_CREATED` with `$SI_CREATED ≈ $FN_CREATED`), and NTFS file-system tunneling (default `15s` window) to suppress false positives.
2. **`$UsnJrnl` Analyzer (`forensic_engine/ntfs_usn_analyzer.py`)**:
   - Inspects parsed `$UsnJrnl` CSV records for `BASIC_INFO_CHANGE` flags, isolated metadata-only updates (no `DATA_EXTEND`/`DATA_OVERWRITE`/`DATA_TRUNCATION`), repeated metadata modifications within configurable bursts, and USN sequence/timestamp ordering inconsistencies.
3. **`$LogFile` Transaction Analyzer (`forensic_engine/ntfs_logfile_analyzer.py`)**:
   - Inspects parsed `$LogFile` CSV exports for `$STANDARD_INFORMATION` / `0x10` updates (`UpdateResidentValue`, `SetNewAttributeSizes`, etc.), LSN ordering anomalies, and transaction groupings, explicitly flagging `raw_binary_logfile_parsed = false`.
4. **Cross-Artifact Correlator (`forensic_engine/ntfs_cross_correlator.py`)**:
   - Links `$MFT`, `$UsnJrnl`, and `$LogFile` records using strict identifier-first matching (`(mft_entry_number, sequence_number)` -> `mft_entry_number` -> exact path -> normalized filename + narrow time window) and attaches Phase 5 time-anchor conflicts and Phase 6 temporal-boundary / clock-shift context.
5. **10-Rule NTFS Manipulation Indicator Engine (`forensic_engine/ntfs_manipulation_detector.py`)**:
   - Evaluates all 10 deterministic rules (`NTFS-001` SI/FN Discrepancy, `NTFS-002` Chronological Inconsistency, `NTFS-003` USN `BASIC_INFO_CHANGE`, `NTFS-004` Repeated Metadata Modification, `NTFS-005` MFT/USN Creation-Modification Conflict, `NTFS-006` LogFile Transaction Correlation, `NTFS-007` Phase 5 Time-Anchor Conflict, `NTFS-008` Phase 6 Clock-Shift Boundary Interaction, `NTFS-009` Cross-Artifact Suspicious Pattern, `NTFS-010` Insufficient Forensic Coverage) into 5 non-accusatory classifications (`strong_manipulation_indicator`, `moderate_manipulation_indicator`, `low_suspicion_indicator`, `benign_or_normal_ntfs_behavior`, `insufficient_evidence`).
6. **12-Part Explainable AI Engine (`forensic_engine/ntfs_explanation_engine.py`)**:
   - Generates a structured 12-section forensic explanation (`1_what_was_detected` through `12_what_cannot_be_concluded`) for every finding, enumerating exact timestamps compared, calculated deltas, rule applied, benign alternatives, Phase 5/6 context, missing evidence, and evidentiary boundaries.
7. **Synthetic Evaluation Harness (`forensic_engine/ntfs_evaluation.py`)**:
   - Executes 14 controlled synthetic ground-truth scenarios (6 positive manipulation scenarios, 8 benign/inconclusive scenarios) reporting confusion matrix, precision, recall, F1, FPR, FNR, per-rule hit rates, and cross-artifact correlation metrics—explicitly labeled as synthetic-only evaluation.
8. **Repository, CLI, Express APIs & Dual Workbenches (`database/ntfs_repository.py`, `database/ntfs_cli.py`, `server.ts`, `modules/ntfs_analysis.py`, `src/components/NTFSAnalysisView.tsx`)**:
   - Persists runs atomically across 5 v7 SQLite tables (`ntfs_analysis_runs`, `ntfs_detection_findings`, `ntfs_record_correlations`, `ntfs_rule_results`, `ntfs_investigator_reviews`) with strict investigation isolation, immutable review history (requiring justification for `accepted_indicator` / `rejected_indicator`), and audit logging (`ntfs_analysis_executed`, `ntfs_finding_reviewed`).
   - Exposes 7 Express endpoints under `/api/ntfs-analysis/*` (`run`, `summary`, `findings`, `findings/:id`, `runs`, `correlations`, `findings/:id/review`).

---

## Module 8 — ML Anomaly Detection: Isolation Forest Temporal Analysis (`forensic_engine/temporal_features.py`, `isolation_forest.py`, `anomaly_scoring.py`, `ml_explainer.py`, `ml_forensic_correlator.py`, `ml_evaluation.py`, `database/ml_repository.py`, `modules/ml_analysis.py`, `src/components/MLAnalysisView.tsx`)

- **Status:** Active (Phase 8)
- **Purpose:** Provides an unsupervised, explainable Isolation Forest machine-learning pipeline to highlight statistically unusual temporal patterns across extracted forensic artifacts, clock offsets, temporal boundaries, and NTFS metadata without ever training on target labels or claiming proof of tampering.

### Implemented Phase 8 Components

1. **Temporal Feature Engineering (`forensic_engine/temporal_features.py`)**:
   - Defines `FEATURE_SCHEMA_VERSION = "etaf-ml-v1.0"` with **27** non-leaking features across four forensic groups:
     - **Group A (Event Timing & Sequencing):** `hour_of_day`, `day_of_week`, `is_weekend`, `is_off_hours`, `inter_event_delta_seconds`, `local_event_density_1h`, `artifact_event_density_1h`, `sequence_gap_ratio`, `chronological_inversion_flag`, `subsecond_zero_flag`.
     - **Group B (Clock & Anchor Context):** `clock_offset_seconds`, `abs_clock_offset_seconds`, `clock_offset_uncertainty`, `clock_drift_rate_sec_per_hour`, `distance_to_nearest_boundary_sec`, `near_temporal_boundary_flag`, `outside_supported_clock_segment_flag`, `conflicting_anchor_context_flag`.
     - **Group C (NTFS Metadata Dynamics):** `si_fn_created_delta_sec`, `si_fn_modified_delta_sec`, `si_fn_mft_changed_delta_sec`, `si_fn_accessed_delta_sec`, `si_modified_before_created_flag`, `usn_basic_info_change_count`, `usn_metadata_only_burst_count`, `logfile_si_update_count`.
     - **Group D (Artifact Coverage):** `artifact_source_diversity_count`.
   - Enforces strict leakage prevention (`validate_selected_features` blocks `investigation_id`, `classification`, `severity`, `anomaly_score`, `review_status`, and ground-truth labels), deduplicates identical observations, preserves observed Phase 4 timestamps immutably, and tracks missing values explicitly via `None`, `missing_flags`, and `feature_coverage_ratio`.
2. **Dual-Backend Isolation Forest & Safe JSON Persistence (`forensic_engine/isolation_forest.py`)**:
   - Uses native `scikit-learn` (`sklearn.ensemble.IsolationForest`) when installed, or falls back transparently to an exact Liu et al. (2008) pure-Python implementation (`pure_python_liu2008`) in stdlib-only environments, always reporting the active backend.
   - Fits `ForensicFeaturePreprocessor` (`none`, `robust_iqr`, `log1p_robust`) with companion missing-value indicator columns strictly on the training distribution.
   - Serializes trained models exclusively as versioned JSON artifacts (`*.etaml.json`) strictly confined inside `data/processed/ml_models/` with SHA-256 verification on every load (`ModelSecurityError` blocks path traversal, tampered hashes, and `pickle`/`joblib` binaries; `ModelCompatibilityError` blocks mismatched feature schemas).
3. **Anomaly Scoring & Non-Accusatory Classification (`forensic_engine/anomaly_scoring.py`)**:
   - Computes deterministic ranked Isolation Forest anomaly scores in `[0, 1]` (`2^(-E(h(x))/c(n))`) with contamination-calibrated `model.offset_` boundaries (`use_model_offset=True`) or custom thresholds.
   - Maps records to 5 transparent classifications: `normal_pattern`, `unusual_pattern`, `high_anomaly_score`, `insufficient_feature_coverage` (withheld cleanly when feature coverage is below `min_feature_coverage`), and `prediction_error`. Never fabricates probabilities or confidence percentages.
4. **8-Part Analytical Explainability (`forensic_engine/ml_explainer.py`)**:
   - Computes baseline robust Z-score deviations, empirical percentile ranks, and local median-replacement perturbation sensitivity (`delta_s_j`) for each prediction.
   - Produces an 8-section structured explanation (`1_why_unusual_score` through `8_what_cannot_be_concluded`) plus benign `alternative_explanations` and explicit `model_limitations`.
5. **Cross-Module Forensic Correlator (`forensic_engine/ml_forensic_correlator.py`)**:
   - Correlates ML predictions against Phase 6 temporal boundaries/anomalies and Phase 7 NTFS rule findings across 6 categories (`ml_supported_by_ntfs`, `ml_supported_by_clock_behavior`, `ml_without_rule_support`, `rule_not_detected_by_ml`, `conflicting_evidence`, `insufficient_coverage`), strictly preserving separate `ml_classification` and `rule_classification` fields without auto-escalating severity.
6. **Synthetic ML Evaluation Harness (`forensic_engine/ml_evaluation.py`)**:
   - Evaluates an unlabeled 7-day synthetic normal training baseline against validation (contamination sweep `0.05`–`0.20`) and held-out test splits across 11 scenarios, comparing Phase 8 Isolation Forest against Phase 7 deterministic NTFS rules with an explicit `CONTROLLED_SYNTHETIC_BENCHMARK_ONLY` disclosure.
7. **Repository, CLI, 10 Express APIs & Dual Workbenches (`database/ml_repository.py`, `database/ml_cli.py`, `server.ts`, `modules/ml_analysis.py`, `src/components/MLAnalysisView.tsx`)**:
   - Requires explicit investigator authorization (`confirm_training = true`) to train a model; supports scoring with either the active case model or a schema-compatible cross-investigation model; never exposes internal `artifact_filename` or disk paths via API.
   - Persists runs, models, predictions, feature snapshots, explanations, and correlations across 6 v8 SQLite tables with audit logging (`ml_model_trained`, `ml_prediction_executed`, `ml_prediction_reviewed`).
   - Exposes 10 Express endpoints under `/api/ml-analysis/*` (`train`, `predict`, `summary`, `predictions`, `predictions/:id`, `predictions/:id/review`, `models`, `runs`, `features`, `correlations`).

---

## Module 9 — Unified Interactive Forensic Timeline (`forensic_engine/timeline_*.py`, `database/timeline_repository.py`, `modules/forensic_timeline.py`, `src/components/ForensicTimelineView.tsx`)

- **Status:** Active (Phase 9)
- **Purpose:** Combines extracted artifacts (Phase 4), validated time anchors (Phase 5), windowed clock models & temporal boundaries/anomalies (Phase 6), NTFS manipulation indicators (Phase 7), and Isolation Forest ML anomaly scores (Phase 8) into a unified, database-backed chronological reconstruction workbench while preserving strict evidentiary boundaries.

### Implemented Phase 9 Components

1. **Temporal Uncertainty & Piecewise Projection (`forensic_engine/timeline_uncertainty.py`)**:
   - Evaluates each event against Phase 6 `clock_model_segments` and classifies its `timestamp_status` across 7 transparent states: `observed_with_supported_correction`, `observed_without_clock_model`, `observed_outside_supported_period`, `observed_conflicting_clock`, `observed_unknown_timezone`, `transition_interval_only`, and `missing_or_invalid_timestamp`.
   - Computes `estimated_corrected_timestamp_utc`, `estimated_time_earliest_utc`, `estimated_time_latest_utc`, `clock_offset_seconds`, and `uncertainty_seconds` strictly within supported segments, detects conflicting overlapping clock segments (`> 15s` divergence), withholds unsupported extrapolation, and never overwrites Phase 4 `normalized_timestamp_utc` or fabricates missing timestamps.
2. **Unified Chronological Timeline Builder (`forensic_engine/timeline_builder.py`)**:
   - Reads Phase 4–8 tables strictly read-only and synthesizes deterministic `TL-<12-hex>` timeline records covering extracted events, time anchors, temporal boundaries, Phase 6 rule anomalies, Phase 7 NTFS indicators, and Phase 8 ML predictions.
   - Keeps algorithmic Phase 6 transition boundaries (`is_observed_system_event = False`) with `observed_timestamp_utc = None` and `timestamp_status = "transition_interval_only"` so estimated transition windows are never mislabeled as observed timestamps.
   - Strictly excludes internal disk paths (`storage_path` / `stored_path` / `artifact_filename`) from every timeline payload.
3. **Semantic Grouping & Identifier-First Correlator (`forensic_engine/timeline_correlator.py`)**:
   - Assigns semantic groups (`file_lifecycle`, `ntfs_metadata_cluster`, `clock_transition_context`, `anchor_correlation_group`, `browser_activity_sequence`, `anomaly_cluster`) and resolves related events in strict identifier priority: shared `forensic_event_id` -> `(mft_entry_number, mft_sequence_number)` -> `mft_entry_number` -> exact `object_path` -> explicit Phase 5/6/7/8 cross-module references -> same-group fallback. Never correlates unrelated artifacts solely on timestamp proximity.
4. **10-Part Forensic Explainability Engine (`forensic_engine/timeline_explainer.py`)**:
   - Generates a structured 10-part explanation (`1_what_happened` through `10_what_cannot_be_concluded`) plus an explicit `evidentiary_distinctions` matrix separating observed timestamps, estimated corrected timestamps, observed OS clock events vs. algorithmic transitions, deterministic rule indicators, and statistical ML rarity scores.
5. **Parameterized Filtering & Formula-Safe CSV Exporter (`forensic_engine/timeline_filters.py`)**:
   - Enforces allowlisted filter enums (`mode`, `event_category`, `source_artifact`, `severity`, `timestamp_status`, `anomaly_source`, `review_status`, `sort_by`, `sort_dir`), escaped SQL `LIKE` keyword matching, and 100% parameterized queries.
   - Renders forensic CSV exports with separate `observed_timestamp_utc` and `estimated_corrected_timestamp_utc` columns and neutralizes spreadsheet formula injection (leading or whitespace-prefixed `=`, `+`, `-`, `@`, `\t`, `\r`) via `sanitize_csv_cell`.
6. **Repository, CLI, 7 Express APIs & Dual Workbenches (`database/timeline_repository.py`, `database/timeline_cli.py`, `server.ts`, `modules/forensic_timeline.py`, `src/components/ForensicTimelineView.tsx`)**:
   - Caches built timelines in SQLite v9 tables (`timeline_snapshots`, `timeline_events_cache` with 8 composite indexes) keyed by a deterministic SHA-256 fingerprint across Phase 4–8 source rows; automatically invalidates when upstream analysis changes.
   - Exposes 7 Express endpoints under `/api/timeline/*` (`summary`, `events`, `events/:id`, `related/:id`, `boundaries`, `sources`, `export`) with strict per-investigation isolation, `X-Content-Type-Options: nosniff` on CSV downloads, and `timeline_exported` audit logging.
   - Delivers full interactive React & Streamlit workbenches with all 5 timeline modes (`observed`, `corrected`, `comparative`, `anomaly`, `evidence_source`), zoom/pan multi-track SVG timeline with Phase 6 boundary bands & uncertainty whiskers, a dedicated Missing/Invalid Timestamp tray, sortable paginated event table, 10-part forensic inspector with cross-module deep links, correlated-events explorer, and filtered CSV export.

---

## Module 10 — Grounded RAG Forensic Knowledge Assistant (`forensic_engine/rag/`, `database/knowledge_repository.py`, `modules/forensic_knowledge.py`, `src/components/ForensicKnowledgeView.tsx`)

- **Status:** Active (Phase 10)
- **Purpose:** Provides a source-grounded, citation-verified digital forensic knowledge assistant powered by Retrieval-Augmented Generation (RAG) over investigator-uploaded technical standards, research papers, tool documentation, and optional case-scoped private references—with strict privacy guardrails, zero hallucinated citations, and local retrieval-only execution by default.

### Implemented Phase 10 Components

1. **Multi-Format Secure Document Loader (`forensic_engine/rag/document_loader.py`)**:
   - Ingests PDF (PyMuPDF/pypdf when available + pure-Python FlateDecode/PDF stream fallback preserving page numbers), DOCX (OOXML headings, paragraphs, Markdown tables with ZIP-bomb expansion limits, XXE `<!DOCTYPE`/`<!ENTITY` rejection, and zip-slip path traversal rejection), TXT, Markdown, and HTML (stripping `<script>`, `<style>`, `<iframe>`, and `<noscript>` blocks).
   - Rejects disguised executables (`ELF`, `MZ`, `Mach-O`), enforces magic-byte & size limits, rejects unsafe URL schemes (`javascript:`, `file:`, `data:`), computes SHA-256, and stores files strictly read-only (`0o444`) inside confined `data/knowledge/`.
2. **Text Processor & Section-Aware Chunker (`document_processor.py`, `chunking.py`)**:
   - Normalizes text while retaining headings, tables, and page boundaries; scans every chunk for embedded prompt-injection patterns (`detect_prompt_injection_markers`).
   - Splits documents into overlapping section-aware, sentence-aligned chunks (`CHK-<12-hex>`) preserving `document_id`, `document_title`, `section_title`, `page_number`, `char_start`, `char_end`, and `chunk_sha256`.
3. **Local Embeddings & Integrity-Verified Vector Store (`embeddings.py`, `vector_store.py`)**:
   - Runs locally via cached `SentenceTransformer(local_files_only=True)` when available, falling back transparently to a deterministic 384-dimensional normalized TF/semantic-hash embedding (`local_semantic_forensic_384`) with persistent disk caching.
   - Stores vectors via FAISS `IndexFlatIP` (when installed) backed by a SHA-256-enveloped JSON persistence format (`index_store.etarag.json`, `pure_python_cosine_v1`, zero `pickle`). Detects file tampering and embedding-model version mismatches automatically.
4. **Hybrid Retriever, Context Builder & Anti-Hallucination Citation Manager (`retriever.py`, `context_builder.py`, `citation_manager.py`)**:
   - Combines cosine similarity, forensic lexical overlap, exact domain-term boost (e.g., `$STANDARD_INFORMATION`, `4616`, `BASIC_INFO_CHANGE`), and source reliability-tier weighting with near-duplicate suppression and metadata filtering (`category_slug`, `document_type`, `verification_status`, `document_id`).
   - Enforces strict access-scope boundaries (`public_knowledge` vs. authorized `investigation_private`), wraps retrieved passages in `<UNTRUSTED_RETRIEVED_SOURCE>` structural isolation blocks, detects conflicting source statements across polarity and numeric thresholds, and audits every inline `[S#]` citation so invented references are flagged as `[UNVERIFIED_REFERENCE:S#]`.
5. **Grounded Answer Generator, Dual Modes & Privacy Safeguards (`answer_generator.py`, `knowledge_manager.py`, `conversation_manager.py`, `rag_pipeline.py`)**:
   - Defaults to local grounded `retrieval_only` synthesis structured into **Directly Supported Evidence**, **Reasonable Forensic Interpretation**, **Limitations & Unsupported Information**, and **Verified Source Citations**; returns explicit `insufficient_context` responses when no chunks pass the similarity threshold.
   - Supports **General Forensic Knowledge Mode** (public library only; `include_private_docs=True` raises HTTP `403 SECURITY_VIOLATION`) and **Investigation Context Mode** (strictly isolated to one `investigation_id`, reading Phase 1–8 case summaries read-only without exposing another case's records).
   - Server-side Gemini synthesis (`@google/genai` `gemini-helium`, `store: false`) runs only via the two-phase `prepare-chat` → Gemini → `finalize-chat` Express bridge when explicitly enabled—and is strictly blocked in Investigation Mode unless `authorize_external_ai_for_case = true`.
6. **Repository, CLI, 14 Express APIs & Dual Workbenches (`database/knowledge_repository.py`, `database/knowledge_cli.py`, `server.ts`, `modules/forensic_knowledge.py`, `src/components/ForensicKnowledgeView.tsx`)**:
   - Exposes 14 Express endpoints under `/api/knowledge/*` (`categories`, `documents`, `documents/upload`, `documents/:id`, `documents/:id/verify`, `index`, `index/status`, `chat` with optional SSE streaming, `sources/:id`, `conversations`, `conversations/:id`) protected by per-IP sliding-window rate limiting and zero internal disk-path exposure.
   - Delivers interactive React and Streamlit workbenches featuring a 3-pane Forensic Chat + Retrieval Inspector + Citation Viewer, Document Library & SHA-256 Verification manager, and Vector Index & Domain Taxonomy diagnostics.

---

## Module 11 — Explainable AI-Assisted Investigation & Evidence Interpretation (`forensic_engine/ai_investigation/`, `database/investigation_ai_repository.py`, `modules/investigation_ai.py`, `src/components/InvestigationAIView.tsx`)

- **Status:** Active (Phase 11)
- **Purpose:** Provides an investigation-aware, strictly evidence-grounded Explainable AI Assistant integrated across Phases 1–10 that helps forensic investigators correlate cross-module findings, interpret observed vs. estimated UTC timestamps, understand advisory Isolation Forest scores, identify evidence gaps, generate transparent 10-part and 8-part explanations, and record audited human investigator reviews without mutating upstream evidence or claiming legal proof.

### Implemented Phase 11 Components

1. **16-Category Forensic Question Classifier (`forensic_engine/ai_investigation/query_classifier.py`)**:
   - Classifies natural-language investigator queries across 16 structured domains (`investigation_summary`, `evidence_integrity`, `timestamp_interpretation`, `clock_offset_explanation`, `time_anchor_explanation`, `temporal_anomaly_explanation`, `ntfs_timestamp_analysis`, `usn_journal_interpretation`, `logfile_interpretation`, `ml_anomaly_explanation`, `event_correlation`, `timeline_reconstruction`, `evidence_gap_identification`, `alternative_explanation_analysis`, `further_investigation_recommendations`, `general_forensic_knowledge`).
   - Extracts explicit record identifiers (`EVT-*`, `ANC-*`, `NFND-*`, `MLPRED-*`, `BND-*`, `TL-*`, `EV-*`), filenames, and MFT entry numbers for focused retrieval, while isolating pure general-knowledge questions.
2. **Read-Only Isolated Context Builder (`forensic_engine/ai_investigation/context_builder.py`)**:
   - Queries SQLite strictly through `PRAGMA query_only = ON` locked to a single `investigation_id`, loading safe metadata from Phases 2–10 (`evidence_files`, `evidence_verifications`, `forensic_events`, `time_anchors`, `clock_offset_estimates`, `temporal_windows`, `temporal_boundaries`, `temporal_anomalies`, `clock_model_segments`, `ntfs_detection_findings`, `ntfs_record_correlations`, `ml_models`, `temporal_anomaly_predictions`, `ml_anomaly_explanations`, `ml_forensic_correlations`, `timeline_events_cache`, and scoped Phase 10 RAG passages).
   - Strips all internal disk paths (`storage_path`, `stored_path`, `artifact_filename`), builds an exact `valid_source_record_ids` registry for anti-hallucination validation, tracks per-phase module completion, and flags prompt-injection strings embedded in untrusted evidence fields.
3. **Identifier-First Cross-Module Correlator (`forensic_engine/ai_investigation/evidence_correlator.py`)**:
   - Links Phase 4 events, Phase 5 anchors, Phase 6 boundaries/anomalies, Phase 7 NTFS findings, and Phase 8 ML correlations using identifier-first matching (`forensic_event_id`, `evidence_id`, `(MFT Entry, Sequence)`, explicit foreign references).
   - Deduplicates duplicate evidence uploads, identical NTFS finding fingerprints, and mirrored Phase 9 timeline cache rows so repeated representations never inflate `independent_sources_count`; explicitly detects and separates contradictions/conflicts.
4. **Advisory ML Interpreter & Evidence Gap Analyzer (`ml_interpreter.py`, `evidence_gap_analyzer.py`)**:
   - Interprets Phase 8 Isolation Forest predictions strictly from stored scores, ranks, feature coverage, baseline comparisons, and local perturbation sensitivity—explicitly stating that Isolation Forest scores are statistical isolation rarity signals, NOT probabilities and NOT standalone proof.
   - Detects missing artifacts (`$MFT`, `$UsnJrnl`, `$LogFile`, `EVTX`), insufficient/conflicting time anchors, unsupported clock-model segments, missing timestamps, pending modules, and unreviewed findings, emitting prioritized (`high`/`medium`/`low`) non-destructive next-step recommendations.
5. **10-Part Forensic Explainer, Temporal Interpretation & Case Summary Generator (`investigation_explainer.py`, `summary_generator.py`)**:
   - Produces structured 10-part explanations (`A_observed_evidence` through `J_conclusion`), separates observed UTC from supported estimated corrected UTC without extrapolating into unsupported clock segments, and activates an `insufficient_evidence` guardrail when case records cannot support the query.
   - Generates persistent case summaries distinguishing completed vs. pending modules and always marking `auto_resolution_status = "requires_human_investigator_determination"`.
6. **8-Part Response Generator, Anti-Hallucination Validator & Locked Sessions (`response_generator.py`, `assistant_conversation.py`)**:
   - Formats every assistant reply into 8 mandatory forensic sections (`1. Directly Observed Evidence` through `8. Further Investigation Suggestions`).
   - Audits both local and optional external Gemini responses against `valid_source_record_ids`, retrieved RAG `[S#]` indices, and legal-proof overclaim phrases; automatically falls back to the verified deterministic grounded answer if any fabricated ID, invalid citation, or overclaim is detected.
   - Wraps untrusted case records and retrieved documents in `<UNTRUSTED_EVIDENCE_DATA>` and `<UNTRUSTED_RETRIEVED_KNOWLEDGE>` XML tags when external Gemini synthesis is explicitly authorized (`allow_external_ai = true` AND `authorize_external_ai_for_case = true`), and enforces strict single-investigation session locks (`InvestigationAISecurityError` → HTTP `403`).
7. **Repository, CLI, 9 Express APIs & Dual 8-Section Workbenches (`database/investigation_ai_repository.py`, `database/investigation_ai_cli.py`, `server.ts`, `modules/investigation_ai.py`, `src/components/InvestigationAIView.tsx`)**:
   - Exposes 9 rate-limited Express routes under `/api/investigation-ai/*` (`dashboard/:investigationId`, `summary/:investigationId`, `recommendations/:investigationId`, `POST chat`, `GET/DELETE sessions`, `GET explanations/:id`, `POST explanations/:id/review`) with two-phase `prepare-chat` → optional server-side Gemini → `finalize-chat` execution and immutable review audit trails.
   - Delivers full React and Streamlit 8-section workbenches (Dashboard, Investigation Chat with dual-consent external AI gate, 10-Part Evidence Explanation Inspector, Temporal Interpretation, ML Explanation Panel, Evidence Gap Explorer, Case Summary, and Audited Investigator Review).

---

## Module 13 — Settings and Documentation (`modules/settings_docs.py`)

- **Status:** Active (Phase 1)
- **Purpose:** Surfaces live configuration loaded from `config/settings.py`, forensic read-only and privacy guardrails, initialized SQLite table inventory, and architecture documentation.

---

## Upcoming Modules (Phase 12)

- **Module 12 — Forensic Reporting** (Phase 12 — Next: ReportLab PDF, CSV & JSON Forensic Exports)
