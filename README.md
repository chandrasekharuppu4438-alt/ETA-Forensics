# ETA-Forensics

**An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and Temporal Anomaly Analysis in Digital Forensics**

---

## Project Overview

ETA-Forensics is a research-oriented digital forensics platform designed to help investigators extract timestamps from Windows artifacts (Chrome SQLite databases, Windows Event Logs `.evtx`, and NTFS `$MFT`/`$UsnJrnl`/`$LogFile` parsed CSV exports), identify local and remote time anchors, estimate windowed system clock skew, detect NTFS timestamp manipulation indicators while controlling for file system tunneling, score temporal anomalies with Isolation Forest, and produce evidence-grounded explanations and forensic reports.

> **Forensic Principle:** ETA-Forensics assists human forensic investigators. Anomaly scores, heuristic indicators, and AI explanations never claim automated proof of malicious intent. Original evidence files are treated strictly read-only and never modified.

---

## Development Status

- **Phase 1 (Complete):** Project environment inspection, architecture definition, modular directory structure, Python requirements, centralized configuration (`config/settings.py`), SQLite relational foundation (`database/db.py`, `database/models.py`), initial Streamlit workbench (`app.py`, `modules/dashboard.py`, `modules/settings_docs.py`), live companion web preview, and automated foundation tests (`tests/test_phase1_foundation.py`).
- **Phase 2 (Complete):** Safe v1→v2 SQLite schema migration, transactional `InvestigationRepository` (`database/repository.py`) with unique ID generation, duplicate prevention, parameterized search/status/case-type/date filtering, status transitions, confirmed deletion, automated audit logging, Streamlit Investigation Management UI (`modules/investigations.py`), live Express/React Investigation Management workbench (`src/components/InvestigationsView.tsx`), and Phase 2 automated test suite (`tests/test_phase2_investigations.py`).
- **Phase 3 (Complete):** Safe v2→v3 SQLite migration with `evidence_verifications` table, read-only evidence ingestion & SHA-256 hashing (`forensic_engine/evidence_hasher.py`, `database/evidence_repository.py`), magic-byte & structural validation for all 9 supported artifact types, path-traversal protection, duplicate detection, non-destructive SHA-256 verification (`PASS`/`FAIL`/`MISSING`) with history, Streamlit Evidence Upload & Integrity UI (`modules/evidence_upload.py`), live web upload/verification/download workbench (`src/components/EvidenceUploadView.tsx`), and Phase 3 automated test suite (`tests/test_phase3_evidence.py`).
- **Phase 4 (Complete):** Safe v3→v4 SQLite migration with `extraction_runs` and expanded unified `forensic_events`, five forensic artifact parsers (`chrome_parser.py`, `evtx_parser.py`, `mft_parser.py`, `usn_parser.py`, `logfile_parser.py`), strict UTC timestamp normalizer (`event_normalizer.py`), transactional `EventRepository` (`database/event_repository.py`) with before/after SHA-256 integrity proof, Streamlit & live React/Express Artifact Extraction workbench (`modules/artifact_extraction.py`, `src/components/ArtifactExtractionView.tsx`), and Phase 4 automated test suite (`tests/test_phase4_extraction.py`).
- **Phase 5 (Complete):** Safe v4→v5 SQLite migration (`clock_offset_estimates`, `anchor_correlations`, extended `time_anchors`), Time-Anchor Identification engine (`forensic_engine/time_anchor_detector.py`), strict CSV/JSON External Reference Validator (`forensic_engine/reference_validator.py`), Clock Offset & Uncertainty Propagation engine (`forensic_engine/clock_offset.py`), Phase 4 Event Correlator (`forensic_engine/anchor_correlator.py`), transactional `AnchorRepository` (`database/anchor_repository.py`) + 7 Express API routes (`/api/anchors/*`), Streamlit & interactive React Time-Anchor workbench (`modules/time_anchors.py`, `src/components/TimeAnchorView.tsx`) with SVG clock-offset & uncertainty visualization, and Phase 5 automated test suite (`tests/test_phase5_time_anchors.py`).
- **Phase 6 (Complete):** Safe v5→v6 SQLite migration (`temporal_analysis_runs`, `temporal_windows`, `temporal_boundaries`, `temporal_anomalies`, `clock_model_segments` — 21 tables), Windowed Clock Offset engine (`forensic_engine/windowed_offset.py`), Clock Drift & Stability analyzer (`forensic_engine/clock_drift.py`), Temporal Boundary Detector (`forensic_engine/temporal_boundary.py`), Piecewise Clock Model & non-destructive correction estimator (`forensic_engine/piecewise_clock_model.py`), 8-category Rule-Based Temporal Anomaly Detector (`forensic_engine/temporal_anomaly.py`), transactional `TemporalAnalysisRepository` (`database/temporal_repository.py`) + 8 Express API routes (`/api/temporal-analysis/*`), Streamlit & interactive React Clock Offset & Temporal Boundary workbench (`modules/temporal_analysis.py`, `src/components/TemporalAnalysisView.tsx`), and Phase 6 automated test suite (`tests/test_phase6_temporal_analysis.py`).
- **Phase 7 (Complete):** Safe v6→v7 SQLite migration (`ntfs_analysis_runs`, `ntfs_detection_findings`, `ntfs_record_correlations`, `ntfs_rule_results`, `ntfs_investigator_reviews` — 26 tables), `$SI` vs `$FN` MFT Comparator (`ntfs_timestamp_comparator.py`) with NTFS tunneling & legitimate copy suppression, `$UsnJrnl` Analyzer (`ntfs_usn_analyzer.py`), `$LogFile` Transaction Analyzer (`ntfs_logfile_analyzer.py`), Cross-Artifact Correlator (`ntfs_cross_correlator.py`) linking MFT/USN/LogFile with Phase 5 time anchors and Phase 6 temporal boundaries, 10-Rule Manipulation Indicator Engine (`ntfs_manipulation_detector.py`, `NTFS-001`..`NTFS-010`), 12-Part Explainable AI Engine (`ntfs_explanation_engine.py`), Synthetic Ground-Truth Evaluation Framework (`ntfs_evaluation.py`), transactional `NTFSAnalysisRepository` (`database/ntfs_repository.py`) + 7 Express API routes (`/api/ntfs-analysis/*`), Streamlit & interactive React NTFS Analysis workbenches (`modules/ntfs_analysis.py`, `src/components/NTFSAnalysisView.tsx`), and Phase 7 automated test suite (`tests/test_phase7_ntfs_analysis.py`).
- **Phase 8 (Complete):** Safe v7→v8 SQLite migration (`ml_analysis_runs`, `ml_models`, `temporal_anomaly_predictions`, `ml_feature_snapshots`, `ml_anomaly_explanations`, `ml_forensic_correlations` — 32 tables), Unsupervised Temporal Feature Engineering (`temporal_features.py`, 27 non-leaking features across Groups A–D), Dual-Backend Isolation Forest Engine (`isolation_forest.py`: native `scikit-learn` when installed, exact Liu et al. 2008 `pure_python_liu2008` fallback, JSON-only `*.etaml.json` artifacts with SHA-256 verification and zero `pickle`/`joblib`), Anomaly Scoring & Classification (`anomaly_scoring.py`, 5 non-accusatory classes), 8-Part Analytical Explainability (`ml_explainer.py`, baseline Z-score, percentile & local perturbation sensitivity), Cross-Module Forensic Correlator (`ml_forensic_correlator.py`, 6 categories), Synthetic ML Evaluation Harness (`ml_evaluation.py`), transactional `MLAnalysisRepository` (`database/ml_repository.py`) with explicit `confirm_training` authorization + 10 Express API routes (`/api/ml-analysis/*`), Streamlit & interactive React ML workbenches (`modules/ml_analysis.py`, `src/components/MLAnalysisView.tsx`), and Phase 8 automated test suite (`tests/test_phase8_ml_analysis.py`).
- **Phase 9 (Complete):** Safe v8→v9 SQLite migration (`timeline_snapshots`, `timeline_events_cache` — 34 tables + 8 indexed timeline lookup keys), Temporal Uncertainty & Piecewise Clock Projection (`timeline_uncertainty.py`), Parameterized Filter & Formula-Safe CSV Export (`timeline_filters.py`), 10-Part Forensic Timeline Explainer (`timeline_explainer.py`), Identifier-First Event Correlator (`timeline_correlator.py`), Unified Chronological Timeline Builder (`timeline_builder.py`), cached `TimelineRepository` (`database/timeline_repository.py`) + `database/timeline_cli.py` + 7 Express API routes (`/api/timeline/*`), Interactive React & Streamlit Forensic Timeline workbenches (`src/components/ForensicTimelineView.tsx`, `modules/forensic_timeline.py`) with 5 timeline modes, zoom/pan SVG multi-track visualization, Phase 6 boundary & uncertainty overlays, separate Missing/Invalid Timestamp tray, 10-part inspector & CSV export, and Phase 9 automated test suite (`tests/test_phase9_timeline.py`).
- **Phase 10 (Complete):** Safe v9→v10 SQLite migration (`knowledge_categories`, `knowledge_documents`, `knowledge_chunks`, `knowledge_index_runs`, `knowledge_conversations`, `knowledge_messages`, `knowledge_retrieval_logs` — 41 tables + 15 seeded forensic domains), Complete Grounded RAG Package (`forensic_engine/rag/`: multi-format PDF/DOCX/TXT/MD/HTML loader with magic-byte/ZIP-bomb/XXE/zip-slip/script-stripping security & `0o444` read-only storage, text processor & prompt-injection detector, section/sentence-aware chunker, local Sentence-Transformers + deterministic `local_semantic_forensic_384` embedding engine with cache, FAISS + SHA-256-enveloped JSON `pure_python_cosine_v1` vector store with zero `pickle`, hybrid semantic+lexical retriever with reliability-tier ranking & deduplication, conflict-detecting context builder with `<UNTRUSTED_RETRIEVED_SOURCE>` isolation, anti-hallucination citation validator, local retrieval-only default + opt-in server-side `@google/genai` `gemini-helium` synthesis with strict privacy guardrails), `KnowledgeRepository` (`database/knowledge_repository.py`) + `database/knowledge_cli.py` + Express `/api/knowledge/*` endpoints with per-IP rate limiting, React & Streamlit Forensic Knowledge Assistant workbenches (`src/components/ForensicKnowledgeView.tsx`, `modules/forensic_knowledge.py`), and Phase 10 automated test suite (`tests/test_phase10_rag.py`).
- **Phase 11 (Complete):** Safe v10→v11 SQLite migration (`ai_investigation_sessions`, `ai_investigation_explanations`, `ai_investigation_messages`, `ai_evidence_relationships`, `ai_investigation_summaries`, `ai_recommendations` — 47 tables + 8 composite indexes), Explainable Investigation-Aware AI Package (`forensic_engine/ai_investigation/`: 16-category `query_classifier.py`, strict `PRAGMA query_only = ON` zero-path-exposure `context_builder.py`, identifier-first duplicate-suppressing `evidence_correlator.py`, advisory non-probability `ml_interpreter.py`, `evidence_gap_analyzer.py`, 10-part `investigation_explainer.py` + temporal interpretation, evidence-grounded `summary_generator.py`, mandatory 8-part `response_generator.py` with anti-hallucination citation/record-ID/overclaim validation & `<UNTRUSTED_EVIDENCE_DATA>` XML isolation, investigation-locked `assistant_conversation.py`), `InvestigationAIRepository` (`database/investigation_ai_repository.py`) + `database/investigation_ai_cli.py` + 9 rate-limited Express `/api/investigation-ai/*` routes with dual-consent external Gemini gate (`allow_external_ai=true` AND `authorize_external_ai_for_case=true`), 8-section React & Streamlit workbenches (`src/components/InvestigationAIView.tsx`, `modules/investigation_ai.py`), and Phase 11 automated test suite (`tests/test_phase11_investigation_ai.py`).
- **Phase 12 (Complete):** Safe v11→v12 SQLite migration (`forensic_reports`, `forensic_report_sections`, `forensic_report_generations`, `forensic_report_integrity`, `forensic_report_reviews`, `forensic_report_exports` — 53 tables), modular `reporting/` engine (`report_data_collector.py` with `PRAGMA query_only=ON` & zero path/cookie-secret exposure, `report_validator.py`, `report_generator.py`, `report_exporter.py` with ReportLab PDF, safe HTML template & formula-safe 7-section CSV exports, `report_integrity.py` with SHA-256 verification & tamper detection), `ReportRepository` (`database/report_repository.py`) + `database/report_cli.py` + 10 Express `/api/forensic-reports/*` routes, React (`src/components/ForensicReportWorkbench.tsx`) & Streamlit (`modules/forensic_reports.py`) workbenches, and Phase 12 automated test suite (`tests/test_phase12_forensic_reports.py`).
- **Phase 13 (Complete):** Reproducible synthetic forensic datasets & SHA-256 manifest (`forensic_engine/synthetic_datasets.py`, `data/synthetic/`), unified experimental benchmark runner (`forensic_engine/experimental_validation.py`) across Time Anchors/Offsets, NTFS Rules, Isolation Forest ML (`scikit-learn`), Timeline Scalability (250–1,500 events), and Phase 12 Report Generation, 5 research visualizations (`forensic_engine/research_charts.py`, `docs/figures/*.png`), experimental report (`docs/PHASE_13_EXPERIMENTAL_VALIDATION.md`), and Phase 13 automated tests (`tests/test_phase13_validation.py`).
- **Phase 14 (Complete):** Professional UI/UX refinement across React & Streamlit: reusable design system (`src/components/ui/`), dark/light theme tokens (`src/index.css`), grouped 5-section sidebar & mobile drawer (`AppSidebar.tsx`, `AppHeader.tsx`), `React.lazy` code splitting, Experimental Validation & Benchmark Results views (`ExperimentalValidationView.tsx`, `modules/experimental_validation.py`), and accessibility/responsive validation docs (`docs/PHASE_14_UI_UX_REFINEMENT.md`).
- **Phase 15 (Complete):** Final academic documentation (`docs/FINAL_PROJECT_DOCUMENTATION.md`), user manual (`docs/USER_MANUAL.md`), installation & deployment guide (`docs/INSTALLATION_AND_DEPLOYMENT.md`), complete API reference (`docs/COMPLETE_API_REFERENCE.md`), academic research paper draft (`docs/RESEARCH_PAPER_DRAFT.md`), 15-slide presentation content (`docs/FINAL_PRESENTATION_CONTENT.md`), 10–15 minute live demonstration guide (`docs/FINAL_DEMONSTRATION_GUIDE.md`), 65-question viva bank (`docs/VIVA_QUESTION_BANK.md`), repository audit, and final verification (`117/117` tests passing).

---

## Directory Structure

```text
ETA-Forensics/
├── app.py                      # Main Streamlit application entry point
├── requirements.txt            # Python 3.11+ dependency specification
├── .env.example                # Environment variable template (no secrets)
├── README.md                   # Project overview, setup, and run instructions
├── config/
│   └── settings.py             # Typed configuration, case & evidence types, integrity rules
├── database/
│   ├── db.py                   # SQLite connection manager, safe v12 migrations (53 tables)
│   ├── models.py               # Domain dataclasses, enums, NTFS/ML/Timeline/RAG/AI catalogs
│   ├── repository.py           # Transactional Investigation CRUD, search, filters & audit logs
│   ├── evidence_repository.py  # Evidence custody, duplicate detection & verification history
│   ├── event_repository.py     # Artifact extraction runner, event persistence & SHA-256 proofs
│   ├── anchor_repository.py    # Time-anchor detection, reference import, offsets & correlations
│   ├── temporal_repository.py  # Windowed offset runs, boundaries, anomalies & piecewise models
│   ├── ntfs_repository.py      # NTFS analysis runs, findings, correlations & immutable reviews
│   ├── ml_repository.py        # ML model training, scoring, explanations, correlations & reviews
│   ├── timeline_repository.py  # Unified timeline cache, indexed filters, detail, related & CSV
│   ├── knowledge_repository.py # Grounded RAG document library, indexing, chat & privacy guardrails
│   ├── investigation_ai_repository.py # Phase 11 Explainable Investigation AI facade & review audit
│   ├── cli.py                  # JSON-over-stdin bridge for Investigation API
│   ├── evidence_cli.py         # JSON-over-stdin bridge for Evidence API
│   ├── extraction_cli.py       # JSON-over-stdin bridge for Artifact Extraction API
│   ├── anchor_cli.py           # JSON-over-stdin bridge for Time-Anchor API
│   ├── temporal_cli.py         # JSON-over-stdin bridge for Phase 6 Temporal Analysis API
│   ├── ntfs_cli.py             # JSON-over-stdin bridge for Phase 7 NTFS Analysis API
│   ├── ml_cli.py               # JSON-over-stdin bridge for Phase 8 ML Anomaly Detection API
│   ├── timeline_cli.py         # JSON-over-stdin bridge for Phase 9 Forensic Timeline API
│   ├── knowledge_cli.py        # JSON-over-stdin bridge for Phase 10 RAG Knowledge Assistant API
│   └── investigation_ai_cli.py # JSON-over-stdin bridge for Phase 11 Investigation AI API
├── modules/
│   ├── dashboard.py            # Module 1: Live database-backed forensic dashboard
│   ├── investigations.py       # Module 2: Investigation management & audit history UI
│   ├── evidence_upload.py      # Module 3: Evidence upload, inventory & SHA-256 verification UI
│   ├── artifact_extraction.py  # Module 4: Automated artifact extraction & event preview UI
│   ├── time_anchors.py         # Module 5: Time-anchor identification, offsets & correlations UI
│   ├── temporal_analysis.py    # Module 6: Windowed clock offset, drift & boundary analysis UI
│   ├── ntfs_analysis.py        # Module 7: NTFS timestamp manipulation & cross-artifact UI
│   ├── ml_analysis.py          # Module 8: Isolation Forest temporal anomaly detection UI
│   ├── forensic_timeline.py    # Module 9: Unified interactive forensic timeline workbench UI
│   ├── forensic_knowledge.py   # Module 10: Grounded RAG Forensic Knowledge Assistant UI
│   ├── investigation_ai.py     # Module 11: Explainable AI Investigation Assistant UI
│   └── settings_docs.py        # Module 13: Configuration, integrity policy & docs
├── forensic_engine/
│   ├── evidence_hasher.py      # SHA-256 hasher, content validator, path confinement & 0444 lock
│   ├── event_normalizer.py     # Unified forensic event schema & strict UTC converter
│   ├── chrome_parser.py        # Read-only Chrome SQLite parser (1601-01-01 WebKit epoch)
│   ├── evtx_parser.py          # Windows EVTX parser (python-evtx + stdlib binary/XML fallback)
│   ├── mft_parser.py           # MFTECmd-compatible NTFS $MFT CSV parser ($SI vs $FN preserved)
│   ├── usn_parser.py           # Parsed $UsnJrnl CSV parser (BASIC_INFO_CHANGE detection)
│   ├── logfile_parser.py       # Parsed $LogFile CSV parser (MFT & timestamp update indicators)
│   ├── reference_validator.py  # Strict CSV/JSON external reference & timezone validator
│   ├── clock_offset.py         # Signed Clock Offset (Ref - Sys), stats, MAD outliers & uncertainty
│   ├── time_anchor_detector.py # 7-category candidate anchor detector with 7-point explainability
│   ├── anchor_correlator.py    # 7-class Phase 4 event correlation preserving observed timestamps
│   ├── windowed_offset.py      # Fixed/sliding windowed clock offset & quadrature uncertainty
│   ├── clock_drift.py          # WLS drift slope, piecewise step comparison & 5-state classifier
│   ├── temporal_boundary.py    # 7-type temporal boundary intervals vs. observed OS clock events
│   ├── piecewise_clock_model.py# Contiguous piecewise segments & non-destructive UTC estimation
│   ├── temporal_anomaly.py     # 8-category deterministic temporal anomaly detector + 8-part XAI
│   ├── ntfs_timestamp_comparator.py # $SI vs $FN comparator, zero-subsec, tunneling/copy guards
│   ├── ntfs_usn_analyzer.py    # $UsnJrnl BASIC_INFO_CHANGE, sequence & repetition analyzer
│   ├── ntfs_logfile_analyzer.py# $LogFile transaction & LSN ordering analyzer (parsed CSV)
│   ├── ntfs_cross_correlator.py# Identifier-first MFT/USN/LogFile/Anchor/Boundary correlator
│   ├── ntfs_explanation_engine.py # 12-part non-accusatory NTFS forensic explanation engine
│   ├── ntfs_manipulation_detector.py # 10-rule NTFS indicator engine (NTFS-001..NTFS-010)
│   ├── ntfs_evaluation.py      # 14-scenario synthetic NTFS ground-truth benchmark harness
│   ├── temporal_features.py    # 27-feature unsupervised temporal feature extractor (Groups A–D)
│   ├── isolation_forest.py     # Dual-backend Isolation Forest & SHA-256 verified JSON model store
│   ├── anomaly_scoring.py      # Non-accusatory 5-class anomaly scorer & deterministic ranker
│   ├── ml_explainer.py         # 8-part analytical XAI (baseline Z-score, percentile, perturbation)
│   ├── ml_forensic_correlator.py # 6-category ML vs. Phase 6/7 cross-module correlator
│   ├── ml_evaluation.py        # Controlled synthetic ML contamination & rule-comparison harness
│   ├── timeline_uncertainty.py # Piecewise clock projection & temporal uncertainty classifier
│   ├── timeline_filters.py     # Parameterized timeline SQL filters & formula-safe CSV renderer
│   ├── timeline_explainer.py   # 10-part non-accusatory timeline event explainability engine
│   ├── timeline_correlator.py  # Semantic event grouping & identifier-first event correlator
│   ├── timeline_builder.py     # Unified Phase 4–8 chronological timeline builder (TL-* IDs)
│   ├── rag/                    # Phase 10 Grounded Forensic RAG Package (13 modules)
│   │   ├── document_loader.py  # PDF/DOCX/TXT/MD/HTML loader, security guards & 0444 lock
│   │   ├── document_processor.py # Text cleaning, heading/table retention, prompt-injection scan
│   │   ├── chunking.py         # Section- & sentence-aware chunker with metadata preservation
│   │   ├── embeddings.py       # Local Sentence-Transformers + deterministic 384d fallback & cache
│   │   ├── vector_store.py     # FAISS + SHA-256-enveloped JSON store (zero pickle)
│   │   ├── retriever.py        # Hybrid semantic + lexical retrieval, metadata filters, dedup
│   │   ├── context_builder.py  # Untrusted-source XML isolation & conflicting-source detector
│   │   ├── citation_manager.py # Strict citation registry & anti-hallucination reference validator
│   │   ├── answer_generator.py # Grounded retrieval-only default + opt-in Gemini synthesis bridge
│   │   ├── knowledge_manager.py# Document ingestion, SHA-256 verification, indexing & safe delete
│   │   ├── conversation_manager.py # Scoped persistent sessions & follow-up contextualizer
│   │   └── rag_pipeline.py     # End-to-end RAG orchestrator & two-phase Express chat bridge
│   └── ai_investigation/       # Phase 11 Explainable Investigation AI Package (9 modules)
│       ├── query_classifier.py # 16-category forensic question classifier & record ID extractor
│       ├── context_builder.py  # PRAGMA query_only=ON single-case context & injection scanner
│       ├── evidence_correlator.py # Identifier-first correlator, duplicate suppression & conflicts
│       ├── ml_interpreter.py   # Advisory Isolation Forest interpreter (non-probability)
│       ├── evidence_gap_analyzer.py # Missing-artifact & temporal-coverage gap analyzer
│       ├── investigation_explainer.py # 10-part forensic explanation & observed vs. UTC engine
│       ├── summary_generator.py# Evidence-grounded case summary (never auto-resolved)
│       ├── response_generator.py # 8-part formatter, anti-hallucination validator & XML prompts
│       └── assistant_conversation.py # Investigation-locked persistent multi-turn sessions
├── detection/                  # Reserved extension package
├── rag/                        # Compatibility re-export package for forensic_engine.rag
├── reporting/                  # ReportLab PDF, CSV, JSON exporters (Phase 12)
├── data/
│   ├── uploads/                # Confined read-only stored evidence files (0444)
│   ├── knowledge/              # Confined read-only RAG reference documents (0444)
│   ├── rag_index/              # SHA-256-enveloped JSON vector index & local embedding cache
│   ├── processed/
│   │   └── ml_models/          # Confined JSON-only (*.etaml.json) Isolation Forest artifacts
│   ├── synthetic/              # Controlled experimental datasets (Phase 13)
│   └── knowledge_base/         # Research PDFs & forensic documentation
├── tests/
│   ├── test_phase1_foundation.py
│   ├── test_phase2_investigations.py
│   ├── test_phase3_evidence.py
│   ├── test_phase4_extraction.py
│   ├── test_phase5_time_anchors.py
│   ├── test_phase6_temporal_analysis.py
│   ├── test_phase7_ntfs_analysis.py
│   ├── test_phase8_ml_analysis.py
│   ├── test_phase9_timeline.py
│   ├── test_phase10_rag.py
│   ├── test_phase11_investigation_ai.py
│   ├── test_phase12_forensic_reports.py
│   └── test_phase13_validation.py
└── docs/
    ├── FINAL_PROJECT_DOCUMENTATION.md
    ├── USER_MANUAL.md
    ├── INSTALLATION_AND_DEPLOYMENT.md
    ├── COMPLETE_API_REFERENCE.md
    ├── RESEARCH_PAPER_DRAFT.md
    ├── FINAL_PRESENTATION_CONTENT.md
    ├── FINAL_DEMONSTRATION_GUIDE.md
    ├── VIVA_QUESTION_BANK.md
    ├── PHASE_12_FORENSIC_REPORT_GENERATION.md
    ├── PHASE_13_EXPERIMENTAL_VALIDATION.md
    ├── PHASE_14_UI_UX_REFINEMENT.md
    ├── SYSTEM_ARCHITECTURE.md
    ├── MODULE_DOCUMENTATION.md
    ├── TEST_REPORT.md
    └── USER_GUIDE.md
```

---

## Installation & Execution (Python / Streamlit)

### Prerequisites
- Python **3.11+** (tested with Python 3.11.2 and SQLite 3.40.1)
- `pip` and `venv`
- Optional external forensic extractors for raw NTFS binary artifacts:
  - [MFTECmd](https://ericzimmerman.github.io/) for converting raw `$MFT`, `$J` (`$UsnJrnl`), and `$LogFile` artifacts into CSV
  - [Plaso / log2timeline](https://github.com/log2timeline/plaso) for super-timeline CSV exports

### Setup Commands

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables
cp .env.example .env
# Edit .env and set GEMINI_API_KEY if using Phase 10/11 Gemini features

# 4. Initialize the SQLite database
python3 -m database --init

# 5. Run Phase 1 foundation unit tests
python3 -m unittest discover -s tests -v

# 6. Launch the Streamlit application
streamlit run app.py
```

---

## Testing Results & Research Limitations

- **Automated Test Suite:** `117 / 117` unit tests passing across Phases 1–13 (`python -m unittest discover -s tests -q`).
- **Build & Type Checks:** `tsc --noEmit` (0 errors) and `vite build` (`dist/` production bundle) passing.
- **Research Limitations:**
  - All Phase 13 benchmarks use controlled synthetic datasets (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`) and do not establish real-world forensic accuracy on live disk images.
  - NTFS `$MFT`, `$UsnJrnl`, and `$LogFile` modules ingest derived CSV exports (`raw_binary_*_parsed=False`) rather than raw binary structures.
  - Automated indicators, ML anomaly scores, and AI explanations are advisory technical aids requiring qualified human investigator review.

---

## Primary Academic References

1. **Review0 Project Presentation** — ETA-Forensics B.Tech capstone specification.
2. **Junghoon Oh, Sangjin Lee, and Hyunuk Hwang (2024).** *Forensic Detection of Timestamp Manipulation for Digital Forensic Investigation.* IEEE Access.
3. **Celine Vanini et al. (2024).** *Was the Clock Correct? Exploring Timestamp Interpretation Through Time Anchors for Digital Forensic Event Reconstruction.* Forensic Science International: Digital Investigation (Elsevier).
