# ETA-Forensics — Final Project Presentation Content (15 Slides)

## Slide 1: Title & Project Overview
- **Title:** ETA-Forensics: An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and Temporal Anomaly Analysis in Digital Forensics
- **Platform:** React + Vite + Express + Python + SQLite v12 (53 tables) + Streamlit
- **Visual:** Capture live **Dashboard** screen showing live SQLite metrics.

## Slide 2: Introduction
- Timestamps anchor digital forensic timelines across browser, OS event log, and filesystem artifacts.
- Evidence integrity requires read-only custody (`0o444`) and SHA-256 verification.

## Slide 3: Problem Statement
- Clock drift, manual clock changes (Event ID 4616), and NTFS timestomping distort timelines.
- Benign OS behaviors (NTFS tunneling, file copies) cause false positives in naive detectors.
- Black-box ML lacks provenance, uncertainty bounds, and legal-grade explainability.

## Slide 4: Existing System & Limitations
- Fragmented single-artifact tools without unified case-isolated persistence.
- No automatic separation of **observed UTC** vs. **estimated corrected UTC**.
- Lack of citation-validated AI explanations and SHA-256-verified report versioning.

## Slide 5: Proposed System (ETA-Forensics)
- End-to-end 15-phase workbench combining deterministic forensic rules, unsupervised Isolation Forest, grounded RAG, and automated ReportLab PDF/HTML/CSV reporting.

## Slide 6: Objectives & Contributions
- Read-only SHA-256 custody & immutable audit trail.
- 7-category external time-anchor detector + piecewise clock-offset modeling.
- 10-rule NTFS engine (`NTFS-001`..`NTFS-010`) + 27-feature Isolation Forest with 8-part XAI.
- Grounded RAG/AI assistant with dual-consent privacy gate + verifiable reporting.

## Slide 7: Overall System Architecture
- **Diagram:** Include Mermaid architecture from Chapter 5 of `FINAL_PROJECT_DOCUMENTATION.md`.
- **Flow:** React/Streamlit -> Express (`server.ts`) -> Python CLIs -> `forensic_engine` / `reporting` -> SQLite `v12`.

## Slide 8: Technology Stack
- **Backend & ML:** Python `3.14.5`, `sqlite3`, `scikit-learn 1.9.0`, `python-evtx`, `PyMuPDF`, `sentence-transformers`, `faiss-cpu`, `reportlab 4.5.1`, `matplotlib`.
- **Frontend & API:** React 19, TypeScript, Vite 8, Tailwind CSS 4, Express 4, Streamlit.

## Slide 9: Time-Anchor & Clock Analysis (Phases 5–6)
- Signed offset convention: $\text{Offset} = T_{\text{ref}} - T_{\text{sys}}$ (+ behind, - ahead).
- Excludes ordinary local NTFS timestamps as external anchors.
- **Figure:** `docs/figures/fig5_clock_offset_accuracy.png`.

## Slide 10: NTFS Manipulation Detection (Phase 7)
- Compares `$SI` vs. `$FN`, subsecond zeroing, `$UsnJrnl` `BASIC_INFO_CHANGE`, and `$LogFile` CSVs.
- Suppresses NTFS tunneling and legitimate file-copy patterns.
- **Figure:** `docs/figures/fig1_ntfs_rule_performance.png`.

## Slide 11: Isolation Forest & Explainable AI (Phases 8, 10, 11)
- Unsupervised Isolation Forest (`scikit-learn` + `pure_python_liu2008` fallback), zero `pickle`.
- 8-part analytical XAI + `PRAGMA query_only = ON` AI assistant with citation validator.
- **Figure:** `docs/figures/fig2_ml_contamination_sweep.png`.

## Slide 12: Timeline & Forensic Report Generation (Phases 9, 12)
- 5-mode timeline with Missing Timestamp Tray and formula-safe CSV export.
- 16-section ReportLab PDF, XSS-safe HTML, 7 CSVs, monotonic versioning, and SHA-256 verification.
- **Visual:** Capture live **Investigation Reports** screen.

## Slide 13: Experimental Results (`CONTROLLED_SYNTHETIC_BENCHMARK_ONLY`)
- Exp 1 (Anchors): `1.0000` F1, `0.1365 s` MAE.
- Exp 2 (NTFS 14 scenarios): `1.0000` F1 (`FP=0`).
- Exp 3 (ML vs. Rules): ML `0.8000` F1 (`Recall=1.0`) vs. Rules `0.5000` F1 (`FPR=0.0`).
- Exp 4 (Scalability): 1,500 events in `47.22 ms`; Report + SHA-256 verify in `168.76 ms`.
- **Figure:** `docs/figures/fig3_ml_vs_rules_comparison.png` & `fig4_pipeline_scalability.png`.

## Slide 14: Security, Limitations & Future Scope
- Security: `0o444` custody, `query_only=ON`, dual-consent Gemini, CSV/HTML/path-traversal guards.
- Limitations: Synthetic benchmarks only; derived CSV parsing for NTFS; ML scores are advisory.

## Slide 15: Conclusion & Demonstration Summary
- 117/117 automated tests passing; 53-table SQLite `v12` schema; complete academic & operational deliverables.
