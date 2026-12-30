# Phase 14 — Professional UI/UX Refinement

## Overview

Phase 14 refines the **ETA-Forensics** React/Vite and Streamlit user interfaces into a unified, responsive, accessible digital forensic investigation workbench while preserving all Phase 1–13 forensic engines, database tables (`Schema v12`), and API contracts.

## Key UI/UX Improvements

1. **Grouped Forensic Navigation (`AppSidebar.tsx`, `app.py`):**
   - Organized all 15 modules into clear operational groups: **Investigation Management**, **Forensic Analysis**, **AI Investigation**, **Reporting**, **Research & Evaluation**, and **System**.
2. **Unified Header & Theme Support (`AppHeader.tsx`, `src/index.css`):**
   - Added sticky header with breadcrumb trail (`ETA-Forensics / Group / Page`), active investigation context badge, Dark/Light theme toggle (`[data-theme="light"]`), mobile drawer trigger, and live metric refresh.
3. **Refined Operational Dashboard (`src/App.tsx`, `modules/dashboard.py`):**
   - Live SQLite counters for Investigations, Evidence Files (`PASS` count), Extracted Events, Time Anchors & Temporal Boundaries, NTFS Manipulation Indicators, and ML/Temporal Anomalies & Generated Reports.
   - Automatic Evidence Integrity Alert banner when `integrity_failures > 0`.
4. **Experimental Validation & Benchmark Dashboard (`ExperimentalValidationView.tsx`, `modules/experimental_validation.py`):**
   - Surfaces real Phase 13 measured results from `data/synthetic/experimental_results.json` and 5 PNG figures from `docs/figures/`, with explicit `CONTROLLED_SYNTHETIC_BENCHMARK_ONLY` caveats.
5. **Performance Code-Splitting (`src/App.tsx`):**
   - Converted heavy workbench views to `React.lazy` + `Suspense`, reducing the main bundle from `682.59 kB` to `258.49 kB` (`80.30 kB` gzip) with zero Vite chunk-size warnings.
