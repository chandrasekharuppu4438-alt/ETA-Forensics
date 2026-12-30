# Phase 12 — Automated Forensic Report Generation

## Overview

Phase 12 implements an end-to-end Automated Forensic Report Generation System for **ETA-Forensics**. It collects verified, read-only investigation records across Phases 1–11, validates section availability and evidence integrity, renders reproducible **PDF** (ReportLab), **HTML**, and **formula-safe CSV** exports, computes and verifies **SHA-256** integrity hashes, preserves immutable **report version history**, and records human **investigator reviews**.

## Architecture

| Layer | Module | Responsibility |
| :--- | :--- | :--- |
| **Data Collector** | `reporting/report_data_collector.py` | Read-only (`PRAGMA query_only = ON`) Phase 1–11 collector; strips internal paths & cookie secrets; validates RAG citations against `knowledge_documents`/`knowledge_chunks`. |
| **Validator** | `reporting/report_validator.py` | Evaluates section availability (`available`, `partial`, `missing`, `not_verified`), evidence integrity summary, and validation warnings without blocking partial cases. |
| **Report Assembler** | `reporting/report_generator.py` | Builds the 16-section structured report document with explicit observed vs. estimated UTC separation and mandatory disclaimer. |
| **Exporters** | `reporting/report_exporter.py` | ReportLab PDF generator (bounded wrapped tables, TOC, headers/footers, page numbers), HTML exporter, and 7-section RFC 4180 CSV exporter with formula-injection neutralization. |
| **HTML Template** | `reporting/report_templates/html_template.py` | Self-contained, print-friendly, XSS-escaped HTML layout with sticky section navigation and zero external dependencies. |
| **Integrity** | `reporting/report_integrity.py` | Streaming SHA-256 computation, path-traversal-safe storage under `data/reports/`, and independent tamper detection (`PASS` / `FAIL` / `MISSING` / `NOT VERIFIED`). |
| **Repository & CLI** | `database/report_repository.py`, `database/report_cli.py` | Transactional SQLite v12 persistence, monotonic versioning, audit logging, and JSON-over-stdin CLI bridge. |
| **Express API** | `server.ts` | 10 rate-limited REST endpoints under `/api/forensic-reports/*` with confined file streaming. |
| **React Workbench** | `src/components/ForensicReportWorkbench.tsx` | Full UI for configuration, validation, sandboxed HTML preview, PDF/HTML/CSV downloads, version history, SHA-256 verification, and investigator review. |
| **Streamlit Workbench** | `modules/forensic_reports.py` | Equivalent Streamlit UI reusing `ReportRepository` directly. |
