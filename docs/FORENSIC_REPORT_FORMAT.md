# Forensic Report Format Specification (Phase 12)

## Supported Export Formats

1. **PDF (`application/pdf`)**: Generated via ReportLab (`LETTER` page size, `0.6 in` horizontal margins, wrapped `Paragraph` table cells with bounded column widths, repeating table headers, cover page, table of contents, running UTC header/footer, and page numbering).
2. **HTML (`text/html; charset=utf-8`)**: Self-contained responsive document with sticky sidebar navigation, print-friendly `@media print` rules, and `html.escape` applied to all untrusted evidence text. Zero external CDN links or inline scripts.
3. **CSV (`text/csv; charset=utf-8`)**: Seven structured exports (`evidence_inventory`, `timeline_events`, `time_anchors`, `clock_offsets`, `ntfs_findings`, `ml_anomalies`, `investigator_reviews`) with spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r` prefixed with `'`).

## 16-Section Report Structure

1. **Cover Page**: Framework title, report title, Investigation ID, Report ID, version number, UTC generation timestamp, report status.
2. **Executive Summary**: Objective, evidence count, integrity summary, clock analysis overview, major findings, temporal anomalies, limitations, review status.
3. **Investigation Details**: Metadata, case type, status, scope, investigator details, UTC timestamps.
4. **Evidence Inventory & Chain of Custody**: Phase 3 inventory with SHA-256 hashes, duplicate indicators, and explicit `PASS` / `FAIL` / `MISSING` / `NOT VERIFIED` statuses (no server paths).
5. **Artifact Extraction Results**: Phase 4 run IDs, record counts, warnings, failures, Chrome Cookies metadata without secrets, and explicit distinction between parsed CSV exports and raw binary/SQLite parsing.
6. **Time Anchor Analysis**: Phase 5 anchors, signed offsets (`Positive = system clock behind reference`, `Negative = system clock ahead`), uncertainty, reliability, and outlier flags.
7. **Clock Offset & Temporal Boundary Analysis**: Phase 6 windowed offsets, drift, boundaries, and piecewise model segments; observed vs. estimated corrected timestamps kept separate.
8. **NTFS Timestamp Analysis**: Phase 7 `$SI` vs `$FN` findings (`NTFS-001`..`NTFS-010`), correlations, alternative explanations, and limitations.
9. **Machine Learning Anomaly Analysis**: Phase 8 Isolation Forest metadata, scores, classifications, and explicit separation from deterministic forensic rules.
10. **Timeline & Event Reconstruction**: Phase 9 timeline mode, observed vs. estimated corrected UTC timestamps, anomaly indicators, and missing/invalid timestamp counts.
11. **RAG Knowledge References**: Validated Phase 10 citations only.
12. **Explainable AI Investigation Findings**: Phase 11 advisory interpretations and bounded conclusions.
13. **Evidence Gaps & Recommendations**: Prioritized gaps and investigative value.
14. **Limitations & Disclaimers**: Mandatory non-proof technical-aid disclaimer.
15. **Investigator Review**: Recorded human review decisions (`accepted`, `rejected`, `inconclusive`, `needs_corroboration`); never auto-approved.
16. **Appendices**: Source reference indexes and generation metadata.
