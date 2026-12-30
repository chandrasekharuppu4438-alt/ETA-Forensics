# Phase 12 Forensic Report API Reference

All endpoints are served by `server.ts`, backed by `database.report_cli` and `ReportRepository`, and enforce input validation, investigation isolation, rate limiting, and `X-Content-Type-Options: nosniff` on downloads.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/forensic-reports/validate/:investigationId` | Validates Phase 1–11 data availability and returns missing sections, integrity summary, and warnings. |
| `POST` | `/api/forensic-reports/preview/:investigationId` | Builds a transient draft report and returns `html_preview` + structured `report_document` without persisting a version. |
| `POST` | `/api/forensic-reports/generate/:investigationId` | Generates a new versioned report (`pdf`, `html`, `csv`), computes SHA-256 hashes, and persists metadata/exports/integrity records. |
| `GET` | `/api/forensic-reports/:investigationId` | Lists all report versions and export metadata for the given investigation. |
| `GET` | `/api/forensic-reports/details/:reportId` | Returns full report metadata, sections, exports, integrity history, generation logs, and reviews (supports `?investigation_id=` isolation check). |
| `GET` | `/api/forensic-reports/download/:reportId/pdf` | Streams the confined PDF export with `Content-Disposition: attachment` and `X-Report-SHA256`. |
| `GET` | `/api/forensic-reports/download/:reportId/html` | Streams the confined HTML export. |
| `GET` | `/api/forensic-reports/download/:reportId/csv/:section` | Streams one of the 7 formula-safe CSV exports (`evidence_inventory`, `timeline_events`, `time_anchors`, `clock_offsets`, `ntfs_findings`, `ml_anomalies`, `investigator_reviews`). |
| `GET` | `/api/forensic-reports/verify/:reportId` | Independently re-hashes all exports for the report and returns `PASS` / `FAIL` / `MISSING` + `tamper_detected`. |
| `POST` | `/api/forensic-reports/review/:reportId` | Records a human investigator review (`accepted`, `rejected`, `inconclusive`, `needs_corroboration`) with rationale and finding lists. |
