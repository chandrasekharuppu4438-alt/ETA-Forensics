# Report Integrity, Versioning, and Verification

## Versioning Policy

- Every report generation for an investigation allocates a monotonically increasing `version_number` (`v1`, `v2`, `v3`, ...) and a unique `report_id` (`RPT-<INVESTIGATION_ID>-<VERSION>-<HEX>`).
- Previous report versions and their exported files are **never overwritten or deleted** when new versions are generated.

## Confined Storage & Path Safety

- Exported files are stored strictly inside `AppSettings.reports_dir` (`data/reports/<investigation_id>/`).
- `resolve_confined_report_path` rejects absolute paths, drive letters, and `..` traversal segments with `ReportSecurityError`.
- Server-side disk paths are never returned in API JSON responses or rendered inside PDF/HTML/CSV reports.

## SHA-256 Integrity Verification

- Upon generation, every exported file (PDF, HTML, and each CSV section) is hashed with SHA-256 and recorded in `forensic_report_exports` and `forensic_report_integrity`.
- `GET /api/forensic-reports/verify/:reportId` (and `ReportRepository.verify_report_integrity`) recomputes the SHA-256 digest of every export on disk and compares it against the recorded `expected_sha256`:
  - **PASS**: File exists and `observed_sha256 == expected_sha256`.
  - **FAIL**: File exists but `observed_sha256 != expected_sha256` (`tamper_detected = true`, report status updated to `tampered`).
  - **MISSING**: Export file is missing from confined storage.
  - **NOT VERIFIED**: No expected hash recorded.
- Every verification check is appended to `forensic_report_integrity` and `audit_logs`.
