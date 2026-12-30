"""Transactional repository for Phase 12 Automated Forensic Report Generation."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.models import (
    ReportNotFoundError,
    ReportSecurityError,
    VALID_CSV_EXPORT_SECTIONS,
    VALID_REPORT_FORMATS,
    VALID_REPORT_REVIEW_STATUSES,
    ValidationError,
    utc_now_iso,
)
from reporting.report_data_collector import ReportDataCollector
from reporting.report_exporter import (
    export_csv_section,
    export_html_report,
    export_pdf_report,
)
from reporting.report_generator import ForensicReportGenerator
from reporting.report_integrity import (
    resolve_confined_report_path,
    sanitize_safe_filename,
    verify_export_file,
    write_confined_report_file,
)
from reporting.report_templates.html_template import render_forensic_report_html
from reporting.report_validator import ReportValidator


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


class ReportRepository:
    """Manages Phase 12 forensic report validation, generation, versioning, integrity, and reviews."""

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        settings: Optional[AppSettings] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db_manager = db_manager or get_database_manager(self.settings)
        self.db_manager.initialize()
        self.settings.reports_dir.mkdir(parents=True, exist_ok=True)
        self.collector = ReportDataCollector(self.db_manager)
        self.validator = ReportValidator()
        self.generator = ForensicReportGenerator(self.db_manager)

    def _log_audit(
        self,
        conn: Any,
        investigation_id: Optional[str],
        action: str,
        description: str,
        actor: str,
        details: Dict[str, Any],
    ) -> None:
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO audit_logs (
                investigation_id, action, description, actor, module, details_json, timestamp, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                investigation_id,
                action,
                description,
                actor or "investigator",
                "database.report_repository",
                json.dumps(details),
                now,
                now,
            ),
        )

    def validate_report(
        self,
        investigation_id: str,
        selected_sections: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        collected = self.collector.collect(investigation_id)
        validation = self.validator.validate(collected, selected_sections=selected_sections)
        return {
            "investigation_id": collected["investigation_id"],
            "investigation": collected["investigation"],
            "validation": validation,
        }

    def preview_report(
        self,
        investigation_id: str,
        report_title: Optional[str] = None,
        selected_sections: Optional[Sequence[str]] = None,
        generated_by: str = "investigator",
    ) -> Dict[str, Any]:
        preview_id = f"PREVIEW-{uuid.uuid4().hex[:8].upper()}"
        doc = self.generator.build_report_document(
            investigation_id=investigation_id,
            report_id=preview_id,
            version_number=0,
            report_title=report_title,
            selected_sections=selected_sections,
            generated_by=generated_by,
            report_status="draft",
        )
        html_preview = render_forensic_report_html(doc)
        return {
            "investigation_id": doc["metadata"]["investigation_id"],
            "preview_id": preview_id,
            "report_document": doc,
            "html_preview": html_preview,
        }

    def generate_report(
        self,
        investigation_id: str,
        report_title: Optional[str] = None,
        selected_sections: Optional[Sequence[str]] = None,
        export_formats: Optional[Sequence[str]] = None,
        csv_sections: Optional[Sequence[str]] = None,
        generated_by: str = "investigator",
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        started_at = utc_now_iso()
        inv_id = (investigation_id or "").strip()
        actor = (generated_by or "investigator").strip() or "investigator"

        req_formats = [
            str(f or "").strip().lower()
            for f in (export_formats or ["pdf", "html", "csv"])
            if str(f or "").strip()
        ]
        for fmt in req_formats:
            if fmt not in VALID_REPORT_FORMATS:
                raise ValidationError(f"Unsupported report format: '{fmt}'")
        if not req_formats:
            req_formats = ["pdf", "html", "csv"]

        req_csv_sections = [
            str(s or "").strip().lower()
            for s in (csv_sections or list(VALID_CSV_EXPORT_SECTIONS))
            if str(s or "").strip()
        ]
        for s in req_csv_sections:
            if s not in VALID_CSV_EXPORT_SECTIONS:
                raise ValidationError(f"Unsupported CSV export section: '{s}'")

        with self.db_manager.connect() as conn:
            ver_row = conn.execute(
                "SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM forensic_reports WHERE investigation_id = ?",
                (inv_id,),
            ).fetchone()
            next_version = int(ver_row["max_ver"]) + 1 if ver_row else 1

        report_id = f"RPT-{inv_id}-{next_version:03d}-{uuid.uuid4().hex[:6].upper()}"
        generation_id = f"GEN-{uuid.uuid4().hex[:10].upper()}"

        doc = self.generator.build_report_document(
            investigation_id=inv_id,
            report_id=report_id,
            version_number=next_version,
            report_title=report_title,
            selected_sections=selected_sections,
            generated_by=actor,
            report_status="generated",
        )
        meta = doc["metadata"]
        validation = doc["validation"]
        primary_format = req_formats[0]

        exports_meta: List[Dict[str, Any]] = []
        safe_inv_dir = sanitize_safe_filename(inv_id, default="case")

        if "pdf" in req_formats:
            pdf_bytes = export_pdf_report(doc)
            fname = sanitize_safe_filename(f"{report_id}_v{next_version}.pdf")
            rel_key = f"{safe_inv_dir}/{fname}"
            stored = write_confined_report_file(self.settings.reports_dir, rel_key, pdf_bytes)
            exports_meta.append(
                {
                    "export_id": f"EXP-{uuid.uuid4().hex[:10].upper()}",
                    "export_format": "pdf",
                    "csv_section": "",
                    "mime_type": "application/pdf",
                    **stored,
                }
            )

        if "html" in req_formats:
            html_bytes = export_html_report(doc)
            fname = sanitize_safe_filename(f"{report_id}_v{next_version}.html")
            rel_key = f"{safe_inv_dir}/{fname}"
            stored = write_confined_report_file(self.settings.reports_dir, rel_key, html_bytes)
            exports_meta.append(
                {
                    "export_id": f"EXP-{uuid.uuid4().hex[:10].upper()}",
                    "export_format": "html",
                    "csv_section": "",
                    "mime_type": "text/html; charset=utf-8",
                    **stored,
                }
            )

        if "csv" in req_formats:
            for csv_sec in req_csv_sections:
                raw_fname, csv_bytes = export_csv_section(doc, csv_sec)
                fname = sanitize_safe_filename(raw_fname)
                rel_key = f"{safe_inv_dir}/{fname}"
                stored = write_confined_report_file(self.settings.reports_dir, rel_key, csv_bytes)
                exports_meta.append(
                    {
                        "export_id": f"EXP-{uuid.uuid4().hex[:10].upper()}",
                        "export_format": "csv",
                        "csv_section": csv_sec,
                        "mime_type": "text/csv; charset=utf-8",
                        **stored,
                    }
                )

        primary_export = next(
            (e for e in exports_meta if e["export_format"] == primary_format),
            exports_meta[0],
        )
        primary_sha256 = primary_export["sha256_hash"]
        completed_at = utc_now_iso()
        duration_ms = int((time.monotonic() - t0) * 1000)

        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO forensic_reports (
                    report_id, investigation_id, version_number, report_title, report_status,
                    primary_format, selected_sections_json, missing_sections_json, warnings_json,
                    validation_summary_json, source_record_refs_json, report_payload_json,
                    sha256_hash, review_status, generated_by, generated_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    inv_id,
                    next_version,
                    meta["report_title"],
                    "generated",
                    primary_format,
                    json.dumps(doc["selected_sections"]),
                    json.dumps(validation["missing_sections"]),
                    json.dumps(validation["warnings"]),
                    json.dumps(validation),
                    json.dumps(doc["source_record_refs"]),
                    json.dumps(doc),
                    primary_sha256,
                    "pending",
                    actor,
                    completed_at,
                    completed_at,
                ),
            )

            for idx, sec_key in enumerate(doc["selected_sections"], start=1):
                sec = doc["sections"][sec_key]
                conn.execute(
                    """
                    INSERT INTO forensic_report_sections (
                        section_record_id, report_id, investigation_id, section_key, section_title,
                        section_order, is_included, availability_status, record_count,
                        warnings_json, content_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"SEC-{uuid.uuid4().hex[:10].upper()}",
                        report_id,
                        inv_id,
                        sec_key,
                        sec["title"],
                        idx,
                        1,
                        sec["availability_status"],
                        int(sec["record_count"]),
                        json.dumps(sec["warnings"]),
                        json.dumps(sec["data"]),
                        completed_at,
                    ),
                )

            conn.execute(
                """
                INSERT INTO forensic_report_generations (
                    generation_id, report_id, investigation_id, version_number,
                    requested_formats_json, generation_status, validation_status,
                    error_message, duration_ms, generated_by, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    generation_id,
                    report_id,
                    inv_id,
                    next_version,
                    json.dumps(req_formats),
                    "completed",
                    validation["validation_status"],
                    "",
                    duration_ms,
                    actor,
                    started_at,
                    completed_at,
                ),
            )

            for exp in exports_meta:
                conn.execute(
                    """
                    INSERT INTO forensic_report_exports (
                        export_id, report_id, investigation_id, export_format, csv_section,
                        safe_filename, relative_storage_key, file_size_bytes, sha256_hash,
                        mime_type, created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        exp["export_id"],
                        report_id,
                        inv_id,
                        exp["export_format"],
                        exp["csv_section"],
                        exp["safe_filename"],
                        exp["relative_storage_key"],
                        exp["file_size_bytes"],
                        exp["sha256_hash"],
                        exp["mime_type"],
                        actor,
                        completed_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO forensic_report_integrity (
                        integrity_id, report_id, investigation_id, export_id, export_format,
                        expected_sha256, observed_sha256, verification_status, tamper_detected,
                        verified_by, verified_at, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"INT-{uuid.uuid4().hex[:10].upper()}",
                        report_id,
                        inv_id,
                        exp["export_id"],
                        exp["export_format"],
                        exp["sha256_hash"],
                        exp["sha256_hash"],
                        "PASS",
                        0,
                        actor,
                        completed_at,
                        json.dumps({"safe_filename": exp["safe_filename"]}),
                    ),
                )

            self._log_audit(
                conn,
                inv_id,
                "forensic_report_generated",
                f"Generated forensic report {report_id} (v{next_version})",
                actor,
                {
                    "report_id": report_id,
                    "version_number": next_version,
                    "formats": req_formats,
                    "sha256_hash": primary_sha256,
                },
            )

        return self.get_report_details(report_id, investigation_id=inv_id)

    def _serialize_report_row(self, row: Any) -> Dict[str, Any]:
        return {
            "report_id": str(row["report_id"]),
            "investigation_id": str(row["investigation_id"]),
            "version_number": int(row["version_number"]),
            "report_title": str(row["report_title"]),
            "report_status": str(row["report_status"]),
            "primary_format": str(row["primary_format"]),
            "selected_sections": _safe_json(row["selected_sections_json"], []),
            "missing_sections": _safe_json(row["missing_sections_json"], []),
            "warnings": _safe_json(row["warnings_json"], []),
            "validation_summary": _safe_json(row["validation_summary_json"], {}),
            "source_record_refs": _safe_json(row["source_record_refs_json"], {}),
            "sha256_hash": str(row["sha256_hash"]),
            "review_status": str(row["review_status"]),
            "generated_by": str(row["generated_by"]),
            "generated_at": str(row["generated_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_reports(self, investigation_id: str) -> Dict[str, Any]:
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required.")

        with self.db_manager.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM forensic_reports
                WHERE investigation_id = ?
                ORDER BY version_number DESC, generated_at DESC
                """,
                (inv_id,),
            ).fetchall()
            reports = []
            for r in rows:
                item = self._serialize_report_row(r)
                exp_rows = conn.execute(
                    """
                    SELECT export_id, export_format, csv_section, safe_filename,
                           file_size_bytes, sha256_hash, mime_type, created_at
                    FROM forensic_report_exports
                    WHERE report_id = ?
                    ORDER BY export_format ASC, csv_section ASC
                    """,
                    (item["report_id"],),
                ).fetchall()
                item["exports"] = [dict(e) for e in exp_rows]
                reports.append(item)
        return {"investigation_id": inv_id, "reports": reports, "total": len(reports)}

    def _fetch_report_row(
        self,
        conn: Any,
        report_id: str,
        investigation_id: Optional[str] = None,
    ) -> Any:
        rep_id = (report_id or "").strip()
        if not rep_id:
            raise ValidationError("report_id is required.")
        row = conn.execute(
            "SELECT * FROM forensic_reports WHERE report_id = ?",
            (rep_id,),
        ).fetchone()
        if row is None:
            raise ReportNotFoundError(f"Forensic report '{rep_id}' not found.")
        if investigation_id and str(row["investigation_id"]) != investigation_id.strip():
            raise ReportSecurityError(
                f"Report '{rep_id}' does not belong to investigation '{investigation_id}'."
            )
        return row

    def get_report_details(
        self,
        report_id: str,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.db_manager.connect() as conn:
            row = self._fetch_report_row(conn, report_id, investigation_id=investigation_id)
            report = self._serialize_report_row(row)
            sections = [
                {
                    "section_record_id": str(s["section_record_id"]),
                    "section_key": str(s["section_key"]),
                    "section_title": str(s["section_title"]),
                    "section_order": int(s["section_order"]),
                    "availability_status": str(s["availability_status"]),
                    "record_count": int(s["record_count"]),
                    "warnings": _safe_json(s["warnings_json"], []),
                }
                for s in conn.execute(
                    "SELECT * FROM forensic_report_sections WHERE report_id = ? ORDER BY section_order ASC",
                    (report["report_id"],),
                ).fetchall()
            ]
            exports = [
                dict(e)
                for e in conn.execute(
                    """
                    SELECT export_id, export_format, csv_section, safe_filename,
                           file_size_bytes, sha256_hash, mime_type, created_by, created_at
                    FROM forensic_report_exports
                    WHERE report_id = ?
                    ORDER BY export_format ASC, csv_section ASC
                    """,
                    (report["report_id"],),
                ).fetchall()
            ]
            integrity_history = [
                dict(i)
                for i in conn.execute(
                    """
                    SELECT integrity_id, export_id, export_format, expected_sha256,
                           observed_sha256, verification_status, tamper_detected,
                           verified_by, verified_at
                    FROM forensic_report_integrity
                    WHERE report_id = ?
                    ORDER BY verified_at DESC
                    """,
                    (report["report_id"],),
                ).fetchall()
            ]
            reviews = [
                {
                    "review_id": str(rv["review_id"]),
                    "review_status": str(rv["review_status"]),
                    "reviewer_name": str(rv["reviewer_name"]),
                    "rationale": str(rv["rationale"]),
                    "accepted_findings": _safe_json(rv["accepted_findings_json"], []),
                    "rejected_findings": _safe_json(rv["rejected_findings_json"], []),
                    "inconclusive_findings": _safe_json(rv["inconclusive_findings_json"], []),
                    "reviewed_at": str(rv["reviewed_at"]),
                }
                for rv in conn.execute(
                    "SELECT * FROM forensic_report_reviews WHERE report_id = ? ORDER BY reviewed_at DESC",
                    (report["report_id"],),
                ).fetchall()
            ]
            generations = [
                dict(g)
                for g in conn.execute(
                    """
                    SELECT generation_id, version_number, requested_formats_json,
                           generation_status, validation_status, duration_ms,
                           generated_by, started_at, completed_at
                    FROM forensic_report_generations
                    WHERE report_id = ?
                    ORDER BY completed_at DESC
                    """,
                    (report["report_id"],),
                ).fetchall()
            ]

        return {
            "report": report,
            "sections": sections,
            "exports": exports,
            "integrity_history": integrity_history,
            "reviews": reviews,
            "generations": generations,
        }

    def get_download_info(
        self,
        report_id: str,
        export_format: str,
        csv_section: str = "",
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        fmt = (export_format or "").strip().lower()
        if fmt not in VALID_REPORT_FORMATS:
            raise ValidationError(f"Unsupported export format: '{export_format}'")
        sec = (csv_section or "").strip().lower()
        if fmt == "csv" and sec not in VALID_CSV_EXPORT_SECTIONS:
            raise ValidationError(f"Unsupported CSV export section: '{csv_section}'")

        with self.db_manager.connect() as conn:
            row = self._fetch_report_row(conn, report_id, investigation_id=investigation_id)
            exp = conn.execute(
                """
                SELECT * FROM forensic_report_exports
                WHERE report_id = ? AND export_format = ? AND csv_section = ?
                LIMIT 1
                """,
                (str(row["report_id"]), fmt, sec if fmt == "csv" else ""),
            ).fetchone()
            if exp is None:
                raise ReportNotFoundError(
                    f"Export '{fmt}' ({sec or 'main'}) not found for report '{report_id}'."
                )

        resolved_path: Path = resolve_confined_report_path(
            self.settings.reports_dir, str(exp["relative_storage_key"])
        )
        if not resolved_path.exists():
            raise ReportNotFoundError("Exported report file is missing from confined storage.")

        return {
            "report_id": str(row["report_id"]),
            "investigation_id": str(row["investigation_id"]),
            "export_id": str(exp["export_id"]),
            "export_format": fmt,
            "csv_section": str(exp["csv_section"]),
            "safe_filename": str(exp["safe_filename"]),
            "mime_type": str(exp["mime_type"]),
            "sha256_hash": str(exp["sha256_hash"]),
            "file_size_bytes": int(exp["file_size_bytes"]),
            "resolved_path": str(resolved_path),
        }

    def verify_report_integrity(
        self,
        report_id: str,
        investigation_id: Optional[str] = None,
        verified_by: str = "investigator",
    ) -> Dict[str, Any]:
        actor = (verified_by or "investigator").strip() or "investigator"
        with self.db_manager.connect() as conn:
            row = self._fetch_report_row(conn, report_id, investigation_id=investigation_id)
            inv_id = str(row["investigation_id"])
            rep_id = str(row["report_id"])
            exp_rows = conn.execute(
                "SELECT * FROM forensic_report_exports WHERE report_id = ?",
                (rep_id,),
            ).fetchall()
            if not exp_rows:
                raise ReportNotFoundError(f"No exported files recorded for report '{rep_id}'.")

            results: List[Dict[str, Any]] = []
            any_fail = False
            any_missing = False
            now = utc_now_iso()

            for exp in exp_rows:
                res = verify_export_file(
                    self.settings.reports_dir,
                    str(exp["relative_storage_key"]),
                    str(exp["sha256_hash"]),
                )
                status = res["verification_status"]
                if status == "FAIL":
                    any_fail = True
                elif status == "MISSING":
                    any_missing = True

                conn.execute(
                    """
                    INSERT INTO forensic_report_integrity (
                        integrity_id, report_id, investigation_id, export_id, export_format,
                        expected_sha256, observed_sha256, verification_status, tamper_detected,
                        verified_by, verified_at, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"INT-{uuid.uuid4().hex[:10].upper()}",
                        rep_id,
                        inv_id,
                        str(exp["export_id"]),
                        str(exp["export_format"]),
                        res["expected_sha256"],
                        res["observed_sha256"],
                        status,
                        1 if res["tamper_detected"] else 0,
                        actor,
                        res["verified_at"],
                        json.dumps({
                            "safe_filename": str(exp["safe_filename"]),
                            "csv_section": str(exp["csv_section"]),
                            "message": res["message"],
                        }),
                    ),
                )
                results.append(
                    {
                        "export_id": str(exp["export_id"]),
                        "export_format": str(exp["export_format"]),
                        "csv_section": str(exp["csv_section"]),
                        "safe_filename": str(exp["safe_filename"]),
                        **res,
                    }
                )

            overall_status = "FAIL" if any_fail else ("MISSING" if any_missing else "PASS")
            new_report_status = (
                "tampered" if any_fail else ("failed" if any_missing else "verified")
            )
            conn.execute(
                "UPDATE forensic_reports SET report_status = ?, updated_at = ? WHERE report_id = ?",
                (new_report_status, now, rep_id),
            )
            self._log_audit(
                conn,
                inv_id,
                "forensic_report_verified",
                f"Verified report {rep_id} integrity: {overall_status}",
                actor,
                {
                    "report_id": rep_id,
                    "overall_status": overall_status,
                    "tamper_detected": any_fail,
                },
            )

        return {
            "report_id": rep_id,
            "investigation_id": inv_id,
            "overall_status": overall_status,
            "tamper_detected": any_fail,
            "report_status": new_report_status,
            "verified_at": now,
            "exports": results,
        }

    def submit_review(
        self,
        report_id: str,
        review_status: str,
        reviewer_name: str,
        rationale: str = "",
        accepted_findings: Optional[Sequence[str]] = None,
        rejected_findings: Optional[Sequence[str]] = None,
        inconclusive_findings: Optional[Sequence[str]] = None,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        status = (review_status or "").strip().lower()
        if status not in VALID_REPORT_REVIEW_STATUSES:
            raise ValidationError(
                f"Invalid review_status '{review_status}'. "
                f"Valid: {', '.join(VALID_REPORT_REVIEW_STATUSES)}"
            )
        reviewer = (reviewer_name or "").strip()
        if not reviewer:
            raise ValidationError("reviewer_name is required for investigator review.")

        now = utc_now_iso()
        review_id = f"RREV-{uuid.uuid4().hex[:10].upper()}"
        acc = [str(x) for x in (accepted_findings or []) if str(x).strip()]
        rej = [str(x) for x in (rejected_findings or []) if str(x).strip()]
        inc = [str(x) for x in (inconclusive_findings or []) if str(x).strip()]

        with self.db_manager.connect() as conn:
            row = self._fetch_report_row(conn, report_id, investigation_id=investigation_id)
            inv_id = str(row["investigation_id"])
            rep_id = str(row["report_id"])

            conn.execute(
                """
                INSERT INTO forensic_report_reviews (
                    review_id, report_id, investigation_id, review_status, reviewer_name,
                    rationale, accepted_findings_json, rejected_findings_json,
                    inconclusive_findings_json, reviewed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    rep_id,
                    inv_id,
                    status,
                    reviewer,
                    rationale or "",
                    json.dumps(acc),
                    json.dumps(rej),
                    json.dumps(inc),
                    now,
                    now,
                ),
            )

            next_rep_status = "under_review" if status in {"pending", "needs_corroboration"} else "reviewed"
            if str(row["report_status"]) == "tampered":
                next_rep_status = "tampered"

            conn.execute(
                """
                UPDATE forensic_reports
                SET review_status = ?, report_status = ?, updated_at = ?
                WHERE report_id = ?
                """,
                (status, next_rep_status, now, rep_id),
            )
            self._log_audit(
                conn,
                inv_id,
                "forensic_report_reviewed",
                f"Recorded investigator review ({status}) on {rep_id}",
                reviewer,
                {"report_id": rep_id, "review_id": review_id, "review_status": status},
            )

        return {
            "review_id": review_id,
            "report_id": rep_id,
            "investigation_id": inv_id,
            "review_status": status,
            "reviewer_name": reviewer,
            "rationale": rationale or "",
            "accepted_findings": acc,
            "rejected_findings": rej,
            "inconclusive_findings": inc,
            "reviewed_at": now,
        }
