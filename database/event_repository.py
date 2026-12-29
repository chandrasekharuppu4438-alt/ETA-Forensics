"""Transactional Forensic Artifact Extraction & Event Repository (Phase 4).

Orchestrates read-only artifact parsing, unified UTC event normalization,
SHA-256 before/after integrity proof, SQLite persistence, and audit logging.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.evidence_repository import EvidenceRepository
from database.models import (
    EXTRACTION_MODULE_LABELS,
    EvidenceNotFoundError,
    ExtractionRunRecord,
    ForensicEventRecord,
    InvestigationNotFoundError,
    ValidationError,
    utc_now_iso,
)
from database.repository import _escape_like
from forensic_engine.chrome_parser import parse_chrome_sqlite
from forensic_engine.event_normalizer import ParserResult, normalize_events
from forensic_engine.evidence_hasher import compute_file_sha256, ensure_confined_path
from forensic_engine.evtx_parser import parse_evtx_file
from forensic_engine.logfile_parser import parse_logfile_csv
from forensic_engine.mft_parser import parse_mft_csv
from forensic_engine.usn_parser import parse_usn_csv

CATEGORY_TO_PARSER: Dict[str, str] = {
    "chrome_history_sqlite": "chrome_parser",
    "chrome_cookies_sqlite": "chrome_parser",
    "windows_evtx": "evtx_parser",
    "ntfs_mft_csv": "mft_parser",
    "ntfs_usn_csv": "usn_parser",
    "ntfs_logfile_csv": "logfile_parser",
}

PARSER_DISPATCH: Dict[str, Callable[[Path, str], ParserResult]] = {
    "chrome_parser": parse_chrome_sqlite,
    "evtx_parser": parse_evtx_file,
    "mft_parser": parse_mft_csv,
    "usn_parser": parse_usn_csv,
    "logfile_parser": parse_logfile_csv,
}


class EventRepository:
    """Manages Phase 4 artifact extraction runs and normalized forensic events."""

    def __init__(
        self,
        db: Optional[DatabaseManager] = None,
        upload_dir: Optional[Path] = None,
    ) -> None:
        settings: AppSettings = get_settings()
        self.db = db or get_database_manager(settings)
        self.upload_dir = Path(upload_dir or settings.upload_dir).resolve()
        self.evidence_repo = EvidenceRepository(db=self.db, upload_dir=self.upload_dir)
        self.db.initialize()

    def generate_run_id(self) -> str:
        """Generates a collision-checked extraction run ID (RUN-YYYYMMDD-XXXXXX)."""
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        with self.db.connect() as conn:
            for _ in range(32):
                candidate = f"RUN-{date_part}-{secrets.token_hex(3).upper()}"
                exists = conn.execute(
                    "SELECT 1 FROM extraction_runs WHERE run_id = ?",
                    (candidate,),
                ).fetchone()
                if exists is None:
                    return candidate
        raise RuntimeError("Failed to generate a unique extraction run ID.")

    @staticmethod
    def resolve_parser(evidence_category: str, requested_parser: str = "auto") -> str:
        """Determines which Phase 4 parser to execute for an evidence record."""
        req = (requested_parser or "auto").strip().lower()
        if req not in EXTRACTION_MODULE_LABELS:
            raise ValidationError(
                f"Unsupported extraction parser '{requested_parser}'. "
                f"Choose from: {', '.join(EXTRACTION_MODULE_LABELS.keys())}."
            )
        if req != "auto":
            return req

        cat = (evidence_category or "").strip().lower()
        resolved = CATEGORY_TO_PARSER.get(cat)
        if not resolved:
            raise ValidationError(
                f"Evidence category '{cat}' does not have an automatic Phase 4 artifact parser. "
                "Supported categories for extraction: Chrome SQLite, Windows EVTX, NTFS $MFT CSV, "
                "NTFS $UsnJrnl CSV, and NTFS $LogFile CSV (or choose a specific parser explicitly)."
            )
        return resolved

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> ExtractionRunRecord:
        try:
            warnings = json.loads(row["warnings_json"] or "[]")
        except json.JSONDecodeError:
            warnings = []
        try:
            errors = json.loads(row["errors_json"] or "[]")
        except json.JSONDecodeError:
            errors = []
        return ExtractionRunRecord(
            run_id=str(row["run_id"]),
            investigation_id=str(row["investigation_id"]),
            evidence_id=str(row["evidence_id"]),
            parser_name=str(row["parser_name"]),
            status=str(row["status"]),
            events_extracted=int(row["events_extracted"] or 0),
            records_scanned=int(row["records_scanned"] or 0),
            warnings_count=int(row["warnings_count"] or 0),
            errors_count=int(row["errors_count"] or 0),
            warnings=warnings if isinstance(warnings, list) else [],
            errors=errors if isinstance(errors, list) else [],
            sha256_before=str(row["sha256_before"] or ""),
            sha256_after=str(row["sha256_after"] or ""),
            integrity_preserved=bool(row["integrity_preserved"]),
            actor=str(row["actor"] or "investigator"),
            started_at=str(row["started_at"]),
            completed_at=str(row["completed_at"]),
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> ForensicEventRecord:
        raw_meta = row["metadata_json"] or row["raw_payload_json"] or "{}"
        try:
            meta = json.loads(raw_meta)
        except json.JSONDecodeError:
            meta = {}
        norm_ts = str(row["normalized_timestamp_utc"] or row["normalized_utc"] or "")
        tz = str(row["timezone_assumption"] or row["timezone_info"] or "UTC")
        status = str(row["extraction_status"] or row["parser_status"] or "parsed")
        return ForensicEventRecord(
            event_id=str(row["event_id"]),
            investigation_id=str(row["investigation_id"]),
            evidence_id=str(row["evidence_id"]),
            extraction_run_id=str(row["extraction_run_id"]) if row["extraction_run_id"] else None,
            source_artifact=str(row["source_artifact"]),
            event_type=str(row["event_type"]),
            object_name=str(row["object_name"] or ""),
            object_path=str(row["object_path"] or ""),
            original_timestamp=str(row["original_timestamp"]),
            normalized_utc=norm_ts,
            estimated_utc=str(row["estimated_utc"]) if row["estimated_utc"] else None,
            timezone_assumption=tz,
            timezone_info=tz,
            timestamp_type=str(row["timestamp_type"]),
            extraction_method=str(row["extraction_method"]),
            source_record_id=str(row["source_record_id"] or ""),
            extraction_status=status,
            parser_status=status,
            evidence_reference=str(row["evidence_reference"] or ""),
            extracted_at=str(row["extracted_at"] or row["created_at"] or ""),
            raw_payload=meta if isinstance(meta, dict) else {},
        )

    def run_extraction(
        self,
        investigation_id: str,
        evidence_id: str,
        parser_choice: str = "auto",
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Executes read-only extraction, normalizes to UTC, verifies SHA-256, and persists."""
        cleaned_case = (investigation_id or "").strip().upper()
        cleaned_ev = (evidence_id or "").strip().upper()
        cleaned_actor = (actor or "investigator").strip()[:120]

        if not cleaned_case or not cleaned_ev:
            raise ValidationError("Both Investigation ID and Evidence ID are required to run extraction.")

        evidence = self.evidence_repo.get_evidence(cleaned_ev)
        if evidence.investigation_id != cleaned_case:
            raise InvestigationNotFoundError(
                f"Evidence '{cleaned_ev}' belongs to investigation '{evidence.investigation_id}', "
                f"not '{cleaned_case}'."
            )

        parser_name = self.resolve_parser(evidence.artifact_type, parser_choice)
        parser_fn = PARSER_DISPATCH[parser_name]

        confined_path = ensure_confined_path(self.upload_dir, Path(evidence.stored_path))
        if not confined_path.exists() or not confined_path.is_file():
            raise EvidenceNotFoundError(
                f"Stored evidence file for '{evidence.evidence_id}' is missing from confined storage."
            )

        started_at = utc_now_iso()
        run_id = self.generate_run_id()
        sha256_before = compute_file_sha256(confined_path)

        # Pre-extraction integrity verification: abort if file hash differs from registered digest
        if sha256_before != evidence.sha256_hash:
            completed_at = utc_now_iso()
            error_msg = (
                f"Pre-extraction SHA-256 integrity mismatch for {evidence.evidence_id}: "
                f"expected {evidence.sha256_hash[:16]}..., found {sha256_before[:16]}.... Extraction aborted."
            )
            run_record = ExtractionRunRecord(
                run_id=run_id,
                investigation_id=cleaned_case,
                evidence_id=evidence.evidence_id,
                parser_name=parser_name,
                status="failed",
                events_extracted=0,
                records_scanned=0,
                warnings_count=0,
                errors_count=1,
                warnings=[],
                errors=[error_msg],
                sha256_before=sha256_before,
                sha256_after=sha256_before,
                integrity_preserved=False,
                actor=cleaned_actor,
                started_at=started_at,
                completed_at=completed_at,
            )
            self._persist_run_and_events(
                run_record=run_record,
                events=[],
                evidence_parser_status="failed",
                replace_existing_events=False,
                mark_verification_failed=True,
                evidence_filename=evidence.original_filename,
            )
            return {
                "run": run_record.to_dict(),
                "evidence": self.evidence_repo.get_evidence(evidence.evidence_id).to_dict(),
                "events_preview": [],
                "parser_metadata": {"aborted_reason": "pre_extraction_integrity_mismatch"},
            }

        # Execute strictly read-only forensic parser
        parser_result = parser_fn(confined_path, evidence.original_filename)
        completed_at = utc_now_iso()

        normalized_events: List[ForensicEventRecord] = []
        norm_warnings: List[str] = []
        if parser_result.raw_events:
            normalized_events, norm_warnings = normalize_events(
                investigation_id=cleaned_case,
                evidence_id=evidence.evidence_id,
                extraction_run_id=run_id,
                raw_events=parser_result.raw_events,
                extracted_at=completed_at,
            )

        all_warnings = list(parser_result.warnings) + norm_warnings
        all_errors = list(parser_result.errors)

        # Post-extraction SHA-256 integrity proof (proves zero modification of original evidence)
        sha256_after = compute_file_sha256(confined_path)
        integrity_preserved = (
            sha256_before == sha256_after and sha256_after == evidence.sha256_hash
        )
        if not integrity_preserved:
            all_errors.append(
                "Post-extraction SHA-256 digest changed unexpectedly; evidence integrity compromised."
            )

        if all_errors or not integrity_preserved:
            run_status = "failed"
            ev_parser_status = "failed"
        elif all_warnings:
            run_status = "completed_with_warnings"
            ev_parser_status = "extracted_with_warnings"
        else:
            run_status = "completed"
            ev_parser_status = "extracted"

        run_record = ExtractionRunRecord(
            run_id=run_id,
            investigation_id=cleaned_case,
            evidence_id=evidence.evidence_id,
            parser_name=parser_name,
            status=run_status,
            events_extracted=len(normalized_events) if run_status != "failed" else 0,
            records_scanned=parser_result.records_scanned,
            warnings_count=len(all_warnings),
            errors_count=len(all_errors),
            warnings=all_warnings[:200],
            errors=all_errors[:100],
            sha256_before=sha256_before,
            sha256_after=sha256_after,
            integrity_preserved=integrity_preserved,
            actor=cleaned_actor,
            started_at=started_at,
            completed_at=completed_at,
        )

        self._persist_run_and_events(
            run_record=run_record,
            events=normalized_events if run_status != "failed" else [],
            evidence_parser_status=ev_parser_status,
            replace_existing_events=(run_status != "failed"),
            mark_verification_failed=(not integrity_preserved),
            evidence_filename=evidence.original_filename,
        )

        updated_evidence = self.evidence_repo.get_evidence(evidence.evidence_id)
        return {
            "run": run_record.to_dict(),
            "evidence": updated_evidence.to_dict(),
            "events_preview": [ev.to_dict() for ev in normalized_events[:100]],
            "parser_metadata": parser_result.parser_metadata,
        }

    def _persist_run_and_events(
        self,
        run_record: ExtractionRunRecord,
        events: List[ForensicEventRecord],
        evidence_parser_status: str,
        replace_existing_events: bool,
        mark_verification_failed: bool,
        evidence_filename: str,
    ) -> None:
        audit_action = (
            "artifact_extraction_failed"
            if run_record.status == "failed"
            else "artifact_extraction_completed"
        )
        audit_desc = (
            f"Extraction run {run_record.run_id} ({run_record.parser_name}) on evidence "
            f"{run_record.evidence_id} ('{evidence_filename}') finished with status "
            f"'{run_record.status}': {run_record.events_extracted} events extracted, "
            f"{run_record.warnings_count} warnings, {run_record.errors_count} errors, "
            f"integrity_preserved={run_record.integrity_preserved}."
        )
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO extraction_runs (
                    run_id, investigation_id, evidence_id, parser_name, status,
                    events_extracted, records_scanned, warnings_count, errors_count,
                    warnings_json, errors_json, sha256_before, sha256_after,
                    integrity_preserved, actor, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_record.run_id,
                    run_record.investigation_id,
                    run_record.evidence_id,
                    run_record.parser_name,
                    run_record.status,
                    run_record.events_extracted,
                    run_record.records_scanned,
                    run_record.warnings_count,
                    run_record.errors_count,
                    json.dumps(run_record.warnings),
                    json.dumps(run_record.errors),
                    run_record.sha256_before,
                    run_record.sha256_after,
                    1 if run_record.integrity_preserved else 0,
                    run_record.actor,
                    run_record.started_at,
                    run_record.completed_at,
                ),
            )

            if replace_existing_events:
                conn.execute(
                    "DELETE FROM forensic_events WHERE evidence_id = ?",
                    (run_record.evidence_id,),
                )

            if events:
                conn.executemany(
                    """
                    INSERT INTO forensic_events (
                        event_id, investigation_id, evidence_id, extraction_run_id,
                        source_artifact, event_type, object_name, object_path,
                        original_timestamp, normalized_utc, normalized_timestamp_utc,
                        estimated_utc, timezone_info, timezone_assumption,
                        timestamp_type, extraction_method, source_record_id,
                        parser_status, extraction_status, evidence_reference,
                        raw_payload_json, metadata_json, extracted_at, created_at
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    [
                        (
                            ev.event_id,
                            ev.investigation_id,
                            ev.evidence_id,
                            ev.extraction_run_id,
                            ev.source_artifact,
                            ev.event_type,
                            ev.object_name,
                            ev.object_path,
                            ev.original_timestamp,
                            ev.normalized_utc,
                            ev.normalized_utc,
                            ev.estimated_utc,
                            ev.timezone_assumption,
                            ev.timezone_assumption,
                            ev.timestamp_type,
                            ev.extraction_method,
                            ev.source_record_id,
                            ev.extraction_status,
                            ev.extraction_status,
                            ev.evidence_reference,
                            json.dumps(ev.raw_payload, sort_keys=True),
                            json.dumps(ev.raw_payload, sort_keys=True),
                            ev.extracted_at,
                            ev.extracted_at,
                        )
                        for ev in events
                    ],
                )

            if mark_verification_failed:
                conn.execute(
                    """
                    UPDATE evidence_files
                    SET parser_status = ?, verification_status = 'failed'
                    WHERE evidence_id = ?
                    """,
                    (evidence_parser_status, run_record.evidence_id),
                )
            else:
                conn.execute(
                    "UPDATE evidence_files SET parser_status = ? WHERE evidence_id = ?",
                    (evidence_parser_status, run_record.evidence_id),
                )

            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_record.investigation_id,
                    audit_action,
                    audit_desc,
                    run_record.actor,
                    "database.event_repository",
                    json.dumps(
                        {
                            "run_id": run_record.run_id,
                            "evidence_id": run_record.evidence_id,
                            "parser_name": run_record.parser_name,
                            "status": run_record.status,
                            "events_extracted": run_record.events_extracted,
                            "records_scanned": run_record.records_scanned,
                            "warnings_count": run_record.warnings_count,
                            "errors_count": run_record.errors_count,
                            "integrity_preserved": run_record.integrity_preserved,
                        },
                        sort_keys=True,
                    ),
                    run_record.completed_at,
                    run_record.completed_at,
                ),
            )

    def list_events(
        self,
        investigation_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        source_artifact: Optional[str] = None,
        event_type: Optional[str] = None,
        extraction_status: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Queries normalized forensic_events with parameterized filtering and pagination."""
        clauses: List[str] = []
        params: List[Any] = []

        if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
            clauses.append("investigation_id = ?")
            params.append(investigation_id.strip().upper())

        if evidence_id and evidence_id.strip().lower() not in {"all", ""}:
            clauses.append("evidence_id = ?")
            params.append(evidence_id.strip().upper())

        if source_artifact and source_artifact.strip().lower() not in {"all", ""}:
            clauses.append("source_artifact = ?")
            params.append(source_artifact.strip().lower())

        if event_type and event_type.strip().lower() not in {"all", ""}:
            clauses.append("event_type = ?")
            params.append(event_type.strip())

        if extraction_status and extraction_status.strip().lower() not in {"all", ""}:
            clauses.append("COALESCE(NULLIF(extraction_status, ''), parser_status) = ?")
            params.append(extraction_status.strip().lower())

        if search and search.strip():
            pattern = f"%{_escape_like(search.strip())}%"
            clauses.append(
                """(
                    event_id LIKE ? ESCAPE '\\'
                    OR object_name LIKE ? ESCAPE '\\'
                    OR object_path LIKE ? ESCAPE '\\'
                    OR event_type LIKE ? ESCAPE '\\'
                    OR source_record_id LIKE ? ESCAPE '\\'
                    OR original_timestamp LIKE ? ESCAPE '\\'
                    OR normalized_timestamp_utc LIKE ? ESCAPE '\\'
                )"""
            )
            params.extend([pattern] * 7)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit or 200), 1000))
        safe_offset = max(0, int(offset or 0))

        with self.db.connect() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM forensic_events {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM forensic_events
                {where_sql}
                ORDER BY
                    CASE WHEN COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) = '' THEN 1 ELSE 0 END ASC,
                    COALESCE(NULLIF(normalized_timestamp_utc, ''), normalized_utc) DESC,
                    event_id ASC
                LIMIT ? OFFSET ?
                """,
                tuple(params + [safe_limit, safe_offset]),
            ).fetchall()

        return {
            "events": [self._row_to_event(r).to_dict() for r in rows],
            "total_count": total,
            "limit": safe_limit,
            "offset": safe_offset,
        }

    def list_extraction_runs(
        self,
        investigation_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[ExtractionRunRecord]:
        """Returns chronological extraction run history."""
        clauses: List[str] = []
        params: List[Any] = []

        if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
            clauses.append("investigation_id = ?")
            params.append(investigation_id.strip().upper())

        if evidence_id and evidence_id.strip().lower() not in {"all", ""}:
            clauses.append("evidence_id = ?")
            params.append(evidence_id.strip().upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit or 50), 200))

        with self.db.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM extraction_runs
                {where_sql}
                ORDER BY completed_at DESC, run_id DESC
                LIMIT ?
                """,
                tuple(params + [safe_limit]),
            ).fetchall()
        return [self._row_to_run(r) for r in rows]

    def get_extraction_summary(self, investigation_id: Optional[str] = None) -> Dict[str, Any]:
        """Computes live Phase 4 extraction metrics directly from SQLite."""
        case_filter = (
            investigation_id.strip().upper()
            if investigation_id and investigation_id.strip().lower() not in {"all", ""}
            else None
        )
        where_case = "WHERE investigation_id = ?" if case_filter else ""
        case_params: Tuple[Any, ...] = (case_filter,) if case_filter else ()

        with self.db.connect() as conn:
            total_events = int(
                conn.execute(f"SELECT COUNT(*) FROM forensic_events {where_case}", case_params).fetchone()[0]
            )
            total_runs = int(
                conn.execute(f"SELECT COUNT(*) FROM extraction_runs {where_case}", case_params).fetchone()[0]
            )
            failed_runs = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM extraction_runs {where_case + (' AND ' if case_filter else 'WHERE ')}status = 'failed'",
                    case_params,
                ).fetchone()[0]
            )
            timestamp_errors = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM forensic_events {where_case + (' AND ' if case_filter else 'WHERE ')}COALESCE(NULLIF(extraction_status, ''), parser_status) = 'timestamp_error'",
                    case_params,
                ).fetchone()[0]
            )
            naive_warnings = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM forensic_events {where_case + (' AND ' if case_filter else 'WHERE ')}COALESCE(NULLIF(extraction_status, ''), parser_status) = 'warning_naive_timezone'",
                    case_params,
                ).fetchone()[0]
            )
            by_artifact = [
                {"source_artifact": str(row["source_artifact"]), "count": int(row["cnt"])}
                for row in conn.execute(
                    f"""
                    SELECT source_artifact, COUNT(*) AS cnt
                    FROM forensic_events
                    {where_case}
                    GROUP BY source_artifact
                    ORDER BY cnt DESC, source_artifact ASC
                    """,
                    case_params,
                ).fetchall()
            ]
            by_event_type = [
                {"event_type": str(row["event_type"]), "count": int(row["cnt"])}
                for row in conn.execute(
                    f"""
                    SELECT event_type, COUNT(*) AS cnt
                    FROM forensic_events
                    {where_case}
                    GROUP BY event_type
                    ORDER BY cnt DESC, event_type ASC
                    LIMIT 25
                    """,
                    case_params,
                ).fetchall()
            ]

        return {
            "total_events": total_events,
            "total_runs": total_runs,
            "successful_runs": total_runs - failed_runs,
            "failed_runs": failed_runs,
            "timestamp_errors": timestamp_errors,
            "naive_timezone_warnings": naive_warnings,
            "by_source_artifact": by_artifact,
            "by_event_type": by_event_type,
            "extraction_modules": EXTRACTION_MODULE_LABELS,
        }
