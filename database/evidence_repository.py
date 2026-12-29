"""Transactional Evidence Upload, Registry & Integrity Repository (Phase 3).

Connects forensic evidence ingestion to Phase 2 investigations with:
- Mandatory investigation association (foreign-key enforced)
- Confined read-only file preservation (0o444)
- Streaming SHA-256 calculation & duplicate detection
- On-demand non-destructive SHA-256 verification with full verification history
- Automatic audit logging without exposing raw evidence contents
"""

from __future__ import annotations

import json
import secrets
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.models import (
    EVIDENCE_CATEGORY_LABELS,
    VALID_EVIDENCE_CATEGORIES,
    DuplicateEvidenceError,
    EvidenceFileRecord,
    EvidenceNotFoundError,
    EvidenceVerificationRecord,
    InvestigationNotFoundError,
    PathTraversalError,
    ValidationError,
    utc_now_iso,
)
from database.repository import INVESTIGATION_ID_PATTERN, _escape_like
from forensic_engine.evidence_hasher import (
    compute_file_sha256,
    ensure_confined_path,
    is_file_read_only,
    set_file_read_only,
    validate_and_classify_evidence,
    verify_file_integrity,
)

ALLOWED_SORT_COLUMNS: Dict[str, str] = {
    "uploaded_at": "e.uploaded_at",
    "filename": "e.original_filename",
    "file_size": "e.file_size_bytes",
    "category": "e.evidence_category",
    "status": "e.verification_status",
    "investigation_id": "e.investigation_id",
}


class EvidenceRepository:
    """Manages evidence registration, confined read-only storage, and integrity checks."""

    def __init__(
        self,
        db: Optional[DatabaseManager] = None,
        upload_dir: Optional[Path] = None,
        max_upload_bytes: Optional[int] = None,
    ) -> None:
        settings: AppSettings = get_settings()
        self.db = db or get_database_manager(settings)
        self.upload_dir = Path(upload_dir or settings.upload_dir).resolve()
        self.max_upload_bytes = max_upload_bytes or settings.max_upload_bytes
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.db.initialize()

    def generate_evidence_id(self) -> str:
        """Generates a collision-checked unique Evidence ID (EV-YYYYMMDD-XXXXXX)."""
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        with self.db.connect() as conn:
            for _ in range(32):
                candidate = f"EV-{date_part}-{secrets.token_hex(3).upper()}"
                exists = conn.execute(
                    "SELECT 1 FROM evidence_files WHERE evidence_id = ?",
                    (candidate,),
                ).fetchone()
                if exists is None:
                    return candidate
        raise RuntimeError("Failed to generate a unique evidence ID after 32 attempts.")

    def _assert_investigation_exists(self, conn: sqlite3.Connection, investigation_id: str) -> str:
        cleaned = (investigation_id or "").strip().upper()
        if not cleaned or not INVESTIGATION_ID_PATTERN.match(cleaned):
            raise ValidationError("A valid Investigation ID is required before uploading evidence.")
        row = conn.execute(
            "SELECT investigation_id FROM investigations WHERE investigation_id = ?",
            (cleaned,),
        ).fetchone()
        if row is None:
            raise InvestigationNotFoundError(
                f"Investigation '{cleaned}' does not exist. Register the investigation first."
            )
        return cleaned

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceFileRecord:
        raw_meta = row["metadata_json"] if row["metadata_json"] else "{}"
        try:
            meta = json.loads(raw_meta)
        except json.JSONDecodeError:
            meta = {}
        category = str(row["evidence_category"] or row["evidence_type"] or row["artifact_type"])
        storage = str(row["storage_path"] or row["stored_path"])
        return EvidenceFileRecord(
            evidence_id=str(row["evidence_id"]),
            investigation_id=str(row["investigation_id"]),
            original_filename=str(row["original_filename"] or row["filename"]),
            stored_filename=str(row["stored_filename"] or Path(storage).name),
            stored_path=storage,
            artifact_type=category,
            mime_type=str(row["mime_type"] or "application/octet-stream"),
            file_size_bytes=int(row["file_size_bytes"]),
            sha256_hash=str(row["sha256_hash"]),
            is_read_only=bool(row["is_read_only"]),
            validation_status=str(row["validation_status"]),
            verification_status=str(row["verification_status"]),
            parser_status=str(row["parser_status"]),
            uploaded_at=str(row["uploaded_at"]),
            last_verified_at=str(row["last_verified_at"]) if row["last_verified_at"] else None,
            last_verified_hash=str(row["last_verified_hash"]) if row["last_verified_hash"] else None,
            verification_count=int(row["verification_count"] or 0),
            is_duplicate=bool(row["is_duplicate"]),
            duplicate_of_evidence_id=(
                str(row["duplicate_of_evidence_id"]) if row["duplicate_of_evidence_id"] else None
            ),
            notes=str(row["notes"] or ""),
            metadata=meta,
        )

    @staticmethod
    def _row_to_verification(row: sqlite3.Row) -> EvidenceVerificationRecord:
        return EvidenceVerificationRecord(
            verification_id=int(row["verification_id"]),
            evidence_id=str(row["evidence_id"]),
            investigation_id=str(row["investigation_id"]),
            expected_sha256=str(row["expected_sha256"]),
            computed_sha256=str(row["computed_sha256"]),
            status=str(row["status"]),
            verified_at=str(row["verified_at"]),
            verified_by=str(row["verified_by"]),
            notes=str(row["notes"] or ""),
        )

    def register_evidence_from_bytes(
        self,
        investigation_id: str,
        original_filename: str,
        content: bytes,
        declared_category: str = "auto",
        actor: str = "investigator",
        notes: str = "",
        allow_duplicate: bool = False,
    ) -> EvidenceFileRecord:
        """Stages uploaded bytes safely, validates, hashes, preserves read-only, and registers in SQLite."""
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.upload_dir, prefix=".stage_", delete=False) as tmp:
            tmp.write(content)
            staged_path = Path(tmp.name)
        try:
            return self.register_evidence_from_path(
                investigation_id=investigation_id,
                source_path=staged_path,
                original_filename=original_filename,
                declared_category=declared_category,
                actor=actor,
                notes=notes,
                allow_duplicate=allow_duplicate,
                remove_source_on_success=True,
            )
        finally:
            if staged_path.exists():
                try:
                    staged_path.unlink()
                except OSError:
                    pass

    def register_evidence_from_path(
        self,
        investigation_id: str,
        source_path: Path,
        original_filename: str,
        declared_category: str = "auto",
        actor: str = "investigator",
        notes: str = "",
        allow_duplicate: bool = False,
        remove_source_on_success: bool = False,
    ) -> EvidenceFileRecord:
        """Validates a staged file, computes SHA-256, stores read-only, and records metadata & audit log."""
        with self.db.connect() as conn:
            valid_case_id = self._assert_investigation_exists(conn, investigation_id)

        validation = validate_and_classify_evidence(
            file_path=source_path,
            original_filename=original_filename,
            declared_category=declared_category,
            max_upload_bytes=self.max_upload_bytes,
        )

        sha256_digest = compute_file_sha256(source_path)
        cleaned_notes = (notes or "").strip()[:1000]
        cleaned_actor = (actor or "investigator").strip()[:120]

        duplicate_of: Optional[str] = None
        with self.db.connect() as conn:
            dup_row = conn.execute(
                """
                SELECT evidence_id, original_filename
                FROM evidence_files
                WHERE investigation_id = ? AND sha256_hash = ?
                ORDER BY uploaded_at ASC
                LIMIT 1
                """,
                (valid_case_id, sha256_digest),
            ).fetchone()
            if dup_row is not None:
                duplicate_of = str(dup_row["evidence_id"])
                if not allow_duplicate:
                    raise DuplicateEvidenceError(
                        f"Duplicate evidence detected: identical SHA-256 already registered as "
                        f"{duplicate_of} ({dup_row['original_filename']}) in investigation {valid_case_id}.",
                        existing_evidence_id=duplicate_of,
                        sha256_hash=sha256_digest,
                    )

        evidence_id = self.generate_evidence_id()
        case_dir = ensure_confined_path(self.upload_dir, self.upload_dir / valid_case_id)
        case_dir.mkdir(parents=True, exist_ok=True)

        stored_filename = f"{evidence_id}_{validation.sanitized_filename}"
        destination = ensure_confined_path(self.upload_dir, case_dir / stored_filename)

        # Copy non-destructively (or move staged temp file) and lock read-only immediately
        shutil.copyfile(source_path, destination)
        set_file_read_only(destination)

        # Confirm post-write SHA-256 matches pre-write digest
        persisted_sha256 = compute_file_sha256(destination)
        if persisted_sha256 != sha256_digest:
            destination.chmod(0o600)
            destination.unlink(missing_ok=True)
            raise ValidationError("Post-write SHA-256 integrity verification failed; upload aborted.")

        if remove_source_on_success and source_path.exists():
            try:
                source_path.unlink()
            except OSError:
                pass

        now = utc_now_iso()
        stored_path_str = str(destination)
        audit_desc = (
            f"Uploaded read-only evidence {evidence_id} ('{validation.sanitized_filename}', "
            f"{validation.evidence_category}, {validation.file_size_bytes} bytes, "
            f"SHA-256 {sha256_digest[:16]}...) to investigation {valid_case_id}."
        )
        if duplicate_of:
            audit_desc += f" Flagged as duplicate of {duplicate_of}."

        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_files (
                        evidence_id,
                        investigation_id,
                        original_filename,
                        filename,
                        stored_filename,
                        stored_path,
                        storage_path,
                        artifact_type,
                        evidence_type,
                        evidence_category,
                        mime_type,
                        file_size_bytes,
                        file_size,
                        sha256_hash,
                        is_read_only,
                        validation_status,
                        verification_status,
                        parser_status,
                        uploaded_at,
                        last_verified_at,
                        last_verified_hash,
                        verification_count,
                        is_duplicate,
                        duplicate_of_evidence_id,
                        notes,
                        metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence_id,
                        valid_case_id,
                        validation.sanitized_filename,
                        validation.sanitized_filename,
                        stored_filename,
                        stored_path_str,
                        stored_path_str,
                        validation.evidence_category,
                        validation.evidence_category,
                        validation.evidence_category,
                        validation.mime_type,
                        validation.file_size_bytes,
                        validation.file_size_bytes,
                        sha256_digest,
                        1 if is_file_read_only(destination) else 0,
                        "validated",
                        "verified",
                        "pending",
                        now,
                        now,
                        persisted_sha256,
                        1,
                        1 if duplicate_of else 0,
                        duplicate_of,
                        cleaned_notes,
                        json.dumps(validation.metadata, sort_keys=True),
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO evidence_verifications (
                        evidence_id, investigation_id, expected_sha256, computed_sha256,
                        status, verified_at, verified_by, notes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence_id,
                        valid_case_id,
                        sha256_digest,
                        persisted_sha256,
                        "PASS",
                        now,
                        cleaned_actor,
                        "Initial ingestion SHA-256 verification.",
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        investigation_id, action, description, actor, module, details_json, timestamp, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        valid_case_id,
                        "evidence_uploaded",
                        audit_desc,
                        cleaned_actor,
                        "database.evidence_repository",
                        json.dumps(
                            {
                                "evidence_id": evidence_id,
                                "filename": validation.sanitized_filename,
                                "evidence_category": validation.evidence_category,
                                "file_size_bytes": validation.file_size_bytes,
                                "sha256_hash": sha256_digest,
                                "is_duplicate": bool(duplicate_of),
                                "duplicate_of": duplicate_of,
                            },
                            sort_keys=True,
                        ),
                        now,
                        now,
                    ),
                )
        except Exception:
            # Clean up orphaned stored file if DB transaction failed
            if destination.exists():
                destination.chmod(0o600)
                destination.unlink(missing_ok=True)
            raise

        return self.get_evidence(evidence_id)

    def get_evidence(self, evidence_id: str) -> EvidenceFileRecord:
        cleaned = (evidence_id or "").strip().upper()
        if not cleaned:
            raise ValidationError("Evidence ID is required.")
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_files WHERE evidence_id = ?",
                (cleaned,),
            ).fetchone()
        if row is None:
            raise EvidenceNotFoundError(f"Evidence record '{cleaned}' was not found.")
        return self._row_to_evidence(row)

    def get_verification_history(self, evidence_id: str) -> List[EvidenceVerificationRecord]:
        record = self.get_evidence(evidence_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM evidence_verifications
                WHERE evidence_id = ?
                ORDER BY verification_id DESC
                """,
                (record.evidence_id,),
            ).fetchall()
        return [self._row_to_verification(r) for r in rows]

    def verify_evidence(
        self,
        evidence_id: str,
        actor: str = "investigator",
        notes: str = "",
    ) -> Dict[str, Any]:
        """Recalculates SHA-256 without altering the original file, records PASS/FAIL, and logs audit."""
        record = self.get_evidence(evidence_id)
        cleaned_actor = (actor or "investigator").strip()[:120]

        result = verify_file_integrity(
            stored_path=Path(record.stored_path),
            expected_sha256=record.sha256_hash,
            base_upload_dir=self.upload_dir,
        )

        new_status = (
            "verified"
            if result.status == "PASS"
            else "missing"
            if result.status == "MISSING"
            else "failed"
        )
        verification_note = (notes or "").strip() or result.notes
        action_name = "evidence_verified_pass" if result.status == "PASS" else "evidence_verified_fail"
        audit_desc = (
            f"SHA-256 verification for {record.evidence_id} ('{record.original_filename}') "
            f"returned {result.status}."
        )

        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE evidence_files
                SET
                    verification_status = ?,
                    last_verified_at = ?,
                    last_verified_hash = ?,
                    verification_count = COALESCE(verification_count, 0) + 1,
                    is_read_only = ?
                WHERE evidence_id = ?
                """,
                (
                    new_status,
                    result.verified_at,
                    result.computed_sha256,
                    1 if result.is_read_only else 0,
                    record.evidence_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO evidence_verifications (
                    evidence_id, investigation_id, expected_sha256, computed_sha256,
                    status, verified_at, verified_by, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.evidence_id,
                    record.investigation_id,
                    result.expected_sha256,
                    result.computed_sha256,
                    result.status,
                    result.verified_at,
                    cleaned_actor,
                    verification_note,
                ),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.investigation_id,
                    action_name,
                    audit_desc,
                    cleaned_actor,
                    "database.evidence_repository",
                    json.dumps(
                        {
                            "evidence_id": record.evidence_id,
                            "status": result.status,
                            "expected_sha256": result.expected_sha256,
                            "computed_sha256": result.computed_sha256,
                            "is_read_only": result.is_read_only,
                        },
                        sort_keys=True,
                    ),
                    result.verified_at,
                    result.verified_at,
                ),
            )

        updated_record = self.get_evidence(record.evidence_id)
        return {
            "evidence": updated_record.to_dict(),
            "verification": {
                "status": result.status,
                "original_sha256": result.expected_sha256,
                "current_sha256": result.computed_sha256,
                "verified_at": result.verified_at,
                "file_size_bytes": result.file_size_bytes,
                "is_read_only": result.is_read_only,
                "notes": verification_note,
            },
        }

    def list_evidence(
        self,
        investigation_id: Optional[str] = None,
        category: Optional[str] = None,
        status: Optional[str] = None,
        search: Optional[str] = None,
        sort_by: str = "uploaded_at",
        sort_dir: str = "desc",
    ) -> List[EvidenceFileRecord]:
        """Queries registered evidence with parameterized filtering and allowlisted sorting."""
        clauses: List[str] = []
        params: List[Any] = []

        if investigation_id and investigation_id.strip().lower() not in {"all", ""}:
            clauses.append("e.investigation_id = ?")
            params.append(investigation_id.strip().upper())

        if category and category.strip().lower() not in {"all", ""}:
            cleaned_cat = category.strip().lower()
            if cleaned_cat not in VALID_EVIDENCE_CATEGORIES:
                raise ValidationError(f"Invalid evidence category filter '{category}'.")
            clauses.append("COALESCE(NULLIF(e.evidence_category, ''), e.artifact_type) = ?")
            params.append(cleaned_cat)

        if status and status.strip().lower() not in {"all", ""}:
            cleaned_status = status.strip().lower()
            if cleaned_status not in {"verified", "failed", "missing", "pending"}:
                raise ValidationError(f"Invalid verification status filter '{status}'.")
            clauses.append("e.verification_status = ?")
            params.append(cleaned_status)

        if search and search.strip():
            pattern = f"%{_escape_like(search.strip())}%"
            clauses.append(
                """(
                    e.evidence_id LIKE ? ESCAPE '\\'
                    OR e.investigation_id LIKE ? ESCAPE '\\'
                    OR e.original_filename LIKE ? ESCAPE '\\'
                    OR e.sha256_hash LIKE ? ESCAPE '\\'
                    OR e.evidence_category LIKE ? ESCAPE '\\'
                )"""
            )
            params.extend([pattern, pattern, pattern, pattern, pattern])

        order_col = ALLOWED_SORT_COLUMNS.get((sort_by or "uploaded_at").strip().lower(), "e.uploaded_at")
        direction = "ASC" if (sort_dir or "desc").strip().lower() == "asc" else "DESC"
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        query = f"""
            SELECT e.*
            FROM evidence_files e
            {where_sql}
            ORDER BY {order_col} {direction}, e.uploaded_at DESC
        """
        with self.db.connect() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [self._row_to_evidence(r) for r in rows]

    def get_dashboard_summary(self) -> Dict[str, Any]:
        """Computes live Phase 3 evidence dashboard statistics directly from SQLite."""
        with self.db.connect() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM evidence_files").fetchone()[0])
            verified = int(
                conn.execute(
                    "SELECT COUNT(*) FROM evidence_files WHERE verification_status = 'verified'"
                ).fetchone()[0]
            )
            failures = int(
                conn.execute(
                    "SELECT COUNT(*) FROM evidence_files WHERE verification_status IN ('failed', 'missing')"
                ).fetchone()[0]
            )
            duplicates = int(
                conn.execute("SELECT COUNT(*) FROM evidence_files WHERE is_duplicate = 1").fetchone()[0]
            )
            total_bytes = int(
                conn.execute("SELECT COALESCE(SUM(file_size_bytes), 0) FROM evidence_files").fetchone()[0]
            )

            by_category = [
                {
                    "category": str(row["cat"]),
                    "label": EVIDENCE_CATEGORY_LABELS.get(str(row["cat"]), str(row["cat"])),
                    "count": int(row["cnt"]),
                }
                for row in conn.execute(
                    """
                    SELECT COALESCE(NULLIF(evidence_category, ''), artifact_type) AS cat, COUNT(*) AS cnt
                    FROM evidence_files
                    GROUP BY cat
                    ORDER BY cnt DESC, cat ASC
                    """
                ).fetchall()
            ]

            by_investigation = [
                {
                    "investigation_id": str(row["investigation_id"]),
                    "case_title": str(row["case_title"]),
                    "count": int(row["cnt"]),
                }
                for row in conn.execute(
                    """
                    SELECT e.investigation_id, i.case_title, COUNT(*) AS cnt
                    FROM evidence_files e
                    JOIN investigations i ON i.investigation_id = e.investigation_id
                    GROUP BY e.investigation_id, i.case_title
                    ORDER BY cnt DESC, e.investigation_id ASC
                    """
                ).fetchall()
            ]

            recent_uploads = [
                self._row_to_evidence(row).to_dict()
                for row in conn.execute(
                    "SELECT * FROM evidence_files ORDER BY uploaded_at DESC LIMIT 8"
                ).fetchall()
            ]

        return {
            "total_evidence": total,
            "verified_evidence": verified,
            "integrity_failures": failures,
            "duplicate_uploads": duplicates,
            "total_bytes": total_bytes,
            "by_category": by_category,
            "by_investigation": by_investigation,
            "recent_uploads": recent_uploads,
        }

    def resolve_download_target(self, evidence_id: str) -> Tuple[Path, str, str]:
        """Resolves and confines a registered evidence file path for safe read-only download."""
        record = self.get_evidence(evidence_id)
        confined = ensure_confined_path(self.upload_dir, Path(record.stored_path))
        if not confined.exists() or not confined.is_file():
            raise EvidenceNotFoundError(
                f"Stored file for evidence '{record.evidence_id}' is missing from disk."
            )
        return confined, record.original_filename, record.mime_type
