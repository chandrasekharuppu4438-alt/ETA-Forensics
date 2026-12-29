"""Transactional Investigation Management Repository (Phase 2).

All SQL operations use strictly parameterized statements inside explicit
transactions with automated audit logging for create, update, status change,
and confirmed deletion workflows.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from database.db import DatabaseManager, get_database_manager
from database.models import (
    DEFAULT_CASE_TYPES,
    VALID_INVESTIGATION_STATUSES,
    AuditLogRecord,
    DuplicateInvestigationError,
    InvestigationNotFoundError,
    InvestigationRecord,
    InvestigationStatus,
    ValidationError,
    utc_now_iso,
)

INVESTIGATION_ID_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9_-]{3,47}$")
ISO_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

MAX_TITLE_LENGTH = 200
MAX_INVESTIGATOR_LENGTH = 120
MAX_DESCRIPTION_LENGTH = 4000
MAX_CASE_TYPE_LENGTH = 100


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _validate_iso_date(date_str: str, field_name: str) -> str:
    cleaned = date_str.strip()
    if not ISO_DATE_PATTERN.match(cleaned):
        raise ValidationError(f"{field_name} must follow YYYY-MM-DD format.")
    try:
        datetime.strptime(cleaned, "%Y-%m-%d")
    except ValueError as exc:
        raise ValidationError(f"{field_name} is not a valid calendar date.") from exc
    return cleaned


class InvestigationRepository:
    """Repository encapsulating Investigation CRUD, search, filtering, and audit logs."""

    def __init__(self, db: Optional[DatabaseManager] = None) -> None:
        self.db = db or get_database_manager()
        self.db.initialize()

    def generate_unique_id(self) -> str:
        """Generates a collision-checked unique Investigation ID (INV-YYYYMMDD-XXXXXX)."""
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        with self.db.connect() as conn:
            for _ in range(32):
                candidate = f"INV-{date_part}-{secrets.token_hex(3).upper()}"
                exists = conn.execute(
                    "SELECT 1 FROM investigations WHERE investigation_id = ?",
                    (candidate,),
                ).fetchone()
                if exists is None:
                    return candidate
        raise RuntimeError("Failed to generate a unique investigation ID after 32 attempts.")

    @staticmethod
    def _validate_fields(
        case_title: str,
        investigator_name: str,
        case_description: str,
        case_type: str,
        investigation_status: str,
        investigation_id: Optional[str] = None,
    ) -> Dict[str, str]:
        cleaned_title = (case_title or "").strip()
        cleaned_investigator = (investigator_name or "").strip()
        cleaned_description = (case_description or "").strip()
        cleaned_type = (case_type or "").strip()
        cleaned_status = (investigation_status or "").strip().lower()

        if not cleaned_title:
            raise ValidationError("Case title is required.")
        if len(cleaned_title) > MAX_TITLE_LENGTH:
            raise ValidationError(f"Case title must not exceed {MAX_TITLE_LENGTH} characters.")

        if not cleaned_investigator:
            raise ValidationError("Investigator name is required.")
        if len(cleaned_investigator) > MAX_INVESTIGATOR_LENGTH:
            raise ValidationError(
                f"Investigator name must not exceed {MAX_INVESTIGATOR_LENGTH} characters."
            )

        if len(cleaned_description) > MAX_DESCRIPTION_LENGTH:
            raise ValidationError(
                f"Case description must not exceed {MAX_DESCRIPTION_LENGTH} characters."
            )

        if not cleaned_type:
            cleaned_type = DEFAULT_CASE_TYPES[0]
        if len(cleaned_type) > MAX_CASE_TYPE_LENGTH:
            raise ValidationError(f"Case type must not exceed {MAX_CASE_TYPE_LENGTH} characters.")

        if cleaned_status not in VALID_INVESTIGATION_STATUSES:
            raise ValidationError(
                f"Invalid investigation status '{investigation_status}'. "
                f"Allowed values: {', '.join(VALID_INVESTIGATION_STATUSES)}."
            )

        cleaned_id = ""
        if investigation_id is not None:
            cleaned_id = investigation_id.strip().upper()
            if not INVESTIGATION_ID_PATTERN.match(cleaned_id):
                raise ValidationError(
                    "Investigation ID must be 4–48 uppercase alphanumeric characters (with '-' or '_')."
                )

        return {
            "investigation_id": cleaned_id,
            "case_title": cleaned_title,
            "investigator_name": cleaned_investigator,
            "case_description": cleaned_description,
            "case_type": cleaned_type,
            "investigation_status": cleaned_status,
        }

    @staticmethod
    def _row_to_investigation(row: sqlite3.Row) -> InvestigationRecord:
        keys = set(row.keys())
        description = (
            str(row["case_description"])
            if "case_description" in keys and row["case_description"] != ""
            else str(row["description"])
            if "description" in keys
            else ""
        )
        status = (
            str(row["investigation_status"])
            if "investigation_status" in keys and row["investigation_status"]
            else str(row["status"])
        )
        return InvestigationRecord(
            investigation_id=str(row["investigation_id"]),
            case_title=str(row["case_title"]),
            investigator_name=str(row["investigator_name"]),
            investigator_id=str(row["investigator_id"]) if "investigator_id" in keys else "",
            case_description=description,
            case_type=str(row["case_type"]) if "case_type" in keys else DEFAULT_CASE_TYPES[0],
            investigation_status=status,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            evidence_count=int(row["evidence_count"]) if "evidence_count" in keys else 0,
        )

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> AuditLogRecord:
        raw_details = row["details_json"] if row["details_json"] else "{}"
        try:
            details = json.loads(raw_details)
        except json.JSONDecodeError:
            details = {}
        ts = str(row["timestamp"]) if row["timestamp"] else str(row["created_at"])
        return AuditLogRecord(
            log_id=int(row["log_id"]),
            investigation_id=str(row["investigation_id"]) if row["investigation_id"] else None,
            action=str(row["action"]),
            description=str(row["description"] or ""),
            actor=str(row["actor"]),
            module=str(row["module"]),
            details=details,
            created_at=ts,
        )

    def create_investigation(
        self,
        case_title: str,
        investigator_name: str,
        case_description: str = "",
        case_type: str = DEFAULT_CASE_TYPES[0],
        investigation_status: str = InvestigationStatus.OPEN.value,
        investigation_id: Optional[str] = None,
        investigator_id: str = "",
        actor: Optional[str] = None,
    ) -> InvestigationRecord:
        """Creates a new investigation and atomically logs an audit record."""
        assigned_id = investigation_id if (investigation_id and investigation_id.strip()) else self.generate_unique_id()
        validated = self._validate_fields(
            case_title=case_title,
            investigator_name=investigator_name,
            case_description=case_description,
            case_type=case_type,
            investigation_status=investigation_status,
            investigation_id=assigned_id,
        )
        now = utc_now_iso()
        audit_actor = (actor or validated["investigator_name"]).strip()
        audit_desc = (
            f"Created investigation {validated['investigation_id']} "
            f"('{validated['case_title']}') under type '{validated['case_type']}' "
            f"with initial status '{validated['investigation_status']}'."
        )

        try:
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO investigations (
                        investigation_id,
                        case_title,
                        investigator_name,
                        investigator_id,
                        description,
                        case_description,
                        case_type,
                        status,
                        investigation_status,
                        created_at,
                        updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        validated["investigation_id"],
                        validated["case_title"],
                        validated["investigator_name"],
                        (investigator_id or "").strip(),
                        validated["case_description"],
                        validated["case_description"],
                        validated["case_type"],
                        validated["investigation_status"],
                        validated["investigation_status"],
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        investigation_id, action, description, actor, module, details_json, timestamp, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        validated["investigation_id"],
                        "investigation_created",
                        audit_desc,
                        audit_actor,
                        "database.repository",
                        json.dumps(
                            {
                                "case_title": validated["case_title"],
                                "case_type": validated["case_type"],
                                "investigation_status": validated["investigation_status"],
                            },
                            sort_keys=True,
                        ),
                        now,
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateInvestigationError(
                f"Investigation ID '{validated['investigation_id']}' already exists."
            ) from exc

        return self.get_investigation(validated["investigation_id"])

    def get_investigation(self, investigation_id: str) -> InvestigationRecord:
        """Retrieves a single investigation by ID or raises InvestigationNotFoundError."""
        cleaned_id = (investigation_id or "").strip().upper()
        if not cleaned_id:
            raise ValidationError("Investigation ID is required.")
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    i.*,
                    (SELECT COUNT(*) FROM evidence_files e WHERE e.investigation_id = i.investigation_id)
                        AS evidence_count
                FROM investigations i
                WHERE i.investigation_id = ?
                """,
                (cleaned_id,),
            ).fetchone()
        if row is None:
            raise InvestigationNotFoundError(f"Investigation '{cleaned_id}' was not found.")
        return self._row_to_investigation(row)

    def list_investigations(
        self,
        search: Optional[str] = None,
        status: Optional[str] = None,
        case_type: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
    ) -> List[InvestigationRecord]:
        """Returns investigations matching search text, status, case type, and date range."""
        clauses: List[str] = []
        params: List[Any] = []

        if search and search.strip():
            pattern = f"%{_escape_like(search.strip())}%"
            clauses.append(
                """(
                    i.investigation_id LIKE ? ESCAPE '\\'
                    OR i.case_title LIKE ? ESCAPE '\\'
                    OR i.investigator_name LIKE ? ESCAPE '\\'
                    OR i.case_description LIKE ? ESCAPE '\\'
                    OR i.case_type LIKE ? ESCAPE '\\'
                )"""
            )
            params.extend([pattern, pattern, pattern, pattern, pattern])

        if status and status.strip().lower() not in {"all", ""}:
            cleaned_status = status.strip().lower()
            if cleaned_status not in VALID_INVESTIGATION_STATUSES:
                raise ValidationError(f"Invalid status filter '{status}'.")
            clauses.append("i.investigation_status = ?")
            params.append(cleaned_status)

        if case_type and case_type.strip().lower() not in {"all", ""}:
            clauses.append("i.case_type = ?")
            params.append(case_type.strip())

        if date_from and date_from.strip():
            start_day = _validate_iso_date(date_from, "date_from")
            clauses.append("substr(i.created_at, 1, 10) >= ?")
            params.append(start_day)

        if date_to and date_to.strip():
            end_day = _validate_iso_date(date_to, "date_to")
            clauses.append("substr(i.created_at, 1, 10) <= ?")
            params.append(end_day)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT
                i.*,
                (SELECT COUNT(*) FROM evidence_files e WHERE e.investigation_id = i.investigation_id)
                    AS evidence_count
            FROM investigations i
            {where_sql}
            ORDER BY i.updated_at DESC, i.created_at DESC
        """
        with self.db.connect() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [self._row_to_investigation(row) for row in rows]

    def update_investigation(
        self,
        investigation_id: str,
        case_title: Optional[str] = None,
        investigator_name: Optional[str] = None,
        case_description: Optional[str] = None,
        case_type: Optional[str] = None,
        investigation_status: Optional[str] = None,
        actor: str = "investigator",
    ) -> InvestigationRecord:
        """Updates mutable investigation fields and logs exact field transitions."""
        existing = self.get_investigation(investigation_id)
        validated = self._validate_fields(
            case_title=existing.case_title if case_title is None else case_title,
            investigator_name=existing.investigator_name if investigator_name is None else investigator_name,
            case_description=existing.case_description if case_description is None else case_description,
            case_type=existing.case_type if case_type is None else case_type,
            investigation_status=(
                existing.investigation_status if investigation_status is None else investigation_status
            ),
            investigation_id=existing.investigation_id,
        )

        changes: Dict[str, Dict[str, str]] = {}
        for field_name in (
            "case_title",
            "investigator_name",
            "case_description",
            "case_type",
            "investigation_status",
        ):
            old_val = getattr(existing, field_name)
            new_val = validated[field_name]
            if old_val != new_val:
                changes[field_name] = {"from": old_val, "to": new_val}

        if not changes:
            return existing

        now = utc_now_iso()
        changed_names = ", ".join(sorted(changes.keys()))
        audit_desc = f"Updated investigation {existing.investigation_id} fields: {changed_names}."
        action_name = (
            "status_changed"
            if list(changes.keys()) == ["investigation_status"]
            else "investigation_updated"
        )
        if action_name == "status_changed":
            st_change = changes["investigation_status"]
            audit_desc = (
                f"Changed status of {existing.investigation_id} from "
                f"'{st_change['from']}' to '{st_change['to']}'."
            )

        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE investigations
                SET
                    case_title = ?,
                    investigator_name = ?,
                    description = ?,
                    case_description = ?,
                    case_type = ?,
                    status = ?,
                    investigation_status = ?,
                    updated_at = ?
                WHERE investigation_id = ?
                """,
                (
                    validated["case_title"],
                    validated["investigator_name"],
                    validated["case_description"],
                    validated["case_description"],
                    validated["case_type"],
                    validated["investigation_status"],
                    validated["investigation_status"],
                    now,
                    existing.investigation_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    existing.investigation_id,
                    action_name,
                    audit_desc,
                    (actor or existing.investigator_name).strip(),
                    "database.repository",
                    json.dumps({"changes": changes}, sort_keys=True),
                    now,
                    now,
                ),
            )

        return self.get_investigation(existing.investigation_id)

    def update_investigation_status(
        self,
        investigation_id: str,
        new_status: str,
        actor: str = "investigator",
        reason: str = "",
    ) -> InvestigationRecord:
        """Performs a validated investigation status transition with explicit audit reason."""
        existing = self.get_investigation(investigation_id)
        cleaned_status = (new_status or "").strip().lower()
        if cleaned_status not in VALID_INVESTIGATION_STATUSES:
            raise ValidationError(
                f"Invalid investigation status '{new_status}'. "
                f"Allowed values: {', '.join(VALID_INVESTIGATION_STATUSES)}."
            )
        if cleaned_status == existing.investigation_status:
            return existing

        now = utc_now_iso()
        cleaned_reason = (reason or "").strip()
        audit_desc = (
            f"Changed status of {existing.investigation_id} from "
            f"'{existing.investigation_status}' to '{cleaned_status}'."
        )
        if cleaned_reason:
            audit_desc += f" Reason: {cleaned_reason}"

        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE investigations
                SET status = ?, investigation_status = ?, updated_at = ?
                WHERE investigation_id = ?
                """,
                (cleaned_status, cleaned_status, now, existing.investigation_id),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    existing.investigation_id,
                    "status_changed",
                    audit_desc,
                    (actor or existing.investigator_name).strip(),
                    "database.repository",
                    json.dumps(
                        {
                            "from": existing.investigation_status,
                            "to": cleaned_status,
                            "reason": cleaned_reason,
                        },
                        sort_keys=True,
                    ),
                    now,
                    now,
                ),
            )

        return self.get_investigation(existing.investigation_id)

    def delete_investigation(
        self,
        investigation_id: str,
        confirm_id: str,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        """Deletes an investigation only when confirm_id matches exactly, logging the action."""
        existing = self.get_investigation(investigation_id)
        if (confirm_id or "").strip().upper() != existing.investigation_id:
            raise ValidationError(
                "Deletion confirmation failed: confirm_id must match the exact Investigation ID."
            )

        now = utc_now_iso()
        audit_desc = (
            f"Deleted investigation {existing.investigation_id} ('{existing.case_title}') "
            f"after explicit ID confirmation."
        )
        with self.db.connect() as conn:
            conn.execute(
                "DELETE FROM investigations WHERE investigation_id = ?",
                (existing.investigation_id,),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    None,
                    "investigation_deleted",
                    audit_desc,
                    (actor or existing.investigator_name).strip(),
                    "database.repository",
                    json.dumps(
                        {
                            "deleted_investigation_id": existing.investigation_id,
                            "case_title": existing.case_title,
                        },
                        sort_keys=True,
                    ),
                    now,
                    now,
                ),
            )
        return {"deleted": True, "investigation_id": existing.investigation_id}

    def get_investigation_audit_logs(self, investigation_id: str) -> List[AuditLogRecord]:
        """Returns chronological audit logs for a specific investigation."""
        existing = self.get_investigation(investigation_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT log_id, investigation_id, action, description, actor, module, details_json, timestamp, created_at
                FROM audit_logs
                WHERE investigation_id = ?
                ORDER BY log_id DESC
                """,
                (existing.investigation_id,),
            ).fetchall()
        return [self._row_to_audit(row) for row in rows]

    def get_investigation_evidence(self, investigation_id: str) -> List[Dict[str, Any]]:
        """Returns read-only evidence registry entries linked to an investigation (Phase 3 foundation)."""
        existing = self.get_investigation(investigation_id)
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    evidence_id,
                    investigation_id,
                    COALESCE(NULLIF(filename, ''), original_filename) AS filename,
                    COALESCE(NULLIF(evidence_type, ''), artifact_type) AS evidence_type,
                    CASE WHEN file_size > 0 THEN file_size ELSE file_size_bytes END AS file_size,
                    sha256_hash,
                    uploaded_at,
                    COALESCE(NULLIF(verification_status, ''), validation_status) AS verification_status
                FROM evidence_files
                WHERE investigation_id = ?
                ORDER BY uploaded_at DESC
                """,
                (existing.investigation_id,),
            ).fetchall()
        return [dict(row) for row in rows]
