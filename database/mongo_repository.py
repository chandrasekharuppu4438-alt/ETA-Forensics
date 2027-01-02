"""MongoDB Atlas repository layer for ETA-Forensics.

Implements investigation-isolated, referentially-checked persistence for all
forensic domain collections while preserving SHA-256 evidence/report integrity
and strict separation between observed and estimated corrected timestamps.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pymongo.errors import DuplicateKeyError

from database.models import (
    DEFAULT_CASE_TYPES,
    DuplicateEvidenceError,
    DuplicateInvestigationError,
    EvidenceNotFoundError,
    InvestigationNotFoundError,
    InvestigationRecord,
    VALID_INVESTIGATION_STATUSES,
    ValidationError,
    utc_now_iso,
)
from database.mongo_db import MongoDatabaseManager, get_mongo_manager
from database.mongo_schemas import MONGO_COLLECTIONS, ensure_timestamp_separation


INVESTIGATION_SCOPED_COLLECTIONS: tuple[str, ...] = tuple(
    col
    for col in MONGO_COLLECTIONS
    if col
    not in {
        "schema_migrations",
        "investigations",
        "knowledge_categories",
        "migration_runs",
        "audit_logs",
    }
)


class MongoInvestigationRepository:
    """MongoDB repository for Investigations with cascade deletion and audit logging."""

    def __init__(self, db: Optional[MongoDatabaseManager] = None) -> None:
        self.db = db or get_mongo_manager()

    def generate_unique_id(self) -> str:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        for _ in range(32):
            candidate = f"INV-{date_part}-{secrets.token_hex(3).upper()}"
            if self.db.collection("investigations").find_one({"investigation_id": candidate}) is None:
                return candidate
        raise RuntimeError("Failed to generate a unique investigation ID after 32 attempts.")

    def create_investigation(
        self,
        case_title: str,
        investigator_name: str,
        case_description: str = "",
        case_type: str = DEFAULT_CASE_TYPES[0],
        investigation_status: str = "open",
        investigation_id: Optional[str] = None,
        investigator_id: str = "",
    ) -> InvestigationRecord:
        title = (case_title or "").strip()
        inv_name = (investigator_name or "").strip()
        status = (investigation_status or "open").strip().lower()
        if not title:
            raise ValidationError("Case title is required.")
        if not inv_name:
            raise ValidationError("Investigator name is required.")
        if status not in VALID_INVESTIGATION_STATUSES:
            raise ValidationError(f"Invalid investigation status '{investigation_status}'.")

        inv_id = (investigation_id or "").strip().upper() or self.generate_unique_id()
        now = utc_now_iso()
        doc = {
            "investigation_id": inv_id,
            "case_title": title,
            "investigator_name": inv_name,
            "investigator_id": (investigator_id or "").strip(),
            "description": (case_description or "").strip(),
            "case_description": (case_description or "").strip(),
            "case_type": (case_type or DEFAULT_CASE_TYPES[0]).strip(),
            "status": status,
            "investigation_status": status,
            "created_at": now,
            "updated_at": now,
        }
        try:
            self.db.collection("investigations").insert_one(doc)
        except DuplicateKeyError as exc:
            raise DuplicateInvestigationError(f"Investigation '{inv_id}' already exists.") from exc

        self.db.record_audit_log(
            action="investigation_created",
            description=f"Created investigation '{title}' ({inv_id})",
            investigation_id=inv_id,
            actor=inv_name,
            module="database.mongo_repository",
        )
        return InvestigationRecord(
            investigation_id=inv_id,
            case_title=title,
            investigator_name=inv_name,
            investigator_id=doc["investigator_id"],
            case_description=doc["case_description"],
            case_type=doc["case_type"],
            investigation_status=status,
            created_at=now,
            updated_at=now,
        )

    def get_investigation(self, investigation_id: str) -> InvestigationRecord:
        doc = self.db.assert_investigation_exists(investigation_id)
        return InvestigationRecord(
            investigation_id=str(doc["investigation_id"]),
            case_title=str(doc["case_title"]),
            investigator_name=str(doc["investigator_name"]),
            investigator_id=str(doc.get("investigator_id", "")),
            case_description=str(doc.get("case_description", doc.get("description", ""))),
            case_type=str(doc.get("case_type", DEFAULT_CASE_TYPES[0])),
            investigation_status=str(doc.get("investigation_status", doc.get("status", "open"))),
            created_at=str(doc["created_at"]),
            updated_at=str(doc["updated_at"]),
            evidence_count=self.db.collection("evidence_files").count_documents(
                {"investigation_id": doc["investigation_id"]}
            ),
            event_count=self.db.collection("forensic_events").count_documents(
                {"investigation_id": doc["investigation_id"]}
            ),
            anchor_count=self.db.collection("time_anchors").count_documents(
                {"investigation_id": doc["investigation_id"]}
            ),
        )

    def list_investigations(
        self,
        status: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        filt: Dict[str, Any] = {}
        if status:
            filt["status"] = status.strip().lower()
        if search:
            term = search.strip()
            filt["$or"] = [
                {"investigation_id": {"$regex": term, "$options": "i"}},
                {"case_title": {"$regex": term, "$options": "i"}},
                {"investigator_name": {"$regex": term, "$options": "i"}},
            ]
        return list(
            self.db.collection("investigations")
            .find(filt, {"_id": 0})
            .sort("updated_at", -1)
            .limit(limit)
        )

    def delete_investigation(self, investigation_id: str, actor: str = "investigator") -> Dict[str, Any]:
        inv = self.db.assert_investigation_exists(investigation_id)
        inv_id = inv["investigation_id"]
        deleted_counts: Dict[str, int] = {}
        with self.db.transaction() as session:
            kwargs = {"session": session} if session is not None else {}
            for col in INVESTIGATION_SCOPED_COLLECTIONS:
                res = self.db.collection(col).delete_many({"investigation_id": inv_id}, **kwargs)
                if res.deleted_count:
                    deleted_counts[col] = int(res.deleted_count)
            self.db.collection("investigations").delete_one({"investigation_id": inv_id}, **kwargs)

        self.db.record_audit_log(
            action="investigation_deleted",
            description=f"Deleted investigation '{inv_id}' and scoped records",
            investigation_id=inv_id,
            actor=actor,
            module="database.mongo_repository",
            details={"deleted_counts": deleted_counts},
        )
        return {"investigation_id": inv_id, "deleted": True, "deleted_counts": deleted_counts}


class MongoEvidenceRepository:
    """MongoDB repository for read-only evidence files and SHA-256 verifications."""

    def __init__(self, db: Optional[MongoDatabaseManager] = None) -> None:
        self.db = db or get_mongo_manager()

    def register_evidence(
        self,
        investigation_id: str,
        original_filename: str,
        stored_path: str,
        artifact_type: str,
        file_size_bytes: int,
        sha256_hash: str,
        evidence_id: Optional[str] = None,
        is_read_only: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
        actor: str = "investigator",
    ) -> Dict[str, Any]:
        self.db.assert_investigation_exists(investigation_id)
        clean_hash = (sha256_hash or "").strip().lower()
        if len(clean_hash) != 64:
            raise ValidationError("A valid 64-character SHA-256 hash is required.")

        existing = self.db.collection("evidence_files").find_one(
            {"investigation_id": investigation_id, "sha256_hash": clean_hash},
            {"_id": 0},
        )
        if existing is not None:
            raise DuplicateEvidenceError(
                f"Duplicate evidence SHA-256 '{clean_hash}' already exists in investigation '{investigation_id}'.",
                existing_evidence_id=str(existing["evidence_id"]),
                sha256_hash=clean_hash,
            )

        ev_id = (evidence_id or "").strip() or f"EVD-{secrets.token_hex(6).upper()}"
        now = utc_now_iso()
        doc = {
            "evidence_id": ev_id,
            "investigation_id": investigation_id.strip(),
            "original_filename": original_filename,
            "filename": original_filename,
            "stored_path": stored_path,
            "storage_path": stored_path,
            "artifact_type": artifact_type,
            "evidence_type": artifact_type,
            "file_size_bytes": int(file_size_bytes),
            "file_size": int(file_size_bytes),
            "sha256_hash": clean_hash,
            "is_read_only": 1 if is_read_only else 0,
            "validation_status": "validated",
            "verification_status": "verified",
            "parser_status": "pending",
            "uploaded_at": now,
            "last_verified_at": now,
            "last_verified_hash": clean_hash,
            "verification_count": 1,
            "is_duplicate": 0,
            "metadata": metadata or {},
        }
        self.db.collection("evidence_files").insert_one(doc)
        self.db.record_audit_log(
            action="evidence_ingested",
            description=f"Ingested read-only evidence '{original_filename}' ({ev_id}) with SHA-256 {clean_hash[:12]}...",
            investigation_id=investigation_id,
            actor=actor,
            module="database.mongo_repository",
            details={"evidence_id": ev_id, "sha256_hash": clean_hash},
        )
        return {k: v for k, v in doc.items() if k != "_id"}

    def list_evidence(self, investigation_id: str) -> List[Dict[str, Any]]:
        filt = self.db.scoped_filter(investigation_id)
        return list(self.db.collection("evidence_files").find(filt, {"_id": 0}).sort("uploaded_at", -1))

    def get_evidence(self, investigation_id: str, evidence_id: str) -> Dict[str, Any]:
        return self.db.assert_evidence_exists(evidence_id, investigation_id=investigation_id)

    def record_verification(
        self,
        investigation_id: str,
        evidence_id: str,
        computed_sha256: str,
        verified_by: str = "investigator",
        notes: str = "",
    ) -> Dict[str, Any]:
        ev = self.db.assert_evidence_exists(evidence_id, investigation_id=investigation_id)
        expected = str(ev["sha256_hash"]).lower()
        computed = (computed_sha256 or "").strip().lower()
        if not computed:
            status = "MISSING"
        elif computed == expected:
            status = "PASS"
        else:
            status = "FAIL"

        ver_id = self.db.next_sequence("evidence_verifications")
        now = utc_now_iso()
        ver_doc = {
            "verification_id": ver_id,
            "evidence_id": evidence_id,
            "investigation_id": investigation_id,
            "expected_sha256": expected,
            "computed_sha256": computed,
            "status": status,
            "verified_at": now,
            "verified_by": verified_by,
            "notes": notes,
        }
        self.db.collection("evidence_verifications").insert_one(ver_doc)
        self.db.collection("evidence_files").update_one(
            {"investigation_id": investigation_id, "evidence_id": evidence_id},
            {
                "$set": {
                    "last_verified_at": now,
                    "last_verified_hash": computed,
                    "verification_status": "verified" if status == "PASS" else "integrity_failed",
                },
                "$inc": {"verification_count": 1},
            },
        )
        self.db.record_audit_log(
            action="evidence_verified",
            description=f"Verified evidence {evidence_id}: {status}",
            investigation_id=investigation_id,
            actor=verified_by,
            module="database.mongo_repository",
            details={"evidence_id": evidence_id, "status": status},
        )
        return {k: v for k, v in ver_doc.items() if k != "_id"}


class MongoForensicRepository:
    """Investigation-isolated repository for events, anchors, temporal, NTFS, ML, timeline, RAG, AI & reports."""

    def __init__(self, db: Optional[MongoDatabaseManager] = None) -> None:
        self.db = db or get_mongo_manager()

    def insert_scoped(
        self,
        collection_name: str,
        investigation_id: str,
        doc: Dict[str, Any],
    ) -> Dict[str, Any]:
        self.db.assert_investigation_exists(investigation_id)
        payload = ensure_timestamp_separation(doc)
        payload["investigation_id"] = investigation_id.strip()
        self.db.collection(collection_name).insert_one(payload)
        return {k: v for k, v in payload.items() if k != "_id"}

    def find_scoped(
        self,
        collection_name: str,
        investigation_id: str,
        extra_filter: Optional[Dict[str, Any]] = None,
        sort_by: Optional[List[tuple[str, int]]] = None,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        filt = self.db.scoped_filter(investigation_id, extra_filter)
        cursor = self.db.collection(collection_name).find(filt, {"_id": 0})
        if sort_by:
            cursor = cursor.sort(sort_by)
        if limit > 0:
            cursor = cursor.limit(limit)
        return list(cursor)
