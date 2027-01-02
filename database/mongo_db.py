"""Centralized MongoDB Atlas connection manager for ETA-Forensics (Python).

Provides:
- Connection pooling & singleton management via official pymongo driver
- Optional client injection (e.g., mongomock) for deterministic testing
- Health checks without credential leakage
- Automatic collection index creation
- Application-level referential integrity & investigation-level isolation helpers
- Safe error handling & audit logging
- Transaction context manager (with graceful fallback for non-replica-set/mock clients)
"""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

from pymongo import MongoClient
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import PyMongoError

from config.settings import AppSettings, get_settings
from database.models import (
    EvidenceNotFoundError,
    ForensicDatabaseError,
    InvestigationNotFoundError,
    ValidationError,
    utc_now_iso,
)
from database.mongo_schemas import (
    COLLECTION_INDEXES,
    MONGO_COLLECTIONS,
    redact_mongo_uri,
)


class MongoConnectionError(ForensicDatabaseError):
    """Raised when MongoDB connection or health check fails."""


class MongoDatabaseManager:
    """Centralized MongoDB connection, index, isolation, and integrity manager."""

    backend_type: str = "mongodb"

    def __init__(
        self,
        uri: Optional[str] = None,
        database_name: Optional[str] = None,
        settings: Optional[AppSettings] = None,
        client: Optional[Any] = None,
        server_selection_timeout_ms: int = 5000,
        auto_ensure_indexes: bool = True,
    ) -> None:
        self.settings = settings or get_settings()
        self._uri = (uri if uri is not None else self.settings.mongodb_uri).strip()
        self.database_name = (
            (database_name if database_name is not None else self.settings.mongodb_database).strip()
            or "eta_forensics"
        )
        self._server_selection_timeout_ms = server_selection_timeout_ms
        self._client: Optional[Any] = client
        self._indexes_ensured = False

        if self._client is not None and auto_ensure_indexes:
            self.ensure_indexes()

    @property
    def is_configured(self) -> bool:
        if self._client is not None:
            return True
        if not self._uri:
            return False
        lower = self._uri.lower()
        return "<username>" not in lower and "<password>" not in lower and "<cluster>" not in lower

    @property
    def redacted_uri(self) -> str:
        return redact_mongo_uri(self._uri)

    @property
    def client(self) -> Any:
        if self._client is None:
            if not self.is_configured:
                raise MongoConnectionError("MONGODB_URI is not configured.")
            try:
                self._client = MongoClient(
                    self._uri,
                    serverSelectionTimeoutMS=self._server_selection_timeout_ms,
                    connectTimeoutMS=self._server_selection_timeout_ms,
                    maxPoolSize=20,
                )
            except Exception as exc:
                raise MongoConnectionError(
                    f"Failed to initialize MongoDB client: {redact_mongo_uri(str(exc))}"
                ) from exc
        return self._client

    @property
    def db(self) -> Database:
        return self.client[self.database_name]

    def collection(self, name: str) -> Collection:
        return self.db[name]

    def ensure_indexes(self) -> Dict[str, int]:
        """Creates all declared unique and query indexes idempotently."""
        created: Dict[str, int] = {}
        try:
            for col_name, specs in COLLECTION_INDEXES.items():
                col = self.db[col_name]
                count = 0
                for spec in specs:
                    kwargs: Dict[str, Any] = {"unique": spec.unique}
                    if spec.name:
                        kwargs["name"] = spec.name
                    col.create_index(list(spec.keys), **kwargs)
                    count += 1
                created[col_name] = count
            self._indexes_ensured = True
            return created
        except PyMongoError as exc:
            raise MongoConnectionError(
                f"Failed to create MongoDB indexes: {redact_mongo_uri(str(exc))}"
            ) from exc

    def health_check(self) -> Dict[str, Any]:
        """Performs a ping check and returns sanitized status without credentials."""
        if not self.is_configured:
            return {
                "configured": False,
                "connected": False,
                "database": self.database_name,
                "latency_ms": None,
                "error": "MONGODB_URI is not configured.",
            }
        start = time.monotonic()
        try:
            self.db.command("ping")
            if not self._indexes_ensured:
                self.ensure_indexes()
            latency_ms = round((time.monotonic() - start) * 1000.0, 2)
            return {
                "configured": True,
                "connected": True,
                "database": self.database_name,
                "latency_ms": latency_ms,
                "error": None,
            }
        except Exception as exc:
            latency_ms = round((time.monotonic() - start) * 1000.0, 2)
            return {
                "configured": True,
                "connected": False,
                "database": self.database_name,
                "latency_ms": latency_ms,
                "error": redact_mongo_uri(str(exc)),
            }

    @contextmanager
    def transaction(self) -> Iterator[Optional[Any]]:
        """Yields a MongoDB ClientSession with transaction when supported, else None."""
        try:
            session = self.client.start_session()
        except Exception:
            yield None
            return

        try:
            with session.start_transaction():
                yield session
        except Exception as exc:
            msg = str(exc).lower()
            if "transaction" in msg and (
                "replica set" in msg or "not supported" in msg or "mongos" in msg
            ):
                # Standalone or mock server without replica set: execute without multi-doc txn
                yield None
            else:
                raise
        finally:
            try:
                session.end_session()
            except Exception:
                pass

    @staticmethod
    def scoped_filter(investigation_id: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Enforces strict investigation-level access isolation on every query."""
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required for investigation-scoped queries.")
        filt: Dict[str, Any] = dict(extra) if extra else {}
        filt["investigation_id"] = inv_id
        return filt

    def assert_investigation_exists(self, investigation_id: str) -> Dict[str, Any]:
        """Application-level referential integrity check for investigations."""
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required.")
        doc = self.db["investigations"].find_one({"investigation_id": inv_id}, {"_id": 0})
        if doc is None:
            raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")
        return doc

    def assert_evidence_exists(self, evidence_id: str, investigation_id: Optional[str] = None) -> Dict[str, Any]:
        """Application-level referential integrity check for evidence files."""
        ev_id = (evidence_id or "").strip()
        if not ev_id:
            raise ValidationError("evidence_id is required.")
        filt: Dict[str, Any] = {"evidence_id": ev_id}
        if investigation_id is not None:
            filt["investigation_id"] = investigation_id.strip()
        doc = self.db["evidence_files"].find_one(filt, {"_id": 0})
        if doc is None:
            raise EvidenceNotFoundError(f"Evidence '{ev_id}' not found.")
        return doc

    def next_sequence(self, sequence_name: str) -> int:
        """Generates an atomic monotonic integer ID for legacy integer-keyed records."""
        existing_counter = self.db["_counters"].find_one({"_id": sequence_name})
        if existing_counter is None and sequence_name in {"audit_logs", "evidence_verifications"}:
            id_field = "log_id" if sequence_name == "audit_logs" else "verification_id"
            top_doc = self.db[sequence_name].find_one(
                {}, {"_id": 0, id_field: 1}, sort=[(id_field, -1)]
            )
            seed = int(top_doc[id_field]) if top_doc and id_field in top_doc else 0
            if seed > 0:
                self.db["_counters"].update_one(
                    {"_id": sequence_name},
                    {"$max": {"seq": seed}},
                    upsert=True,
                )

        res = self.db["_counters"].find_one_and_update(
            {"_id": sequence_name},
            {"$inc": {"seq": 1}},
            upsert=True,
            return_document=True,
        )
        if res and "seq" in res:
            return int(res["seq"])
        doc = self.db["_counters"].find_one({"_id": sequence_name})
        return int(doc["seq"]) if doc else 1

    def record_audit_log(
        self,
        action: str,
        description: str,
        investigation_id: Optional[str] = None,
        actor: str = "system",
        module: str = "database.mongo_db",
        details: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Records an immutable audit log entry in MongoDB."""
        log_id = self.next_sequence("audit_logs")
        now = utc_now_iso()
        doc = {
            "log_id": log_id,
            "investigation_id": investigation_id,
            "action": action,
            "description": description,
            "actor": actor,
            "module": module,
            "details": details or {},
            "details_json": json.dumps(details or {}, sort_keys=True),
            "timestamp": now,
            "created_at": now,
        }
        self.db["audit_logs"].insert_one(doc)
        return log_id

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        """Returns live investigation and forensic metrics from MongoDB."""
        db = self.db
        counts = {
            "total_investigations": db["investigations"].count_documents({}),
            "uploaded_evidence_files": db["evidence_files"].count_documents({}),
            "verified_evidence_files": db["evidence_files"].count_documents({"verification_status": "verified"}),
            "integrity_failures": db["evidence_verifications"].count_documents({"status": "FAIL"}),
            "extracted_forensic_events": db["forensic_events"].count_documents({}),
            "identified_time_anchors": db["time_anchors"].count_documents({}),
            "temporal_windows": db["temporal_windows"].count_documents({}),
            "temporal_boundaries": db["temporal_boundaries"].count_documents({}),
            "temporal_anomalies": db["temporal_anomalies"].count_documents({}),
            "detected_anomalies": db["temporal_anomalies"].count_documents({})
            + db["temporal_anomaly_predictions"].count_documents({"is_anomaly": 1}),
            "manipulation_indicators": db["ntfs_detection_findings"].count_documents({}),
            "ntfs_analysis_runs": db["ntfs_analysis_runs"].count_documents({}),
            "ntfs_detection_findings": db["ntfs_detection_findings"].count_documents({}),
            "ml_models": db["ml_models"].count_documents({}),
            "ml_analysis_runs": db["ml_analysis_runs"].count_documents({}),
            "ml_anomaly_predictions": db["temporal_anomaly_predictions"].count_documents({}),
            "indexed_rag_documents": db["knowledge_documents"].count_documents({"index_status": "indexed"}),
            "knowledge_documents": db["knowledge_documents"].count_documents({}),
            "knowledge_chunks": db["knowledge_chunks"].count_documents({}),
            "knowledge_conversations": db["knowledge_conversations"].count_documents({}),
            "ai_investigation_sessions": db["ai_investigation_sessions"].count_documents({}),
            "ai_investigation_explanations": db["ai_investigation_explanations"].count_documents({}),
            "ai_recommendations": db["ai_recommendations"].count_documents({}),
            "generated_reports": db["forensic_reports"].count_documents({}),
            "audit_log_entries": db["audit_logs"].count_documents({}),
        }

        status_breakdown: Dict[str, int] = {}
        for st in ("open", "in_progress", "under_review", "completed", "archived"):
            status_breakdown[st] = db["investigations"].count_documents({"status": st})

        recent_investigations: List[Dict[str, Any]] = list(
            db["investigations"].find({}, {"_id": 0}).sort("updated_at", -1).limit(5)
        )
        recent_activity: List[Dict[str, Any]] = list(
            db["audit_logs"].find({}, {"_id": 0}).sort("log_id", -1).limit(10)
        )

        return {
            "counts": counts,
            "status_breakdown": status_breakdown,
            "database": {
                "backend": "mongodb",
                "database": self.database_name,
                "collections": list(MONGO_COLLECTIONS),
                "collection_count": len(MONGO_COLLECTIONS),
                "connected": True,
            },
            "recent_investigations": recent_investigations,
            "recent_activity": recent_activity,
        }

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
            self._indexes_ensured = False


_cached_mongo_manager: Optional[MongoDatabaseManager] = None


def get_mongo_manager(settings: Optional[AppSettings] = None) -> MongoDatabaseManager:
    """Returns a singleton MongoDatabaseManager for the configured settings."""
    global _cached_mongo_manager
    if _cached_mongo_manager is None:
        _cached_mongo_manager = MongoDatabaseManager(settings=settings)
    return _cached_mongo_manager
