"""MongoDB Atlas integration, migration, connection failure, and isolation tests."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

import mongomock

from config.settings import AppSettings
from database.db import DatabaseManager
from database.migrate_sqlite_to_mongo import migrate_sqlite_to_mongodb, verify_migration
from database.models import (
    DuplicateEvidenceError,
    InvestigationNotFoundError,
    ValidationError,
    utc_now_iso,
)
from database.mongo_db import MongoDatabaseManager
from database.mongo_repository import (
    MongoEvidenceRepository,
    MongoForensicRepository,
    MongoInvestigationRepository,
)
from database.mongo_schemas import MONGO_COLLECTIONS, redact_mongo_uri
from database.repository import InvestigationRepository
from forensic_engine.ai_investigation.context_builder import InvestigationContextBuilder
from reporting.report_data_collector import ReportDataCollector


class TestMongoDBIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_client = mongomock.MongoClient()
        self.mongo = MongoDatabaseManager(
            uri="mongodb+srv://user:secretpass@cluster0.example.mongodb.net/",
            database_name="eta_forensics_test",
            client=self.mock_client,
        )
        self.inv_repo = MongoInvestigationRepository(self.mongo)
        self.ev_repo = MongoEvidenceRepository(self.mongo)
        self.forensic_repo = MongoForensicRepository(self.mongo)

    def tearDown(self) -> None:
        self.mongo.close()

    def test_uri_redaction_and_unconfigured_health(self) -> None:
        raw = "mongodb+srv://forensic_admin:SuperSecret123@cluster.mongodb.net/eta_forensics"
        redacted = redact_mongo_uri(raw)
        self.assertNotIn("SuperSecret123", redacted)
        self.assertNotIn("forensic_admin", redacted)
        self.assertIn("***:***", redacted)

        unconfigured = MongoDatabaseManager(uri="", database_name="eta_forensics")
        health = unconfigured.health_check()
        self.assertFalse(health["configured"])
        self.assertFalse(health["connected"])

    def test_connection_failure_sanitizes_credentials(self) -> None:
        bad_mgr = MongoDatabaseManager(
            uri="mongodb://baduser:TopSecretPass99@127.0.0.1:27999/eta_forensics",
            database_name="eta_forensics",
            server_selection_timeout_ms=200,
        )
        health = bad_mgr.health_check()
        self.assertTrue(health["configured"])
        self.assertFalse(health["connected"])
        self.assertIsNotNone(health["error"])
        self.assertNotIn("TopSecretPass99", health["error"])
        bad_mgr.close()

    def test_indexes_and_health_check(self) -> None:
        health = self.mongo.health_check()
        self.assertTrue(health["configured"])
        self.assertTrue(health["connected"])
        self.assertEqual(health["database"], "eta_forensics_test")
        self.assertIn("investigations", MONGO_COLLECTIONS)
        self.assertIn("forensic_reports", MONGO_COLLECTIONS)

    def test_referential_integrity_and_sha256_preservation(self) -> None:
        inv = self.inv_repo.create_investigation(
            case_title="Mongo Integrity Case",
            investigator_name="Analyst One",
        )
        sha = hashlib.sha256(b"forensic-artifact-bytes").hexdigest()
        ev = self.ev_repo.register_evidence(
            investigation_id=inv.investigation_id,
            original_filename="History",
            stored_path="/readonly/History",
            artifact_type="chrome_history_sqlite",
            file_size_bytes=22,
            sha256_hash=sha,
        )
        self.assertEqual(ev["sha256_hash"], sha)
        self.assertEqual(ev["is_read_only"], 1)

        # Duplicate SHA-256 in same investigation must be rejected
        with self.assertRaises(DuplicateEvidenceError):
            self.ev_repo.register_evidence(
                investigation_id=inv.investigation_id,
                original_filename="History_copy",
                stored_path="/readonly/History_copy",
                artifact_type="chrome_history_sqlite",
                file_size_bytes=22,
                sha256_hash=sha,
            )

        # Orphaned evidence for non-existent investigation must be rejected
        with self.assertRaises(InvestigationNotFoundError):
            self.ev_repo.register_evidence(
                investigation_id="INV-DOES-NOT-EXIST",
                original_filename="Orphan.evtx",
                stored_path="/readonly/Orphan.evtx",
                artifact_type="windows_evtx",
                file_size_bytes=10,
                sha256_hash=hashlib.sha256(b"orphan").hexdigest(),
            )

        # Verification PASS and FAIL tracking
        pass_ver = self.ev_repo.record_verification(inv.investigation_id, ev["evidence_id"], sha)
        self.assertEqual(pass_ver["status"], "PASS")
        fail_ver = self.ev_repo.record_verification(
            inv.investigation_id, ev["evidence_id"], "0" * 64
        )
        self.assertEqual(fail_ver["status"], "FAIL")

    def test_investigation_access_isolation_and_timestamp_separation(self) -> None:
        inv_a = self.inv_repo.create_investigation("Case Alpha", "Analyst A")
        inv_b = self.inv_repo.create_investigation("Case Beta", "Analyst B")

        self.forensic_repo.insert_scoped(
            "forensic_events",
            inv_a.investigation_id,
            {
                "event_id": "EVT-A1",
                "observed_timestamp_utc": "2026-01-01T10:00:00Z",
                "corrected_timestamp_utc": "2026-01-01T10:05:00Z",
                "event_type": "url_visit",
            },
        )
        self.forensic_repo.insert_scoped(
            "forensic_events",
            inv_b.investigation_id,
            {
                "event_id": "EVT-B1",
                "observed_timestamp_utc": "2026-01-02T10:00:00Z",
                "corrected_timestamp_utc": None,
                "event_type": "evtx_logon",
            },
        )

        events_a = self.forensic_repo.find_scoped("forensic_events", inv_a.investigation_id)
        events_b = self.forensic_repo.find_scoped("forensic_events", inv_b.investigation_id)
        self.assertEqual(len(events_a), 1)
        self.assertEqual(events_a[0]["event_id"], "EVT-A1")
        self.assertEqual(events_a[0]["observed_timestamp_utc"], "2026-01-01T10:00:00Z")
        self.assertEqual(events_a[0]["corrected_timestamp_utc"], "2026-01-01T10:05:00Z")
        self.assertTrue(events_a[0]["timestamp_provenance"]["observed_preserved"])

        self.assertEqual(len(events_b), 1)
        self.assertEqual(events_b[0]["event_id"], "EVT-B1")

        # Empty investigation_id must fail isolation check
        with self.assertRaises(ValidationError):
            self.forensic_repo.find_scoped("forensic_events", "")

        # Deleting Case Alpha must not affect Case Beta
        self.inv_repo.delete_investigation(inv_a.investigation_id)
        self.assertEqual(len(self.forensic_repo.find_scoped("forensic_events", inv_b.investigation_id)), 1)

    def test_sqlite_to_mongodb_migration_idempotency_and_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sqlite_path = Path(tmpdir) / "source_v12.db"
            sqlite_db = DatabaseManager(db_path=sqlite_path, schema_version=12)
            sqlite_db.initialize()

            sql_inv_repo = InvestigationRepository(sqlite_db)
            created_inv = sql_inv_repo.create_investigation(
                case_title="Migrated Forensic Case",
                investigator_name="Migration Tester",
                case_description="Verify SQLite v12 to MongoDB migration",
            )
            sha = hashlib.sha256(b"migrated-evidence-payload").hexdigest()
            now = utc_now_iso()
            with sqlite_db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_files (
                        evidence_id, investigation_id, original_filename, filename,
                        stored_filename, stored_path, storage_path, artifact_type,
                        evidence_type, evidence_category, file_size_bytes, file_size,
                        sha256_hash, is_read_only, uploaded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "EVD-MIG-001",
                        created_inv.investigation_id,
                        "Security.evtx",
                        "Security.evtx",
                        "Security.evtx",
                        "/data/uploads/Security.evtx",
                        "/data/uploads/Security.evtx",
                        "windows_evtx",
                        "windows_evtx",
                        "windows_evtx",
                        1024,
                        1024,
                        sha,
                        1,
                        now,
                    ),
                )
                conn.commit()

            first_run = migrate_sqlite_to_mongodb(
                sqlite_path=sqlite_path,
                mongo_manager=self.mongo,
                dry_run=False,
                verify=True,
            )
            self.assertEqual(first_run["totals"]["errors"], 0)
            self.assertGreater(first_run["totals"]["inserted"], 0)
            self.assertTrue(first_run["verification"]["verified"])

            # Rerun migration: must be idempotent and detect duplicates as updates
            second_run = migrate_sqlite_to_mongodb(
                sqlite_path=sqlite_path,
                mongo_manager=self.mongo,
                dry_run=False,
                verify=True,
            )
            self.assertEqual(second_run["totals"]["errors"], 0)
            self.assertEqual(second_run["totals"]["inserted"], 0)
            self.assertEqual(
                second_run["totals"]["duplicates_updated"],
                first_run["totals"]["rows_read"],
            )
            self.assertTrue(second_run["verification"]["verified"])

            # Verify migrated SHA-256 and Python engine integration against MongoDB
            migrated_ev = self.ev_repo.get_evidence(created_inv.investigation_id, "EVD-MIG-001")
            self.assertEqual(migrated_ev["sha256_hash"], sha)

            ctx_builder = InvestigationContextBuilder(self.mongo)
            bundle = ctx_builder.build_context(created_inv.investigation_id, include_rag=False)
            self.assertEqual(bundle.investigation["case_title"], "Migrated Forensic Case")
            self.assertEqual(len(bundle.evidence_inventory), 1)

            collector = ReportDataCollector(self.mongo)
            report_data = collector.collect(created_inv.investigation_id)
            self.assertEqual(report_data["investigation"]["investigation_id"], created_inv.investigation_id)
            self.assertEqual(report_data["evidence_inventory"][0]["sha256_hash"], sha)


if __name__ == "__main__":
    unittest.main()
