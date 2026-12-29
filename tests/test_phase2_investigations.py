"""Automated Phase 2 tests for SQLite v2 migrations and Investigation Management.

Covers:
- Safe v1 -> v2 schema migration without duplicating tables or losing data
- Investigation creation, unique ID generation, and duplicate ID prevention
- Retrieval and missing-record error handling
- Investigation field updates and status transitions
- Parameterized search, LIKE escaping, status, case type, and creation date filters
- Automatic audit log creation across lifecycle events
- Foreign-key integrity between investigations, evidence_files, and audit_logs
- Input validation and confirmed deletion guardrails
"""

from __future__ import annotations

import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path

from config.settings import PROJECT_ROOT
from database.db import EXPECTED_TABLES, DatabaseManager
from database.models import (
    DuplicateInvestigationError,
    InvestigationNotFoundError,
    InvestigationStatus,
    ValidationError,
    utc_now_iso,
)
from database.repository import INVESTIGATION_ID_PATTERN, InvestigationRepository


class TestPhase2Investigations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "phase2_test.db"
        self.db = DatabaseManager(db_path=self.db_path, schema_version=2)
        self.repo = InvestigationRepository(db=self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_safe_v1_to_v2_migration_preserves_existing_data(self) -> None:
        legacy_path = Path(self._tmp.name) / "legacy_v1.db"
        now = utc_now_iso()
        conn = sqlite3.connect(str(legacy_path))
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE investigations (
                investigation_id TEXT PRIMARY KEY,
                case_title TEXT NOT NULL,
                investigator_name TEXT NOT NULL,
                investigator_id TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE evidence_files (
                evidence_id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                sha256_hash TEXT NOT NULL,
                is_read_only INTEGER NOT NULL DEFAULT 1,
                validation_status TEXT NOT NULL DEFAULT 'validated',
                parser_status TEXT NOT NULL DEFAULT 'pending',
                uploaded_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE audit_logs (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'system',
                module TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO schema_migrations VALUES (1, 'v1', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO investigations VALUES ('INV-LEGACY-001', 'Legacy Case', 'Analyst Zero', '', 'Old notes', 'in_progress', ?, ?)",
            (now, now),
        )
        conn.commit()
        conn.close()

        upgraded_db = DatabaseManager(db_path=legacy_path, schema_version=2)
        summary = upgraded_db.initialize()
        self.assertTrue(summary["newly_migrated"])
        self.assertEqual(summary["table_count"], len(EXPECTED_TABLES))

        upgraded_repo = InvestigationRepository(db=upgraded_db)
        migrated = upgraded_repo.get_investigation("INV-LEGACY-001")
        self.assertEqual(migrated.case_title, "Legacy Case")
        self.assertEqual(migrated.case_description, "Old notes")
        self.assertEqual(migrated.investigation_status, "in_progress")
        self.assertEqual(migrated.case_type, "General Digital Forensics")

    def test_unique_id_generation_format_and_uniqueness(self) -> None:
        generated = {self.repo.generate_unique_id() for _ in range(50)}
        self.assertEqual(len(generated), 50)
        for cid in generated:
            self.assertRegex(cid, INVESTIGATION_ID_PATTERN)
            self.assertTrue(cid.startswith("INV-"))

    def test_create_and_retrieve_investigation_with_audit_log(self) -> None:
        created = self.repo.create_investigation(
            case_title="Chrome & NTFS Clock Skew Case",
            investigator_name="Dr. Meera Nair",
            case_description="Inspecting suspected backward system clock adjustment.",
            case_type="Clock Skew & Timeline Reconstruction",
            investigation_status=InvestigationStatus.OPEN.value,
        )
        self.assertRegex(created.investigation_id, INVESTIGATION_ID_PATTERN)
        self.assertEqual(created.case_title, "Chrome & NTFS Clock Skew Case")
        self.assertEqual(created.investigator_name, "Dr. Meera Nair")
        self.assertEqual(created.case_type, "Clock Skew & Timeline Reconstruction")
        self.assertEqual(created.investigation_status, "open")
        self.assertEqual(created.evidence_count, 0)

        fetched = self.repo.get_investigation(created.investigation_id)
        self.assertEqual(fetched.investigation_id, created.investigation_id)
        self.assertEqual(fetched.case_description, created.case_description)

        audits = self.repo.get_investigation_audit_logs(created.investigation_id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, "investigation_created")
        self.assertIn(created.investigation_id, audits[0].description)
        self.assertTrue(bool(audits[0].timestamp))

    def test_duplicate_investigation_id_is_rejected(self) -> None:
        self.repo.create_investigation(
            investigation_id="INV-20260101-AAA111",
            case_title="Primary Case",
            investigator_name="Analyst One",
        )
        with self.assertRaises(DuplicateInvestigationError):
            self.repo.create_investigation(
                investigation_id="INV-20260101-AAA111",
                case_title="Duplicate Case",
                investigator_name="Analyst Two",
            )

    def test_missing_investigation_raises_not_found(self) -> None:
        with self.assertRaises(InvestigationNotFoundError):
            self.repo.get_investigation("INV-99999999-NOPE00")

    def test_update_investigation_and_status_transitions_create_audit_logs(self) -> None:
        created = self.repo.create_investigation(
            case_title="Initial Title",
            investigator_name="Analyst A",
            case_description="Initial notes",
            case_type="General Digital Forensics",
            investigation_status="open",
        )

        updated = self.repo.update_investigation(
            investigation_id=created.investigation_id,
            case_title="Refined NTFS Manipulation Case",
            case_type="Timestamp Manipulation Investigation",
            case_description="Added MFTECmd context.",
            actor="Analyst A",
        )
        self.assertEqual(updated.case_title, "Refined NTFS Manipulation Case")
        self.assertEqual(updated.case_type, "Timestamp Manipulation Investigation")
        self.assertEqual(updated.case_description, "Added MFTECmd context.")

        transitioned = self.repo.update_investigation_status(
            investigation_id=created.investigation_id,
            new_status="in_progress",
            actor="Lead Reviewer",
            reason="Assigned artifact extraction workload",
        )
        self.assertEqual(transitioned.investigation_status, "in_progress")

        audits = self.repo.get_investigation_audit_logs(created.investigation_id)
        actions = [entry.action for entry in audits]
        self.assertEqual(actions, ["status_changed", "investigation_updated", "investigation_created"])
        self.assertIn("Assigned artifact extraction workload", audits[0].description)

    def test_search_status_case_type_and_creation_date_filters(self) -> None:
        c1 = self.repo.create_investigation(
            investigation_id="INV-20260110-CASE01",
            case_title="Endpoint 100% Skew Review",
            investigator_name="A. Sharma",
            case_description="NTP drift detected",
            case_type="Clock Skew & Timeline Reconstruction",
            investigation_status="open",
        )
        c2 = self.repo.create_investigation(
            investigation_id="INV-20260120-CASE02",
            case_title="Browser History Investigation",
            investigator_name="R. Verma",
            case_description="Chrome downloads analysis",
            case_type="Browser & User Activity Analysis",
            investigation_status="completed",
        )
        # Set explicit historical creation dates to test date-range filtering
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE investigations SET created_at = '2026-01-10T09:00:00.000000Z' WHERE investigation_id = ?",
                (c1.investigation_id,),
            )
            conn.execute(
                "UPDATE investigations SET created_at = '2026-02-15T14:30:00.000000Z' WHERE investigation_id = ?",
                (c2.investigation_id,),
            )

        # Literal '%' search must not behave as a wildcard matching everything
        pct_matches = self.repo.list_investigations(search="100%")
        self.assertEqual([r.investigation_id for r in pct_matches], [c1.investigation_id])

        # Status filter
        completed = self.repo.list_investigations(status="completed")
        self.assertEqual([r.investigation_id for r in completed], [c2.investigation_id])

        # Case type filter
        browser_cases = self.repo.list_investigations(case_type="Browser & User Activity Analysis")
        self.assertEqual([r.investigation_id for r in browser_cases], [c2.investigation_id])

        # Creation date filter
        jan_only = self.repo.list_investigations(date_from="2026-01-01", date_to="2026-01-31")
        self.assertEqual([r.investigation_id for r in jan_only], [c1.investigation_id])

        feb_only = self.repo.list_investigations(date_from="2026-02-01", date_to="2026-02-28")
        self.assertEqual([r.investigation_id for r in feb_only], [c2.investigation_id])

    def test_foreign_key_relationship_and_confirmed_deletion(self) -> None:
        case = self.repo.create_investigation(
            investigation_id="INV-20260301-FKTEST",
            case_title="Foreign Key Integrity Case",
            investigator_name="Analyst FK",
        )
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_files (
                    evidence_id, investigation_id, original_filename, filename, stored_path,
                    artifact_type, evidence_type, file_size_bytes, file_size, sha256_hash,
                    uploaded_at, verification_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "EV-FK-001",
                    case.investigation_id,
                    "History",
                    "History",
                    "data/uploads/History",
                    "chrome_sqlite",
                    "chrome_sqlite",
                    2048,
                    2048,
                    "c" * 64,
                    now,
                    "verified",
                ),
            )

        evidence = self.repo.get_investigation_evidence(case.investigation_id)
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["filename"], "History")
        self.assertEqual(evidence[0]["verification_status"], "verified")

        # Unconfirmed delete must fail
        with self.assertRaises(ValidationError):
            self.repo.delete_investigation(case.investigation_id, confirm_id="WRONG-ID")

        # Confirmed delete removes case and cascades evidence_files while logging deletion
        result = self.repo.delete_investigation(case.investigation_id, confirm_id=case.investigation_id)
        self.assertTrue(result["deleted"])
        with self.assertRaises(InvestigationNotFoundError):
            self.repo.get_investigation(case.investigation_id)

        with self.db.connect() as conn:
            ev_left = conn.execute("SELECT COUNT(*) FROM evidence_files WHERE evidence_id = 'EV-FK-001'").fetchone()[0]
            del_logs = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'investigation_deleted'").fetchone()[0]
        self.assertEqual(ev_left, 0)
        self.assertEqual(del_logs, 1)

    def test_invalid_inputs_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            self.repo.create_investigation(case_title="   ", investigator_name="Analyst")
        with self.assertRaises(ValidationError):
            self.repo.create_investigation(case_title="Valid Title", investigator_name="")
        with self.assertRaises(ValidationError):
            self.repo.create_investigation(
                case_title="Valid Title",
                investigator_name="Analyst",
                investigation_status="invalid_status",
            )
        with self.assertRaises(ValidationError):
            self.repo.create_investigation(
                investigation_id="bad id with spaces!",
                case_title="Valid Title",
                investigator_name="Analyst",
            )
        with self.assertRaises(ValidationError):
            self.repo.list_investigations(date_from="2026/01/01")

    def test_phase2_python_sources_parse_cleanly(self) -> None:
        for rel in (
            "app.py",
            "database/db.py",
            "database/models.py",
            "database/repository.py",
            "database/cli.py",
            "modules/dashboard.py",
            "modules/investigations.py",
        ):
            target = PROJECT_ROOT / rel
            ast.parse(target.read_text(encoding="utf-8"), filename=str(target))


if __name__ == "__main__":
    unittest.main()
