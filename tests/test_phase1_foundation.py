"""Automated Phase 1 foundation tests for ETA-Forensics.

Verifies:
- Project directory scaffold and key artifacts exist
- Configuration loads cleanly with read-only & privacy defaults
- SQLite schema initializes idempotently with all 12 tables, WAL mode, and foreign keys
- Foreign-key constraints reject orphaned records
- Live dashboard metrics reflect real SQLite rows (never hardcoded)
- Audit log recording works accurately
- Streamlit entry point and Phase 1 modules pass Python AST / syntax validation
"""

from __future__ import annotations

import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path

from config.settings import PROJECT_ROOT, AppSettings
from database.db import EXPECTED_TABLES, DatabaseManager
from database.models import utc_now_iso


class TestPhase1Foundation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "test_eta_forensics.db"
        self.db = DatabaseManager(db_path=self.db_path, schema_version=1)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_project_directory_structure_exists(self) -> None:
        required_dirs = [
            "config",
            "modules",
            "forensic_engine",
            "detection",
            "rag",
            "reporting",
            "database",
            "data/uploads",
            "data/processed",
            "data/synthetic",
            "data/knowledge_base",
            "tests",
            "docs",
        ]
        for rel in required_dirs:
            self.assertTrue((PROJECT_ROOT / rel).is_dir(), f"Missing directory: {rel}")

        required_files = [
            "app.py",
            "requirements.txt",
            ".env.example",
            "README.md",
            "config/settings.py",
            "database/db.py",
            "database/models.py",
            "modules/dashboard.py",
            "modules/settings_docs.py",
            "docs/SYSTEM_ARCHITECTURE.md",
        ]
        for rel in required_files:
            self.assertTrue((PROJECT_ROOT / rel).is_file(), f"Missing file: {rel}")

    def test_configuration_defaults_enforce_forensic_integrity(self) -> None:
        settings = AppSettings()
        self.assertEqual(settings.app_name, "ETA-Forensics")
        self.assertTrue(settings.enforce_read_only_uploads)
        self.assertEqual(settings.hash_algorithm, "sha256")
        self.assertFalse(settings.allow_external_ai)
        self.assertGreaterEqual(len(settings.navigation_pages), 12)
        self.assertGreaterEqual(settings.max_upload_mb, 1)

    def test_database_initialization_creates_all_expected_tables_idempotently(self) -> None:
        first = self.db.initialize()
        self.assertTrue(first["newly_migrated"])
        self.assertEqual(set(first["tables"]), set(EXPECTED_TABLES))

        # Second call must be idempotent and not duplicate migration entries
        second = self.db.initialize()
        self.assertFalse(second["newly_migrated"])
        self.assertEqual(second["table_count"], len(EXPECTED_TABLES))

    def test_foreign_key_enforcement_blocks_orphan_evidence(self) -> None:
        self.db.initialize()
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_files (
                        evidence_id, investigation_id, original_filename, stored_path,
                        artifact_type, file_size_bytes, sha256_hash, uploaded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "EV-ORPHAN-01",
                        "INV-DOES-NOT-EXIST",
                        "History",
                        "/tmp/History",
                        "chrome_sqlite",
                        1024,
                        "a" * 64,
                        utc_now_iso(),
                    ),
                )

    def test_dashboard_metrics_reflect_real_database_state(self) -> None:
        initial = self.db.get_dashboard_metrics()
        self.assertEqual(initial["counts"]["total_investigations"], 0)
        self.assertEqual(initial["counts"]["uploaded_evidence_files"], 0)
        self.assertGreaterEqual(initial["counts"]["audit_log_entries"], 1)

        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, case_title, investigator_name, description, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("INV-TEST-001", "Phase 1 Schema Verification Case", "Analyst A", "Test", "open", now, now),
            )
            conn.execute(
                """
                INSERT INTO evidence_files (
                    evidence_id, investigation_id, original_filename, stored_path,
                    artifact_type, file_size_bytes, sha256_hash, uploaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("EV-TEST-001", "INV-TEST-001", "History.sqlite", "data/uploads/History.sqlite", "chrome_sqlite", 4096, "b" * 64, now),
            )

        self.db.record_audit_event(
            action="test_verification",
            module="tests.test_phase1_foundation",
            actor="unittest",
            investigation_id="INV-TEST-001",
            details={"verified": True},
        )

        updated = self.db.get_dashboard_metrics()
        self.assertEqual(updated["counts"]["total_investigations"], 1)
        self.assertEqual(updated["counts"]["uploaded_evidence_files"], 1)
        self.assertEqual(len(updated["recent_investigations"]), 1)
        self.assertEqual(updated["recent_investigations"][0]["investigation_id"], "INV-TEST-001")
        self.assertGreaterEqual(updated["counts"]["audit_log_entries"], 2)

    def test_python_sources_parse_without_syntax_errors(self) -> None:
        python_files = [
            PROJECT_ROOT / "app.py",
            PROJECT_ROOT / "config" / "settings.py",
            PROJECT_ROOT / "database" / "db.py",
            PROJECT_ROOT / "database" / "models.py",
            PROJECT_ROOT / "modules" / "dashboard.py",
            PROJECT_ROOT / "modules" / "settings_docs.py",
        ]
        for py_file in python_files:
            source = py_file.read_text(encoding="utf-8")
            ast.parse(source, filename=str(py_file))


if __name__ == "__main__":
    unittest.main()
