"""Automated Phase 3 tests for Evidence Upload, Validation, and SHA-256 Integrity.

Covers:
- All 9 supported evidence categories (Chrome History/Cookies SQLite, EVTX,
  NTFS $MFT/$UsnJrnl/$LogFile parsed CSV, general CSV, JSON, PDF)
- Derived NTFS CSV provenance caveat annotation
- Unsupported extensions, invalid binary/structural content, empty & oversized files
- Multi-file uploads, inventory search/filter/sort, and dashboard summaries
- SHA-256 calculation accuracy & non-destructive PASS verification
- Tampered (modified) file detection (FAIL) and missing file detection (MISSING)
- Duplicate SHA-256 detection and opt-in duplicate registration
- Mandatory Phase 2 investigation association
- Path traversal protection and symlink confinement
- Read-only (0o444) forensic file preservation
- Audit log & verification history persistence
"""

from __future__ import annotations

import ast
import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from config.settings import PROJECT_ROOT
from database.db import EXPECTED_TABLES, DatabaseManager
from database.evidence_repository import EvidenceRepository
from database.models import (
    DuplicateEvidenceError,
    InvestigationNotFoundError,
    PathTraversalError,
    ValidationError,
)
from database.repository import InvestigationRepository
from forensic_engine.evidence_hasher import (
    EVTX_MAGIC,
    ensure_confined_path,
    is_file_read_only,
)


def _make_sqlite_bytes(table_sql: str) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tmp:
        path = Path(tmp.name)
    try:
        conn = sqlite3.connect(str(path))
        conn.executescript(table_sql)
        conn.commit()
        conn.close()
        return path.read_bytes()
    finally:
        path.unlink(missing_ok=True)


class TestPhase3EvidenceUpload(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "phase3_test.db"
        self.upload_dir = self.root / "uploads"
        self.db = DatabaseManager(db_path=self.db_path, schema_version=3)
        self.inv_repo = InvestigationRepository(db=self.db)
        self.ev_repo = EvidenceRepository(
            db=self.db,
            upload_dir=self.upload_dir,
            max_upload_bytes=1024 * 1024,  # 1 MB test cap
        )
        self.case = self.inv_repo.create_investigation(
            investigation_id="INV-20260401-EVCASE",
            case_title="Phase 3 Evidence Custody Case",
            investigator_name="Analyst Integrity",
            case_type="Timestamp Manipulation Investigation",
        )

    def tearDown(self) -> None:
        # Restore write bits inside temp dir so cleanup removes read-only test files cleanly
        if self.upload_dir.exists():
            for p in self.upload_dir.rglob("*"):
                if p.is_file():
                    try:
                        os.chmod(p, 0o600)
                    except OSError:
                        pass
        self._tmp.cleanup()

    def test_all_nine_supported_evidence_formats_upload_and_classify(self) -> None:
        chrome_history = _make_sqlite_bytes(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);"
        )
        chrome_cookies = _make_sqlite_bytes(
            "CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, name TEXT);"
        )
        evtx_bytes = EVTX_MAGIC + b"\x00" * 128
        mft_csv = b"EntryNumber,SequenceNumber,FileName,Created0x10,Created0x30\n42,1,report.docx,2026-01-01T10:00:00Z,2026-01-01T10:00:00Z\n"
        usn_csv = b"EntryNumber,Usn,UpdateTimestamp,UpdateReasons,Name\n42,1024,2026-01-01T10:00:01Z,FileCreate,report.docx\n"
        logfile_csv = b"Lsn,RedoOperation,UndoOperation,TargetName\n100,UpdateResidentValue,Noop,report.docx\n"
        general_csv = b"timestamp,source,message\n2026-01-01T10:00:00Z,sensor,boot\n"
        json_bytes = b'{"artifact": "ntp_log", "events": [{"utc": "2026-01-01T10:00:00Z"}]}'
        pdf_bytes = b"%PDF-1.7\n%Synthetic test PDF header\n%%EOF\n"

        samples = [
            ("History", chrome_history, "chrome_history_sqlite"),
            ("Cookies", chrome_cookies, "chrome_cookies_sqlite"),
            ("Security.evtx", evtx_bytes, "windows_evtx"),
            ("mft_export.csv", mft_csv, "ntfs_mft_csv"),
            ("usnjrnl_export.csv", usn_csv, "ntfs_usn_csv"),
            ("logfile_export.csv", logfile_csv, "ntfs_logfile_csv"),
            ("timeline_notes.csv", general_csv, "general_csv"),
            ("external_ref.json", json_bytes, "json_evidence"),
            ("forensic_paper.pdf", pdf_bytes, "pdf_document"),
        ]

        for filename, payload, expected_category in samples:
            rec = self.ev_repo.register_evidence_from_bytes(
                investigation_id=self.case.investigation_id,
                original_filename=filename,
                content=payload,
                declared_category="auto",
                actor="Analyst Integrity",
            )
            self.assertEqual(rec.evidence_category, expected_category)
            self.assertEqual(rec.sha256_hash, hashlib.sha256(payload).hexdigest())
            self.assertEqual(rec.file_size_bytes, len(payload))
            self.assertTrue(rec.is_read_only)
            self.assertTrue(is_file_read_only(Path(rec.stored_path)))
            if expected_category in {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv"}:
                self.assertTrue(rec.metadata.get("is_derived_csv"))
                self.assertIn("not equivalent to raw", str(rec.metadata.get("provenance_caveat", "")))

        summary = self.ev_repo.get_dashboard_summary()
        self.assertEqual(summary["total_evidence"], 9)
        self.assertEqual(summary["verified_evidence"], 9)
        self.assertEqual(summary["integrity_failures"], 0)
        self.assertEqual(len(summary["by_category"]), 9)

    def test_unsupported_extensions_empty_oversized_and_invalid_content_rejected(self) -> None:
        # Unsupported extension
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "payload.exe", b"MZ\x90\x00"
            )
        # Empty file
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "empty.json", b""
            )
        # Oversized (> 1 MB test limit)
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "large.pdf", b"%PDF-1.7\n" + b"A" * (1024 * 1024 + 10)
            )
        # Fake EVTX signature
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "fake.evtx", b"NOT_AN_EVTX_FILE"
            )
        # Fake PDF signature
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "fake.pdf", b"Plain text masquerading as PDF"
            )
        # Invalid JSON
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "broken.json", b"{not valid json"
            )
        # Binary NUL bytes disguised as CSV
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "binary.csv", b"col1,col2\x00\x01\x02"
            )
        # SQLite missing Chrome tables
        unrelated_sqlite = _make_sqlite_bytes("CREATE TABLE notes (id INTEGER, body TEXT);")
        with self.assertRaises(ValidationError):
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "random.sqlite", unrelated_sqlite
            )

    def test_investigation_association_is_required(self) -> None:
        with self.assertRaises(InvestigationNotFoundError):
            self.ev_repo.register_evidence_from_bytes(
                investigation_id="INV-20260401-NOPE99",
                original_filename="artifact.json",
                content=b'{"ok": true}',
            )

    def test_duplicate_evidence_detection_and_opt_in_registration(self) -> None:
        payload = b'{"source": "ntp", "offset_sec": -14.2}'
        first = self.ev_repo.register_evidence_from_bytes(
            self.case.investigation_id, "ntp_capture.json", payload
        )
        with self.assertRaises(DuplicateEvidenceError) as ctx:
            self.ev_repo.register_evidence_from_bytes(
                self.case.investigation_id, "ntp_capture_copy.json", payload, allow_duplicate=False
            )
        self.assertEqual(ctx.exception.existing_evidence_id, first.evidence_id)

        second = self.ev_repo.register_evidence_from_bytes(
            self.case.investigation_id, "ntp_capture_copy.json", payload, allow_duplicate=True
        )
        self.assertTrue(second.is_duplicate)
        self.assertEqual(second.duplicate_of_evidence_id, first.evidence_id)

    def test_sha256_verification_pass_tamper_fail_and_missing_detection(self) -> None:
        payload = b'{"event": "clock_sync", "utc": "2026-04-01T12:00:00Z"}'
        rec = self.ev_repo.register_evidence_from_bytes(
            self.case.investigation_id, "sync.json", payload
        )
        stored = Path(rec.stored_path)

        # 1. Verify intact read-only file -> PASS
        pass_res = self.ev_repo.verify_evidence(rec.evidence_id, actor="Verifier A")
        self.assertEqual(pass_res["verification"]["status"], "PASS")
        self.assertEqual(
            pass_res["verification"]["original_sha256"],
            pass_res["verification"]["current_sha256"],
        )

        # 2. Simulate external tampering by forcibly modifying file on disk -> FAIL
        os.chmod(stored, 0o600)
        stored.write_bytes(payload + b" TAMPERED")
        fail_res = self.ev_repo.verify_evidence(rec.evidence_id, actor="Verifier B")
        self.assertEqual(fail_res["verification"]["status"], "FAIL")
        self.assertNotEqual(
            fail_res["verification"]["original_sha256"],
            fail_res["verification"]["current_sha256"],
        )
        self.assertEqual(fail_res["evidence"]["verification_status"], "failed")

        # 3. Simulate missing file on disk -> MISSING
        stored.unlink()
        missing_res = self.ev_repo.verify_evidence(rec.evidence_id, actor="Verifier C")
        self.assertEqual(missing_res["verification"]["status"], "MISSING")
        self.assertEqual(missing_res["evidence"]["verification_status"], "missing")

        # Verify full verification history & audit logs recorded
        history = self.ev_repo.get_verification_history(rec.evidence_id)
        self.assertEqual([h.status for h in history], ["MISSING", "FAIL", "PASS", "PASS"])

        audits = self.inv_repo.get_investigation_audit_logs(self.case.investigation_id)
        actions = [a.action for a in audits]
        self.assertIn("evidence_uploaded", actions)
        self.assertIn("evidence_verified_pass", actions)
        self.assertIn("evidence_verified_fail", actions)

    def test_path_traversal_and_confinement_blocked(self) -> None:
        for bad_name in ("../../etc/passwd", "../evil.json", "subdir/file.json", "nested\\file.csv"):
            with self.assertRaises(PathTraversalError):
                self.ev_repo.register_evidence_from_bytes(
                    self.case.investigation_id, bad_name, b'{"test": 1}'
                )

        with self.assertRaises(PathTraversalError):
            ensure_confined_path(self.upload_dir, self.upload_dir.parent / "outside.txt")

    def test_inventory_search_filter_sort_and_download_resolution(self) -> None:
        self.ev_repo.register_evidence_from_bytes(
            self.case.investigation_id, "alpha.json", b'{"a": 1}'
        )
        b_rec = self.ev_repo.register_evidence_from_bytes(
            self.case.investigation_id, "beta_report.pdf", b"%PDF-1.7\n1234567890\n%%EOF\n"
        )

        only_pdf = self.ev_repo.list_evidence(category="pdf_document")
        self.assertEqual([r.evidence_id for r in only_pdf], [b_rec.evidence_id])

        by_hash = self.ev_repo.list_evidence(search=b_rec.sha256_hash[:12])
        self.assertEqual([r.evidence_id for r in by_hash], [b_rec.evidence_id])

        sorted_asc = self.ev_repo.list_evidence(sort_by="filename", sort_dir="asc")
        self.assertEqual([r.original_filename for r in sorted_asc], ["alpha.json", "beta_report.pdf"])

        dl_path, dl_name, dl_mime = self.ev_repo.resolve_download_target(b_rec.evidence_id)
        self.assertTrue(dl_path.is_file())
        self.assertEqual(dl_name, "beta_report.pdf")
        self.assertEqual(dl_mime, "application/pdf")

    def test_phase3_schema_and_python_sources_valid(self) -> None:
        info = self.db.initialize()
        self.assertEqual(set(info["tables"]), set(EXPECTED_TABLES))
        for rel in (
            "forensic_engine/evidence_hasher.py",
            "database/evidence_repository.py",
            "database/evidence_cli.py",
            "modules/evidence_upload.py",
            "app.py",
        ):
            target = PROJECT_ROOT / rel
            ast.parse(target.read_text(encoding="utf-8"), filename=str(target))


if __name__ == "__main__":
    unittest.main()
