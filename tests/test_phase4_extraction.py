"""Phase 4 Automated Verification Suite — Artifact Extraction & Unified Normalization.

Tests Chrome SQLite, Windows EVTX, NTFS $MFT CSV, NTFS $UsnJrnl CSV, and
NTFS $LogFile CSV extraction using synthetic fixtures only, verifying UTC
timestamp normalization, $SI vs $FN preservation, BASIC_INFO_CHANGE detection,
read-only SHA-256 integrity preservation, safe v3->v4 migration, and audit logs.
"""

from __future__ import annotations

import ast
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from database.db import EXPECTED_TABLES, DatabaseManager
from database.event_repository import EventRepository
from database.evidence_repository import EvidenceRepository
from database.repository import InvestigationRepository
from forensic_engine.chrome_parser import parse_chrome_sqlite
from forensic_engine.event_normalizer import (
    chrome_webkit_to_utc,
    normalize_timestamp,
    windows_filetime_to_utc,
)
from forensic_engine.evidence_hasher import compute_file_sha256
from forensic_engine.evtx_parser import parse_evtx_event_xml, parse_evtx_file
from forensic_engine.logfile_parser import parse_logfile_csv
from forensic_engine.mft_parser import parse_mft_csv
from forensic_engine.usn_parser import parse_usn_csv

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _build_synthetic_chrome_history(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(
            """
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url TEXT NOT NULL,
                title TEXT,
                visit_count INTEGER DEFAULT 0,
                typed_count INTEGER DEFAULT 0,
                last_visit_time INTEGER NOT NULL,
                hidden INTEGER DEFAULT 0
            );
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER NOT NULL,
                visit_time INTEGER NOT NULL,
                from_visit INTEGER,
                transition INTEGER DEFAULT 0,
                visit_duration INTEGER DEFAULT 0
            );
            CREATE TABLE downloads (
                id INTEGER PRIMARY KEY,
                current_path TEXT,
                target_path TEXT,
                start_time INTEGER NOT NULL,
                end_time INTEGER,
                received_bytes INTEGER,
                total_bytes INTEGER,
                state INTEGER,
                danger_type INTEGER,
                tab_url TEXT,
                tab_referrer_url TEXT,
                referrer TEXT,
                site_url TEXT,
                mime_type TEXT
            );
            CREATE TABLE downloads_url_chains (
                id INTEGER NOT NULL,
                chain_index INTEGER NOT NULL,
                url TEXT NOT NULL
            );
            INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time)
            VALUES
                (1, 'https://example.org/research', 'Forensic Research Portal', 3, 1, 13360000000000000),
                (2, 'https://example.org/report.pdf', 'Artifact Sample Download', 1, 0, 13360000120000000);
            INSERT INTO visits (id, url, visit_time, from_visit, transition, visit_duration)
            VALUES
                (10, 1, 13360000000000000, 0, 805306368, 45000000),
                (11, 2, 13360000120000000, 10, 805306368, 12000000);
            INSERT INTO downloads (
                id, current_path, target_path, start_time, end_time,
                received_bytes, total_bytes, state, danger_type,
                tab_url, tab_referrer_url, referrer, site_url, mime_type
            ) VALUES (
                100,
                'C:\\Users\\analyst\\Downloads\\report.pdf.crdownload',
                'C:\\Users\\analyst\\Downloads\\report.pdf',
                13360000125000000,
                13360000135000000,
                4096,
                4096,
                1,
                0,
                'https://example.org/research',
                'https://example.org/',
                'https://example.org/research',
                'https://example.org',
                'application/pdf'
            );
            INSERT INTO downloads_url_chains (id, chain_index, url)
            VALUES
                (100, 0, 'https://example.org/redirect'),
                (100, 1, 'https://example.org/report.pdf');
            """
        )
        conn.commit()
    finally:
        conn.close()


def _build_synthetic_chrome_cookies(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(
            """
            CREATE TABLE cookies (
                creation_utc INTEGER NOT NULL,
                host_key TEXT NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                encrypted_value BLOB,
                path TEXT NOT NULL,
                last_access_utc INTEGER NOT NULL,
                is_secure INTEGER NOT NULL,
                is_httponly INTEGER NOT NULL
            );
            INSERT INTO cookies VALUES (
                13360000000000000,
                '.example.org',
                'session_id',
                'SHOULD_NOT_BE_EXTRACTED',
                X'DEADBEEF',
                '/',
                13360000060000000,
                1,
                1
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _pack_evtx_record(record_id: int, filetime: int, payload: bytes) -> bytes:
    # EVTX record: magic(4) + size(4) + record_id(8) + filetime(8) + payload + size_copy(4)
    total_size = 24 + len(payload) + 4
    return (
        b"\x2a\x2a\x00\x00"
        + struct.pack("<IQQ", total_size, record_id, filetime)
        + payload
        + struct.pack("<I", total_size)
    )


def _build_synthetic_evtx_bytes() -> bytes:
    file_header = bytearray(4096)
    file_header[0:8] = b"ElfFile\x00"

    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"

    xml_time_change = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
        "<EventID>4616</EventID>"
        "<Level>0</Level>"
        '<TimeCreated SystemTime="2024-05-12T15:10:00.1234567Z"/>'
        "<EventRecordID>501</EventRecordID>"
        "<Channel>Security</Channel>"
        "<Computer>LAB-WIN11</Computer>"
        '<Security UserID="S-1-5-21-1001"/>'
        "</System>"
        "<EventData>"
        '<Data Name="SubjectUserName">analyst</Data>'
        '<Data Name="PreviousTime">2024-05-12T15:10:00.0000000Z</Data>'
        '<Data Name="NewTime">2024-05-12T14:10:00.0000000Z</Data>'
        '<Data Name="ProcessName">C:\\Windows\\System32\\timedate.cpl</Data>'
        "</EventData>"
        "</Event>"
    ).encode("utf-8")

    xml_regular = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Application Error"/>'
        "<EventID>1000</EventID>"
        "<Level>2</Level>"
        '<TimeCreated SystemTime="2024-05-12T15:15:00.000000Z"/>'
        "<EventRecordID>502</EventRecordID>"
        "<Channel>Application</Channel>"
        "<Computer>LAB-WIN11</Computer>"
        "</System>"
        "<EventData>"
        '<Data Name="AppName">notepad.exe</Data>'
        "</EventData>"
        "</Event>"
    ).encode("utf-8")

    # Record 3 simulates compressed BinXML payload (non-XML binary bytes)
    binxml_payload = b"\x0f\x01\x01\x00\x0c\x01\x00\x00BINXML_SAMPLE"

    rec1 = _pack_evtx_record(501, 133600002001234567, xml_time_change)
    rec2 = _pack_evtx_record(502, 133600005000000000, xml_regular)
    rec3 = _pack_evtx_record(503, 133600008000000000, binxml_payload)

    cursor = 512
    for rec in (rec1, rec2, rec3):
        chunk[cursor : cursor + len(rec)] = rec
        cursor += len(rec)

    return bytes(file_header) + bytes(chunk)


class Phase4ArtifactExtractionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "phase4_test.db"
        self.upload_dir = self.root / "uploads"
        self.db = DatabaseManager(db_path=self.db_path, schema_version=4)
        self.db.initialize()
        self.inv_repo = InvestigationRepository(db=self.db)
        self.ev_repo = EvidenceRepository(db=self.db, upload_dir=self.upload_dir)
        self.event_repo = EventRepository(db=self.db, upload_dir=self.upload_dir)

        self.case = self.inv_repo.create_investigation(
            case_title="Phase 4 Synthetic Extraction Case",
            investigator_name="Dr. Forensic Tester",
            case_type="Timestamp Manipulation Investigation",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_timestamp_normalization_chrome_filetime_iso_and_errors(self) -> None:
        # 13360000000000000 microseconds since 1601-01-01 == 2024-05-12T15:06:40.000000Z
        chrome_res = chrome_webkit_to_utc(13360000000000000)
        self.assertEqual(chrome_res.extraction_status, "parsed")
        self.assertEqual(chrome_res.normalized_timestamp_utc, "2024-05-12T15:06:40.000000Z")
        self.assertEqual(chrome_res.original_timestamp, "13360000000000000")

        filetime_res = windows_filetime_to_utc(133600000000000000)
        self.assertEqual(filetime_res.extraction_status, "parsed")
        self.assertEqual(filetime_res.normalized_timestamp_utc, "2024-05-12T15:06:40.000000Z")

        iso_offset = normalize_timestamp("2024-05-12T20:36:40.1234567+05:30", "iso8601")
        self.assertEqual(iso_offset.extraction_status, "parsed")
        self.assertEqual(iso_offset.normalized_timestamp_utc, "2024-05-12T15:06:40.123456Z")
        self.assertEqual(iso_offset.original_timestamp, "2024-05-12T20:36:40.1234567+05:30")

        zero_chrome = chrome_webkit_to_utc(0)
        self.assertEqual(zero_chrome.extraction_status, "timestamp_error")
        self.assertEqual(zero_chrome.normalized_timestamp_utc, "")
        self.assertIsNotNone(zero_chrome.warning)

        bad_str = normalize_timestamp("not-a-timestamp", "csv_datetime")
        self.assertEqual(bad_str.extraction_status, "timestamp_error")
        self.assertEqual(bad_str.original_timestamp, "not-a-timestamp")
        self.assertIsNotNone(bad_str.warning)

    def test_chrome_history_downloads_and_cookies_extraction_readonly(self) -> None:
        hist_src = self.root / "History"
        _build_synthetic_chrome_history(hist_src)
        ev_hist = self.ev_repo.register_evidence_from_path(
            investigation_id=self.case.investigation_id,
            source_path=hist_src,
            original_filename="History",
            declared_category="chrome_history_sqlite",
        )
        outcome = self.event_repo.run_extraction(
            investigation_id=self.case.investigation_id,
            evidence_id=ev_hist.evidence_id,
            parser_choice="auto",
        )
        run = outcome["run"]
        self.assertEqual(run["status"], "completed")
        self.assertTrue(run["integrity_preserved"])
        self.assertEqual(run["sha256_before"], ev_hist.sha256_hash)
        self.assertEqual(run["sha256_after"], ev_hist.sha256_hash)
        # 2 urls + 2 visits + 1 download start + 1 download end = 6 events
        self.assertEqual(run["events_extracted"], 6)

        listing = self.event_repo.list_events(evidence_id=ev_hist.evidence_id)
        event_types = {e["event_type"] for e in listing["events"]}
        self.assertEqual(
            event_types,
            {"chrome_url_last_visit", "chrome_browser_visit", "chrome_download_start", "chrome_download_complete"},
        )
        visit_2 = next(e for e in listing["events"] if e["source_record_id"] == "visits:11")
        self.assertEqual(visit_2["metadata"]["referrer_url"], "https://example.org/research")
        dl_start = next(e for e in listing["events"] if e["event_type"] == "chrome_download_start")
        self.assertEqual(len(dl_start["metadata"]["url_chain"]), 2)

        # Cookies database extraction omits raw values
        cookies_src = self.root / "Cookies"
        _build_synthetic_chrome_cookies(cookies_src)
        ev_cook = self.ev_repo.register_evidence_from_path(
            investigation_id=self.case.investigation_id,
            source_path=cookies_src,
            original_filename="Cookies",
            declared_category="chrome_cookies_sqlite",
        )
        cook_out = self.event_repo.run_extraction(
            investigation_id=self.case.investigation_id,
            evidence_id=ev_cook.evidence_id,
        )
        self.assertEqual(cook_out["run"]["events_extracted"], 2)
        self.assertNotIn("SHOULD_NOT_BE_EXTRACTED", str(cook_out["events_preview"]))

    def test_evtx_xml_time_change_binxml_fallback_and_malformed(self) -> None:
        evtx_bytes = _build_synthetic_evtx_bytes()
        ev_evtx = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.case.investigation_id,
            original_filename="Security.evtx",
            content=evtx_bytes,
            declared_category="windows_evtx",
        )
        outcome = self.event_repo.run_extraction(
            investigation_id=self.case.investigation_id,
            evidence_id=ev_evtx.evidence_id,
            parser_choice="evtx_parser",
        )
        run = outcome["run"]
        self.assertEqual(run["events_extracted"], 3)
        self.assertTrue(run["integrity_preserved"])
        # BinXML record triggers transparent runtime warning when python-evtx is absent
        self.assertGreaterEqual(run["warnings_count"], 1)

        events = self.event_repo.list_events(evidence_id=ev_evtx.evidence_id)["events"]
        ev_4616 = next(e for e in events if e["source_record_id"] == "evtx:501")
        self.assertEqual(ev_4616["event_type"], "evtx_system_time_change")
        self.assertTrue(ev_4616["metadata"]["system_time_change_indicator"])
        self.assertEqual(ev_4616["metadata"]["computer_name"], "LAB-WIN11")
        self.assertEqual(ev_4616["metadata"]["user_info"], "S-1-5-21-1001")
        self.assertEqual(ev_4616["metadata"]["event_message"], "")
        self.assertFalse(ev_4616["metadata"]["message_available"])

        ev_1000 = next(e for e in events if e["source_record_id"] == "evtx:502")
        self.assertEqual(ev_1000["event_type"], "evtx_event")
        self.assertFalse(ev_1000["metadata"]["system_time_change_indicator"])

        # Malformed EVTX handled gracefully
        bad_evtx = self.root / "corrupt.evtx"
        bad_evtx.write_bytes(b"NOT_AN_EVTX_FILE_CONTENT")
        bad_res = parse_evtx_file(bad_evtx)
        self.assertGreater(len(bad_res.errors), 0)

        # XXE / DOCTYPE rejected
        with self.assertRaises(ValueError):
            parse_evtx_event_xml("<!DOCTYPE foo [<!ENTITY xxe 'bad'>]><Event/>")

    def test_mft_csv_preserves_si_vs_fn_distinction(self) -> None:
        mft_csv = (
            "EntryNumber,SequenceNumber,ParentEntryNumber,ParentPath,FileName,InUse,IsDirectory,FileSize,"
            "Created0x10,LastModified0x10,LastRecordChange0x10,LastAccess0x10,"
            "Created0x30,LastModified0x30,LastRecordChange0x30,LastAccess0x30,UsecZeros\n"
            "4120,2,5,.\\Users\\analyst\\Desktop,payload.docx,True,False,12288,"
            "2023-01-01 00:00:00.0000000,2023-01-01 00:00:00.0000000,2024-05-12 15:20:00.1234567,2024-05-12 15:20:00.1234567,"
            "2024-05-12 15:18:10.5000000,2024-05-12 15:18:10.5000000,2024-05-12 15:18:10.5000000,2024-05-12 15:18:10.5000000,True\n"
            "4121,1,5,.\\Users\\analyst\\Desktop,bad_ts.txt,True,False,128,"
            "CORRUPT_DATE,,,,,,,\n"
        ).encode("utf-8")

        ev_mft = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.case.investigation_id,
            original_filename="MFTECmd_MFT_Output.csv",
            content=mft_csv,
            declared_category="ntfs_mft_csv",
        )
        outcome = self.event_repo.run_extraction(
            investigation_id=self.case.investigation_id,
            evidence_id=ev_mft.evidence_id,
        )
        run = outcome["run"]
        # 8 timestamps from row 1 + 1 corrupt timestamp preserved from row 2 = 9 events
        self.assertEqual(run["events_extracted"], 9)
        self.assertEqual(run["status"], "completed_with_warnings")
        self.assertTrue(run["integrity_preserved"])

        events = self.event_repo.list_events(evidence_id=ev_mft.evidence_id)["events"]
        ts_types = {e["timestamp_type"] for e in events}
        self.assertTrue({"$SI_CREATED", "$SI_MODIFIED", "$FN_CREATED", "$FN_MODIFIED"}.issubset(ts_types))

        si_created = next(e for e in events if e["object_name"] == "payload.docx" and e["timestamp_type"] == "$SI_CREATED")
        fn_created = next(e for e in events if e["object_name"] == "payload.docx" and e["timestamp_type"] == "$FN_CREATED")
        self.assertEqual(si_created["metadata"]["attribute_group"], "$STANDARD_INFORMATION")
        self.assertEqual(fn_created["metadata"]["attribute_group"], "$FILE_NAME")
        self.assertNotEqual(si_created["normalized_timestamp_utc"], fn_created["normalized_timestamp_utc"])
        self.assertFalse(si_created["metadata"]["raw_binary_mft_parsed"])

        corrupt_ev = next(e for e in events if e["object_name"] == "bad_ts.txt")
        self.assertEqual(corrupt_ev["extraction_status"], "timestamp_error")
        self.assertEqual(corrupt_ev["original_timestamp"], "CORRUPT_DATE")

    def test_usn_csv_basic_info_change_detection(self) -> None:
        usn_csv = (
            "Name,Extension,EntryNumber,SequenceNumber,ParentEntryNumber,ParentSequenceNumber,"
            "ParentPath,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,FileAttributes,SourceInfo\n"
            "payload.docx,.docx,4120,2,5,5,.\\Users\\analyst\\Desktop,900100,"
            "2024-05-12 15:18:10.5000000,FILE_CREATE|DATA_EXTEND|CLOSE,ARCHIVE,0\n"
            "payload.docx,.docx,4120,2,5,5,.\\Users\\analyst\\Desktop,900250,"
            "2024-05-12 15:20:00.1234567,BASIC_INFO_CHANGE|CLOSE,ARCHIVE,0\n"
        ).encode("utf-8")

        ev_usn = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.case.investigation_id,
            original_filename="UsnJrnl_J_Export.csv",
            content=usn_csv,
            declared_category="ntfs_usn_csv",
        )
        outcome = self.event_repo.run_extraction(
            investigation_id=self.case.investigation_id,
            evidence_id=ev_usn.evidence_id,
        )
        self.assertEqual(outcome["run"]["status"], "completed")
        self.assertEqual(outcome["run"]["events_extracted"], 2)
        self.assertEqual(outcome["parser_metadata"]["basic_info_change_count"], 1)

        events = self.event_repo.list_events(evidence_id=ev_usn.evidence_id)["events"]
        bic_ev = next(e for e in events if e["source_record_id"] == "usn:900250")
        normal_ev = next(e for e in events if e["source_record_id"] == "usn:900100")
        self.assertEqual(bic_ev["event_type"], "usn_basic_info_change")
        self.assertTrue(bic_ev["metadata"]["basic_info_change_indicator"])
        self.assertFalse(normal_ev["metadata"]["basic_info_change_indicator"])
        self.assertFalse(bic_ev["metadata"]["raw_binary_usn_parsed"])

    def test_logfile_csv_mft_and_timestamp_indicators(self) -> None:
        logfile_csv = (
            "Lsn,TransactionId,Timestamp,RedoOperation,UndoOperation,FileReference,FileName,AttributeType,RedoData\n"
            "55001,TX-10,2024-05-12 15:18:10.5000000,InitializeFileRecordSegment,DeallocateFileRecordSegment,4120,payload.docx,$MFT,alloc\n"
            "55002,TX-11,2024-05-12 15:20:00.1234567,UpdateResidentValue,UpdateResidentValue,4120,payload.docx,$STANDARD_INFORMATION,0x10 timestamp update\n"
            "55003,TX-12,2024-05-12 15:21:00.0000000,CommitTransaction,Noop,0,,None,commit\n"
        ).encode("utf-8")

        ev_log = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.case.investigation_id,
            original_filename="LogFile_Parsed.csv",
            content=logfile_csv,
            declared_category="ntfs_logfile_csv",
        )
        outcome = self.event_repo.run_extraction(
            investigation_id=self.case.investigation_id,
            evidence_id=ev_log.evidence_id,
        )
        self.assertEqual(outcome["run"]["status"], "completed")
        self.assertEqual(outcome["run"]["events_extracted"], 3)
        self.assertEqual(outcome["parser_metadata"]["mft_operations_detected"], 2)
        self.assertEqual(outcome["parser_metadata"]["timestamp_modification_indicators"], 1)
        self.assertFalse(outcome["parser_metadata"]["raw_binary_logfile_parsed"])

        events = self.event_repo.list_events(evidence_id=ev_log.evidence_id)["events"]
        ts_ev = next(e for e in events if e["source_record_id"] == "logfile:55002")
        self.assertEqual(ts_ev["event_type"], "logfile_timestamp_update_indicator")
        self.assertTrue(ts_ev["metadata"]["is_timestamp_modification_indicator"])
        self.assertFalse(ts_ev["metadata"]["raw_binary_logfile_parsed"])

    def test_empty_and_malformed_inputs_graceful_handling(self) -> None:
        empty_file = self.root / "empty.csv"
        empty_file.write_bytes(b"")
        self.assertGreater(len(parse_mft_csv(empty_file).errors), 0)
        self.assertGreater(len(parse_usn_csv(empty_file).errors), 0)
        self.assertGreater(len(parse_logfile_csv(empty_file).errors), 0)
        self.assertGreater(len(parse_chrome_sqlite(empty_file).errors), 0)
        self.assertGreater(len(parse_evtx_file(empty_file).errors), 0)

        header_only_mft = self.root / "header_only_mft.csv"
        header_only_mft.write_text("EntryNumber,FileName,Created0x10,Created0x30\n", encoding="utf-8")
        ho_res = parse_mft_csv(header_only_mft)
        self.assertEqual(len(ho_res.errors), 0)
        self.assertEqual(len(ho_res.raw_events), 0)
        self.assertGreater(len(ho_res.warnings), 0)

    def test_re_extraction_replaces_events_and_tampering_aborts(self) -> None:
        usn_csv = (
            "Name,EntryNumber,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons\n"
            "alpha.txt,10,1001,2024-05-12 10:00:00,FILE_CREATE\n"
        ).encode("utf-8")
        ev = self.ev_repo.register_evidence_from_bytes(
            investigation_id=self.case.investigation_id,
            original_filename="usn_retest.csv",
            content=usn_csv,
            declared_category="ntfs_usn_csv",
        )
        out1 = self.event_repo.run_extraction(self.case.investigation_id, ev.evidence_id)
        out2 = self.event_repo.run_extraction(self.case.investigation_id, ev.evidence_id)
        self.assertNotEqual(out1["run"]["run_id"], out2["run"]["run_id"])
        # Re-extraction replaces prior events for same evidence_id (1 event, 2 runs)
        self.assertEqual(self.event_repo.list_events(evidence_id=ev.evidence_id)["total_count"], 1)
        self.assertEqual(len(self.event_repo.list_extraction_runs(evidence_id=ev.evidence_id)), 2)

        # Verify audit log recorded extraction runs
        with self.db.connect() as conn:
            audit_cnt = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE investigation_id = ? AND action = 'artifact_extraction_completed'",
                (self.case.investigation_id,),
            ).fetchone()[0]
        self.assertEqual(audit_cnt, 2)

        # Simulate out-of-band file tampering -> extraction must abort and mark verification failed
        stored = Path(ev.stored_path)
        stored.chmod(0o600)
        stored.write_bytes(usn_csv + b"TAMPERED\n")
        stored.chmod(0o444)

        tamper_out = self.event_repo.run_extraction(self.case.investigation_id, ev.evidence_id)
        self.assertEqual(tamper_out["run"]["status"], "failed")
        self.assertFalse(tamper_out["run"]["integrity_preserved"])
        self.assertNotEqual(compute_file_sha256(stored), ev.sha256_hash)
        self.assertEqual(self.ev_repo.get_evidence(ev.evidence_id).verification_status, "failed")

    def test_v3_to_v4_safe_migration_and_ast_syntax(self) -> None:
        v3_db = self.root / "v3_upgrade.db"
        conn = sqlite3.connect(str(v3_db))
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE investigations (
                investigation_id TEXT PRIMARY KEY, case_title TEXT NOT NULL, investigator_name TEXT NOT NULL,
                investigator_id TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
                case_description TEXT NOT NULL DEFAULT '', case_type TEXT NOT NULL DEFAULT 'General Digital Forensics',
                status TEXT NOT NULL DEFAULT 'open', investigation_status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE forensic_events (
                event_id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
                source_artifact TEXT NOT NULL, event_type TEXT NOT NULL, object_path TEXT NOT NULL DEFAULT '',
                original_timestamp TEXT NOT NULL, normalized_utc TEXT NOT NULL, estimated_utc TEXT,
                timezone_info TEXT NOT NULL DEFAULT 'UTC', timestamp_type TEXT NOT NULL,
                extraction_method TEXT NOT NULL, parser_status TEXT NOT NULL DEFAULT 'parsed',
                evidence_reference TEXT NOT NULL DEFAULT '', raw_payload_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            INSERT INTO schema_migrations VALUES (3, 'v3 baseline', '2026-01-01T00:00:00Z');
            """
        )
        conn.commit()
        conn.close()

        mgr = DatabaseManager(db_path=v3_db, schema_version=4)
        res = mgr.initialize()
        self.assertTrue(res["newly_migrated"])
        self.assertEqual(res["table_count"], len(EXPECTED_TABLES))
        self.assertIn("extraction_runs", res["tables"])

        with mgr.connect() as check_conn:
            fe_cols = {r["name"] for r in check_conn.execute("PRAGMA table_info(forensic_events)").fetchall()}
        for required_col in (
            "extraction_run_id",
            "object_name",
            "normalized_timestamp_utc",
            "timezone_assumption",
            "source_record_id",
            "extraction_status",
            "metadata_json",
            "extracted_at",
        ):
            self.assertIn(required_col, fe_cols)

        for rel_path in (
            "forensic_engine/event_normalizer.py",
            "forensic_engine/chrome_parser.py",
            "forensic_engine/evtx_parser.py",
            "forensic_engine/mft_parser.py",
            "forensic_engine/usn_parser.py",
            "forensic_engine/logfile_parser.py",
            "database/event_repository.py",
            "database/extraction_cli.py",
            "modules/artifact_extraction.py",
            "app.py",
        ):
            src = (PROJECT_ROOT / rel_path).read_text(encoding="utf-8")
            ast.parse(src, filename=rel_path)


if __name__ == "__main__":
    unittest.main()
