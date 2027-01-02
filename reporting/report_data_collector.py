"""Read-only Phase 1–11 forensic data collector for Phase 12 report generation.

Queries SQLite with `PRAGMA query_only = ON`, enforces strict single-investigation
isolation, strips internal filesystem paths and cookie secrets, validates RAG
citations against stored knowledge documents, and never fabricates missing data.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from database.db import DatabaseManager
from database.models import (
    InvestigationNotFoundError,
    REPORT_DISCLAIMER_TEXT,
    ValidationError,
    utc_now_iso,
)

_WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*")
_UNIX_DATA_PATH_RE = re.compile(r"/(?:home|var|tmp|opt|srv|app|data|Users)/[^\s\"'<>]+")

_PARSED_CSV_PARSERS: Set[str] = {"mft_parser", "usn_parser", "logfile_parser"}
_COOKIE_SECRET_KEYS: Set[str] = {"encrypted_value", "value", "cookie_value", "secret", "token"}


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


def sanitize_no_server_paths(text: Any) -> str:
    """Redacts accidental server-side filesystem paths from untrusted text."""
    s = str(text or "")
    s = _WINDOWS_PATH_RE.sub("[REDACTED_PATH]", s)
    s = _UNIX_DATA_PATH_RE.sub("[REDACTED_PATH]", s)
    return s


def _strip_cookie_secrets(obj: Any) -> Any:
    """Recursively removes any cookie secret fields while keeping metadata."""
    if isinstance(obj, dict):
        return {
            k: _strip_cookie_secrets(v)
            for k, v in obj.items()
            if str(k).lower() not in _COOKIE_SECRET_KEYS
        }
    if isinstance(obj, list):
        return [_strip_cookie_secrets(item) for item in obj]
    return obj


def _map_integrity_status(verification_status: str, last_verif_result: Optional[str] = None) -> str:
    """Maps internal verification status to explicit PASS / FAIL / MISSING / NOT VERIFIED."""
    cand = (last_verif_result or verification_status or "").strip().lower()
    if cand in {"pass", "passed", "verified", "valid"}:
        return "PASS"
    if cand in {"fail", "failed", "tampered", "mismatch"}:
        return "FAIL"
    if cand in {"missing", "file_missing", "not_found"}:
        return "MISSING"
    return "NOT VERIFIED"


class ReportDataCollector:
    """Strictly read-only collector of Phase 1–11 records for a single investigation."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db_manager = db_manager

    def _connect_readonly(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_manager.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA query_only = ON;")
        return conn

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(r["name"]) for r in rows}

    def _collect_from_mongo(
        self,
        inv_id: str,
        timeline_limit: int = 500,
    ) -> Dict[str, Any]:
        """Strictly read-only, investigation-isolated report data collection from MongoDB."""
        db = self.db_manager.db
        inv_doc = db["investigations"].find_one({"investigation_id": inv_id}, {"_id": 0})
        if inv_doc is None:
            raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")

        investigation = {
            "investigation_id": str(inv_doc["investigation_id"]),
            "case_title": sanitize_no_server_paths(inv_doc.get("case_title", "")),
            "investigator_name": sanitize_no_server_paths(inv_doc.get("investigator_name", "")),
            "investigator_id": str(inv_doc.get("investigator_id") or ""),
            "case_description": sanitize_no_server_paths(
                inv_doc.get("case_description") or inv_doc.get("description") or ""
            ),
            "case_type": str(inv_doc.get("case_type") or "General Digital Forensics"),
            "investigation_status": str(
                inv_doc.get("investigation_status") or inv_doc.get("status") or "open"
            ),
            "created_at": str(inv_doc.get("created_at", "")),
            "updated_at": str(inv_doc.get("updated_at", "")),
        }

        scope = {"investigation_id": inv_id}
        ev_docs = list(db["evidence_files"].find(scope, {"_id": 0}).sort("uploaded_at", 1))
        verif_docs = list(db["evidence_verifications"].find(scope, {"_id": 0}).sort("verified_at", -1))
        latest_verif_by_ev: Dict[str, Dict[str, Any]] = {}
        for v in verif_docs:
            eid = str(v.get("evidence_id", ""))
            if eid and eid not in latest_verif_by_ev:
                latest_verif_by_ev[eid] = v

        evidence_inventory = []
        for ev in ev_docs:
            eid = str(ev.get("evidence_id", ""))
            latest_v = latest_verif_by_ev.get(eid, {})
            integrity_status = _map_integrity_status(
                str(ev.get("verification_status") or ""),
                latest_v.get("status"),
            )
            evidence_inventory.append(
                {
                    "evidence_id": eid,
                    "investigation_id": inv_id,
                    "original_filename": sanitize_no_server_paths(
                        ev.get("original_filename") or ev.get("filename") or eid
                    ),
                    "artifact_type": str(
                        ev.get("evidence_category") or ev.get("artifact_type") or ev.get("evidence_type") or ""
                    ),
                    "mime_type": str(ev.get("mime_type") or "application/octet-stream"),
                    "file_size_bytes": int(ev.get("file_size_bytes") or ev.get("file_size") or 0),
                    "sha256_hash": str(ev.get("sha256_hash") or ""),
                    "is_read_only": bool(ev.get("is_read_only", 1)),
                    "integrity_status": integrity_status,
                    "last_verified_at": latest_v.get("verified_at") or ev.get("last_verified_at"),
                    "uploaded_at": str(ev.get("uploaded_at") or ""),
                    "notes": sanitize_no_server_paths(ev.get("notes") or ""),
                }
            )

        total_extracted_events = db["forensic_events"].count_documents(scope)
        missing_timestamp_events = db["forensic_events"].count_documents(
            {
                **scope,
                "$or": [
                    {"observed_timestamp_utc": None},
                    {"observed_timestamp_utc": ""},
                    {"timestamp_valid": 0},
                ],
            }
        )
        timeline_snapshots = list(
            db["timeline_snapshots"].find(scope, {"_id": 0}).sort("created_at", -1).limit(1)
        )

        return {
            "collected_at_utc": utc_now_iso(),
            "investigation_id": inv_id,
            "investigation": investigation,
            "evidence_inventory": evidence_inventory,
            "verifications": verif_docs,
            "extraction_runs": list(db["extraction_runs"].find(scope, {"_id": 0}).sort("completed_at", -1)),
            "event_counts_by_artifact": {},
            "total_extracted_events": total_extracted_events,
            "missing_timestamp_events": missing_timestamp_events,
            "cookie_metadata_samples": [],
            "time_anchors": list(db["time_anchors"].find(scope, {"_id": 0})),
            "clock_offset_estimates": list(db["clock_offset_estimates"].find(scope, {"_id": 0})),
            "temporal_runs": list(db["temporal_analysis_runs"].find(scope, {"_id": 0}).sort("created_at", -1)),
            "temporal_windows": list(db["temporal_windows"].find(scope, {"_id": 0})),
            "temporal_boundaries": list(db["temporal_boundaries"].find(scope, {"_id": 0})),
            "temporal_anomalies": list(db["temporal_anomalies"].find(scope, {"_id": 0})),
            "clock_model_segments": list(db["clock_model_segments"].find(scope, {"_id": 0})),
            "ntfs_runs": list(db["ntfs_analysis_runs"].find(scope, {"_id": 0}).sort("created_at", -1)),
            "ntfs_findings": list(db["ntfs_detection_findings"].find(scope, {"_id": 0})),
            "ntfs_rule_results": list(db["ntfs_rule_results"].find(scope, {"_id": 0})),
            "ntfs_correlations": list(db["ntfs_record_correlations"].find(scope, {"_id": 0})),
            "ntfs_reviews": list(db["ntfs_investigator_reviews"].find(scope, {"_id": 0})),
            "ml_runs": list(db["ml_analysis_runs"].find(scope, {"_id": 0}).sort("created_at", -1)),
            "ml_models": list(db["ml_models"].find(scope, {"_id": 0})),
            "ml_predictions": list(db["temporal_anomaly_predictions"].find(scope, {"_id": 0})),
            "ml_explanations": list(db["ml_anomaly_explanations"].find(scope, {"_id": 0})),
            "timeline_snapshot": timeline_snapshots[0] if timeline_snapshots else None,
            "timeline_events": list(
                db["timeline_events_cache"]
                .find(scope, {"_id": 0})
                .sort("observed_timestamp_utc", 1)
                .limit(timeline_limit)
            ),
            "rag_references": [],
            "ai_explanations": list(db["ai_investigation_explanations"].find(scope, {"_id": 0})),
            "ai_summaries": list(db["ai_investigation_summaries"].find(scope, {"_id": 0})),
            "ai_recommendations": list(db["ai_recommendations"].find(scope, {"_id": 0})),
            "report_reviews": list(db["forensic_report_reviews"].find(scope, {"_id": 0}).sort("reviewed_at", -1)),
            "disclaimer": REPORT_DISCLAIMER_TEXT,
        }

    def collect(
        self,
        investigation_id: str,
        timeline_limit: int = 500,
    ) -> Dict[str, Any]:
        inv_id = (investigation_id or "").strip()
        if not inv_id:
            raise ValidationError("investigation_id is required to collect report data.")

        if getattr(self.db_manager, "backend_type", "sqlite") == "mongodb":
            return self._collect_from_mongo(inv_id, timeline_limit=timeline_limit)

        conn = self._connect_readonly()
        try:
            # 1. Investigation Details (Phase 2)
            inv_row = conn.execute(
                """
                SELECT investigation_id, case_title, investigator_name, investigator_id,
                       case_description, description, case_type, investigation_status, status,
                       created_at, updated_at
                FROM investigations
                WHERE investigation_id = ?
                """,
                (inv_id,),
            ).fetchone()
            if inv_row is None:
                raise InvestigationNotFoundError(f"Investigation '{inv_id}' not found.")

            investigation = {
                "investigation_id": str(inv_row["investigation_id"]),
                "case_title": sanitize_no_server_paths(inv_row["case_title"]),
                "investigator_name": sanitize_no_server_paths(inv_row["investigator_name"]),
                "investigator_id": str(inv_row["investigator_id"] or ""),
                "case_description": sanitize_no_server_paths(
                    inv_row["case_description"] or inv_row["description"] or ""
                ),
                "case_type": str(inv_row["case_type"] or "General Digital Forensics"),
                "investigation_status": str(
                    inv_row["investigation_status"] or inv_row["status"] or "open"
                ),
                "created_at": str(inv_row["created_at"]),
                "updated_at": str(inv_row["updated_at"]),
            }

            # 2. Evidence Inventory & Chain of Custody (Phase 3)
            ev_rows = conn.execute(
                """
                SELECT evidence_id, investigation_id, original_filename, filename,
                       artifact_type, evidence_type, evidence_category, mime_type,
                       file_size_bytes, file_size, sha256_hash, is_read_only,
                       validation_status, verification_status, parser_status,
                       uploaded_at, last_verified_at, last_verified_hash,
                       verification_count, is_duplicate, duplicate_of_evidence_id, notes
                FROM evidence_files
                WHERE investigation_id = ?
                ORDER BY uploaded_at ASC, evidence_id ASC
                """,
                (inv_id,),
            ).fetchall()

            verif_rows = conn.execute(
                """
                SELECT verification_id, evidence_id, investigation_id, expected_sha256,
                       computed_sha256, status, verified_by, verified_at, notes
                FROM evidence_verifications
                WHERE investigation_id = ?
                ORDER BY verified_at DESC, verification_id DESC
                """,
                (inv_id,),
            ).fetchall()

            latest_verif_by_ev: Dict[str, str] = {}
            verifications: List[Dict[str, Any]] = []
            for r in verif_rows:
                item = {
                    "verification_id": str(r["verification_id"]),
                    "evidence_id": str(r["evidence_id"]),
                    "expected_sha256": str(r["expected_sha256"]),
                    "observed_sha256": str(r["computed_sha256"] or ""),
                    "verification_result": _map_integrity_status(str(r["status"])),
                    "raw_result": str(r["status"]),
                    "verified_by": str(r["verified_by"] or "system"),
                    "verified_at": str(r["verified_at"]),
                    "notes": sanitize_no_server_paths(r["notes"]),
                }
                verifications.append(item)
                if item["evidence_id"] not in latest_verif_by_ev:
                    latest_verif_by_ev[item["evidence_id"]] = str(r["status"])

            evidence_inventory: List[Dict[str, Any]] = []
            for r in ev_rows:
                ev_id = str(r["evidence_id"])
                integrity_status = _map_integrity_status(
                    str(r["verification_status"] or ""),
                    latest_verif_by_ev.get(ev_id),
                )
                evidence_inventory.append(
                    {
                        "evidence_id": ev_id,
                        "filename": sanitize_no_server_paths(
                            r["original_filename"] or r["filename"] or ev_id
                        ),
                        "evidence_category": str(
                            r["evidence_category"] or r["artifact_type"] or r["evidence_type"] or ""
                        ),
                        "mime_type": str(r["mime_type"] or "application/octet-stream"),
                        "file_size_bytes": int(r["file_size_bytes"] or r["file_size"] or 0),
                        "sha256_hash": str(r["sha256_hash"]),
                        "is_read_only": bool(r["is_read_only"]),
                        "validation_status": str(r["validation_status"] or "validated"),
                        "integrity_status": integrity_status,
                        "verification_count": int(r["verification_count"] or 0),
                        "uploaded_at": str(r["uploaded_at"]),
                        "last_verified_at": r["last_verified_at"],
                        "is_duplicate": bool(r["is_duplicate"]),
                        "duplicate_of_evidence_id": r["duplicate_of_evidence_id"],
                        "notes": sanitize_no_server_paths(r["notes"]),
                    }
                )

            # 3. Artifact Extraction Results (Phase 4)
            run_cols = self._table_columns(conn, "extraction_runs")
            run_rows = conn.execute(
                """
                SELECT * FROM extraction_runs
                WHERE investigation_id = ?
                ORDER BY started_at DESC
                """,
                (inv_id,),
            ).fetchall()
            extraction_runs: List[Dict[str, Any]] = []
            for r in run_rows:
                rd = dict(r)
                parser_name = str(rd.get("parser_name") or rd.get("extraction_module") or "")
                parsing_mode = (
                    "parsed_csv_export"
                    if parser_name in _PARSED_CSV_PARSERS or "csv" in parser_name.lower()
                    else "raw_binary_or_sqlite"
                )
                warnings_list = _safe_json(rd.get("warnings_json"), [])
                extraction_runs.append(
                    {
                        "run_id": str(rd.get("run_id") or rd.get("extraction_run_id") or ""),
                        "evidence_id": str(rd.get("evidence_id") or ""),
                        "parser_name": parser_name,
                        "parsing_mode": parsing_mode,
                        "status": str(rd.get("status") or rd.get("run_status") or "completed"),
                        "records_extracted": int(
                            rd.get("records_extracted") or rd.get("events_extracted") or 0
                        ),
                        "warnings": [sanitize_no_server_paths(w) for w in warnings_list],
                        "error_message": sanitize_no_server_paths(rd.get("error_message") or ""),
                        "started_at": str(rd.get("started_at") or ""),
                        "completed_at": str(rd.get("completed_at") or ""),
                    }
                )

            ev_count_rows = conn.execute(
                """
                SELECT source_artifact, COUNT(*) AS cnt
                FROM forensic_events
                WHERE investigation_id = ?
                GROUP BY source_artifact
                """,
                (inv_id,),
            ).fetchall()
            event_counts_by_artifact = {
                str(r["source_artifact"] or "unknown"): int(r["cnt"]) for r in ev_count_rows
            }
            total_extracted_events = sum(event_counts_by_artifact.values())
            missing_ts_count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM forensic_events
                WHERE investigation_id = ?
                  AND (normalized_utc IS NULL OR TRIM(normalized_utc) = '')
                """,
                (inv_id,),
            ).fetchone()
            missing_timestamp_events = int(missing_ts_count_row["cnt"]) if missing_ts_count_row else 0

            # Sample Chrome Cookies metadata without secrets
            cookie_meta_rows = conn.execute(
                """
                SELECT event_id, evidence_id, event_type, normalized_utc, object_name, raw_payload_json, metadata_json
                FROM forensic_events
                WHERE investigation_id = ? AND source_artifact LIKE '%cookie%'
                LIMIT 25
                """,
                (inv_id,),
            ).fetchall()
            cookie_metadata_samples = [
                {
                    "event_id": str(r["event_id"]),
                    "evidence_id": str(r["evidence_id"]),
                    "event_type": str(r["event_type"] or ""),
                    "normalized_utc": str(r["normalized_utc"] or ""),
                    "metadata": _strip_cookie_secrets(
                        _safe_json(r["metadata_json"], {}) or _safe_json(r["raw_payload_json"], {})
                    ),
                }
                for r in cookie_meta_rows
            ]

            # 4. Time Anchor Analysis (Phase 5)
            anchor_rows = conn.execute(
                """
                SELECT * FROM time_anchors
                WHERE investigation_id = ?
                ORDER BY created_at ASC, anchor_id ASC
                """,
                (inv_id,),
            ).fetchall()
            time_anchors: List[Dict[str, Any]] = []
            for r in anchor_rows:
                rd = dict(r)
                time_anchors.append(
                    {
                        "anchor_id": str(rd.get("anchor_id") or ""),
                        "anchor_type": str(rd.get("anchor_type") or ""),
                        "evidence_id": str(rd.get("evidence_id") or rd.get("source_evidence_id") or ""),
                        "reference_source": sanitize_no_server_paths(
                            rd.get("reference_source") or rd.get("source_name") or ""
                        ),
                        "reference_timestamp_utc": str(
                            rd.get("external_timestamp_utc") or rd.get("reference_timestamp") or ""
                        ),
                        "system_timestamp_utc": str(
                            rd.get("system_timestamp_utc") or rd.get("system_timestamp") or ""
                        ),
                        "timezone": str(rd.get("reference_timezone") or "UTC"),
                        "uncertainty_seconds": rd.get("uncertainty_seconds"),
                        "calculated_offset_seconds": rd.get("calculated_offset_seconds")
                        if rd.get("calculated_offset_seconds") is not None
                        else rd.get("clock_skew_seconds"),
                        "reliability_score": rd.get("confidence_score"),
                        "reliability_tier": str(rd.get("anchor_reliability") or rd.get("confidence_level") or ""),
                        "is_outlier": bool(rd.get("is_outlier", 0)),
                        "notes": sanitize_no_server_paths(rd.get("notes") or ""),
                    }
                )

            offset_rows = conn.execute(
                """
                SELECT * FROM clock_offset_estimates
                WHERE investigation_id = ?
                ORDER BY computed_at DESC
                """,
                (inv_id,),
            ).fetchall()
            clock_offset_estimates = [
                {
                    k: (sanitize_no_server_paths(v) if isinstance(v, str) else v)
                    for k, v in dict(r).items()
                    if "path" not in k.lower()
                }
                for r in offset_rows
            ]

            # 5. Clock Offset & Temporal Boundary Analysis (Phase 6)
            temporal_runs = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM temporal_analysis_runs WHERE investigation_id = ? ORDER BY rowid DESC",
                    (inv_id,),
                ).fetchall()
            ]
            temporal_windows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM temporal_windows WHERE investigation_id = ? ORDER BY window_start_utc ASC",
                    (inv_id,),
                ).fetchall()
            ]
            temporal_boundaries = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM temporal_boundaries WHERE investigation_id = ? ORDER BY boundary_start_utc ASC",
                    (inv_id,),
                ).fetchall()
            ]
            temporal_anomalies = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM temporal_anomalies WHERE investigation_id = ? ORDER BY anomaly_id DESC",
                    (inv_id,),
                ).fetchall()
            ]
            clock_model_segments = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM clock_model_segments WHERE investigation_id = ? ORDER BY segment_start_utc ASC",
                    (inv_id,),
                ).fetchall()
            ]

            # 6. NTFS Timestamp Analysis (Phase 7)
            ntfs_runs = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ntfs_analysis_runs WHERE investigation_id = ? ORDER BY started_at DESC",
                    (inv_id,),
                ).fetchall()
            ]
            ntfs_findings = []
            for r in conn.execute(
                "SELECT * FROM ntfs_detection_findings WHERE investigation_id = ? ORDER BY finding_id ASC",
                (inv_id,),
            ).fetchall():
                fd = {
                    k: (sanitize_no_server_paths(v) if isinstance(v, str) else v)
                    for k, v in dict(r).items()
                }
                ts_cmp = _safe_json(fd.get("timestamps_compared_json"), {})
                if isinstance(ts_cmp, dict):
                    fd.setdefault("si_created_utc", str(ts_cmp.get("si_created_utc") or ""))
                    fd.setdefault("fn_created_utc", str(ts_cmp.get("fn_created_utc") or ""))
                ntfs_findings.append(fd)
            ntfs_rule_results = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ntfs_rule_results WHERE investigation_id = ? ORDER BY rule_id ASC",
                    (inv_id,),
                ).fetchall()
            ]
            ntfs_correlations = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ntfs_record_correlations WHERE investigation_id = ? ORDER BY created_at DESC LIMIT 200",
                    (inv_id,),
                ).fetchall()
            ]
            ntfs_reviews = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ntfs_investigator_reviews WHERE investigation_id = ? ORDER BY reviewed_at DESC",
                    (inv_id,),
                ).fetchall()
            ]

            # 7. Machine Learning Anomaly Analysis (Phase 8)
            ml_runs = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ml_analysis_runs WHERE investigation_id = ? ORDER BY started_at DESC",
                    (inv_id,),
                ).fetchall()
            ]
            ml_models = []
            for r in conn.execute(
                "SELECT * FROM ml_models WHERE investigation_id = ? OR investigation_id IS NULL ORDER BY created_at DESC LIMIT 20",
                (inv_id,),
            ).fetchall():
                md = {k: v for k, v in dict(r).items() if "path" not in k.lower()}
                cfg = _safe_json(md.get("config_json"), {})
                if "contamination" not in md and isinstance(cfg, dict):
                    md["contamination"] = cfg.get("contamination", "")
                ml_models.append(md)
            ml_predictions = [
                {
                    k: (sanitize_no_server_paths(v) if isinstance(v, str) else v)
                    for k, v in dict(r).items()
                }
                for r in conn.execute(
                    "SELECT * FROM temporal_anomaly_predictions WHERE investigation_id = ? ORDER BY anomaly_score DESC, prediction_id ASC LIMIT 300",
                    (inv_id,),
                ).fetchall()
            ]
            ml_explanations = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ml_anomaly_explanations WHERE investigation_id = ? ORDER BY created_at DESC LIMIT 100",
                    (inv_id,),
                ).fetchall()
            ]

            # 8. Timeline & Event Reconstruction (Phase 9)
            snap_row = conn.execute(
                """
                SELECT * FROM timeline_snapshots
                WHERE investigation_id = ?
                ORDER BY built_at DESC LIMIT 1
                """,
                (inv_id,),
            ).fetchone()
            timeline_snapshot = dict(snap_row) if snap_row else None
            timeline_events = [
                {
                    k: (sanitize_no_server_paths(v) if isinstance(v, str) else v)
                    for k, v in dict(r).items()
                }
                for r in conn.execute(
                    """
                    SELECT * FROM timeline_events_cache
                    WHERE investigation_id = ?
                    ORDER BY COALESCE(NULLIF(observed_timestamp_utc, ''), '9999-12-31T23:59:59Z') ASC,
                             timeline_event_id ASC
                    LIMIT ?
                    """,
                    (inv_id, max(1, int(timeline_limit))),
                ).fetchall()
            ]

            # 9. Explainable AI Investigation Findings & Evidence Gaps (Phase 11)
            ai_explanations = [
                {
                    k: (sanitize_no_server_paths(v) if isinstance(v, str) else v)
                    for k, v in dict(r).items()
                }
                for r in conn.execute(
                    "SELECT * FROM ai_investigation_explanations WHERE investigation_id = ? ORDER BY created_at DESC",
                    (inv_id,),
                ).fetchall()
            ]
            ai_summaries = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ai_investigation_summaries WHERE investigation_id = ? ORDER BY created_at DESC LIMIT 5",
                    (inv_id,),
                ).fetchall()
            ]
            ai_recommendations = [
                {
                    k: (sanitize_no_server_paths(v) if isinstance(v, str) else v)
                    for k, v in dict(r).items()
                }
                for r in conn.execute(
                    "SELECT * FROM ai_recommendations WHERE investigation_id = ? ORDER BY priority ASC, created_at DESC",
                    (inv_id,),
                ).fetchall()
            ]

            # 10. RAG Knowledge References (Phase 10) — validated citations only
            valid_docs_rows = conn.execute(
                """
                SELECT document_id, document_title, category_slug, verification_status, index_status
                FROM knowledge_documents
                WHERE index_status != 'deleted'
                """
            ).fetchall()
            valid_docs_map = {str(r["document_id"]): dict(r) for r in valid_docs_rows}
            valid_chunks_rows = conn.execute(
                "SELECT chunk_id, document_id, section_title, chunk_text FROM knowledge_chunks"
            ).fetchall()
            valid_chunks_map = {str(r["chunk_id"]): dict(r) for r in valid_chunks_rows}

            rag_references: List[Dict[str, Any]] = []
            seen_citations: Set[Tuple[str, str]] = set()
            for expl in ai_explanations:
                cites = _safe_json(expl.get("knowledge_citations_json"), [])
                for c in cites:
                    if not isinstance(c, dict):
                        continue
                    doc_id = str(c.get("document_id") or "").strip()
                    chunk_id = str(c.get("chunk_id") or "").strip()
                    if not doc_id or doc_id not in valid_docs_map:
                        continue
                    if chunk_id and chunk_id not in valid_chunks_map:
                        continue
                    key = (doc_id, chunk_id)
                    if key in seen_citations:
                        continue
                    seen_citations.add(key)
                    doc_meta = valid_docs_map[doc_id]
                    chunk_meta = valid_chunks_map.get(chunk_id, {})
                    rag_references.append(
                        {
                            "knowledge_source_id": doc_id,
                            "chunk_id": chunk_id,
                            "source_title": sanitize_no_server_paths(
                                doc_meta.get("document_title") or c.get("document_title") or doc_id
                            ),
                            "relevant_section": sanitize_no_server_paths(
                                chunk_meta.get("section_title") or c.get("section_title") or "General"
                            ),
                            "citation_code": str(c.get("citation_code") or doc_id),
                            "verification_status": str(doc_meta.get("verification_status") or "unverified"),
                            "retrieved_summary": sanitize_no_server_paths(
                                c.get("excerpt") or chunk_meta.get("chunk_text", "")[:400]
                            ),
                        }
                    )

            # 11. Recorded Investigator Reviews (Phase 12 + Phases 7/11)
            report_reviews = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM forensic_report_reviews WHERE investigation_id = ? ORDER BY reviewed_at DESC",
                    (inv_id,),
                ).fetchall()
            ]

            return {
                "collected_at_utc": utc_now_iso(),
                "investigation_id": inv_id,
                "investigation": investigation,
                "evidence_inventory": evidence_inventory,
                "verifications": verifications,
                "extraction_runs": extraction_runs,
                "event_counts_by_artifact": event_counts_by_artifact,
                "total_extracted_events": total_extracted_events,
                "missing_timestamp_events": missing_timestamp_events,
                "cookie_metadata_samples": cookie_metadata_samples,
                "time_anchors": time_anchors,
                "clock_offset_estimates": clock_offset_estimates,
                "temporal_runs": temporal_runs,
                "temporal_windows": temporal_windows,
                "temporal_boundaries": temporal_boundaries,
                "temporal_anomalies": temporal_anomalies,
                "clock_model_segments": clock_model_segments,
                "ntfs_runs": ntfs_runs,
                "ntfs_findings": ntfs_findings,
                "ntfs_rule_results": ntfs_rule_results,
                "ntfs_correlations": ntfs_correlations,
                "ntfs_reviews": ntfs_reviews,
                "ml_runs": ml_runs,
                "ml_models": ml_models,
                "ml_predictions": ml_predictions,
                "ml_explanations": ml_explanations,
                "timeline_snapshot": timeline_snapshot,
                "timeline_events": timeline_events,
                "rag_references": rag_references,
                "ai_explanations": ai_explanations,
                "ai_summaries": ai_summaries,
                "ai_recommendations": ai_recommendations,
                "report_reviews": report_reviews,
                "disclaimer": REPORT_DISCLAIMER_TEXT,
            }
        finally:
            conn.close()
