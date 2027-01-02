"""Controlled, repeatable, read-only SQLite-to-MongoDB migration utility.

Reads from the existing SQLite v12 database in strict read-only URI mode,
maps all 53 tables to MongoDB collections, preserves identifiers, timestamps
(observed vs. estimated corrected), and SHA-256 hashes, detects duplicates,
supports dry-run and post-migration verification, and is safe to rerun.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config.settings import get_settings
from database.models import utc_now_iso
from database.mongo_db import MongoDatabaseManager, get_mongo_manager
from database.mongo_schemas import (
    SQLITE_TO_MONGO_COLLECTION_MAP,
    ensure_timestamp_separation,
)


def _open_sqlite_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.exists():
        raise FileNotFoundError(f"SQLite source database not found: {db_path}")
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=30.0)
    conn.row_factory = sqlite3.Row
    return conn


def _normalize_row(row: sqlite3.Row) -> Dict[str, Any]:
    doc = {key: row[key] for key in row.keys()}
    for key in list(doc.keys()):
        if key.endswith("_json") and isinstance(doc[key], str):
            raw = doc[key].strip()
            if raw:
                try:
                    parsed_key = key[:-5]
                    if parsed_key not in doc:
                        doc[parsed_key] = json.loads(raw)
                except json.JSONDecodeError:
                    pass
    return ensure_timestamp_separation(doc)


def migrate_sqlite_to_mongodb(
    sqlite_path: Optional[Path] = None,
    mongo_manager: Optional[MongoDatabaseManager] = None,
    dry_run: bool = False,
    verify: bool = True,
) -> Dict[str, Any]:
    """Migrates all SQLite v12 tables to MongoDB idempotently without modifying SQLite."""
    settings = get_settings()
    src_path = Path(sqlite_path) if sqlite_path is not None else settings.db_path
    mongo = mongo_manager or get_mongo_manager(settings)
    migration_id = f"MIG-{uuid.uuid4().hex[:12].upper()}"
    started_at = utc_now_iso()

    if not dry_run:
        mongo.ensure_indexes()

    conn = _open_sqlite_readonly(src_path)
    table_summaries: Dict[str, Dict[str, Any]] = {}
    errors: List[Dict[str, Any]] = []
    totals = {
        "tables_scanned": 0,
        "rows_read": 0,
        "inserted": 0,
        "duplicates_updated": 0,
        "errors": 0,
    }

    try:
        existing_tables = {
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        for table_name, (collection_name, pk_fields) in SQLITE_TO_MONGO_COLLECTION_MAP.items():
            if table_name not in existing_tables:
                continue
            totals["tables_scanned"] += 1
            rows = conn.execute(f"SELECT * FROM {table_name}").fetchall()
            t_stats = {
                "collection": collection_name,
                "rows_read": len(rows),
                "inserted": 0,
                "duplicates_updated": 0,
                "errors": 0,
            }
            totals["rows_read"] += len(rows)

            if not dry_run and rows:
                col = mongo.collection(collection_name)
                for row in rows:
                    try:
                        doc = _normalize_row(row)
                        doc["_migrated_from_sqlite"] = True
                        doc["_migration_id"] = migration_id
                        filt = {pk: doc[pk] for pk in pk_fields if pk in doc}
                        if not filt:
                            raise ValueError(
                                f"Missing primary key fields {pk_fields} in table {table_name}"
                            )
                        res = col.replace_one(filt, doc, upsert=True)
                        if res.upserted_id is not None:
                            t_stats["inserted"] += 1
                            totals["inserted"] += 1
                        else:
                            t_stats["duplicates_updated"] += 1
                            totals["duplicates_updated"] += 1
                    except Exception as exc:
                        t_stats["errors"] += 1
                        totals["errors"] += 1
                        errors.append(
                            {
                                "table": table_name,
                                "collection": collection_name,
                                "error": str(exc),
                            }
                        )
            table_summaries[table_name] = t_stats
    finally:
        conn.close()

    verification_result: Optional[Dict[str, Any]] = None
    if verify and not dry_run:
        verification_result = verify_migration(sqlite_path=src_path, mongo_manager=mongo)

    completed_at = utc_now_iso()
    summary: Dict[str, Any] = {
        "migration_id": migration_id,
        "source_sqlite_path": str(src_path),
        "target_database": mongo.database_name,
        "dry_run": dry_run,
        "started_at": started_at,
        "completed_at": completed_at,
        "totals": totals,
        "tables": table_summaries,
        "errors": errors,
        "verification": verification_result,
    }

    if not dry_run:
        mongo.collection("migration_runs").replace_one(
            {"migration_id": migration_id},
            summary,
            upsert=True,
        )
        mongo.record_audit_log(
            action="sqlite_to_mongodb_migration",
            description=(
                f"Migrated {totals['rows_read']} SQLite rows "
                f"(inserted={totals['inserted']}, duplicates_updated={totals['duplicates_updated']}, errors={totals['errors']})"
            ),
            actor="system",
            module="database.migrate_sqlite_to_mongo",
            details={"migration_id": migration_id, "totals": totals},
        )

    return summary


def verify_migration(
    sqlite_path: Optional[Path] = None,
    mongo_manager: Optional[MongoDatabaseManager] = None,
) -> Dict[str, Any]:
    """Verifies row counts, SHA-256 hashes, and referential integrity between SQLite and MongoDB."""
    settings = get_settings()
    src_path = Path(sqlite_path) if sqlite_path is not None else settings.db_path
    mongo = mongo_manager or get_mongo_manager(settings)
    conn = _open_sqlite_readonly(src_path)

    mismatches: List[Dict[str, Any]] = []
    hash_mismatches: List[Dict[str, Any]] = []
    orphan_checks: List[Dict[str, Any]] = []

    try:
        existing_tables = {
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        for table_name, (collection_name, _) in SQLITE_TO_MONGO_COLLECTION_MAP.items():
            if table_name not in existing_tables:
                continue
            sql_count = int(conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0])
            mongo_count = int(mongo.collection(collection_name).count_documents({}))
            if mongo_count < sql_count:
                mismatches.append(
                    {
                        "table": table_name,
                        "collection": collection_name,
                        "sqlite_count": sql_count,
                        "mongo_count": mongo_count,
                    }
                )

        # Verify SHA-256 integrity of all evidence_files
        if "evidence_files" in existing_tables:
            for row in conn.execute(
                "SELECT evidence_id, investigation_id, sha256_hash FROM evidence_files"
            ).fetchall():
                doc = mongo.collection("evidence_files").find_one(
                    {"evidence_id": row["evidence_id"]}, {"_id": 0, "sha256_hash": 1}
                )
                if doc is None or str(doc.get("sha256_hash", "")).lower() != str(row["sha256_hash"]).lower():
                    hash_mismatches.append(
                        {"collection": "evidence_files", "evidence_id": row["evidence_id"]}
                    )

        # Verify referential integrity: every evidence_file belongs to an existing investigation
        inv_ids = {
            d["investigation_id"]
            for d in mongo.collection("investigations").find({}, {"_id": 0, "investigation_id": 1})
        }
        for ev in mongo.collection("evidence_files").find(
            {}, {"_id": 0, "evidence_id": 1, "investigation_id": 1}
        ):
            if ev.get("investigation_id") not in inv_ids:
                orphan_checks.append(
                    {"collection": "evidence_files", "evidence_id": ev.get("evidence_id")}
                )
    finally:
        conn.close()

    passed = not mismatches and not hash_mismatches and not orphan_checks
    return {
        "verified": passed,
        "count_mismatches": mismatches,
        "sha256_mismatches": hash_mismatches,
        "orphan_records": orphan_checks,
    }


def _cli() -> None:
    parser = argparse.ArgumentParser(description="ETA-Forensics SQLite-to-MongoDB migration utility")
    parser.add_argument("--sqlite-path", type=str, default=None, help="Path to source SQLite DB")
    parser.add_argument("--dry-run", action="store_true", help="Inspect SQLite without writing to MongoDB")
    parser.add_argument("--verify-only", action="store_true", help="Only run migration verification")
    args = parser.parse_args()

    src = Path(args.sqlite_path) if args.sqlite_path else None
    if args.verify_only:
        res = verify_migration(sqlite_path=src)
    else:
        res = migrate_sqlite_to_mongodb(sqlite_path=src, dry_run=args.dry_run, verify=True)
    print(json.dumps(res, indent=2, default=str))


if __name__ == "__main__":
    _cli()
