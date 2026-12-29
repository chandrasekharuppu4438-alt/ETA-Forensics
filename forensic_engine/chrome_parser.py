"""Chrome SQLite Forensic Artifact Parser (Phase 4).

Performs strictly read-only SQLite extraction from uploaded Chrome History and
Chrome Cookies databases using URI mode (?mode=ro&immutable=1) so original
evidence files are never modified and no WAL/SHM sidecar files are created.

Extracted artifacts:
- URL records (urls table)
- Browser visit records joined with URLs & page titles (visits + urls)
- Download records (start & completion timestamps, target paths, referrers, URL chains)
- Optional cookie metadata (creation/access timestamps; encrypted values omitted)

Chrome timestamps use the Windows WebKit epoch: microseconds since 1601-01-01 UTC.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Dict, List, Set
from urllib.parse import quote

from forensic_engine.event_normalizer import ParserResult, RawExtractedEvent

PARSER_NAME = "chrome_parser"


def _connect_readonly(file_path: Path) -> sqlite3.Connection:
    resolved = Path(file_path).resolve()
    uri = f"file:{quote(str(resolved))}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _get_tables(conn: sqlite3.Connection) -> Set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    return {str(row["name"]) for row in rows}


def _get_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row["name"]) for row in rows}


def _safe_str(value: object) -> str:
    return "" if value is None else str(value)


def parse_chrome_sqlite(file_path: Path, evidence_label: str = "") -> ParserResult:
    """Extracts browser URL, visit, download, and cookie events from Chrome SQLite."""
    path = Path(file_path)
    label = evidence_label or path.name
    result = ParserResult(
        parser_name=PARSER_NAME,
        source_artifact="chrome_sqlite",
        parser_metadata={
            "epoch": "1601-01-01T00:00:00Z (Windows WebKit microseconds)",
            "read_only_mode": "sqlite_uri_mode_ro_immutable",
            "tables_detected": [],
        },
    )

    if not path.exists() or not path.is_file():
        result.errors.append(f"Chrome SQLite file does not exist: {label}")
        return result

    if path.stat().st_size == 0:
        result.errors.append(f"Chrome SQLite file '{label}' is empty (0 bytes).")
        return result

    try:
        conn = _connect_readonly(path)
    except sqlite3.DatabaseError as exc:
        result.errors.append(f"Unable to open Chrome SQLite database '{label}' read-only: {exc}")
        return result

    try:
        try:
            tables = _get_tables(conn)
        except sqlite3.DatabaseError as exc:
            result.errors.append(f"Corrupt or invalid SQLite schema in '{label}': {exc}")
            return result

        result.parser_metadata["tables_detected"] = sorted(tables)
        recognized = tables.intersection({"urls", "visits", "downloads", "cookies"})
        if not recognized:
            result.errors.append(
                "SQLite database does not contain recognized Chrome forensic tables "
                "(expected at least one of: urls, visits, downloads, cookies)."
            )
            return result

        # 1. URL records
        if "urls" in tables:
            url_cols = _get_columns(conn, "urls")
            required = {"id", "url", "last_visit_time"}
            if not required.issubset(url_cols):
                missing = sorted(required - url_cols)
                result.warnings.append(
                    f"Chrome 'urls' table missing expected columns {missing}; skipped URL summary extraction."
                )
            else:
                select_cols = [
                    "id",
                    "url",
                    "title" if "title" in url_cols else "'' AS title",
                    "visit_count" if "visit_count" in url_cols else "0 AS visit_count",
                    "typed_count" if "typed_count" in url_cols else "0 AS typed_count",
                    "last_visit_time",
                    "hidden" if "hidden" in url_cols else "0 AS hidden",
                ]
                rows = conn.execute(f"SELECT {', '.join(select_cols)} FROM urls").fetchall()
                for row in rows:
                    result.records_scanned += 1
                    url_val = _safe_str(row["url"])
                    title_val = _safe_str(row["title"])
                    rec_id = f"urls:{row['id']}"
                    result.raw_events.append(
                        RawExtractedEvent(
                            source_artifact="chrome_history",
                            event_type="chrome_url_last_visit",
                            object_name=title_val or url_val[:120],
                            object_path=url_val,
                            original_timestamp=row["last_visit_time"],
                            timestamp_format="chrome_webkit_us",
                            timestamp_type="chrome_url_last_visit_time",
                            extraction_method="chrome_sqlite_urls_table",
                            source_record_id=rec_id,
                            evidence_reference=f"{label}#{rec_id}",
                            metadata={
                                "url_id": row["id"],
                                "url": url_val,
                                "page_title": title_val,
                                "visit_count": row["visit_count"],
                                "typed_count": row["typed_count"],
                                "hidden": row["hidden"],
                            },
                        )
                    )

        # 2. Browser Visit records
        if "visits" in tables:
            visit_cols = _get_columns(conn, "visits")
            url_cols = _get_columns(conn, "urls") if "urls" in tables else set()
            if not {"id", "url", "visit_time"}.issubset(visit_cols):
                result.warnings.append(
                    "Chrome 'visits' table missing required columns (id, url, visit_time); skipped visits."
                )
            else:
                has_urls_join = {"id", "url"}.issubset(url_cols)
                url_title_expr = "u.title AS page_title" if "title" in url_cols else "'' AS page_title"
                url_text_expr = "u.url AS resolved_url" if has_urls_join else "CAST(v.url AS TEXT) AS resolved_url"
                join_sql = "LEFT JOIN urls u ON v.url = u.id" if has_urls_join else ""
                from_visit_expr = "v.from_visit" if "from_visit" in visit_cols else "NULL AS from_visit"
                transition_expr = "v.transition" if "transition" in visit_cols else "NULL AS transition"
                duration_expr = "v.visit_duration" if "visit_duration" in visit_cols else "NULL AS visit_duration"

                rows = conn.execute(
                    f"""
                    SELECT
                        v.id AS visit_id,
                        v.url AS url_ref_id,
                        v.visit_time,
                        {from_visit_expr},
                        {transition_expr},
                        {duration_expr},
                        {url_text_expr},
                        {url_title_expr}
                    FROM visits v
                    {join_sql}
                    ORDER BY v.id ASC
                    """
                ).fetchall()

                # Build lookup of visit_id -> resolved_url for referrer tracking via from_visit
                visit_url_map: Dict[int, str] = {}
                for row in rows:
                    try:
                        visit_url_map[int(row["visit_id"])] = _safe_str(row["resolved_url"])
                    except (TypeError, ValueError):
                        pass

                for row in rows:
                    result.records_scanned += 1
                    url_val = _safe_str(row["resolved_url"])
                    title_val = _safe_str(row["page_title"])
                    from_visit = row["from_visit"]
                    referrer_url = (
                        visit_url_map.get(int(from_visit), "")
                        if from_visit is not None and str(from_visit).isdigit() and int(from_visit) > 0
                        else ""
                    )
                    rec_id = f"visits:{row['visit_id']}"
                    result.raw_events.append(
                        RawExtractedEvent(
                            source_artifact="chrome_history",
                            event_type="chrome_browser_visit",
                            object_name=title_val or url_val[:120],
                            object_path=url_val,
                            original_timestamp=row["visit_time"],
                            timestamp_format="chrome_webkit_us",
                            timestamp_type="chrome_visit_time",
                            extraction_method="chrome_sqlite_visits_join_urls",
                            source_record_id=rec_id,
                            evidence_reference=f"{label}#{rec_id}",
                            metadata={
                                "visit_id": row["visit_id"],
                                "url_id": row["url_ref_id"],
                                "url": url_val,
                                "page_title": title_val,
                                "from_visit": from_visit,
                                "referrer_url": referrer_url,
                                "transition": row["transition"],
                                "visit_duration_us": row["visit_duration"],
                            },
                        )
                    )

        # 3. Download records (start & completion timestamps + URL chains)
        if "downloads" in tables:
            dl_cols = _get_columns(conn, "downloads")
            if not {"id", "start_time"}.issubset(dl_cols):
                result.warnings.append(
                    "Chrome 'downloads' table missing required columns (id, start_time); skipped downloads."
                )
            else:
                url_chains: Dict[int, List[str]] = {}
                if "downloads_url_chains" in tables:
                    chain_cols = _get_columns(conn, "downloads_url_chains")
                    if {"id", "url"}.issubset(chain_cols):
                        order_col = "chain_index" if "chain_index" in chain_cols else "rowid"
                        chain_rows = conn.execute(
                            f"SELECT id, url FROM downloads_url_chains ORDER BY id ASC, {order_col} ASC"
                        ).fetchall()
                        for crow in chain_rows:
                            url_chains.setdefault(int(crow["id"]), []).append(_safe_str(crow["url"]))

                def _col_or_empty(col: str, default_sql: str = "''") -> str:
                    return col if col in dl_cols else f"{default_sql} AS {col}"

                rows = conn.execute(
                    f"""
                    SELECT
                        id,
                        {_col_or_empty('target_path')},
                        {_col_or_empty('current_path')},
                        start_time,
                        {_col_or_empty('end_time', '0')},
                        {_col_or_empty('received_bytes', '0')},
                        {_col_or_empty('total_bytes', '0')},
                        {_col_or_empty('state', 'NULL')},
                        {_col_or_empty('danger_type', 'NULL')},
                        {_col_or_empty('tab_url')},
                        {_col_or_empty('tab_referrer_url')},
                        {_col_or_empty('referrer')},
                        {_col_or_empty('site_url')},
                        {_col_or_empty('mime_type')}
                    FROM downloads
                    ORDER BY id ASC
                    """
                ).fetchall()

                for row in rows:
                    result.records_scanned += 1
                    dl_id = row["id"]
                    target_path = _safe_str(row["target_path"]) or _safe_str(row["current_path"])
                    file_name = Path(target_path.replace("\\", "/")).name if target_path else f"download_{dl_id}"
                    chain = url_chains.get(int(dl_id), []) if str(dl_id).isdigit() else []
                    referrer_val = (
                        _safe_str(row["referrer"])
                        or _safe_str(row["tab_referrer_url"])
                        or _safe_str(row["tab_url"])
                    )
                    base_meta = {
                        "download_id": dl_id,
                        "target_path": _safe_str(row["target_path"]),
                        "current_path": _safe_str(row["current_path"]),
                        "tab_url": _safe_str(row["tab_url"]),
                        "tab_referrer_url": _safe_str(row["tab_referrer_url"]),
                        "referrer": referrer_val,
                        "site_url": _safe_str(row["site_url"]),
                        "url_chain": chain,
                        "received_bytes": row["received_bytes"],
                        "total_bytes": row["total_bytes"],
                        "state": row["state"],
                        "danger_type": row["danger_type"],
                        "mime_type": _safe_str(row["mime_type"]),
                    }

                    start_rec_id = f"downloads:{dl_id}:start"
                    result.raw_events.append(
                        RawExtractedEvent(
                            source_artifact="chrome_downloads",
                            event_type="chrome_download_start",
                            object_name=file_name,
                            object_path=target_path or (chain[-1] if chain else ""),
                            original_timestamp=row["start_time"],
                            timestamp_format="chrome_webkit_us",
                            timestamp_type="chrome_download_start_time",
                            extraction_method="chrome_sqlite_downloads_table",
                            source_record_id=start_rec_id,
                            evidence_reference=f"{label}#{start_rec_id}",
                            metadata=base_meta,
                        )
                    )

                    # Emit completion timestamp event when populated (non-empty and non-zero)
                    end_val = row["end_time"]
                    if end_val is not None and str(end_val).strip() not in {"", "0"}:
                        end_rec_id = f"downloads:{dl_id}:end"
                        result.raw_events.append(
                            RawExtractedEvent(
                                source_artifact="chrome_downloads",
                                event_type="chrome_download_complete",
                                object_name=file_name,
                                object_path=target_path or (chain[-1] if chain else ""),
                                original_timestamp=end_val,
                                timestamp_format="chrome_webkit_us",
                                timestamp_type="chrome_download_end_time",
                                extraction_method="chrome_sqlite_downloads_table",
                                source_record_id=end_rec_id,
                                evidence_reference=f"{label}#{end_rec_id}",
                                metadata=base_meta,
                            )
                        )

        # 4. Optional Cookies table (metadata timestamps only; encrypted cookie values excluded)
        if "cookies" in tables:
            cookie_cols = _get_columns(conn, "cookies")
            if {"host_key", "name", "creation_utc"}.issubset(cookie_cols):
                last_access_expr = (
                    "last_access_utc" if "last_access_utc" in cookie_cols else "0 AS last_access_utc"
                )
                path_expr = "path" if "path" in cookie_cols else "'/' AS path"
                secure_expr = "is_secure" if "is_secure" in cookie_cols else "NULL AS is_secure"
                httponly_expr = "is_httponly" if "is_httponly" in cookie_cols else "NULL AS is_httponly"
                rows = conn.execute(
                    f"""
                    SELECT
                        rowid AS cookie_rowid,
                        host_key,
                        name,
                        {path_expr},
                        creation_utc,
                        {last_access_expr},
                        {secure_expr},
                        {httponly_expr}
                    FROM cookies
                    ORDER BY rowid ASC
                    """
                ).fetchall()
                for row in rows:
                    result.records_scanned += 1
                    host_key = _safe_str(row["host_key"])
                    cookie_name = _safe_str(row["name"])
                    cookie_path = _safe_str(row["path"])
                    c_meta = {
                        "cookie_rowid": row["cookie_rowid"],
                        "host_key": host_key,
                        "cookie_name": cookie_name,
                        "cookie_path": cookie_path,
                        "is_secure": row["is_secure"],
                        "is_httponly": row["is_httponly"],
                        "secret_values_excluded": True,
                    }
                    rec_id = f"cookies:{row['cookie_rowid']}:created"
                    result.raw_events.append(
                        RawExtractedEvent(
                            source_artifact="chrome_cookies",
                            event_type="chrome_cookie_created",
                            object_name=f"{host_key}:{cookie_name}",
                            object_path=f"{host_key}{cookie_path}",
                            original_timestamp=row["creation_utc"],
                            timestamp_format="chrome_webkit_us",
                            timestamp_type="chrome_cookie_creation_utc",
                            extraction_method="chrome_sqlite_cookies_table",
                            source_record_id=rec_id,
                            evidence_reference=f"{label}#{rec_id}",
                            metadata=c_meta,
                        )
                    )
                    la_val = row["last_access_utc"]
                    if la_val is not None and str(la_val).strip() not in {"", "0"}:
                        la_rec_id = f"cookies:{row['cookie_rowid']}:accessed"
                        result.raw_events.append(
                            RawExtractedEvent(
                                source_artifact="chrome_cookies",
                                event_type="chrome_cookie_last_access",
                                object_name=f"{host_key}:{cookie_name}",
                                object_path=f"{host_key}{cookie_path}",
                                original_timestamp=la_val,
                                timestamp_format="chrome_webkit_us",
                                timestamp_type="chrome_cookie_last_access_utc",
                                extraction_method="chrome_sqlite_cookies_table",
                                source_record_id=la_rec_id,
                                evidence_reference=f"{label}#{la_rec_id}",
                                metadata=c_meta,
                            )
                        )

        if result.records_scanned == 0:
            result.warnings.append(
                f"Chrome SQLite database '{label}' had valid schema tables ({sorted(recognized)}) but 0 rows."
            )

    except sqlite3.DatabaseError as exc:
        result.errors.append(f"SQLite read failure during Chrome extraction of '{label}': {exc}")
    finally:
        conn.close()

    return result
