"""Timeline Filtering, Parameterized Query Builder, and Safe CSV Exporter (Phase 9).

Enforces:
- Strict allowlist validation on timeline modes, severities, sort columns, sort directions,
  dates/times, and pagination limits.
- 100% parameterized SQL WHERE clauses with escaped LIKE wildcards (zero SQL string interpolation
  of untrusted values).
- Safe RFC 4180 CSV export with spreadsheet formula-injection neutralization (prefixing values
  whose leading or whitespace-trimmed characters begin with `=`, `+`, `-`, `@`, `\\t`, `\\r`),
  always exporting observed and estimated timestamps in distinct columns.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import (
    VALID_TIMELINE_EVENT_CATEGORIES,
    VALID_TIMELINE_MODES,
    VALID_TIMELINE_SEVERITIES,
    ValidationError,
)


_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME_RE = re.compile(r"^\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?$")
_ISO_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?Z?)?$")
_NTFS_RULE_RE = re.compile(r"^NTFS-\d{3}$")

ALLOWED_SORT_COLUMNS: Dict[str, str] = {
    "observed_timestamp_utc": "observed_timestamp_utc",
    "estimated_corrected_timestamp_utc": "estimated_corrected_timestamp_utc",
    "severity_rank": "severity_rank",
    "severity": "severity_rank",
    "source_artifact": "source_artifact",
    "event_category": "event_category",
    "event_type": "event_type",
    "object_name": "object_name",
    "timestamp_status": "timestamp_status",
}

ALLOWED_SORT_DIRS = {"asc", "desc"}

FORMULA_TRIGGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

CSV_EXPORT_COLUMNS: Tuple[str, ...] = (
    "timeline_event_id",
    "investigation_id",
    "timeline_mode",
    "source_type",
    "source_artifact",
    "source_evidence_id",
    "source_record_id",
    "forensic_event_id",
    "event_category",
    "event_type",
    "object_name",
    "object_path",
    "file_reference",
    "observed_timestamp_utc",
    "estimated_corrected_timestamp_utc",
    "estimated_time_earliest_utc",
    "estimated_time_latest_utc",
    "timestamp_status",
    "clock_offset_seconds",
    "uncertainty_seconds",
    "clock_model_segment_id",
    "clock_model_confidence",
    "anomaly_classification",
    "ml_classification",
    "ntfs_rule_ids",
    "severity",
    "review_status",
    "supporting_anchor_ids",
    "supporting_ntfs_finding_ids",
    "supporting_ml_prediction_ids",
    "group_id",
    "group_type",
    "explanation_summary",
)


@dataclass(frozen=True)
class TimelineFilterParams:
    """Validated, immutable filter, mode, sort, and pagination parameters."""

    investigation_id: str
    mode: str = "observed"
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    time_from: Optional[str] = None
    time_to: Optional[str] = None
    event_category: Optional[str] = None
    source_artifact: Optional[str] = None
    evidence_id: Optional[str] = None
    event_type: Optional[str] = None
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    anomaly_classification: Optional[str] = None
    severity: Optional[str] = None
    boundary_id: Optional[str] = None
    ntfs_rule_id: Optional[str] = None
    ml_classification: Optional[str] = None
    review_status: Optional[str] = None
    search: Optional[str] = None
    sort_by: str = "observed_timestamp_utc"
    sort_dir: str = "asc"
    page: int = 1
    page_size: int = 50


def escape_like(value: str) -> str:
    """Escapes SQL LIKE wildcards using backslash as the explicit ESCAPE character."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _clean_opt(value: Optional[str], max_len: int = 256) -> Optional[str]:
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned or cleaned.lower() == "all":
        return None
    if len(cleaned) > max_len:
        raise ValidationError(f"Filter value exceeds maximum length of {max_len} characters.")
    return cleaned


def _validate_date_or_iso(raw: Optional[str], field_name: str, is_upper: bool) -> Optional[str]:
    val = _clean_opt(raw, max_len=40)
    if val is None:
        return None
    if _DATE_RE.match(val):
        return f"{val}T23:59:59.999999Z" if is_upper else f"{val}T00:00:00.000000Z"
    if _ISO_PREFIX_RE.match(val):
        return val if val.endswith("Z") else f"{val}Z"
    raise ValidationError(
        f"Invalid {field_name} format '{val}'. Expected YYYY-MM-DD or ISO-8601 UTC timestamp."
    )


def _validate_time_of_day(raw: Optional[str], field_name: str) -> Optional[str]:
    val = _clean_opt(raw, max_len=20)
    if val is None:
        return None
    if not _TIME_RE.match(val):
        raise ValidationError(
            f"Invalid {field_name} format '{val}'. Expected HH:MM or HH:MM:SS."
        )
    if len(val) == 5:
        return f"{val}:00"
    return val[:8]


def validate_filter_params(
    investigation_id: str,
    *,
    mode: Optional[str] = "observed",
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    time_from: Optional[str] = None,
    time_to: Optional[str] = None,
    event_category: Optional[str] = None,
    source_artifact: Optional[str] = None,
    evidence_id: Optional[str] = None,
    event_type: Optional[str] = None,
    file_path: Optional[str] = None,
    file_name: Optional[str] = None,
    anomaly_classification: Optional[str] = None,
    severity: Optional[str] = None,
    boundary_id: Optional[str] = None,
    ntfs_rule_id: Optional[str] = None,
    ml_classification: Optional[str] = None,
    review_status: Optional[str] = None,
    search: Optional[str] = None,
    sort_by: Optional[str] = None,
    sort_dir: Optional[str] = "asc",
    page: int = 1,
    page_size: int = 50,
    max_page_size: int = 500,
) -> TimelineFilterParams:
    """Validates and normalizes all Phase 9 timeline query and filter parameters."""
    inv = (investigation_id or "").strip()
    if not inv:
        raise ValidationError("investigation_id is required for all timeline queries.")
    if len(inv) > 64:
        raise ValidationError("investigation_id exceeds maximum allowed length.")

    norm_mode = (mode or "observed").strip().lower()
    if norm_mode not in VALID_TIMELINE_MODES:
        raise ValidationError(
            f"Unsupported timeline mode '{norm_mode}'. Allowed modes: {', '.join(VALID_TIMELINE_MODES)}."
        )

    norm_date_from = _validate_date_or_iso(date_from, "date_from", is_upper=False)
    norm_date_to = _validate_date_or_iso(date_to, "date_to", is_upper=True)
    if norm_date_from and norm_date_to and norm_date_from > norm_date_to:
        raise ValidationError("date_from cannot be later than date_to.")

    norm_time_from = _validate_time_of_day(time_from, "time_from")
    norm_time_to = _validate_time_of_day(time_to, "time_to")

    norm_category = _clean_opt(event_category, max_len=64)
    if norm_category and norm_category not in VALID_TIMELINE_EVENT_CATEGORIES:
        raise ValidationError(f"Unsupported event_category '{norm_category}'.")

    norm_severity = _clean_opt(severity, max_len=32)
    if norm_severity:
        norm_severity = norm_severity.lower()
        if norm_severity not in VALID_TIMELINE_SEVERITIES:
            raise ValidationError(
                f"Unsupported severity '{norm_severity}'. Allowed: {', '.join(VALID_TIMELINE_SEVERITIES)}."
            )

    norm_ntfs_rule = _clean_opt(ntfs_rule_id, max_len=16)
    if norm_ntfs_rule:
        norm_ntfs_rule = norm_ntfs_rule.upper()
        if not _NTFS_RULE_RE.match(norm_ntfs_rule):
            raise ValidationError(
                f"Invalid ntfs_rule_id '{norm_ntfs_rule}'. Expected format like NTFS-001."
            )

    default_sort = (
        "estimated_corrected_timestamp_utc"
        if norm_mode == "corrected"
        else "observed_timestamp_utc"
    )
    raw_sort_by = (sort_by or default_sort).strip().lower()
    if raw_sort_by not in ALLOWED_SORT_COLUMNS:
        raise ValidationError(
            f"Unsupported sort_by column '{raw_sort_by}'. Allowed: {', '.join(sorted(ALLOWED_SORT_COLUMNS.keys()))}."
        )
    resolved_sort_by = ALLOWED_SORT_COLUMNS[raw_sort_by]

    norm_sort_dir = (sort_dir or "asc").strip().lower()
    if norm_sort_dir not in ALLOWED_SORT_DIRS:
        raise ValidationError("sort_dir must be 'asc' or 'desc'.")

    try:
        page_int = int(page)
        page_size_int = int(page_size)
    except (TypeError, ValueError) as exc:
        raise ValidationError("page and page_size must be valid integers.") from exc

    if page_int < 1:
        raise ValidationError("page must be >= 1.")
    if page_size_int < 1 or page_size_int > max_page_size:
        raise ValidationError(f"page_size must be between 1 and {max_page_size}.")

    return TimelineFilterParams(
        investigation_id=inv,
        mode=norm_mode,
        date_from=norm_date_from,
        date_to=norm_date_to,
        time_from=norm_time_from,
        time_to=norm_time_to,
        event_category=norm_category,
        source_artifact=_clean_opt(source_artifact, max_len=80),
        evidence_id=_clean_opt(evidence_id, max_len=64),
        event_type=_clean_opt(event_type, max_len=100),
        file_path=_clean_opt(file_path, max_len=256),
        file_name=_clean_opt(file_name, max_len=160),
        anomaly_classification=_clean_opt(anomaly_classification, max_len=64),
        severity=norm_severity,
        boundary_id=_clean_opt(boundary_id, max_len=64),
        ntfs_rule_id=norm_ntfs_rule,
        ml_classification=_clean_opt(ml_classification, max_len=64),
        review_status=_clean_opt(review_status, max_len=48),
        search=_clean_opt(search, max_len=200),
        sort_by=resolved_sort_by,
        sort_dir=norm_sort_dir,
        page=page_int,
        page_size=page_size_int,
    )


def build_timeline_where_clause(
    params: TimelineFilterParams,
) -> Tuple[str, List[Any], str]:
    """Builds a strictly parameterized SQL WHERE clause, parameter list, and safe ORDER BY clause."""
    clauses: List[str] = ["investigation_id = ?"]
    bind: List[Any] = [params.investigation_id]

    # Mode-specific scoping
    if params.mode == "anomaly":
        clauses.append("is_anomaly = 1")

    # Determine primary timestamp column for date/time range filtering based on mode
    ts_col = (
        "COALESCE(estimated_corrected_timestamp_utc, observed_timestamp_utc)"
        if params.mode == "corrected"
        else "observed_timestamp_utc"
    )

    if params.date_from:
        clauses.append(f"{ts_col} IS NOT NULL AND {ts_col} >= ?")
        bind.append(params.date_from)
    if params.date_to:
        clauses.append(f"{ts_col} IS NOT NULL AND {ts_col} <= ?")
        bind.append(params.date_to)

    if params.time_from and params.time_to:
        if params.time_from <= params.time_to:
            clauses.append(
                f"{ts_col} IS NOT NULL AND substr({ts_col}, 12, 8) >= ? AND substr({ts_col}, 12, 8) <= ?"
            )
            bind.extend([params.time_from, params.time_to])
        else:
            # Overnight wrap-around window (e.g., 22:00 to 04:00)
            clauses.append(
                f"{ts_col} IS NOT NULL AND (substr({ts_col}, 12, 8) >= ? OR substr({ts_col}, 12, 8) <= ?)"
            )
            bind.extend([params.time_from, params.time_to])
    elif params.time_from:
        clauses.append(f"{ts_col} IS NOT NULL AND substr({ts_col}, 12, 8) >= ?")
        bind.append(params.time_from)
    elif params.time_to:
        clauses.append(f"{ts_col} IS NOT NULL AND substr({ts_col}, 12, 8) <= ?")
        bind.append(params.time_to)

    if params.event_category:
        clauses.append("event_category = ?")
        bind.append(params.event_category)

    if params.source_artifact:
        clauses.append("source_artifact = ?")
        bind.append(params.source_artifact)

    if params.evidence_id:
        clauses.append("source_evidence_id = ?")
        bind.append(params.evidence_id)

    if params.event_type:
        clauses.append("event_type = ?")
        bind.append(params.event_type)

    if params.file_path:
        clauses.append("LOWER(object_path) LIKE ? ESCAPE '\\'")
        bind.append(f"%{escape_like(params.file_path.lower())}%")

    if params.file_name:
        clauses.append("LOWER(object_name) LIKE ? ESCAPE '\\'")
        bind.append(f"%{escape_like(params.file_name.lower())}%")

    if params.anomaly_classification:
        clauses.append("anomaly_classification = ?")
        bind.append(params.anomaly_classification)

    if params.severity:
        clauses.append("severity = ?")
        bind.append(params.severity)

    if params.boundary_id:
        clauses.append(
            "(boundary_period_id = ? OR supporting_boundary_ids_json LIKE ? ESCAPE '\\')"
        )
        bind.append(params.boundary_id)
        bind.append(f'%"{escape_like(params.boundary_id)}"%')

    if params.ntfs_rule_id:
        clauses.append("ntfs_rule_ids_json LIKE ? ESCAPE '\\'")
        bind.append(f'%"{escape_like(params.ntfs_rule_id)}"%')

    if params.ml_classification:
        clauses.append("ml_classification = ?")
        bind.append(params.ml_classification)

    if params.review_status:
        clauses.append("review_status = ?")
        bind.append(params.review_status)

    if params.search:
        term = f"%{escape_like(params.search.lower())}%"
        clauses.append(
            "("
            "LOWER(timeline_event_id) LIKE ? ESCAPE '\\' "
            "OR LOWER(object_name) LIKE ? ESCAPE '\\' "
            "OR LOWER(object_path) LIKE ? ESCAPE '\\' "
            "OR LOWER(event_type) LIKE ? ESCAPE '\\' "
            "OR LOWER(source_artifact) LIKE ? ESCAPE '\\' "
            "OR LOWER(source_record_id) LIKE ? ESCAPE '\\' "
            "OR LOWER(explanation_summary) LIKE ? ESCAPE '\\' "
            "OR LOWER(file_reference) LIKE ? ESCAPE '\\'"
            ")"
        )
        bind.extend([term] * 8)

    # Safe allowlisted ORDER BY with NULL timestamps pushed to the end cleanly
    direction = "DESC" if params.sort_dir == "desc" else "ASC"
    sort_col = ALLOWED_SORT_COLUMNS[params.sort_by]
    if sort_col in {"observed_timestamp_utc", "estimated_corrected_timestamp_utc"}:
        order_by = (
            f"CASE WHEN {sort_col} IS NULL OR {sort_col} = '' THEN 1 ELSE 0 END ASC, "
            f"{sort_col} {direction}, "
            f"CASE WHEN observed_timestamp_utc IS NULL OR observed_timestamp_utc = '' THEN 1 ELSE 0 END ASC, "
            f"observed_timestamp_utc {direction}, "
            "timeline_event_id ASC"
        )
    else:
        order_by = (
            f"{sort_col} {direction}, "
            "CASE WHEN observed_timestamp_utc IS NULL OR observed_timestamp_utc = '' THEN 1 ELSE 0 END ASC, "
            "observed_timestamp_utc ASC, "
            "timeline_event_id ASC"
        )

    where_sql = " AND ".join(clauses)
    return where_sql, bind, order_by


def sanitize_csv_cell(value: Any) -> str:
    """Neutralizes spreadsheet formula injection (CSV / DDE injection) before RFC 4180 quoting.

    Prefixes any string whose first character or left-trimmed first character is `=`, `+`, `-`,
    `@`, `\\t`, or `\\r` with a leading single quote (`'`), while preserving plain signed numbers
    only if explicitly numeric floats/ints are formatted safely (for CSV safety, negative numbers
    formatted via str are not executable formulas unless non-numeric, wait: spreadsheet tools
    like Excel can interpret `-1+1` or `=CMD|...` as formulas, so we neutralize any string
    starting with formula triggers unless it is strictly a finite numeric literal).
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)

    text = str(value)
    if not text:
        return ""

    # Strip embedded NUL bytes for clean export
    text = text.replace("\x00", "")
    # Check both raw start and whitespace-trimmed start against formula triggers
    stripped = text.lstrip(" \t\r\n")
    if text[0] in FORMULA_TRIGGER_PREFIXES or (stripped and stripped[0] in FORMULA_TRIGGER_PREFIXES):
        return "'" + text
    return text


def render_timeline_csv(
    events: Sequence[Dict[str, Any]],
    mode: str = "observed",
) -> str:
    """Renders filtered timeline records to an RFC 4180 CSV string with formula neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(CSV_EXPORT_COLUMNS)

    for ev in events:
        ntfs_rules = ev.get("ntfs_rule_ids") or []
        anchors = ev.get("supporting_anchor_ids") or []
        ntfs_ids = ev.get("supporting_ntfs_finding_ids") or []
        ml_ids = ev.get("supporting_ml_prediction_ids") or []

        row = [
            sanitize_csv_cell(ev.get("timeline_event_id")),
            sanitize_csv_cell(ev.get("investigation_id")),
            sanitize_csv_cell(mode),
            sanitize_csv_cell(ev.get("source_type")),
            sanitize_csv_cell(ev.get("source_artifact")),
            sanitize_csv_cell(ev.get("source_evidence_id")),
            sanitize_csv_cell(ev.get("source_record_id")),
            sanitize_csv_cell(ev.get("forensic_event_id")),
            sanitize_csv_cell(ev.get("event_category")),
            sanitize_csv_cell(ev.get("event_type")),
            sanitize_csv_cell(ev.get("object_name")),
            sanitize_csv_cell(ev.get("object_path")),
            sanitize_csv_cell(ev.get("file_reference")),
            sanitize_csv_cell(ev.get("observed_timestamp_utc")),
            sanitize_csv_cell(ev.get("estimated_corrected_timestamp_utc")),
            sanitize_csv_cell(ev.get("estimated_time_earliest_utc")),
            sanitize_csv_cell(ev.get("estimated_time_latest_utc")),
            sanitize_csv_cell(ev.get("timestamp_status")),
            sanitize_csv_cell(ev.get("clock_offset_seconds")),
            sanitize_csv_cell(ev.get("uncertainty_seconds")),
            sanitize_csv_cell(ev.get("clock_model_segment_id")),
            sanitize_csv_cell(ev.get("clock_model_confidence")),
            sanitize_csv_cell(ev.get("anomaly_classification")),
            sanitize_csv_cell(ev.get("ml_classification")),
            sanitize_csv_cell("; ".join(str(r) for r in ntfs_rules)),
            sanitize_csv_cell(ev.get("severity")),
            sanitize_csv_cell(ev.get("review_status")),
            sanitize_csv_cell("; ".join(str(a) for a in anchors)),
            sanitize_csv_cell("; ".join(str(f) for f in ntfs_ids)),
            sanitize_csv_cell("; ".join(str(m) for m in ml_ids)),
            sanitize_csv_cell(ev.get("group_id")),
            sanitize_csv_cell(ev.get("group_type")),
            sanitize_csv_cell(ev.get("explanation_summary")),
        ]
        writer.writerow(row)

    return buf.getvalue()
