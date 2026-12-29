"""Unified Forensic Event Normalizer and UTC Timestamp Converter (Phase 4).

Normalizes heterogeneous artifact outputs (Chrome SQLite, Windows EVTX,
MFTECmd $MFT CSV, $UsnJrnl CSV, and $LogFile CSV) into the ETA-Forensics
unified forensic_events schema while:
- Converting timestamps strictly into ISO-8601 UTC (YYYY-MM-DDTHH:MM:SS.ffffffZ)
- Preserving every original raw timestamp verbatim
- Documenting explicit timezone assumptions on every record
- Never silently discarding timestamp conversion errors or warnings
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from database.models import ForensicEventRecord, utc_now_iso

WINDOWS_EPOCH_UTC = datetime(1601, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
MIN_VALID_YEAR = 1970
MAX_VALID_YEAR = 2100

_FRACTIONAL_RE = re.compile(r"(\.\d+)")
_COMPACT_TZ_RE = re.compile(r"([+-])(\d{2})(\d{2})$")
_NAIVE_DATETIME_FORMATS: Tuple[str, ...] = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y/%m/%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
    "%d-%m-%Y %H:%M:%S.%f",
    "%d-%m-%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%Y-%m-%d",
)


@dataclass
class TimestampNormalizationResult:
    """Outcome of converting a single raw artifact timestamp to UTC."""

    original_timestamp: str
    normalized_timestamp_utc: str
    timezone_assumption: str
    extraction_status: str  # "parsed" | "warning_naive_timezone" | "timestamp_error"
    warning: Optional[str] = None


@dataclass
class RawExtractedEvent:
    """Intermediate artifact-specific event emitted by a Phase 4 parser."""

    source_artifact: str
    event_type: str
    object_name: str
    object_path: str
    original_timestamp: Any
    timestamp_format: str
    timestamp_type: str
    extraction_method: str
    source_record_id: str
    evidence_reference: str
    default_timezone_assumption: str = "Assumed UTC (source lacks explicit offset)"
    naive_is_warning: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParserResult:
    """Structured output returned by every Phase 4 artifact parser."""

    parser_name: str
    source_artifact: str
    records_scanned: int = 0
    raw_events: List[RawExtractedEvent] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    parser_metadata: Dict[str, Any] = field(default_factory=dict)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _truncate_submicroseconds(text: str) -> str:
    """Truncates fractional seconds beyond 6 digits (e.g., NTFS/EVTX 100ns ticks)."""

    def _repl(match: re.Match[str]) -> str:
        frac = match.group(1)
        if len(frac) > 7:
            return frac[:7]
        return frac

    return _FRACTIONAL_RE.sub(_repl, text, count=1)


def _validate_year_bounds(dt: datetime, original_str: str) -> Optional[str]:
    if dt.year < MIN_VALID_YEAR or dt.year > MAX_VALID_YEAR:
        return (
            f"Timestamp '{original_str}' resolved to year {dt.year}, outside expected "
            f"forensic bounds ({MIN_VALID_YEAR}-{MAX_VALID_YEAR})."
        )
    return None


def chrome_webkit_to_utc(raw_value: Any) -> TimestampNormalizationResult:
    """Converts Chrome WebKit microseconds since 1601-01-01T00:00:00Z to UTC."""
    original_str = "" if raw_value is None else str(raw_value).strip()
    tz_label = "UTC (Windows 1601-01-01 WebKit epoch)"
    if not original_str:
        return TimestampNormalizationResult(
            original_timestamp="",
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning="Chrome WebKit timestamp is empty.",
        )
    try:
        microseconds = int(float(original_str))
    except (TypeError, ValueError):
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=f"Non-numeric Chrome WebKit timestamp '{original_str}'.",
        )

    if microseconds <= 0:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=f"Chrome WebKit timestamp '{original_str}' is zero or negative (unset).",
        )

    try:
        dt = WINDOWS_EPOCH_UTC + timedelta(microseconds=microseconds)
    except (OverflowError, ValueError):
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=f"Chrome WebKit timestamp '{original_str}' overflowed valid datetime range.",
        )

    bounds_warn = _validate_year_bounds(dt, original_str)
    if bounds_warn:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc=_format_utc(dt),
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=bounds_warn,
        )

    return TimestampNormalizationResult(
        original_timestamp=original_str,
        normalized_timestamp_utc=_format_utc(dt),
        timezone_assumption=tz_label,
        extraction_status="parsed",
    )


def windows_filetime_to_utc(raw_value: Any) -> TimestampNormalizationResult:
    """Converts Windows FILETIME (100-nanosecond intervals since 1601-01-01Z) to UTC."""
    original_str = "" if raw_value is None else str(raw_value).strip()
    tz_label = "UTC (Windows 1601-01-01 FILETIME)"
    if not original_str:
        return TimestampNormalizationResult(
            original_timestamp="",
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning="Windows FILETIME value is empty.",
        )
    try:
        ticks = int(original_str)
    except (TypeError, ValueError):
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=f"Non-integer Windows FILETIME value '{original_str}'.",
        )

    if ticks <= 0:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=f"Windows FILETIME '{original_str}' is zero or negative.",
        )

    try:
        dt = WINDOWS_EPOCH_UTC + timedelta(microseconds=ticks // 10)
    except (OverflowError, ValueError):
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=f"Windows FILETIME '{original_str}' overflowed valid datetime range.",
        )

    bounds_warn = _validate_year_bounds(dt, original_str)
    if bounds_warn:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc=_format_utc(dt),
            timezone_assumption=tz_label,
            extraction_status="timestamp_error",
            warning=bounds_warn,
        )

    return TimestampNormalizationResult(
        original_timestamp=original_str,
        normalized_timestamp_utc=_format_utc(dt),
        timezone_assumption=tz_label,
        extraction_status="parsed",
    )


def _parse_string_timestamp(
    original_str: str,
    default_timezone_assumption: str,
    naive_is_warning: bool,
) -> TimestampNormalizationResult:
    cleaned = original_str.strip()
    if not cleaned:
        return TimestampNormalizationResult(
            original_timestamp="",
            normalized_timestamp_utc="",
            timezone_assumption=default_timezone_assumption,
            extraction_status="timestamp_error",
            warning="Timestamp string is empty.",
        )

    # Normalize common trailing UTC / GMT textual markers
    working = cleaned
    explicit_utc_marker = False
    upper = working.upper()
    if upper.endswith(" UTC"):
        working = working[:-4].strip() + "+00:00"
        explicit_utc_marker = True
    elif upper.endswith(" GMT"):
        working = working[:-4].strip() + "+00:00"
        explicit_utc_marker = True
    elif upper.endswith("Z"):
        working = working[:-1] + "+00:00"
        explicit_utc_marker = True
    else:
        working = _COMPACT_TZ_RE.sub(r"\1\2:\3", working)

    working_trunc = _truncate_submicroseconds(working)

    # Attempt ISO-8601 parsing first
    parsed_dt: Optional[datetime] = None
    try:
        parsed_dt = datetime.fromisoformat(working_trunc)
    except ValueError:
        parsed_dt = None

    if parsed_dt is None:
        naive_candidate = _truncate_submicroseconds(cleaned)
        for fmt in _NAIVE_DATETIME_FORMATS:
            try:
                parsed_dt = datetime.strptime(naive_candidate, fmt)
                break
            except ValueError:
                continue

    if parsed_dt is None:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc="",
            timezone_assumption=default_timezone_assumption,
            extraction_status="timestamp_error",
            warning=f"Unable to parse timestamp '{original_str}' into UTC.",
        )

    if parsed_dt.tzinfo is not None:
        utc_dt = parsed_dt.astimezone(timezone.utc)
        tz_note = (
            "Explicit UTC"
            if explicit_utc_marker or parsed_dt.utcoffset() == timedelta(0)
            else f"Explicit offset ({parsed_dt.tzname() or parsed_dt.utcoffset()}) converted to UTC"
        )
        bounds_warn = _validate_year_bounds(utc_dt, original_str)
        if bounds_warn:
            return TimestampNormalizationResult(
                original_timestamp=original_str,
                normalized_timestamp_utc=_format_utc(utc_dt),
                timezone_assumption=tz_note,
                extraction_status="timestamp_error",
                warning=bounds_warn,
            )
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc=_format_utc(utc_dt),
            timezone_assumption=tz_note,
            extraction_status="parsed",
        )

    # Naive timestamp: interpret as UTC while preserving explicit assumption
    utc_dt = parsed_dt.replace(tzinfo=timezone.utc)
    bounds_warn = _validate_year_bounds(utc_dt, original_str)
    if bounds_warn:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc=_format_utc(utc_dt),
            timezone_assumption=default_timezone_assumption,
            extraction_status="timestamp_error",
            warning=bounds_warn,
        )

    if naive_is_warning:
        return TimestampNormalizationResult(
            original_timestamp=original_str,
            normalized_timestamp_utc=_format_utc(utc_dt),
            timezone_assumption=default_timezone_assumption,
            extraction_status="warning_naive_timezone",
            warning=(
                f"Timestamp '{original_str}' lacked an explicit timezone offset; "
                f"normalized using assumption: {default_timezone_assumption}."
            ),
        )

    return TimestampNormalizationResult(
        original_timestamp=original_str,
        normalized_timestamp_utc=_format_utc(utc_dt),
        timezone_assumption=default_timezone_assumption,
        extraction_status="parsed",
    )


def normalize_timestamp(
    raw_value: Any,
    timestamp_format: str = "auto",
    default_timezone_assumption: str = "Assumed UTC (source lacks explicit offset)",
    naive_is_warning: bool = False,
) -> TimestampNormalizationResult:
    """Converts a raw artifact timestamp to UTC while preserving the original string."""
    fmt = (timestamp_format or "auto").strip().lower()
    if fmt == "chrome_webkit_us":
        return chrome_webkit_to_utc(raw_value)
    if fmt == "windows_filetime":
        return windows_filetime_to_utc(raw_value)
    if fmt in {"unix_seconds", "unix_ms"}:
        original_str = "" if raw_value is None else str(raw_value).strip()
        tz_label = "UTC (Unix epoch)"
        try:
            numeric = float(original_str)
            if fmt == "unix_ms":
                numeric /= 1000.0
            dt = datetime.fromtimestamp(numeric, tz=timezone.utc)
            return TimestampNormalizationResult(
                original_timestamp=original_str,
                normalized_timestamp_utc=_format_utc(dt),
                timezone_assumption=tz_label,
                extraction_status="parsed",
            )
        except (TypeError, ValueError, OverflowError, OSError):
            return TimestampNormalizationResult(
                original_timestamp=original_str,
                normalized_timestamp_utc="",
                timezone_assumption=tz_label,
                extraction_status="timestamp_error",
                warning=f"Unable to parse Unix timestamp '{original_str}'.",
            )

    original_str = "" if raw_value is None else str(raw_value).strip()
    return _parse_string_timestamp(
        original_str=original_str,
        default_timezone_assumption=default_timezone_assumption,
        naive_is_warning=naive_is_warning,
    )


def normalize_events(
    investigation_id: str,
    evidence_id: str,
    extraction_run_id: str,
    raw_events: List[RawExtractedEvent],
    extracted_at: Optional[str] = None,
) -> Tuple[List[ForensicEventRecord], List[str]]:
    """Transforms parser-specific RawExtractedEvents into unified ForensicEventRecords."""
    timestamp_now = extracted_at or utc_now_iso()
    run_token = extraction_run_id.replace("RUN-", "")[-10:]
    normalized_records: List[ForensicEventRecord] = []
    warnings: List[str] = []

    for index, raw in enumerate(raw_events, start=1):
        ts_res = normalize_timestamp(
            raw_value=raw.original_timestamp,
            timestamp_format=raw.timestamp_format,
            default_timezone_assumption=raw.default_timezone_assumption,
            naive_is_warning=raw.naive_is_warning,
        )
        if ts_res.warning:
            warnings.append(
                f"[{raw.source_artifact}:{raw.source_record_id or index}] {ts_res.warning}"
            )

        event_metadata = dict(raw.metadata)
        if ts_res.warning:
            event_metadata["timestamp_normalization_warning"] = ts_res.warning

        event_id = f"EVT-{run_token}-{index:06d}"
        record = ForensicEventRecord(
            event_id=event_id,
            investigation_id=investigation_id,
            evidence_id=evidence_id,
            extraction_run_id=extraction_run_id,
            source_artifact=raw.source_artifact,
            event_type=raw.event_type,
            object_name=raw.object_name,
            object_path=raw.object_path,
            original_timestamp=ts_res.original_timestamp,
            normalized_utc=ts_res.normalized_timestamp_utc,
            timestamp_type=raw.timestamp_type,
            extraction_method=raw.extraction_method,
            timezone_assumption=ts_res.timezone_assumption,
            timezone_info=ts_res.timezone_assumption,
            source_record_id=raw.source_record_id,
            extraction_status=ts_res.extraction_status,
            parser_status=ts_res.extraction_status,
            evidence_reference=raw.evidence_reference,
            extracted_at=timestamp_now,
            raw_payload=event_metadata,
        )
        normalized_records.append(record)

    return normalized_records, warnings
