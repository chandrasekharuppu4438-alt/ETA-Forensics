"""External Reference Validation & Ingestion Engine (Phase 5).

Validates investigator-supplied CSV and JSON external reference records and
embedded independent reference timestamps before they can be used as forensic
time anchors.

Strict forensic rules:
- Never fabricates external timestamps.
- Never silently assumes UTC when the reference timezone is missing or unknown.
- Rejects ordinary local filesystem timestamps submitted as external references
  unless backed by independent corroboration.
- Detects duplicate references and flags conflicting references transparently.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from database.models import VALID_ANCHOR_TYPES

MAX_REFERENCE_IMPORT_BYTES = 10 * 1024 * 1024  # 10 MB safety limit
_FRACTIONAL_RE = re.compile(r"(\.\d+)")
_OFFSET_TZ_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
_TRAILING_OFFSET_RE = re.compile(r"(Z|[+-]\d{2}:?\d{2})$", re.IGNORECASE)

_FORBIDDEN_LOCAL_ONLY_SOURCES = frozenset(
    {
        "ntfs_mft",
        "ntfs_mft_csv",
        "local_file",
        "local_filesystem",
        "file_mtime",
        "file_ctime",
        "filesystem_timestamp",
        "ordinary_file_timestamp",
        "unverified_local_file",
    }
)

_UNKNOWN_TZ_TOKENS = frozenset(
    {"", "unknown", "unk", "none", "null", "n/a", "na", "local", "unspecified", "missing"}
)

_SOURCE_TYPE_MAP: Dict[str, str] = {
    "system_clock_sync": "system_clock_sync",
    "clock_sync": "system_clock_sync",
    "ntp": "ntp_sync_record",
    "ntp_sync": "ntp_sync_record",
    "ntp_sync_record": "ntp_sync_record",
    "w32time": "windows_time_service",
    "windows_time_service": "windows_time_service",
    "external_server": "external_server_timestamp",
    "external_server_timestamp": "external_server_timestamp",
    "http_server": "external_server_timestamp",
    "mail_server": "external_server_timestamp",
    "cloud_server": "external_server_timestamp",
    "authenticated_log": "authenticated_service_log",
    "authenticated_service_log": "authenticated_service_log",
    "service_log": "authenticated_service_log",
    "idp_log": "authenticated_service_log",
    "network": "network_derived_timestamp",
    "network_derived": "network_derived_timestamp",
    "network_derived_timestamp": "network_derived_timestamp",
    "pcap": "network_derived_timestamp",
    "tls_handshake": "network_derived_timestamp",
    "third_party": "trusted_third_party_record",
    "trusted_third_party": "trusted_third_party_record",
    "trusted_third_party_record": "trusted_third_party_record",
    "investigator_reference": "trusted_third_party_record",
}

_SOURCE_RELIABILITY_DEFAULT: Dict[str, Tuple[str, float, float]] = {
    # anchor_type -> (source_reliability, base_confidence_score, default_uncertainty_seconds)
    "ntp_sync_record": ("high", 0.90, 0.5),
    "trusted_third_party_record": ("high", 0.85, 1.0),
    "authenticated_service_log": ("high", 0.82, 1.0),
    "external_server_timestamp": ("medium", 0.75, 2.0),
    "network_derived_timestamp": ("medium", 0.72, 2.0),
    "windows_time_service": ("medium", 0.65, 2.0),
    "system_clock_sync": ("low", 0.45, 2.0),
}

_CSV_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "reference_timestamp": ("referencetimestamp", "externaltimestamp", "reftime", "servertime", "timestamp"),
    "reference_timezone": ("referencetimezone", "timezone", "tz", "reftz"),
    "reference_source": ("referencesource", "sourcename", "source", "provider"),
    "anchor_type": ("anchortype", "sourcetype", "category", "type"),
    "source_description": ("sourcedescription", "description", "notes", "provenance"),
    "system_timestamp": ("systemtimestamp", "observedtimestamp", "localtimestamp", "systime"),
    "system_timezone": ("systemtimezone", "observedtimezone", "systz"),
    "forensic_event_id": ("forensiceventid", "eventid", "linkedeventid"),
    "evidence_id": ("evidenceid",),
    "source_reliability": ("sourcereliability", "reliability"),
    "uncertainty_seconds": ("uncertaintyseconds", "uncertainty", "errorbounds"),
    "supporting_evidence": ("supportingevidence", "evidenceref", "evidencereference", "corroboration"),
}


@dataclass
class ValidatedReferenceRecord:
    """Normalized and validated external reference record ready for anchor creation."""

    row_index: int
    anchor_type: str
    reference_source: str
    source_description: str
    reference_timestamp_raw: str
    reference_timestamp_utc: str
    reference_timezone: str
    system_timestamp_raw: str
    system_timestamp_utc: Optional[str]
    forensic_event_id: Optional[str]
    evidence_id: Optional[str]
    source_reliability: str
    confidence_score: float
    confidence_level: str
    uncertainty_seconds: float
    supporting_evidence: List[str]
    fingerprint: str
    warnings: List[str] = field(default_factory=list)
    authenticity_notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "row_index": self.row_index,
            "anchor_type": self.anchor_type,
            "reference_source": self.reference_source,
            "source_description": self.source_description,
            "reference_timestamp_raw": self.reference_timestamp_raw,
            "reference_timestamp_utc": self.reference_timestamp_utc,
            "reference_timezone": self.reference_timezone,
            "system_timestamp_raw": self.system_timestamp_raw,
            "system_timestamp_utc": self.system_timestamp_utc,
            "forensic_event_id": self.forensic_event_id,
            "evidence_id": self.evidence_id,
            "source_reliability": self.source_reliability,
            "confidence_score": self.confidence_score,
            "confidence_level": self.confidence_level,
            "uncertainty_seconds": self.uncertainty_seconds,
            "supporting_evidence": self.supporting_evidence,
            "fingerprint": self.fingerprint,
            "warnings": self.warnings,
            "authenticity_notes": self.authenticity_notes,
        }


@dataclass
class RejectedReferenceRecord:
    """Captures an invalid, incomplete, or duplicate reference entry with exact reasons."""

    row_index: int
    reason_code: str
    reason: str
    raw_record: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "row_index": self.row_index,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "raw_record": self.raw_record,
        }


@dataclass
class ReferenceValidationBatchResult:
    """Complete result of validating a CSV/JSON batch of external reference records."""

    valid_records: List[ValidatedReferenceRecord] = field(default_factory=list)
    rejected_records: List[RejectedReferenceRecord] = field(default_factory=list)
    duplicate_count: int = 0
    consistency_warnings: List[str] = field(default_factory=list)
    total_rows_scanned: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_rows_scanned": self.total_rows_scanned,
            "valid_count": len(self.valid_records),
            "rejected_count": len(self.rejected_records),
            "duplicate_count": self.duplicate_count,
            "consistency_warnings": self.consistency_warnings,
            "valid_records": [r.to_dict() for r in self.valid_records],
            "rejected_records": [r.to_dict() for r in self.rejected_records],
        }


def _norm_key(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").strip().lower())


def _truncate_submicroseconds(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        frac = match.group(1)
        return frac[:7] if len(frac) > 7 else frac

    return _FRACTIONAL_RE.sub(_repl, text, count=1)


def resolve_timezone_strict(tz_label: Optional[str]) -> Tuple[Optional[tzinfo], str, Optional[str]]:
    """Resolves an explicit timezone label strictly without defaulting unknown values to UTC."""
    raw = (tz_label or "").strip()
    if raw.lower() in _UNKNOWN_TZ_TOKENS:
        return None, "UNKNOWN", "Timezone is missing or marked unknown; UTC cannot be silently assumed."

    upper = raw.upper()
    if upper in {"UTC", "GMT", "Z", "ETC/UTC", "UTC+00:00", "UTC-00:00"}:
        return timezone.utc, "UTC", None

    # Handle UTC+HH:MM / GMT-HH:MM prefixes
    stripped = re.sub(r"^(UTC|GMT)", "", upper).strip()
    m = _OFFSET_TZ_RE.match(stripped)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hours = int(m.group(2))
        minutes = int(m.group(3))
        if hours > 14 or minutes >= 60:
            return None, raw, f"Timezone offset '{raw}' is out of valid range (-14:00 to +14:00)."
        offset = timedelta(hours=sign * hours, minutes=sign * minutes)
        canonical = f"{m.group(1)}{hours:02d}:{minutes:02d}"
        return timezone(offset), canonical, None

    # Handle IANA timezone identifiers (e.g., America/New_York, Asia/Kolkata, Europe/Zurich)
    try:
        zi = ZoneInfo(raw)
        return zi, raw, None
    except ZoneInfoNotFoundError:
        return None, raw, f"Unrecognized timezone identifier '{raw}'."


def parse_timestamp_strict_tz(
    raw_timestamp: str,
    explicit_timezone: Optional[str] = None,
) -> Tuple[Optional[str], str, float, Optional[str]]:
    """Parses a timestamp ONLY when timezone is explicitly present or supplied.

    Returns (utc_iso_str_or_None, resolved_tz_label, precision_uncertainty_seconds, error_or_None).
    Never silently assumes UTC for naive timestamps with unknown timezone.
    """
    cleaned = (raw_timestamp or "").strip()
    if not cleaned:
        return None, "UNKNOWN", 0.0, "Timestamp value is empty."

    working = cleaned
    has_embedded_tz = False
    embedded_tz_label = ""

    upper = working.upper()
    if upper.endswith(" UTC"):
        working = working[:-4].strip() + "+00:00"
        has_embedded_tz = True
        embedded_tz_label = "UTC"
    elif upper.endswith(" GMT"):
        working = working[:-4].strip() + "+00:00"
        has_embedded_tz = True
        embedded_tz_label = "GMT"
    elif upper.endswith("Z"):
        working = working[:-1] + "+00:00"
        has_embedded_tz = True
        embedded_tz_label = "UTC"
    else:
        tz_match = _TRAILING_OFFSET_RE.search(working)
        if tz_match:
            has_embedded_tz = True
            token = tz_match.group(1)
            if len(token) == 5 and token[0] in "+-":
                working = working[:-5] + f"{token[:3]}:{token[3:]}"
                embedded_tz_label = f"{token[:3]}:{token[3:]}"
            else:
                embedded_tz_label = token

    working_trunc = _truncate_submicroseconds(working)
    parsed_dt: Optional[datetime] = None
    try:
        parsed_dt = datetime.fromisoformat(working_trunc)
    except ValueError:
        for fmt in (
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S.%f",
            "%Y/%m/%d %H:%M:%S",
        ):
            try:
                parsed_dt = datetime.strptime(_truncate_submicroseconds(cleaned), fmt)
                break
            except ValueError:
                continue

    if parsed_dt is None:
        return None, (explicit_timezone or "UNKNOWN"), 0.0, f"Invalid timestamp format: '{cleaned}'."

    # Estimate resolution uncertainty from timestamp precision
    has_fractional = "." in cleaned
    precision_uncertainty = 0.05 if has_fractional else 1.0

    if parsed_dt.tzinfo is not None and has_embedded_tz:
        resolved_tz = embedded_tz_label or str(parsed_dt.tzinfo)
        # If an explicit timezone was also passed and contradicts embedded offset, reject!
        if explicit_timezone and explicit_timezone.strip().lower() not in _UNKNOWN_TZ_TOKENS:
            exp_tz, exp_label, exp_err = resolve_timezone_strict(explicit_timezone)
            if exp_err:
                return None, exp_label, 0.0, exp_err
            assert exp_tz is not None
            embedded_off = parsed_dt.utcoffset()
            expected_off = parsed_dt.astimezone(exp_tz).utcoffset()
            if embedded_off != expected_off:
                return (
                    None,
                    exp_label,
                    0.0,
                    f"Embedded timestamp offset ({resolved_tz}) conflicts with supplied timezone ({exp_label}).",
                )
        utc_dt = parsed_dt.astimezone(timezone.utc)
    else:
        # Naive timestamp: MUST have a valid explicit timezone; NEVER assume UTC silently!
        exp_tz, exp_label, exp_err = resolve_timezone_strict(explicit_timezone)
        if exp_err or exp_tz is None:
            return (
                None,
                "UNKNOWN",
                0.0,
                "Timestamp lacks an embedded timezone offset and reference_timezone is missing or unknown; "
                "ETA-Forensics refuses to silently assume UTC.",
            )
        aware_dt = parsed_dt.replace(tzinfo=exp_tz)
        utc_dt = aware_dt.astimezone(timezone.utc)
        resolved_tz = exp_label

    if utc_dt.year < 1970 or utc_dt.year > 2100:
        return (
            None,
            resolved_tz,
            0.0,
            f"Resolved UTC year {utc_dt.year} is outside valid forensic bounds (1970-2100).",
        )

    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), resolved_tz, precision_uncertainty, None


def compute_reference_fingerprint(
    anchor_type: str,
    reference_source: str,
    reference_timestamp_utc: str,
    system_timestamp_utc: str,
    forensic_event_id: Optional[str] = None,
) -> str:
    """Creates a deterministic SHA-256 deduplication key for an anchor/reference."""
    canonical = "|".join(
        [
            (anchor_type or "").strip().lower(),
            (reference_source or "").strip().lower(),
            (reference_timestamp_utc or "").strip(),
            (system_timestamp_utc or "").strip(),
            (forensic_event_id or "").strip().upper(),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _score_to_confidence_level(score: float) -> str:
    if score >= 0.78:
        return "high"
    if score >= 0.55:
        return "medium"
    if score >= 0.30:
        return "low"
    return "insufficient"


def _normalize_raw_dict(raw: Dict[str, Any]) -> Dict[str, Any]:
    normalized_keys = {_norm_key(str(k)): v for k, v in raw.items() if k is not None}
    out: Dict[str, Any] = {}
    for canonical, aliases in _CSV_FIELD_ALIASES.items():
        for alias in aliases:
            if alias in normalized_keys and normalized_keys[alias] not in (None, ""):
                out[canonical] = normalized_keys[alias]
                break
    return out


def validate_single_reference(
    raw_entry: Dict[str, Any],
    row_index: int,
) -> Tuple[Optional[ValidatedReferenceRecord], Optional[RejectedReferenceRecord]]:
    """Validates a single investigator-supplied external reference entry."""
    if not isinstance(raw_entry, dict):
        return None, RejectedReferenceRecord(
            row_index=row_index,
            reason_code="invalid_structure",
            reason="Reference entry must be a JSON object or CSV row.",
            raw_record={"value": str(raw_entry)[:200]},
        )

    rec = _normalize_raw_dict(raw_entry)

    ref_source = str(rec.get("reference_source") or "").strip()
    if not ref_source:
        return None, RejectedReferenceRecord(
            row_index=row_index,
            reason_code="missing_reference_source",
            reason="Missing required 'reference_source' field identifying the independent external source.",
            raw_record=raw_entry,
        )

    raw_type_clean = str(rec.get("anchor_type") or "trusted_third_party_record").strip().lower()
    raw_type_compact = _norm_key(raw_type_clean)
    raw_source_lower = ref_source.lower()
    raw_source_compact = _norm_key(ref_source)
    forbidden_compact = {_norm_key(s) for s in _FORBIDDEN_LOCAL_ONLY_SOURCES}
    local_fs_keywords = ("$mft", "$usnjrnl", "$logfile", "ntfs_mft", "ntfs mft", "local filesystem", "local file")
    if (
        raw_type_compact in forbidden_compact
        or raw_source_compact in forbidden_compact
        or any(kw in raw_source_lower for kw in local_fs_keywords)
        or any(kw in raw_type_clean for kw in local_fs_keywords)
    ):
        return None, RejectedReferenceRecord(
            row_index=row_index,
            reason_code="uncorroborated_local_file_timestamp",
            reason=(
                "Ordinary local filesystem timestamps cannot be registered as independent external "
                "references without independent external corroboration."
            ),
            raw_record=raw_entry,
        )

    compact_type_map = {_norm_key(k): v for k, v in _SOURCE_TYPE_MAP.items()}
    anchor_type = _SOURCE_TYPE_MAP.get(raw_type_clean) or compact_type_map.get(raw_type_compact)
    if anchor_type is None:
        if raw_type_clean in VALID_ANCHOR_TYPES:
            anchor_type = raw_type_clean
        else:
            return None, RejectedReferenceRecord(
                row_index=row_index,
                reason_code="invalid_anchor_type",
                reason=(
                    f"Unsupported anchor/source type '{rec.get('anchor_type')}'. "
                    f"Allowed types: {', '.join(VALID_ANCHOR_TYPES)}."
                ),
                raw_record=raw_entry,
            )

    ref_ts_raw = str(rec.get("reference_timestamp") or "").strip()
    ref_tz_raw = str(rec.get("reference_timezone") or "").strip()
    if not ref_ts_raw:
        return None, RejectedReferenceRecord(
            row_index=row_index,
            reason_code="missing_reference_timestamp",
            reason="Missing required 'reference_timestamp' field.",
            raw_record=raw_entry,
        )

    ref_utc, resolved_ref_tz, ref_prec_unc, ref_err = parse_timestamp_strict_tz(
        raw_timestamp=ref_ts_raw,
        explicit_timezone=ref_tz_raw or None,
    )
    if ref_err or not ref_utc:
        code = "missing_or_unknown_timezone" if "timezone" in (ref_err or "").lower() else "invalid_reference_timestamp"
        return None, RejectedReferenceRecord(
            row_index=row_index,
            reason_code=code,
            reason=ref_err or "Invalid reference timestamp.",
            raw_record=raw_entry,
        )

    # Optional system timestamp (must also have explicit timezone or linked forensic_event_id)
    sys_ts_raw = str(rec.get("system_timestamp") or "").strip()
    sys_tz_raw = str(rec.get("system_timezone") or "").strip()
    forensic_event_id = str(rec.get("forensic_event_id") or "").strip().upper() or None
    evidence_id = str(rec.get("evidence_id") or "").strip().upper() or None

    sys_utc: Optional[str] = None
    sys_prec_unc = 0.0
    warnings: List[str] = []

    if sys_ts_raw:
        sys_utc, _, sys_prec_unc, sys_err = parse_timestamp_strict_tz(
            raw_timestamp=sys_ts_raw,
            explicit_timezone=sys_tz_raw or None,
        )
        if sys_err or not sys_utc:
            return None, RejectedReferenceRecord(
                row_index=row_index,
                reason_code="invalid_system_timestamp",
                reason=f"Supplied system_timestamp is invalid: {sys_err}",
                raw_record=raw_entry,
            )
    elif not forensic_event_id:
        warnings.append(
            "No system_timestamp or forensic_event_id provided; reference will be correlated by "
            "closest observed forensic event within matching tolerance."
        )

    default_rel, base_conf, default_unc = _SOURCE_RELIABILITY_DEFAULT.get(
        anchor_type, ("medium", 0.70, 2.0)
    )
    supplied_rel = str(rec.get("source_reliability") or "").strip().lower()
    if supplied_rel in {"high", "medium", "low", "unverified"}:
        source_reliability = supplied_rel
        rel_scores = {"high": 0.85, "medium": 0.70, "low": 0.45, "unverified": 0.25}
        confidence_score = round(min(base_conf, rel_scores[supplied_rel]), 3)
    else:
        source_reliability = default_rel
        confidence_score = base_conf

    uncertainty_seconds = max(default_unc, ref_prec_unc, sys_prec_unc)
    if "uncertainty_seconds" in rec:
        try:
            supplied_unc = float(rec["uncertainty_seconds"])
            if supplied_unc < 0:
                return None, RejectedReferenceRecord(
                    row_index=row_index,
                    reason_code="invalid_uncertainty",
                    reason="uncertainty_seconds cannot be negative.",
                    raw_record=raw_entry,
                )
            uncertainty_seconds = max(supplied_unc, ref_prec_unc)
        except (TypeError, ValueError):
            return None, RejectedReferenceRecord(
                row_index=row_index,
                reason_code="invalid_uncertainty",
                reason=f"Invalid numeric uncertainty_seconds value: '{rec['uncertainty_seconds']}'.",
                raw_record=raw_entry,
            )

    if uncertainty_seconds > 30.0:
        confidence_score = round(max(0.25, confidence_score - 0.25), 3)
        warnings.append(
            f"High reference uncertainty (±{uncertainty_seconds:.2f}s) lowers anchor confidence."
        )

    raw_supp = rec.get("supporting_evidence")
    if isinstance(raw_supp, list):
        supporting = [str(item).strip() for item in raw_supp if str(item).strip()]
    elif raw_supp:
        supporting = [s.strip() for s in str(raw_supp).split(";") if s.strip()]
    else:
        supporting = [f"Investigator reference ({ref_source})"]

    source_desc = str(rec.get("source_description") or "").strip() or (
        f"Investigator-supplied external reference from {ref_source}"
    )
    fingerprint = compute_reference_fingerprint(
        anchor_type=anchor_type,
        reference_source=ref_source,
        reference_timestamp_utc=ref_utc,
        system_timestamp_utc=sys_utc or "",
        forensic_event_id=forensic_event_id,
    )

    authenticity_notes = (
        f"Classified as '{anchor_type}' with '{source_reliability}' source reliability; "
        f"timezone explicitly verified as '{resolved_ref_tz}'."
    )

    return (
        ValidatedReferenceRecord(
            row_index=row_index,
            anchor_type=anchor_type,
            reference_source=ref_source,
            source_description=source_desc,
            reference_timestamp_raw=ref_ts_raw,
            reference_timestamp_utc=ref_utc,
            reference_timezone=resolved_ref_tz,
            system_timestamp_raw=sys_ts_raw,
            system_timestamp_utc=sys_utc,
            forensic_event_id=forensic_event_id,
            evidence_id=evidence_id,
            source_reliability=source_reliability,
            confidence_score=confidence_score,
            confidence_level=_score_to_confidence_level(confidence_score),
            uncertainty_seconds=round(uncertainty_seconds, 4),
            supporting_evidence=supporting,
            fingerprint=fingerprint,
            warnings=warnings,
            authenticity_notes=authenticity_notes,
        ),
        None,
    )


def validate_reference_batch(
    entries: List[Dict[str, Any]],
    existing_fingerprints: Optional[set[str]] = None,
    conflict_threshold_seconds: float = 15.0,
) -> ReferenceValidationBatchResult:
    """Validates a batch of reference entries, checking duplicates and consistency."""
    result = ReferenceValidationBatchResult(total_rows_scanned=len(entries))
    seen_fps = set(existing_fingerprints or set())

    for idx, entry in enumerate(entries, start=1):
        valid_rec, rejected_rec = validate_single_reference(entry, row_index=idx)
        if rejected_rec is not None:
            result.rejected_records.append(rejected_rec)
            continue
        assert valid_rec is not None
        if valid_rec.fingerprint in seen_fps:
            result.duplicate_count += 1
            result.rejected_records.append(
                RejectedReferenceRecord(
                    row_index=idx,
                    reason_code="duplicate_reference",
                    reason=(
                        f"Duplicate reference record detected (fingerprint {valid_rec.fingerprint[:12]}...); "
                        "skipped to prevent double-counting."
                    ),
                    raw_record=entry,
                )
            )
            continue
        seen_fps.add(valid_rec.fingerprint)
        result.valid_records.append(valid_rec)

    # Cross-reference consistency check for entries carrying both system & reference timestamps
    paired: List[Tuple[ValidatedReferenceRecord, float, float]] = []
    for rec in result.valid_records:
        if rec.system_timestamp_utc:
            sys_dt = datetime.fromisoformat(rec.system_timestamp_utc.replace("Z", "+00:00"))
            ref_dt = datetime.fromisoformat(rec.reference_timestamp_utc.replace("Z", "+00:00"))
            paired.append((rec, sys_dt.timestamp(), (ref_dt - sys_dt).total_seconds()))

    for i in range(len(paired)):
        for j in range(i + 1, len(paired)):
            rec_a, sys_a, off_a = paired[i]
            rec_b, sys_b, off_b = paired[j]
            if abs(sys_a - sys_b) <= 300.0 and abs(off_a - off_b) > conflict_threshold_seconds:
                result.consistency_warnings.append(
                    f"Conflicting references detected between row {rec_a.row_index} ({rec_a.reference_source}, "
                    f"offset {off_a:+.2f}s) and row {rec_b.row_index} ({rec_b.reference_source}, "
                    f"offset {off_b:+.2f}s) within 300s observation window."
                )

    return result


def parse_and_validate_reference_file(
    raw_text: str,
    filename: str = "references.json",
    file_format: str = "auto",
    existing_fingerprints: Optional[set[str]] = None,
    conflict_threshold_seconds: float = 15.0,
) -> ReferenceValidationBatchResult:
    """Parses investigator-supplied CSV or JSON reference text and validates every row."""
    if not raw_text or not raw_text.strip():
        return ReferenceValidationBatchResult(
            total_rows_scanned=0,
            rejected_records=[
                RejectedReferenceRecord(
                    row_index=0,
                    reason_code="empty_file",
                    reason="Uploaded reference file is empty.",
                )
            ],
        )

    encoded_size = len(raw_text.encode("utf-8", errors="ignore"))
    if encoded_size > MAX_REFERENCE_IMPORT_BYTES:
        return ReferenceValidationBatchResult(
            total_rows_scanned=0,
            rejected_records=[
                RejectedReferenceRecord(
                    row_index=0,
                    reason_code="file_too_large",
                    reason=f"Reference payload exceeds {MAX_REFERENCE_IMPORT_BYTES // (1024 * 1024)} MB limit.",
                )
            ],
        )

    if "\x00" in raw_text:
        return ReferenceValidationBatchResult(
            total_rows_scanned=0,
            rejected_records=[
                RejectedReferenceRecord(
                    row_index=0,
                    reason_code="binary_payload_rejected",
                    reason="Reference import contains NUL bytes and is not a valid UTF-8 CSV/JSON file.",
                )
            ],
        )

    fmt = (file_format or "auto").strip().lower()
    if fmt == "auto":
        lower_name = (filename or "").strip().lower()
        stripped = raw_text.lstrip()
        if lower_name.endswith(".json") or stripped.startswith(("{", "[")):
            fmt = "json"
        else:
            fmt = "csv"

    entries: List[Dict[str, Any]] = []
    if fmt == "json":
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return ReferenceValidationBatchResult(
                total_rows_scanned=0,
                rejected_records=[
                    RejectedReferenceRecord(
                        row_index=0,
                        reason_code="invalid_json",
                        reason=f"Invalid JSON syntax: {exc}",
                    )
                ],
            )
        if isinstance(parsed, list):
            entries = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("references"), list):
            entries = parsed["references"]
        elif isinstance(parsed, dict):
            entries = [parsed]
        else:
            return ReferenceValidationBatchResult(
                total_rows_scanned=0,
                rejected_records=[
                    RejectedReferenceRecord(
                        row_index=0,
                        reason_code="invalid_json_structure",
                        reason="JSON reference file must be an array of objects or an object containing 'references'.",
                    )
                ],
            )
    elif fmt == "csv":
        reader = csv.DictReader(io.StringIO(raw_text.lstrip("\ufeff")))
        if not reader.fieldnames:
            return ReferenceValidationBatchResult(
                total_rows_scanned=0,
                rejected_records=[
                    RejectedReferenceRecord(
                        row_index=0,
                        reason_code="missing_csv_header",
                        reason="CSV reference file has no header row.",
                    )
                ],
            )
        entries = [dict(row) for row in reader if any((v or "").strip() for v in row.values())]
    else:
        return ReferenceValidationBatchResult(
            total_rows_scanned=0,
            rejected_records=[
                RejectedReferenceRecord(
                    row_index=0,
                    reason_code="unsupported_format",
                    reason=f"Unsupported reference format '{fmt}'. Only CSV and JSON are supported.",
                )
            ],
        )

    if not entries:
        return ReferenceValidationBatchResult(
            total_rows_scanned=0,
            rejected_records=[
                RejectedReferenceRecord(
                    row_index=0,
                    reason_code="no_reference_rows",
                    reason="Reference file contained no data rows.",
                )
            ],
        )

    return validate_reference_batch(
        entries=entries,
        existing_fingerprints=existing_fingerprints,
        conflict_threshold_seconds=conflict_threshold_seconds,
    )
