"""NTFS $STANDARD_INFORMATION ($SI) vs $FILE_NAME ($FN) Timestamp Comparator (Phase 7).

Reconstructs per-file MFT entries from Phase 4 normalized `ntfs_mft_csv` forensic
events, compares all 8 MACE timestamps ($SI and $FN Created, Modified, MFT Changed,
Accessed), checks chronological consistency, evaluates Phase 6 piecewise clock-model
support without modifying observed timestamps, and explicitly accounts for legitimate
Windows NTFS behaviors (file copy, NTFS filesystem tunneling, rename/move, ordinary
$SI modification updates, timestamp granularity, and application-specific updates).

Forensic Provenance Note:
Operates exclusively on parsed $MFT CSV exports (e.g., MFTECmd) ingested in Phase 4.
Does not claim raw binary $MFT cluster parsing.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from forensic_engine.clock_offset import apply_estimated_offset, parse_utc_iso

MACE_FIELDS: Tuple[str, ...] = ("created", "modified", "mft_changed", "accessed")

_EVENT_TYPE_TO_PAIR: Dict[str, Tuple[str, str]] = {
    "mft_si_created": ("si", "created"),
    "mft_si_modified": ("si", "modified"),
    "mft_si_mft_changed": ("si", "mft_changed"),
    "mft_si_accessed": ("si", "accessed"),
    "mft_fn_created": ("fn", "created"),
    "mft_fn_modified": ("fn", "modified"),
    "mft_fn_mft_changed": ("fn", "mft_changed"),
    "mft_fn_accessed": ("fn", "accessed"),
}

_TS_TYPE_TO_PAIR: Dict[str, Tuple[str, str]] = {
    "$SI_CREATED": ("si", "created"),
    "$SI_MODIFIED": ("si", "modified"),
    "$SI_MFT_CHANGED": ("si", "mft_changed"),
    "$SI_ACCESSED": ("si", "accessed"),
    "$FN_CREATED": ("fn", "created"),
    "$FN_MODIFIED": ("fn", "modified"),
    "$FN_MFT_CHANGED": ("fn", "mft_changed"),
    "$FN_ACCESSED": ("fn", "accessed"),
}


def _try_parse_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts or not str(ts).strip():
        return None
    raw = str(ts).strip()
    try:
        return parse_utc_iso(raw).timestamp()
    except ValueError:
        pass
    # Fallback for common MFTECmd CSV formats if present inside bundled raw metadata
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
    ):
        trimmed = raw.rstrip("Z")
        if "." in trimmed:
            base, frac = trimmed.split(".", 1)
            frac_digits = "".join(ch for ch in frac if ch.isdigit())
            trimmed = f"{base}.{frac_digits[:6].ljust(6, '0')}" if frac_digits else base
        try:
            dt = datetime.strptime(trimmed, fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def _has_zero_subseconds(raw_ts: Optional[str]) -> bool:
    """Detects exact zero subseconds (e.g., .000000 or .0000000) which can occur in timestomping or coarse APIs."""
    if not raw_ts:
        return False
    text = str(raw_ts).strip().rstrip("Z")
    if "." not in text:
        return True
    frac = text.split(".", 1)[1]
    digits = "".join(ch for ch in frac if ch.isdigit())
    return bool(digits) and set(digits) == {"0"}


def _evaluate_clock_segment(
    ts_utc: Optional[str],
    segments: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Non-destructively evaluates Phase 6 piecewise clock model support for a timestamp."""
    if not ts_utc or not segments:
        return {
            "is_supported": False,
            "segment_id": None,
            "segment_type": "no_clock_model",
            "applied_offset_seconds": None,
            "uncertainty_seconds": None,
            "estimated_corrected_utc": None,
            "warning": "No Phase 6 piecewise clock model available for this period.",
        }
    ev_ep = _try_parse_epoch(ts_utc)
    if ev_ep is None:
        return {
            "is_supported": False,
            "segment_id": None,
            "segment_type": "unparseable",
            "applied_offset_seconds": None,
            "uncertainty_seconds": None,
            "estimated_corrected_utc": None,
            "warning": "Observed timestamp could not be parsed for clock-model lookup.",
        }

    ordered = sorted(
        segments,
        key=lambda s: int(s.get("segment_index", 0)),
    )
    matched: Optional[Dict[str, Any]] = None
    for idx, seg in enumerate(ordered):
        s0 = _try_parse_epoch(seg.get("segment_start_utc"))
        s1 = _try_parse_epoch(seg.get("segment_end_utc"))
        if s0 is None or s1 is None:
            continue
        is_last = idx == len(ordered) - 1
        if ev_ep >= s0 and (ev_ep <= s1 if is_last else ev_ep < s1):
            matched = seg
            break

    if matched is None:
        return {
            "is_supported": False,
            "segment_id": None,
            "segment_type": "outside_clock_model",
            "applied_offset_seconds": None,
            "uncertainty_seconds": None,
            "estimated_corrected_utc": None,
            "warning": "Timestamp falls outside all Phase 6 clock-model segments; extrapolation withheld.",
        }

    is_supported = bool(matched.get("is_supported"))
    base_off = matched.get("base_offset_seconds")
    if not is_supported or base_off is None:
        return {
            "is_supported": False,
            "segment_id": matched.get("segment_id"),
            "segment_type": str(matched.get("segment_type") or "insufficient_evidence"),
            "applied_offset_seconds": None,
            "uncertainty_seconds": matched.get("uncertainty_seconds"),
            "estimated_corrected_utc": None,
            "warning": str(
                matched.get("extrapolation_warning")
                or "Timestamp falls inside an unsupported Phase 6 clock-model segment."
            ),
        }

    applied = float(base_off)
    if (
        matched.get("segment_type") == "gradual_drift"
        and matched.get("drift_rate_sec_per_hour") is not None
        and matched.get("reference_epoch_utc")
    ):
        ref_ep = _try_parse_epoch(matched.get("reference_epoch_utc"))
        if ref_ep is not None:
            dt_hours = (ev_ep - ref_ep) / 3600.0
            applied = float(base_off) + float(matched["drift_rate_sec_per_hour"]) * dt_hours

    applied = round(applied, 4)
    corrected = apply_estimated_offset(ts_utc, applied)
    return {
        "is_supported": True,
        "segment_id": matched.get("segment_id"),
        "segment_type": str(matched.get("segment_type") or "stable_offset"),
        "applied_offset_seconds": applied,
        "uncertainty_seconds": matched.get("uncertainty_seconds"),
        "estimated_corrected_utc": corrected,
        "warning": "",
    }


@dataclass
class MFTComparisonRecord:
    """Per-file reconstructed $MFT $SI vs $FN timestamp comparison."""

    entry_key: str
    evidence_id: str
    file_name: str
    file_path: str
    parent_path: str
    entry_number: str
    sequence_number: str
    parent_entry_number: str = ""
    in_use: str = ""
    is_directory: str = ""
    file_size: str = ""
    si_timestamps: Dict[str, Optional[str]] = field(default_factory=dict)
    fn_timestamps: Dict[str, Optional[str]] = field(default_factory=dict)
    si_raw_timestamps: Dict[str, str] = field(default_factory=dict)
    fn_raw_timestamps: Dict[str, str] = field(default_factory=dict)
    si_fn_differences_seconds: Dict[str, Optional[float]] = field(default_factory=dict)
    max_abs_difference_seconds: Optional[float] = None
    has_si: bool = False
    has_fn: bool = False
    is_likely_file_copy: bool = False
    is_likely_normal_edit: bool = False
    is_possible_tunneling: bool = False
    is_likely_rename_or_move: bool = False
    zero_subsecond_si_fields: List[str] = field(default_factory=list)
    suspicious_discrepancy_flags: List[str] = field(default_factory=list)
    chronological_inconsistencies: List[str] = field(default_factory=list)
    repeated_timestamp_pattern: bool = False
    outside_supported_clock_period: bool = False
    clock_model_evaluations: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    alternative_explanations: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    source_event_ids: List[str] = field(default_factory=list)
    source_record_ids: List[str] = field(default_factory=list)
    evidence_references: List[str] = field(default_factory=list)
    duplicate_records_collapsed: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry_key": self.entry_key,
            "evidence_id": self.evidence_id,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "parent_path": self.parent_path,
            "entry_number": self.entry_number,
            "sequence_number": self.sequence_number,
            "parent_entry_number": self.parent_entry_number,
            "in_use": self.in_use,
            "is_directory": self.is_directory,
            "file_size": self.file_size,
            "si_timestamps": self.si_timestamps,
            "fn_timestamps": self.fn_timestamps,
            "si_raw_timestamps": self.si_raw_timestamps,
            "fn_raw_timestamps": self.fn_raw_timestamps,
            "si_fn_differences_seconds": self.si_fn_differences_seconds,
            "max_abs_difference_seconds": self.max_abs_difference_seconds,
            "has_si": self.has_si,
            "has_fn": self.has_fn,
            "is_likely_file_copy": self.is_likely_file_copy,
            "is_likely_normal_edit": self.is_likely_normal_edit,
            "is_possible_tunneling": self.is_possible_tunneling,
            "is_likely_rename_or_move": self.is_likely_rename_or_move,
            "zero_subsecond_si_fields": self.zero_subsecond_si_fields,
            "suspicious_discrepancy_flags": self.suspicious_discrepancy_flags,
            "chronological_inconsistencies": self.chronological_inconsistencies,
            "repeated_timestamp_pattern": self.repeated_timestamp_pattern,
            "outside_supported_clock_period": self.outside_supported_clock_period,
            "clock_model_evaluations": self.clock_model_evaluations,
            "alternative_explanations": self.alternative_explanations,
            "limitations": self.limitations,
            "source_event_ids": self.source_event_ids,
            "source_record_ids": self.source_record_ids,
            "evidence_references": self.evidence_references,
            "duplicate_records_collapsed": self.duplicate_records_collapsed,
        }


@dataclass
class MFTComparisonBatchResult:
    comparisons: List[MFTComparisonRecord] = field(default_factory=list)
    total_raw_mft_events: int = 0
    unique_mft_entries: int = 0
    duplicate_rows_collapsed: int = 0
    entries_with_both_si_and_fn: int = 0
    entries_missing_fn: int = 0
    entries_missing_si: int = 0
    repeated_timestamp_clusters: Dict[str, List[str]] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_raw_mft_events": self.total_raw_mft_events,
            "unique_mft_entries": self.unique_mft_entries,
            "duplicate_rows_collapsed": self.duplicate_rows_collapsed,
            "entries_with_both_si_and_fn": self.entries_with_both_si_and_fn,
            "entries_missing_fn": self.entries_missing_fn,
            "entries_missing_si": self.entries_missing_si,
            "repeated_timestamp_clusters": self.repeated_timestamp_clusters,
            "warnings": self.warnings,
            "limitations": self.limitations,
            "comparisons": [c.to_dict() for c in self.comparisons],
        }


def compare_mft_si_fn_timestamps(
    forensic_events: Sequence[Dict[str, Any]],
    clock_segments: Sequence[Dict[str, Any]] = (),
    discrepancy_threshold_seconds: float = 300.0,
    large_discrepancy_threshold_seconds: float = 86400.0,
    tunneling_window_seconds: float = 15.0,
    reference_now_utc: Optional[str] = None,
) -> MFTComparisonBatchResult:
    """Reconstructs and compares $SI and $FN timestamp sets from Phase 4 MFT events."""
    batch = MFTComparisonBatchResult()
    mft_events = [
        ev
        for ev in forensic_events
        if isinstance(ev, dict) and str(ev.get("source_artifact") or "").lower() == "ntfs_mft_csv"
    ]
    batch.total_raw_mft_events = len(mft_events)
    if not mft_events:
        batch.limitations.append(
            "No parsed NTFS $MFT CSV events (ntfs_mft_csv) are available in this investigation."
        )
        return batch

    now_ep = (
        _try_parse_epoch(reference_now_utc)
        if reference_now_utc
        else datetime.now(timezone.utc).timestamp()
    )
    if now_ep is None:
        now_ep = datetime.now(timezone.utc).timestamp()

    # Group per-file events into reconstructed MFT entries while deduplicating identical rows
    grouped: Dict[str, MFTComparisonRecord] = {}
    seen_event_signatures: Dict[str, set[Tuple[str, str, str, str]]] = {}

    for ev in mft_events:
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        entry_num = str(meta.get("entry_number") or "").strip()
        seq_num = str(meta.get("sequence_number") or "").strip()
        file_name = str(meta.get("file_name") or ev.get("object_name") or "").strip()
        parent_path = str(meta.get("parent_path") or "").strip()
        file_path = str(ev.get("object_path") or file_name or "").strip()
        evidence_id = str(ev.get("evidence_id") or "").strip()
        event_id = str(ev.get("event_id") or "").strip()
        src_rec_id = str(ev.get("source_record_id") or "").strip()
        ev_ref = str(ev.get("evidence_reference") or "").strip()

        if entry_num:
            entry_key = f"ref:{entry_num}:{seq_num or '0'}:{file_name.lower()}"
        else:
            entry_key = f"path:{file_path.lower() or file_name.lower()}:{meta.get('csv_row_number', '')}"

        if entry_key not in grouped:
            grouped[entry_key] = MFTComparisonRecord(
                entry_key=entry_key,
                evidence_id=evidence_id,
                file_name=file_name or f"Entry_{entry_num or 'unknown'}",
                file_path=file_path or file_name or f"Entry_{entry_num or 'unknown'}",
                parent_path=parent_path,
                entry_number=entry_num,
                sequence_number=seq_num,
                parent_entry_number=str(meta.get("parent_entry_number") or "").strip(),
                in_use=str(meta.get("in_use") or "").strip(),
                is_directory=str(meta.get("is_directory") or "").strip(),
                file_size=str(meta.get("file_size") or "").strip(),
                si_timestamps={f: None for f in MACE_FIELDS},
                fn_timestamps={f: None for f in MACE_FIELDS},
                si_raw_timestamps={},
                fn_raw_timestamps={},
                si_fn_differences_seconds={f: None for f in MACE_FIELDS},
            )
            seen_event_signatures[entry_key] = set()

        rec = grouped[entry_key]
        ev_type = str(ev.get("event_type") or "").strip().lower()
        ts_type = str(ev.get("timestamp_type") or "").strip().upper()
        pair = _EVENT_TYPE_TO_PAIR.get(ev_type) or _TS_TYPE_TO_PAIR.get(ts_type)

        norm_ts = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        raw_ts = str(ev.get("original_timestamp") or "").strip()
        status = str(ev.get("extraction_status") or "").strip().lower()

        sig = (
            pair[0] if pair else "",
            pair[1] if pair else "",
            norm_ts or raw_ts,
            raw_ts,
        )
        if sig in seen_event_signatures[entry_key]:
            rec.duplicate_records_collapsed += 1
            batch.duplicate_rows_collapsed += 1
            continue
        seen_event_signatures[entry_key].add(sig)

        if event_id and event_id not in rec.source_event_ids:
            rec.source_event_ids.append(event_id)
        if src_rec_id and src_rec_id not in rec.source_record_ids:
            rec.source_record_ids.append(src_rec_id)
        if ev_ref and ev_ref not in rec.evidence_references:
            rec.evidence_references.append(ev_ref)

        if pair is not None:
            attr_grp, mace_field = pair
            if attr_grp == "si":
                if raw_ts and mace_field not in rec.si_raw_timestamps:
                    rec.si_raw_timestamps[mace_field] = raw_ts
                if status != "timestamp_error" and norm_ts and rec.si_timestamps[mace_field] is None:
                    rec.si_timestamps[mace_field] = norm_ts
            else:
                if raw_ts and mace_field not in rec.fn_raw_timestamps:
                    rec.fn_raw_timestamps[mace_field] = raw_ts
                if status != "timestamp_error" and norm_ts and rec.fn_timestamps[mace_field] is None:
                    rec.fn_timestamps[mace_field] = norm_ts

        # Also preserve raw bundles from metadata if individual rows were absent
        for grp_key, raw_store in (("si_timestamps", rec.si_raw_timestamps), ("fn_timestamps", rec.fn_raw_timestamps)):
            bundle = meta.get(grp_key)
            if isinstance(bundle, dict):
                for mace_field in MACE_FIELDS:
                    val = str(bundle.get(mace_field) or "").strip()
                    if val and mace_field not in raw_store:
                        raw_store[mace_field] = val

    # Detect exact repeated $SI created/modified timestamps across >= 3 distinct files
    si_created_counter: Counter[str] = Counter()
    si_created_files: Dict[str, List[str]] = {}
    for rec in grouped.values():
        ts_val = rec.si_timestamps.get("created")
        if ts_val:
            si_created_counter[ts_val] += 1
            si_created_files.setdefault(ts_val, []).append(rec.file_name)

    for ts_val, cnt in si_created_counter.items():
        if cnt >= 3:
            batch.repeated_timestamp_clusters[ts_val] = sorted(set(si_created_files[ts_val]))

    comparisons: List[MFTComparisonRecord] = []
    for rec in sorted(grouped.values(), key=lambda r: (r.entry_number.zfill(12) if r.entry_number.isdigit() else r.entry_number, r.file_name.lower())):
        si_ep = {f: _try_parse_epoch(rec.si_timestamps.get(f)) for f in MACE_FIELDS}
        fn_ep = {f: _try_parse_epoch(rec.fn_timestamps.get(f)) for f in MACE_FIELDS}

        rec.has_si = any(v is not None for v in si_ep.values())
        rec.has_fn = any(v is not None for v in fn_ep.values())
        if rec.has_si and rec.has_fn:
            batch.entries_with_both_si_and_fn += 1
        elif rec.has_si and not rec.has_fn:
            batch.entries_missing_fn += 1
        elif rec.has_fn and not rec.has_si:
            batch.entries_missing_si += 1

        # 1. SI - FN differences
        abs_diffs: List[float] = []
        for field_name in MACE_FIELDS:
            if si_ep[field_name] is not None and fn_ep[field_name] is not None:
                diff = round(si_ep[field_name] - fn_ep[field_name], 6)
                rec.si_fn_differences_seconds[field_name] = diff
                abs_diffs.append(abs(diff))
            else:
                rec.si_fn_differences_seconds[field_name] = None
        rec.max_abs_difference_seconds = round(max(abs_diffs), 6) if abs_diffs else None

        # 2. Subsecond zero check (e.g., tools setting coarse 1-second timestamps)
        for field_name in MACE_FIELDS:
            raw_val = rec.si_raw_timestamps.get(field_name) or rec.si_timestamps.get(field_name)
            fn_raw_val = rec.fn_raw_timestamps.get(field_name) or rec.fn_timestamps.get(field_name)
            if raw_val and _has_zero_subseconds(raw_val) and fn_raw_val and not _has_zero_subseconds(fn_raw_val):
                rec.zero_subsecond_si_fields.append(field_name)

        # 3. Legitimate NTFS pattern recognition (avoid false positives!)
        si_c, si_m, si_ch, si_a = si_ep["created"], si_ep["modified"], si_ep["mft_changed"], si_ep["accessed"]
        fn_c, fn_m, fn_ch, fn_a = fn_ep["created"], fn_ep["modified"], fn_ep["mft_changed"], fn_ep["accessed"]

        # Legitimate Windows file copy:
        # Copying a file onto an NTFS volume sets $SI Created and $FN Created/Modified to the copy time,
        # while preserving the source file's older $SI Modified timestamp (so SI_Modified < SI_Created
        # and |SI_Created - FN_Created| <= 2s).
        if (
            si_c is not None
            and si_m is not None
            and fn_c is not None
            and si_m < si_c - 1.0
            and abs(si_c - fn_c) <= 5.0
        ):
            rec.is_likely_file_copy = True
            rec.alternative_explanations.append(
                "Legitimate Windows file copy behavior: copying a file onto an NTFS volume assigns "
                "the copy time to $SI Created and $FN Created while preserving the original file's "
                "earlier $SI Modified timestamp (resulting in $SI Modified < $SI Created)."
            )

        # Legitimate normal edit:
        # Standard file edits update $SI Modified / $SI MFT Changed forward while $FN remains at creation/move time.
        if (
            si_c is not None
            and si_m is not None
            and fn_c is not None
            and fn_m is not None
            and abs(si_c - fn_c) <= 5.0
            and si_m >= fn_m - 1.0
            and (si_ch is None or si_ch >= si_c - 1.0)
        ):
            rec.is_likely_normal_edit = True
            if si_m > fn_m + 5.0:
                rec.alternative_explanations.append(
                    "Normal Windows NTFS attribute update behavior: standard file writes update "
                    "$STANDARD_INFORMATION Modified/MFT Changed timestamps forward without updating "
                    "$FILE_NAME timestamps (which update primarily on directory creation, rename, or move)."
                )

        # Legitimate NTFS filesystem tunneling:
        # When a file is deleted and recreated with the same name within ~15 seconds, NTFS preserves
        # the original $SI Created timestamp while $FN Created reflects the new directory entry.
        diff_c = rec.si_fn_differences_seconds.get("created")
        if (
            diff_c is not None
            and -tunneling_window_seconds <= diff_c < -0.5
            and (si_m is None or fn_c is None or abs(si_m - fn_c) <= tunneling_window_seconds)
        ):
            rec.is_possible_tunneling = True
            rec.alternative_explanations.append(
                f"NTFS filesystem tunneling: deleting and recreating a file with the same name within "
                f"the Windows tunneling window (~{tunneling_window_seconds:g}s) inherits the prior file's "
                "$SI Created timestamp while $FN reflects the new entry creation."
            )

        # Legitimate rename or move on same/different volume
        if (
            si_ch is not None
            and fn_ch is not None
            and abs(si_ch - fn_ch) <= 5.0
            and si_c is not None
            and fn_c is not None
            and si_c < fn_c - 5.0
            and (si_m is None or si_m <= fn_c + 5.0)
        ):
            rec.is_likely_rename_or_move = True
            rec.alternative_explanations.append(
                "File move or volume transfer behavior: moving a file across volumes or restoring from "
                "backup/archive tools can create a newer $FN Created/MFT Changed entry while retaining "
                "an older $SI Created/Modified timestamp."
            )

        # 4. Suspicious SI/FN discrepancy flags
        if diff_c is not None and diff_c < -discrepancy_threshold_seconds and not rec.is_possible_tunneling:
            rec.suspicious_discrepancy_flags.append("si_created_precedes_fn_created")
            if abs(diff_c) >= large_discrepancy_threshold_seconds:
                rec.suspicious_discrepancy_flags.append("large_si_fn_created_discrepancy")
        elif diff_c is not None and diff_c > discrepancy_threshold_seconds:
            rec.suspicious_discrepancy_flags.append("si_created_after_fn_created")

        diff_m = rec.si_fn_differences_seconds.get("modified")
        if (
            diff_m is not None
            and diff_m < -discrepancy_threshold_seconds
            and not rec.is_likely_file_copy
        ):
            rec.suspicious_discrepancy_flags.append("si_modified_precedes_fn_modified")
            if abs(diff_m) >= large_discrepancy_threshold_seconds:
                rec.suspicious_discrepancy_flags.append("large_si_fn_modified_discrepancy")

        diff_ch = rec.si_fn_differences_seconds.get("mft_changed")
        if diff_ch is not None and diff_ch < -discrepancy_threshold_seconds:
            rec.suspicious_discrepancy_flags.append("si_mft_changed_precedes_fn_mft_changed")

        if rec.zero_subsecond_si_fields and (
            rec.suspicious_discrepancy_flags or len(rec.zero_subsecond_si_fields) >= 2
        ):
            rec.suspicious_discrepancy_flags.append("si_zeroed_subseconds_vs_fn")

        # 5. Chronological consistency checks
        if si_c is not None and si_m is not None and si_m < si_c - 5.0 and not rec.is_likely_file_copy:
            rec.chronological_inconsistencies.append(
                f"$SI Modified ({rec.si_timestamps['modified']}) precedes $SI Created ({rec.si_timestamps['created']}) "
                f"by {abs(si_m - si_c):.2f}s without matching a standard copy signature."
            )
        if si_c is not None and si_ch is not None and si_ch < si_c - 5.0:
            rec.chronological_inconsistencies.append(
                f"$SI MFT Changed ({rec.si_timestamps['mft_changed']}) precedes $SI Created "
                f"({rec.si_timestamps['created']}) by {abs(si_ch - si_c):.2f}s."
            )
        if fn_c is not None and fn_m is not None and fn_m < fn_c - 5.0:
            rec.chronological_inconsistencies.append(
                f"$FN Modified ({rec.fn_timestamps['modified']}) precedes $FN Created "
                f"({rec.fn_timestamps['created']}) by {abs(fn_m - fn_c):.2f}s."
            )
        if fn_c is not None and fn_ch is not None and fn_ch < fn_c - 5.0:
            rec.chronological_inconsistencies.append(
                f"$FN MFT Changed ({rec.fn_timestamps['mft_changed']}) precedes $FN Created "
                f"({rec.fn_timestamps['created']}) by {abs(fn_ch - fn_c):.2f}s."
            )
        # Future / pre-1980 implausible timestamps
        min_plausible_ep = datetime(1980, 1, 1, tzinfo=timezone.utc).timestamp()
        max_future_ep = now_ep + 86400.0
        for attr_label, ep_map, ts_map in (("$SI", si_ep, rec.si_timestamps), ("$FN", fn_ep, rec.fn_timestamps)):
            for field_name, ep_val in ep_map.items():
                if ep_val is None:
                    continue
                if ep_val > max_future_ep:
                    rec.chronological_inconsistencies.append(
                        f"{attr_label} {field_name} ({ts_map[field_name]}) lies more than 24 hours in the future."
                    )
                elif ep_val < min_plausible_ep:
                    rec.chronological_inconsistencies.append(
                        f"{attr_label} {field_name} ({ts_map[field_name]}) precedes 1980-01-01 UTC (implausible NTFS date)."
                    )

        # 6. Repeated exact timestamp across multiple files
        if rec.si_timestamps.get("created") in batch.repeated_timestamp_clusters:
            rec.repeated_timestamp_pattern = True
            peers = batch.repeated_timestamp_clusters[rec.si_timestamps["created"]]
            rec.alternative_explanations.append(
                f"Repeated exact $SI Created timestamp shared across {len(peers)} files "
                f"({', '.join(peers[:5])}); may reflect batch archive extraction, installer deployment, "
                "or scripted timestamp copying."
            )

        # 7. Phase 6 piecewise clock-model evaluation (non-destructive)
        if clock_segments:
            any_outside = False
            for key_label, ts_val in (
                ("si_created", rec.si_timestamps.get("created")),
                ("si_modified", rec.si_timestamps.get("modified")),
                ("fn_created", rec.fn_timestamps.get("created")),
            ):
                if ts_val:
                    eval_res = _evaluate_clock_segment(ts_val, clock_segments)
                    rec.clock_model_evaluations[key_label] = eval_res
                    if not eval_res["is_supported"]:
                        any_outside = True
            rec.outside_supported_clock_period = any_outside

        # Standard forensic alternative explanations & limitations
        if not rec.alternative_explanations:
            rec.alternative_explanations.append(
                "Standard NTFS filesystem activity, application-specific timestamp preservation "
                "(e.g., backup/archive extractors, editors using safe-save), or timestamp granularity differences."
            )
        else:
            rec.alternative_explanations.append(
                "Archive extraction tools, backup/restore utilities, or cross-filesystem copies can alter "
                "$SI timestamps independently of $FN timestamps without malicious intent."
            )

        if not rec.has_fn:
            rec.limitations.append(
                "$FILE_NAME (0x30) timestamps are absent from the parsed $MFT CSV row; SI/FN comparison cannot be performed."
            )
        if not rec.has_si:
            rec.limitations.append(
                "$STANDARD_INFORMATION (0x10) timestamps are absent from the parsed $MFT CSV row."
            )
        rec.limitations.append(
            "Derived from parsed $MFT CSV export (MFTECmd-compatible); does not inspect raw binary NTFS MFT records "
            "or secondary hard-link $FILE_NAME attributes unless exported in separate rows."
        )

        comparisons.append(rec)

    batch.comparisons = comparisons
    batch.unique_mft_entries = len(comparisons)
    if batch.entries_missing_fn > 0:
        batch.warnings.append(
            f"{batch.entries_missing_fn} MFT entry(ies) lack $FILE_NAME (0x30) timestamps, preventing SI/FN comparison."
        )
    if batch.duplicate_rows_collapsed > 0:
        batch.warnings.append(
            f"Collapsed {batch.duplicate_rows_collapsed} duplicate MFT source record(s) to prevent double-counting."
        )
    batch.limitations.append(
        "Analysis uses parsed $MFT CSV records from Phase 4; raw binary $MFT extraction is not claimed."
    )
    return batch
