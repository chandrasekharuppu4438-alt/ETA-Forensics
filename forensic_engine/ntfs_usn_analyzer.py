"""NTFS $UsnJrnl Parsed CSV Forensic Analyzer (Phase 7).

Analyzes Phase 4 normalized `ntfs_usn_csv` records across all documented Windows
USN reason flags (`BASIC_INFO_CHANGE`, `FILE_CREATE`, `FILE_DELETE`,
`DATA_OVERWRITE`, `DATA_EXTEND`, `DATA_TRUNCATION`, `RENAME_OLD_NAME`,
`RENAME_NEW_NAME`, `SECURITY_CHANGE`, `CLOSE`, and any additional flags actually
present in the CSV).

Forensic Guardrails:
- Uses ONLY reason flags and fields actually present in parsed CSV records.
- NEVER claims that `BASIC_INFO_CHANGE` alone proves timestomping.
- Distinguishes isolated metadata-only changes from benign create/write/rename/security contexts.
- Deduplicates repeated identical USN records to avoid inflated counts.
- Explicitly discloses parsed-CSV provenance and journal rollover / missing coverage limitations.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from forensic_engine.clock_offset import parse_utc_iso

KNOWN_USN_REASON_FLAGS: Tuple[str, ...] = (
    "BASIC_INFO_CHANGE",
    "FILE_CREATE",
    "FILE_DELETE",
    "DATA_OVERWRITE",
    "DATA_EXTEND",
    "DATA_TRUNCATION",
    "RENAME_OLD_NAME",
    "RENAME_NEW_NAME",
    "SECURITY_CHANGE",
    "CLOSE",
    "EA_CHANGE",
    "INDEXABLE_CHANGE",
    "OBJECT_ID_CHANGE",
    "REPARSE_POINT_CHANGE",
    "STREAM_CHANGE",
    "HARD_LINK_CHANGE",
    "ENCRYPTION_CHANGE",
    "COMPRESSION_CHANGE",
    "NAMED_DATA_OVERWRITE",
    "NAMED_DATA_EXTEND",
    "NAMED_DATA_TRUNCATION",
)

BENIGN_COOCCURRING_FLAGS = frozenset(
    {
        "FILE_CREATE",
        "DATA_OVERWRITE",
        "DATA_EXTEND",
        "DATA_TRUNCATION",
        "RENAME_OLD_NAME",
        "RENAME_NEW_NAME",
        "SECURITY_CHANGE",
        "COMPRESSION_CHANGE",
        "ENCRYPTION_CHANGE",
        "STREAM_CHANGE",
    }
)


def _try_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return parse_utc_iso(str(ts).strip()).timestamp()
    except ValueError:
        return None


def _try_int(val: Any) -> Optional[int]:
    text = str(val or "").strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text)
    except ValueError:
        return None


@dataclass
class USNAnalyzedRecord:
    event_id: str
    evidence_id: str
    source_record_id: str
    usn_record_id: str
    usn_numeric: Optional[int]
    file_reference: str
    sequence_number: str
    parent_reference: str
    file_name: str
    file_path: str
    timestamp_utc: str
    raw_timestamp: str
    epoch_seconds: Optional[float]
    reason_flags: List[str]
    has_basic_info_change: bool
    is_metadata_only_change: bool
    cooccurring_benign_flags: List[str]
    source_info: str = ""
    file_attributes: str = ""
    evidence_reference: str = ""
    context_classification: str = "normal_activity"
    context_explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "evidence_id": self.evidence_id,
            "source_record_id": self.source_record_id,
            "usn_record_id": self.usn_record_id,
            "file_reference": self.file_reference,
            "sequence_number": self.sequence_number,
            "parent_reference": self.parent_reference,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "timestamp_utc": self.timestamp_utc,
            "raw_timestamp": self.raw_timestamp,
            "reason_flags": self.reason_flags,
            "has_basic_info_change": self.has_basic_info_change,
            "is_metadata_only_change": self.is_metadata_only_change,
            "cooccurring_benign_flags": self.cooccurring_benign_flags,
            "source_info": self.source_info,
            "file_attributes": self.file_attributes,
            "evidence_reference": self.evidence_reference,
            "context_classification": self.context_classification,
            "context_explanation": self.context_explanation,
        }


@dataclass
class USNFileSummary:
    file_key: str
    file_reference: str
    sequence_number: str
    file_name: str
    file_path: str
    total_records: int
    basic_info_change_count: int
    metadata_only_change_count: int
    has_file_create: bool
    has_rename: bool
    has_data_modification: bool
    earliest_usn_utc: Optional[str]
    latest_usn_utc: Optional[str]
    repeated_metadata_burst: bool
    burst_window_seconds: Optional[float]
    ordering_anomalies: List[str] = field(default_factory=list)
    reason_flag_counts: Dict[str, int] = field(default_factory=dict)
    records: List[USNAnalyzedRecord] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_key": self.file_key,
            "file_reference": self.file_reference,
            "sequence_number": self.sequence_number,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "total_records": self.total_records,
            "basic_info_change_count": self.basic_info_change_count,
            "metadata_only_change_count": self.metadata_only_change_count,
            "has_file_create": self.has_file_create,
            "has_rename": self.has_rename,
            "has_data_modification": self.has_data_modification,
            "earliest_usn_utc": self.earliest_usn_utc,
            "latest_usn_utc": self.latest_usn_utc,
            "repeated_metadata_burst": self.repeated_metadata_burst,
            "burst_window_seconds": self.burst_window_seconds,
            "ordering_anomalies": self.ordering_anomalies,
            "reason_flag_counts": self.reason_flag_counts,
        }


@dataclass
class USNAnalysisResult:
    records: List[USNAnalyzedRecord] = field(default_factory=list)
    file_summaries: Dict[str, USNFileSummary] = field(default_factory=dict)
    total_raw_records: int = 0
    unique_records: int = 0
    duplicate_records_collapsed: int = 0
    basic_info_change_total: int = 0
    metadata_only_basic_info_total: int = 0
    reason_flag_distribution: Dict[str, int] = field(default_factory=dict)
    earliest_coverage_utc: Optional[str] = None
    latest_coverage_utc: Optional[str] = None
    global_ordering_anomalies: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_raw_records": self.total_raw_records,
            "unique_records": self.unique_records,
            "duplicate_records_collapsed": self.duplicate_records_collapsed,
            "basic_info_change_total": self.basic_info_change_total,
            "metadata_only_basic_info_total": self.metadata_only_basic_info_total,
            "reason_flag_distribution": self.reason_flag_distribution,
            "earliest_coverage_utc": self.earliest_coverage_utc,
            "latest_coverage_utc": self.latest_coverage_utc,
            "global_ordering_anomalies": self.global_ordering_anomalies,
            "warnings": self.warnings,
            "limitations": self.limitations,
            "file_summaries": [fs.to_dict() for fs in self.file_summaries.values()],
            "records": [r.to_dict() for r in self.records],
        }


def analyze_usn_journal(
    forensic_events: Sequence[Dict[str, Any]],
    repeated_metadata_threshold: int = 3,
    burst_window_seconds: float = 3600.0,
) -> USNAnalysisResult:
    """Analyzes Phase 4 parsed $UsnJrnl CSV events for metadata and ordering patterns."""
    result = USNAnalysisResult()
    usn_events = [
        ev
        for ev in forensic_events
        if isinstance(ev, dict) and str(ev.get("source_artifact") or "").lower() == "ntfs_usn_csv"
    ]
    result.total_raw_records = len(usn_events)
    if not usn_events:
        result.limitations.append(
            "No parsed NTFS $UsnJrnl CSV events (ntfs_usn_csv) are available in this investigation; "
            "USN journal corroboration is unavailable."
        )
        return result

    seen_sigs: set[Tuple[str, str, str, Tuple[str, ...]]] = set()
    flag_dist: Counter[str] = Counter()
    records: List[USNAnalyzedRecord] = []

    for ev in usn_events:
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        file_ref = str(meta.get("file_reference_number") or "").strip()
        seq_num = str(meta.get("sequence_number") or "").strip()
        parent_ref = str(meta.get("parent_reference_number") or "").strip()
        file_name = str(meta.get("file_name") or ev.get("object_name") or "").strip()
        file_path = str(ev.get("object_path") or file_name or "").strip()
        usn_id = str(meta.get("usn_record_id") or "").strip()
        ts_utc = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        raw_ts = str(ev.get("original_timestamp") or "").strip()
        raw_flags = meta.get("reason_flags")
        if isinstance(raw_flags, list):
            reason_flags = [str(f).strip().upper() for f in raw_flags if str(f).strip()]
        else:
            reason_flags = []

        sig = (usn_id, file_ref, ts_utc or raw_ts, tuple(sorted(reason_flags)))
        if sig in seen_sigs:
            result.duplicate_records_collapsed += 1
            continue
        seen_sigs.add(sig)

        for flag in reason_flags:
            flag_dist[flag] += 1

        has_basic_info = bool(meta.get("basic_info_change_indicator")) or any(
            "BASIC_INFO_CHANGE" in f for f in reason_flags
        )
        cooccurring_benign = sorted(
            f for f in reason_flags if f in BENIGN_COOCCURRING_FLAGS
        )
        # Isolated metadata-only change: BASIC_INFO_CHANGE present with ONLY CLOSE (or alone)
        non_close_flags = [f for f in reason_flags if f != "CLOSE"]
        is_metadata_only = has_basic_info and not cooccurring_benign and all(
            f in {"BASIC_INFO_CHANGE", "EA_CHANGE", "INDEXABLE_CHANGE", "OBJECT_ID_CHANGE"}
            for f in non_close_flags
        )

        if is_metadata_only:
            ctx_cls = "isolated_basic_info_change"
            ctx_exp = (
                "BASIC_INFO_CHANGE recorded without concurrent FILE_CREATE, DATA_*, RENAME_*, or "
                "SECURITY_CHANGE flags. This can occur from SetFileTime/timestomping OR legitimate "
                "attribute updates (ReadOnly/Hidden/Archive flags, antivirus, indexing, or backup tools)."
            )
            result.metadata_only_basic_info_total += 1
        elif has_basic_info:
            ctx_cls = "contextual_basic_info_change"
            ctx_exp = (
                f"BASIC_INFO_CHANGE co-occurred with {', '.join(cooccurring_benign)}, which is common "
                "during normal file creation, content writes, renames, or permission updates."
            )
        elif any(f in {"RENAME_OLD_NAME", "RENAME_NEW_NAME"} for f in reason_flags):
            ctx_cls = "file_rename_activity"
            ctx_exp = "Standard USN rename sequence recorded."
        elif "FILE_CREATE" in reason_flags:
            ctx_cls = "file_creation_activity"
            ctx_exp = "Standard USN file creation recorded."
        elif "FILE_DELETE" in reason_flags:
            ctx_cls = "file_deletion_activity"
            ctx_exp = "Standard USN file deletion recorded."
        else:
            ctx_cls = "normal_activity"
            ctx_exp = "Routine USN journal entry."

        if has_basic_info:
            result.basic_info_change_total += 1

        rec = USNAnalyzedRecord(
            event_id=str(ev.get("event_id") or ""),
            evidence_id=str(ev.get("evidence_id") or ""),
            source_record_id=str(ev.get("source_record_id") or ""),
            usn_record_id=usn_id,
            usn_numeric=_try_int(usn_id),
            file_reference=file_ref,
            sequence_number=seq_num,
            parent_reference=parent_ref,
            file_name=file_name,
            file_path=file_path,
            timestamp_utc=ts_utc,
            raw_timestamp=raw_ts,
            epoch_seconds=_try_epoch(ts_utc),
            reason_flags=reason_flags,
            has_basic_info_change=has_basic_info,
            is_metadata_only_change=is_metadata_only,
            cooccurring_benign_flags=cooccurring_benign,
            source_info=str(meta.get("source_info") or ""),
            file_attributes=str(meta.get("file_attributes") or ""),
            evidence_reference=str(ev.get("evidence_reference") or ""),
            context_classification=ctx_cls,
            context_explanation=ctx_exp,
        )
        records.append(rec)

    records.sort(
        key=lambda r: (
            r.epoch_seconds if r.epoch_seconds is not None else float("inf"),
            r.usn_numeric if r.usn_numeric is not None else 0,
            r.source_record_id,
        )
    )
    result.records = records
    result.unique_records = len(records)
    result.reason_flag_distribution = dict(flag_dist.most_common())

    valid_ts = [r for r in records if r.epoch_seconds is not None]
    if valid_ts:
        result.earliest_coverage_utc = valid_ts[0].timestamp_utc
        result.latest_coverage_utc = valid_ts[-1].timestamp_utc

    # Check global USN numeric vs timestamp monotonicity (higher USN with significantly earlier timestamp)
    with_numeric = [r for r in records if r.usn_numeric is not None and r.epoch_seconds is not None]
    with_numeric.sort(key=lambda r: (r.usn_numeric or 0, r.source_record_id))
    for prev_r, cur_r in zip(with_numeric, with_numeric[1:]):
        if (
            cur_r.usn_numeric is not None
            and prev_r.usn_numeric is not None
            and cur_r.usn_numeric > prev_r.usn_numeric
            and cur_r.epoch_seconds is not None
            and prev_r.epoch_seconds is not None
            and cur_r.epoch_seconds < prev_r.epoch_seconds - 5.0
        ):
            delta = prev_r.epoch_seconds - cur_r.epoch_seconds
            result.global_ordering_anomalies.append(
                {
                    "previous_usn": prev_r.usn_record_id,
                    "current_usn": cur_r.usn_record_id,
                    "previous_timestamp_utc": prev_r.timestamp_utc,
                    "current_timestamp_utc": cur_r.timestamp_utc,
                    "backward_jump_seconds": round(delta, 4),
                    "file_name": cur_r.file_name,
                    "file_reference": cur_r.file_reference,
                    "event_ids": [prev_r.event_id, cur_r.event_id],
                    "explanation": (
                        f"USN {cur_r.usn_record_id} ({cur_r.timestamp_utc}) has a higher sequence number "
                        f"than USN {prev_r.usn_record_id} ({prev_r.timestamp_utc}) yet carries an earlier "
                        f"timestamp by {delta:.2f}s. This may indicate a system clock rollback or journal clock change."
                    ),
                }
            )

    # Group by file reference (or filename fallback) for per-file summaries & burst detection
    by_file: Dict[str, List[USNAnalyzedRecord]] = {}
    for rec in records:
        if rec.file_reference:
            fkey = f"ref:{rec.file_reference}:{rec.sequence_number or '0'}"
        else:
            fkey = f"name:{rec.file_name.lower()}"
        by_file.setdefault(fkey, []).append(rec)

    for fkey, grp in by_file.items():
        grp_sorted = sorted(
            grp,
            key=lambda r: (r.epoch_seconds if r.epoch_seconds is not None else float("inf"), r.usn_numeric or 0),
        )
        per_file_flags: Counter[str] = Counter()
        for r in grp_sorted:
            for fl in r.reason_flags:
                per_file_flags[fl] += 1

        meta_only_recs = [r for r in grp_sorted if r.is_metadata_only_change]
        repeated_burst = False
        burst_span: Optional[float] = None
        if len(meta_only_recs) >= repeated_metadata_threshold:
            ep_vals = [r.epoch_seconds for r in meta_only_recs if r.epoch_seconds is not None]
            if len(ep_vals) >= repeated_metadata_threshold:
                # Sliding window check for repeated_metadata_threshold events within burst_window_seconds
                for idx in range(len(ep_vals) - repeated_metadata_threshold + 1):
                    span = ep_vals[idx + repeated_metadata_threshold - 1] - ep_vals[idx]
                    if span <= burst_window_seconds:
                        repeated_burst = True
                        burst_span = round(span, 4)
                        break
            else:
                repeated_burst = True

        ordering_notes: List[str] = []
        grp_num = [r for r in grp_sorted if r.usn_numeric is not None and r.epoch_seconds is not None]
        grp_num.sort(key=lambda r: r.usn_numeric or 0)
        for p_r, c_r in zip(grp_num, grp_num[1:]):
            if (
                c_r.epoch_seconds is not None
                and p_r.epoch_seconds is not None
                and c_r.epoch_seconds < p_r.epoch_seconds - 5.0
            ):
                ordering_notes.append(
                    f"USN {c_r.usn_record_id} ({c_r.timestamp_utc}) precedes earlier USN "
                    f"{p_r.usn_record_id} ({p_r.timestamp_utc}) by {p_r.epoch_seconds - c_r.epoch_seconds:.2f}s."
                )

        valid_grp = [r for r in grp_sorted if r.epoch_seconds is not None]
        first = grp_sorted[0]
        result.file_summaries[fkey] = USNFileSummary(
            file_key=fkey,
            file_reference=first.file_reference,
            sequence_number=first.sequence_number,
            file_name=first.file_name,
            file_path=first.file_path,
            total_records=len(grp_sorted),
            basic_info_change_count=sum(1 for r in grp_sorted if r.has_basic_info_change),
            metadata_only_change_count=len(meta_only_recs),
            has_file_create=any("FILE_CREATE" in r.reason_flags for r in grp_sorted),
            has_rename=any(
                "RENAME_OLD_NAME" in r.reason_flags or "RENAME_NEW_NAME" in r.reason_flags
                for r in grp_sorted
            ),
            has_data_modification=any(
                "DATA_OVERWRITE" in r.reason_flags
                or "DATA_EXTEND" in r.reason_flags
                or "DATA_TRUNCATION" in r.reason_flags
                for r in grp_sorted
            ),
            earliest_usn_utc=valid_grp[0].timestamp_utc if valid_grp else None,
            latest_usn_utc=valid_grp[-1].timestamp_utc if valid_grp else None,
            repeated_metadata_burst=repeated_burst,
            burst_window_seconds=burst_span,
            ordering_anomalies=ordering_notes,
            reason_flag_counts=dict(per_file_flags),
            records=grp_sorted,
        )

    if result.duplicate_records_collapsed > 0:
        result.warnings.append(
            f"Collapsed {result.duplicate_records_collapsed} duplicate USN CSV record(s)."
        )
    result.limitations.extend(
        [
            "Analysis uses parsed $UsnJrnl CSV exports (raw_binary_usn_parsed=False); does not claim direct raw NTFS $J binary parsing.",
            "Windows USN journals wrap around / roll over based on allocated journal size; absence of a USN entry does not prove an event never occurred.",
            "BASIC_INFO_CHANGE indicates an update to file attributes or timestamps, not conclusive proof of timestomping.",
        ]
    )
    return result
