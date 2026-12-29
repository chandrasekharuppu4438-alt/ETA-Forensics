"""NTFS $LogFile Parsed CSV Transaction Analyzer (Phase 7).

Analyzes Phase 4 normalized `ntfs_logfile_csv` transaction records exported from
external NTFS parsers. Preserves LSN, Transaction ID, Redo/Undo operations,
MFT file references, target attributes, and raw metadata.

Strict Forensic Transparency:
Clearly distinguishes investigator-supplied parsed CSV exports
(`source_format = "parsed_logfile_csv"`, `raw_binary_logfile_parsed = False`)
from raw binary NTFS `$LogFile` RCRD page reconstruction. Never claims raw
binary transaction parsing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from forensic_engine.clock_offset import parse_utc_iso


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
class LogFileAnalyzedRecord:
    event_id: str
    evidence_id: str
    source_record_id: str
    lsn: str
    lsn_numeric: Optional[int]
    transaction_id: str
    file_reference: str
    file_name: str
    file_path: str
    timestamp_utc: str
    raw_timestamp: str
    epoch_seconds: Optional[float]
    redo_operation: str
    undo_operation: str
    attribute_type: str
    record_type: str
    redo_metadata: str
    undo_metadata: str
    is_mft_operation: bool
    is_timestamp_modification_indicator: bool
    is_si_resident_update: bool
    evidence_reference: str = ""
    source_format: str = "parsed_logfile_csv"
    raw_binary_logfile_parsed: bool = False
    pattern_summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "evidence_id": self.evidence_id,
            "source_record_id": self.source_record_id,
            "lsn": self.lsn,
            "transaction_id": self.transaction_id,
            "file_reference": self.file_reference,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "timestamp_utc": self.timestamp_utc,
            "raw_timestamp": self.raw_timestamp,
            "redo_operation": self.redo_operation,
            "undo_operation": self.undo_operation,
            "attribute_type": self.attribute_type,
            "record_type": self.record_type,
            "redo_metadata": self.redo_metadata,
            "undo_metadata": self.undo_metadata,
            "is_mft_operation": self.is_mft_operation,
            "is_timestamp_modification_indicator": self.is_timestamp_modification_indicator,
            "is_si_resident_update": self.is_si_resident_update,
            "evidence_reference": self.evidence_reference,
            "source_format": self.source_format,
            "raw_binary_logfile_parsed": self.raw_binary_logfile_parsed,
            "pattern_summary": self.pattern_summary,
        }


@dataclass
class LogFileAnalysisResult:
    records: List[LogFileAnalyzedRecord] = field(default_factory=list)
    total_raw_records: int = 0
    unique_records: int = 0
    duplicate_records_collapsed: int = 0
    mft_operations_count: int = 0
    timestamp_update_indicators_count: int = 0
    si_resident_update_count: int = 0
    ordering_anomalies: List[Dict[str, Any]] = field(default_factory=list)
    earliest_coverage_utc: Optional[str] = None
    latest_coverage_utc: Optional[str] = None
    source_format: str = "parsed_logfile_csv"
    raw_binary_logfile_parsed: bool = False
    warnings: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_raw_records": self.total_raw_records,
            "unique_records": self.unique_records,
            "duplicate_records_collapsed": self.duplicate_records_collapsed,
            "mft_operations_count": self.mft_operations_count,
            "timestamp_update_indicators_count": self.timestamp_update_indicators_count,
            "si_resident_update_count": self.si_resident_update_count,
            "ordering_anomalies": self.ordering_anomalies,
            "earliest_coverage_utc": self.earliest_coverage_utc,
            "latest_coverage_utc": self.latest_coverage_utc,
            "source_format": self.source_format,
            "raw_binary_logfile_parsed": self.raw_binary_logfile_parsed,
            "warnings": self.warnings,
            "limitations": self.limitations,
            "records": [r.to_dict() for r in self.records],
        }


def analyze_logfile_transactions(
    forensic_events: Sequence[Dict[str, Any]],
) -> LogFileAnalysisResult:
    """Analyzes Phase 4 parsed $LogFile CSV transaction events."""
    result = LogFileAnalysisResult()
    lf_events = [
        ev
        for ev in forensic_events
        if isinstance(ev, dict) and str(ev.get("source_artifact") or "").lower() == "ntfs_logfile_csv"
    ]
    result.total_raw_records = len(lf_events)
    if not lf_events:
        result.limitations.append(
            "No parsed NTFS $LogFile CSV events (ntfs_logfile_csv) are available in this investigation; "
            "$LogFile transaction correlation is unavailable."
        )
        return result

    seen_sigs: set[Tuple[str, str, str, str, str]] = set()
    records: List[LogFileAnalyzedRecord] = []

    for ev in lf_events:
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        lsn = str(meta.get("lsn") or "").strip()
        tx_id = str(meta.get("transaction_id") or "").strip()
        file_ref = str(meta.get("file_reference") or "").strip()
        file_name = str(meta.get("file_name") or ev.get("object_name") or "").strip()
        file_path = str(ev.get("object_path") or file_name or "").strip()
        redo_op = str(meta.get("redo_operation") or "").strip()
        undo_op = str(meta.get("undo_operation") or "").strip()
        attr_type = str(meta.get("attribute_type") or "").strip()
        record_type = str(meta.get("record_type") or "").strip()
        redo_meta = str(meta.get("redo_metadata") or "").strip()
        undo_meta = str(meta.get("undo_metadata") or "").strip()
        ts_utc = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        raw_ts = str(ev.get("original_timestamp") or "").strip()

        sig = (lsn, tx_id, file_ref, redo_op.upper(), ts_utc or raw_ts)
        if sig in seen_sigs:
            result.duplicate_records_collapsed += 1
            continue
        seen_sigs.add(sig)

        combined = f"{redo_op} {undo_op} {attr_type} {redo_meta}".upper()
        is_mft_op = bool(meta.get("is_mft_operation")) or any(
            kw in combined
            for kw in (
                "UPDATERESIDENTVALUE",
                "INITIALIZEFILERECORDSEGMENT",
                "CREATEATTRIBUTE",
                "DELETEATTRIBUTE",
                "MFT",
            )
        )
        is_ts_mod = bool(meta.get("is_timestamp_modification_indicator")) or any(
            kw in combined
            for kw in (
                "STANDARD_INFORMATION",
                "$SI",
                "0X10",
                "SETFILETIME",
                "TIMESTAMP",
                "BASIC_INFO",
            )
        )
        is_si_resident = (
            "UPDATERESIDENTVALUE" in combined.replace(" ", "")
            and any(k in combined for k in ("STANDARD_INFORMATION", "$SI", "0X10", "TIMESTAMP", "BASIC_INFO"))
        )

        if is_mft_op:
            result.mft_operations_count += 1
        if is_ts_mod:
            result.timestamp_update_indicators_count += 1
        if is_si_resident:
            result.si_resident_update_count += 1

        if is_si_resident:
            pattern_summary = (
                f"Parsed $LogFile CSV records UpdateResidentValue targeting {attr_type or '$STANDARD_INFORMATION'} "
                f"(LSN={lsn or 'n/a'}, Tx={tx_id or 'n/a'})."
            )
        elif is_ts_mod:
            pattern_summary = (
                f"Parsed $LogFile CSV metadata/timestamp update indicator ({redo_op or 'unknown op'}) "
                f"for {file_name or file_ref or 'unknown target'}."
            )
        elif is_mft_op:
            pattern_summary = f"Parsed $LogFile CSV MFT operation ({redo_op or 'unknown op'})."
        else:
            pattern_summary = f"Parsed $LogFile CSV transaction ({redo_op or 'generic'})."

        records.append(
            LogFileAnalyzedRecord(
                event_id=str(ev.get("event_id") or ""),
                evidence_id=str(ev.get("evidence_id") or ""),
                source_record_id=str(ev.get("source_record_id") or ""),
                lsn=lsn,
                lsn_numeric=_try_int(lsn),
                transaction_id=tx_id,
                file_reference=file_ref,
                file_name=file_name,
                file_path=file_path,
                timestamp_utc=ts_utc,
                raw_timestamp=raw_ts,
                epoch_seconds=_try_epoch(ts_utc),
                redo_operation=redo_op,
                undo_operation=undo_op,
                attribute_type=attr_type,
                record_type=record_type,
                redo_metadata=redo_meta,
                undo_metadata=undo_meta,
                is_mft_operation=is_mft_op,
                is_timestamp_modification_indicator=is_ts_mod,
                is_si_resident_update=is_si_resident,
                evidence_reference=str(ev.get("evidence_reference") or ""),
                source_format="parsed_logfile_csv",
                raw_binary_logfile_parsed=False,
                pattern_summary=pattern_summary,
            )
        )

    records.sort(
        key=lambda r: (
            r.lsn_numeric if r.lsn_numeric is not None else float("inf"),
            r.epoch_seconds if r.epoch_seconds is not None else float("inf"),
            r.source_record_id,
        )
    )
    result.records = records
    result.unique_records = len(records)

    valid_ts = sorted(
        [r for r in records if r.epoch_seconds is not None],
        key=lambda r: r.epoch_seconds or 0.0,
    )
    if valid_ts:
        result.earliest_coverage_utc = valid_ts[0].timestamp_utc
        result.latest_coverage_utc = valid_ts[-1].timestamp_utc

    # Check LSN vs timestamp monotonicity
    with_lsn = [r for r in records if r.lsn_numeric is not None and r.epoch_seconds is not None]
    with_lsn.sort(key=lambda r: (r.lsn_numeric or 0, r.source_record_id))
    for prev_r, cur_r in zip(with_lsn, with_lsn[1:]):
        if (
            cur_r.lsn_numeric is not None
            and prev_r.lsn_numeric is not None
            and cur_r.lsn_numeric > prev_r.lsn_numeric
            and cur_r.epoch_seconds is not None
            and prev_r.epoch_seconds is not None
            and cur_r.epoch_seconds < prev_r.epoch_seconds - 5.0
        ):
            delta = prev_r.epoch_seconds - cur_r.epoch_seconds
            result.ordering_anomalies.append(
                {
                    "previous_lsn": prev_r.lsn,
                    "current_lsn": cur_r.lsn,
                    "previous_timestamp_utc": prev_r.timestamp_utc,
                    "current_timestamp_utc": cur_r.timestamp_utc,
                    "backward_jump_seconds": round(delta, 4),
                    "file_reference": cur_r.file_reference,
                    "file_name": cur_r.file_name,
                    "event_ids": [prev_r.event_id, cur_r.event_id],
                    "explanation": (
                        f"LogFile LSN {cur_r.lsn} ({cur_r.timestamp_utc}) succeeds LSN {prev_r.lsn} "
                        f"({prev_r.timestamp_utc}) yet carries an earlier timestamp by {delta:.2f}s."
                    ),
                }
            )

    if result.duplicate_records_collapsed > 0:
        result.warnings.append(
            f"Collapsed {result.duplicate_records_collapsed} duplicate $LogFile CSV record(s)."
        )
    result.limitations.extend(
        [
            "Derived strictly from parsed $LogFile CSV exports (raw_binary_logfile_parsed=False); does not perform raw binary RCRD/RSTR page reconstruction.",
            "NTFS $LogFile is a small circular metadata transaction log (typically 64 MB) that rapidly overwrites older transactions; missing entries do not exclude prior modifications.",
        ]
    )
    return result
