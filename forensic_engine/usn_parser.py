"""NTFS $UsnJrnl CSV Forensic Artifact Parser (Phase 4).

Parses exported $UsnJrnl ($J) CSV files (MFTECmd or equivalent forensic CSV
exports), extracting file reference numbers, parent references, filenames,
update timestamps, reason flags, source info, and USN record identifiers.

Explicitly detects and flags BASIC_INFO_CHANGE reason records, which are a
primary corroborating indicator for timestamp modification analysis in Phase 7.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from forensic_engine.event_normalizer import ParserResult, RawExtractedEvent

PARSER_NAME = "usn_parser"


def _norm_header(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").strip().lower())


_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "file_ref": ("entrynumber", "filereferencenumber", "fileref", "mftentrynumber", "entry"),
    "seq_num": ("sequencenumber", "seqnumber"),
    "parent_ref": ("parententrynumber", "parentfilereferencenumber", "parentref", "parententry"),
    "parent_seq": ("parentsequencenumber", "parentseqnumber"),
    "file_name": ("name", "filename", "objectname"),
    "parent_path": ("parentpath", "filepath", "path"),
    "timestamp": ("updatetimestamp", "timestamp", "eventtimestamp", "utctimestamp", "time"),
    "reasons": ("updatereasons", "reason", "reasons", "usnreason", "reasonflags"),
    "source_info": ("sourceinfo", "source"),
    "usn": ("updatesequencenumber", "usn", "recordid", "offsettodata"),
    "file_attributes": ("fileattributes", "attributes"),
    "extension": ("extension", "ext"),
}


def _build_column_map(fieldnames: List[str]) -> Dict[str, str]:
    normalized = {_norm_header(col): col for col in fieldnames if col}
    mapping: Dict[str, str] = {}
    for canonical, aliases in _FIELD_ALIASES.items():
        for alias in aliases:
            if alias in normalized:
                mapping[canonical] = normalized[alias]
                break
    return mapping


def _get_val(row: Dict[str, Optional[str]], col_map: Dict[str, str], key: str) -> str:
    col = col_map.get(key)
    if not col:
        return ""
    val = row.get(col)
    return "" if val is None else str(val).strip()


def _parse_reason_flags(raw_reasons: str) -> List[str]:
    if not raw_reasons:
        return []
    tokens = re.split(r"[|,;+]+", raw_reasons)
    cleaned: List[str] = []
    for tok in tokens:
        t = tok.strip().upper().replace(" ", "_")
        if t:
            cleaned.append(t)
    return cleaned


def _compose_path(parent_path: str, file_name: str) -> str:
    if parent_path and file_name:
        if parent_path.endswith(("\\", "/")):
            return f"{parent_path}{file_name}"
        sep = "\\" if "\\" in parent_path else "/"
        return f"{parent_path}{sep}{file_name}"
    return parent_path or file_name


def parse_usn_csv(file_path: Path, evidence_label: str = "") -> ParserResult:
    """Extracts normalized events from a parsed NTFS $UsnJrnl CSV file."""
    path = Path(file_path)
    label = evidence_label or path.name
    result = ParserResult(
        parser_name=PARSER_NAME,
        source_artifact="ntfs_usn_csv",
        parser_metadata={
            "source_format": "parsed_usn_csv",
            "raw_binary_usn_parsed": False,
            "basic_info_change_count": 0,
        },
    )

    if not path.exists() or not path.is_file():
        result.errors.append(f"USN Journal CSV file does not exist: {label}")
        return result

    if path.stat().st_size == 0:
        result.errors.append(f"USN Journal CSV file '{label}' is empty (0 bytes).")
        return result

    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                result.errors.append(f"USN Journal CSV '{label}' has no header row.")
                return result

            col_map = _build_column_map(list(reader.fieldnames))
            result.parser_metadata["matched_columns"] = sorted(col_map.keys())

            if "timestamp" not in col_map or ("reasons" not in col_map and "usn" not in col_map):
                result.errors.append(
                    f"CSV '{label}' does not match expected parsed $UsnJrnl columns "
                    "(requires UpdateTimestamp/Timestamp and UpdateReasons/Usn)."
                )
                return result

            basic_info_hits = 0
            for row_num, row in enumerate(reader, start=2):
                result.records_scanned += 1
                file_ref = _get_val(row, col_map, "file_ref")
                seq_num = _get_val(row, col_map, "seq_num")
                parent_ref = _get_val(row, col_map, "parent_ref")
                parent_seq = _get_val(row, col_map, "parent_seq")
                file_name = _get_val(row, col_map, "file_name")
                parent_path = _get_val(row, col_map, "parent_path")
                raw_ts = _get_val(row, col_map, "timestamp")
                raw_reasons = _get_val(row, col_map, "reasons")
                source_info = _get_val(row, col_map, "source_info")
                usn_id = _get_val(row, col_map, "usn")

                reason_flags = _parse_reason_flags(raw_reasons)
                has_basic_info_change = any(
                    flag == "BASIC_INFO_CHANGE" or "BASIC_INFO_CHANGE" in flag
                    for flag in reason_flags
                )
                if has_basic_info_change:
                    basic_info_hits += 1

                rec_id = f"usn:{usn_id or row_num}"
                full_path = _compose_path(parent_path, file_name)
                result.raw_events.append(
                    RawExtractedEvent(
                        source_artifact="ntfs_usn_csv",
                        event_type="usn_basic_info_change" if has_basic_info_change else "usn_journal_entry",
                        object_name=file_name or f"FileRef_{file_ref or row_num}",
                        object_path=full_path or file_name or f"FileRef_{file_ref or row_num}",
                        original_timestamp=raw_ts,
                        timestamp_format="csv_datetime",
                        timestamp_type="usn_update_timestamp",
                        extraction_method="parsed_usn_csv_parser",
                        source_record_id=rec_id,
                        evidence_reference=f"{label}#row:{row_num}:usn:{usn_id or row_num}",
                        default_timezone_assumption="Assumed UTC (parsed $UsnJrnl CSV export)",
                        metadata={
                            "file_reference_number": file_ref,
                            "sequence_number": seq_num,
                            "parent_reference_number": parent_ref,
                            "parent_sequence_number": parent_seq,
                            "file_name": file_name,
                            "parent_path": parent_path,
                            "usn_record_id": usn_id,
                            "reason_flags_raw": raw_reasons,
                            "reason_flags": reason_flags,
                            "basic_info_change_indicator": has_basic_info_change,
                            "source_info": source_info,
                            "file_attributes": _get_val(row, col_map, "file_attributes"),
                            "extension": _get_val(row, col_map, "extension"),
                            "csv_row_number": row_num,
                            "source_format": "parsed_usn_csv",
                            "raw_binary_usn_parsed": False,
                        },
                    )
                )

            result.parser_metadata["basic_info_change_count"] = basic_info_hits
            if result.records_scanned == 0:
                result.warnings.append(f"USN Journal CSV '{label}' contained headers only and 0 data rows.")

    except Exception as exc:
        result.errors.append(f"Failed to parse USN Journal CSV '{label}': {exc}")

    return result
