"""NTFS $MFT CSV Forensic Artifact Parser (Phase 4 — MFTECmd Compatible).

Parses MFTECmd-compatible $MFT CSV exports while strictly preserving the
forensic distinction between:
- $STANDARD_INFORMATION (0x10 / $SI) MACE timestamps
- $FILE_NAME (0x30 / $FN) MACE timestamps

Explicitly labels every extracted record as derived from a parsed CSV export
rather than raw binary $MFT extraction.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from forensic_engine.event_normalizer import ParserResult, RawExtractedEvent

PARSER_NAME = "mft_parser"


def _norm_header(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").strip().lower())


# Canonical key -> accepted normalized header aliases
_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "entry_number": ("entrynumber", "mftentrynumber", "recordnumber", "entry"),
    "sequence_number": ("sequencenumber", "seqnumber", "sequence"),
    "parent_entry": ("parententrynumber", "parententry", "parentmftentry", "parentref"),
    "parent_sequence": ("parentsequencenumber", "parentseqnumber"),
    "parent_path": ("parentpath", "filepath", "directory", "path"),
    "file_name": ("filename", "name"),
    "in_use": ("inuse", "allocated"),
    "is_directory": ("isdirectory", "isdir", "directoryflag"),
    "file_size": ("filesize", "size", "logicalsize"),
    "extension": ("extension", "ext"),
    "si_flags": ("siflags", "flags"),
    "usec_zeros": ("useczeros", "hasuseczeros"),
    "copied": ("copied",),
    "timestomped": ("timestomped",),
    "si_created": ("created0x10", "sicreated", "standardinformationcreated", "createdsi"),
    "si_modified": ("lastmodified0x10", "simodified", "modified0x10", "standardinformationmodified"),
    "si_mft_changed": (
        "lastrecordchange0x10",
        "simftchanged",
        "mftchanged0x10",
        "entrymodified0x10",
        "changed0x10",
    ),
    "si_accessed": ("lastaccess0x10", "siaccessed", "accessed0x10", "standardinformationaccessed"),
    "fn_created": ("created0x30", "fncreated", "filenamecreated", "createdfn"),
    "fn_modified": ("lastmodified0x30", "fnmodified", "modified0x30", "filenamemodified"),
    "fn_mft_changed": (
        "lastrecordchange0x30",
        "fnmftchanged",
        "mftchanged0x30",
        "entrymodified0x30",
        "changed0x30",
    ),
    "fn_accessed": ("lastaccess0x30", "fnaccessed", "accessed0x30", "filenameaccessed"),
}

_TIMESTAMP_SPECS: Tuple[Tuple[str, str, str, str], ...] = (
    ("si_created", "$STANDARD_INFORMATION", "$SI_CREATED", "mft_si_created"),
    ("si_modified", "$STANDARD_INFORMATION", "$SI_MODIFIED", "mft_si_modified"),
    ("si_mft_changed", "$STANDARD_INFORMATION", "$SI_MFT_CHANGED", "mft_si_mft_changed"),
    ("si_accessed", "$STANDARD_INFORMATION", "$SI_ACCESSED", "mft_si_accessed"),
    ("fn_created", "$FILE_NAME", "$FN_CREATED", "mft_fn_created"),
    ("fn_modified", "$FILE_NAME", "$FN_MODIFIED", "mft_fn_modified"),
    ("fn_mft_changed", "$FILE_NAME", "$FN_MFT_CHANGED", "mft_fn_mft_changed"),
    ("fn_accessed", "$FILE_NAME", "$FN_ACCESSED", "mft_fn_accessed"),
)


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


def _compose_path(parent_path: str, file_name: str) -> str:
    if parent_path and file_name:
        if parent_path.endswith(("\\", "/")):
            return f"{parent_path}{file_name}"
        sep = "\\" if "\\" in parent_path else "/"
        return f"{parent_path}{sep}{file_name}"
    return parent_path or file_name


def parse_mft_csv(file_path: Path, evidence_label: str = "") -> ParserResult:
    """Extracts $SI and $FN timestamp events from an MFTECmd-compatible $MFT CSV."""
    path = Path(file_path)
    label = evidence_label or path.name
    result = ParserResult(
        parser_name=PARSER_NAME,
        source_artifact="ntfs_mft_csv",
        parser_metadata={
            "source_format": "mftecmd_csv",
            "raw_binary_mft_parsed": False,
            "distinguishes_si_and_fn": True,
        },
    )

    if not path.exists() or not path.is_file():
        result.errors.append(f"MFT CSV file does not exist: {label}")
        return result

    if path.stat().st_size == 0:
        result.errors.append(f"MFT CSV file '{label}' is empty (0 bytes).")
        return result

    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                result.errors.append(f"MFT CSV file '{label}' has no header row.")
                return result

            col_map = _build_column_map(list(reader.fieldnames))
            result.parser_metadata["matched_columns"] = sorted(col_map.keys())

            ts_keys_present = [spec[0] for spec in _TIMESTAMP_SPECS if spec[0] in col_map]
            if not ts_keys_present:
                result.errors.append(
                    f"CSV '{label}' does not contain recognized MFTECmd $SI (0x10) or $FN (0x30) "
                    "timestamp columns."
                )
                return result

            if "file_name" not in col_map and "entry_number" not in col_map:
                result.warnings.append(
                    f"CSV '{label}' is missing both FileName and EntryNumber columns; using row numbers as fallback IDs."
                )

            has_si = any(k.startswith("si_") for k in ts_keys_present)
            has_fn = any(k.startswith("fn_") for k in ts_keys_present)
            if has_si and not has_fn:
                result.warnings.append(
                    "MFT CSV contains $STANDARD_INFORMATION (0x10) timestamps but no $FILE_NAME (0x30) columns."
                )
            elif has_fn and not has_si:
                result.warnings.append(
                    "MFT CSV contains $FILE_NAME (0x30) timestamps but no $STANDARD_INFORMATION (0x10) columns."
                )

            for row_num, row in enumerate(reader, start=2):
                result.records_scanned += 1
                entry_num = _get_val(row, col_map, "entry_number")
                seq_num = _get_val(row, col_map, "sequence_number")
                parent_entry = _get_val(row, col_map, "parent_entry")
                parent_seq = _get_val(row, col_map, "parent_sequence")
                parent_path = _get_val(row, col_map, "parent_path")
                file_name = _get_val(row, col_map, "file_name")
                full_path = _compose_path(parent_path, file_name)

                si_bundle = {
                    "created": _get_val(row, col_map, "si_created"),
                    "modified": _get_val(row, col_map, "si_modified"),
                    "mft_changed": _get_val(row, col_map, "si_mft_changed"),
                    "accessed": _get_val(row, col_map, "si_accessed"),
                }
                fn_bundle = {
                    "created": _get_val(row, col_map, "fn_created"),
                    "modified": _get_val(row, col_map, "fn_modified"),
                    "mft_changed": _get_val(row, col_map, "fn_mft_changed"),
                    "accessed": _get_val(row, col_map, "fn_accessed"),
                }

                row_events_emitted = 0
                for key, attr_group, ts_type, ev_type in _TIMESTAMP_SPECS:
                    raw_ts = _get_val(row, col_map, key)
                    if not raw_ts:
                        continue
                    row_events_emitted += 1
                    rec_id = f"mft:{entry_num or row_num}:{seq_num or '0'}:{ts_type}"
                    result.raw_events.append(
                        RawExtractedEvent(
                            source_artifact="ntfs_mft_csv",
                            event_type=ev_type,
                            object_name=file_name or f"Entry_{entry_num or row_num}",
                            object_path=full_path or file_name or f"Entry_{entry_num or row_num}",
                            original_timestamp=raw_ts,
                            timestamp_format="csv_datetime",
                            timestamp_type=ts_type,
                            extraction_method="mftecmd_csv_parser",
                            source_record_id=rec_id,
                            evidence_reference=f"{label}#row:{row_num}:{ts_type}",
                            default_timezone_assumption="Assumed UTC (MFTECmd $MFT CSV export)",
                            metadata={
                                "entry_number": entry_num,
                                "sequence_number": seq_num,
                                "parent_entry_number": parent_entry,
                                "parent_sequence_number": parent_seq,
                                "parent_path": parent_path,
                                "file_name": file_name,
                                "attribute_group": attr_group,
                                "attribute_code": "0x10" if attr_group == "$STANDARD_INFORMATION" else "0x30",
                                "in_use": _get_val(row, col_map, "in_use"),
                                "is_directory": _get_val(row, col_map, "is_directory"),
                                "file_size": _get_val(row, col_map, "file_size"),
                                "extension": _get_val(row, col_map, "extension"),
                                "si_flags": _get_val(row, col_map, "si_flags"),
                                "usec_zeros": _get_val(row, col_map, "usec_zeros"),
                                "copied_flag": _get_val(row, col_map, "copied"),
                                "si_timestamps": si_bundle,
                                "fn_timestamps": fn_bundle,
                                "csv_row_number": row_num,
                                "source_format": "mftecmd_csv",
                                "raw_binary_mft_parsed": False,
                            },
                        )
                    )

                if row_events_emitted == 0:
                    result.warnings.append(
                        f"MFT CSV row {row_num} (Entry={entry_num or 'unknown'}, File={file_name or 'unknown'}) "
                        "contained no populated $SI or $FN timestamps."
                    )

            if result.records_scanned == 0:
                result.warnings.append(f"MFT CSV '{label}' contained headers only and 0 data rows.")

    except Exception as exc:
        result.errors.append(f"Failed to parse MFT CSV '{label}': {exc}")

    return result
