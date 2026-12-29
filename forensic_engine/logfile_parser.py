"""NTFS $LogFile CSV Forensic Artifact Parser (Phase 4).

Parses exported NTFS $LogFile CSV records, extracting transaction timestamps,
redo/undo operations, MFT file references, LSN / transaction IDs, and flags for
MFT-related and timestamp-modification-relevant operations.

Clearly distinguishes parsed CSV inputs from raw binary $LogFile parsing in both
parser metadata and every emitted event record.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from forensic_engine.event_normalizer import ParserResult, RawExtractedEvent

PARSER_NAME = "logfile_parser"


def _norm_header(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").strip().lower())


_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "lsn": ("lsn", "currentlsn", "thislsn", "recordid"),
    "transaction_id": ("transactionid", "txid", "clientseqnum", "undonextlsn"),
    "timestamp": (
        "timestamp",
        "redotimestamp",
        "transactiontimestamp",
        "utctimestamp",
        "eventtimestamp",
        "time",
        "sitimestamp",
    ),
    "redo_op": ("redooperation", "redoop", "operation", "operationtype", "logoperation"),
    "undo_op": ("undooperation", "undoop"),
    "file_ref": ("filereference", "filereferencenumber", "mftreference", "entrynumber", "mftentry"),
    "file_name": ("filename", "targetname", "name", "objectname"),
    "file_path": ("filepath", "parentpath", "path"),
    "attribute_type": ("attributetype", "attribute", "targetattribute"),
    "record_type": ("recordtype", "logrecordtype"),
    "redo_data": ("redodata", "redodetails", "details", "notes"),
    "undo_data": ("undodata", "undodetails"),
}

_MFT_OPERATION_KEYWORDS: Tuple[str, ...] = (
    "INITIALIZEFILERECORDSEGMENT",
    "DEALLOCATEFILERECORDSEGMENT",
    "WRITEENDOFFILERECORDSEGMENT",
    "CREATEATTRIBUTE",
    "DELETEATTRIBUTE",
    "UPDATERESIDENTVALUE",
    "UPDATENONRESIDENTVALUE",
    "UPDATEFILENAMEROOT",
    "UPDATEFILENAMEALLOCATION",
    "ADDINDEXENTRY",
    "DELETEINDEXENTRY",
    "MFT",
)

_TIMESTAMP_MOD_KEYWORDS: Tuple[str, ...] = (
    "STANDARD_INFORMATION",
    "$SI",
    "0X10",
    "BASIC_INFO",
    "TIMESTAMP",
    "SETFILETIME",
    "UPDATERESIDENTVALUE",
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


def _classify_logfile_operation(
    redo_op: str,
    undo_op: str,
    attribute_type: str,
    redo_data: str,
) -> Tuple[bool, bool]:
    combined_ops = f"{redo_op} {undo_op} {attribute_type}".upper().replace(" ", "")
    combined_detail = f"{redo_op} {undo_op} {attribute_type} {redo_data}".upper()

    is_mft_op = any(kw in combined_ops for kw in _MFT_OPERATION_KEYWORDS)
    is_ts_mod = False
    if any(kw in combined_detail for kw in ("STANDARD_INFORMATION", "$SI", "0X10", "TIMESTAMP", "BASIC_INFO", "SETFILETIME")):
        is_ts_mod = True
    elif "UPDATERESIDENTVALUE" in combined_ops and (
        "0X10" in combined_detail or "STANDARD" in combined_detail or "FILE_NAME" in combined_detail
    ):
        is_ts_mod = True
    return is_mft_op, is_ts_mod


def parse_logfile_csv(file_path: Path, evidence_label: str = "") -> ParserResult:
    """Extracts normalized transaction events from a parsed NTFS $LogFile CSV export."""
    path = Path(file_path)
    label = evidence_label or path.name
    result = ParserResult(
        parser_name=PARSER_NAME,
        source_artifact="ntfs_logfile_csv",
        parser_metadata={
            "source_format": "parsed_logfile_csv",
            "raw_binary_logfile_parsed": False,
            "disclosure": (
                "Parsed from investigator-supplied $LogFile CSV export; "
                "does not constitute raw binary NTFS $LogFile RCRD page parsing."
            ),
            "mft_operations_detected": 0,
            "timestamp_modification_indicators": 0,
        },
    )

    if not path.exists() or not path.is_file():
        result.errors.append(f"$LogFile CSV does not exist: {label}")
        return result

    if path.stat().st_size == 0:
        result.errors.append(f"$LogFile CSV '{label}' is empty (0 bytes).")
        return result

    try:
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                result.errors.append(f"$LogFile CSV '{label}' has no header row.")
                return result

            col_map = _build_column_map(list(reader.fieldnames))
            result.parser_metadata["matched_columns"] = sorted(col_map.keys())

            if "redo_op" not in col_map and "lsn" not in col_map and "transaction_id" not in col_map:
                result.errors.append(
                    f"CSV '{label}' does not contain recognized parsed $LogFile columns "
                    "(expected Lsn, TransactionId, or RedoOperation/Operation)."
                )
                return result

            if "timestamp" not in col_map:
                result.warnings.append(
                    f"$LogFile CSV '{label}' has no timestamp column; extracted events will record timestamp_error status."
                )

            mft_op_count = 0
            ts_mod_count = 0

            for row_num, row in enumerate(reader, start=2):
                result.records_scanned += 1
                lsn = _get_val(row, col_map, "lsn")
                tx_id = _get_val(row, col_map, "transaction_id")
                raw_ts = _get_val(row, col_map, "timestamp")
                redo_op = _get_val(row, col_map, "redo_op")
                undo_op = _get_val(row, col_map, "undo_op")
                file_ref = _get_val(row, col_map, "file_ref")
                file_name = _get_val(row, col_map, "file_name")
                file_path_str = _get_val(row, col_map, "file_path")
                attribute_type = _get_val(row, col_map, "attribute_type")
                redo_data = _get_val(row, col_map, "redo_data")
                undo_data = _get_val(row, col_map, "undo_data")

                is_mft_op, is_ts_mod = _classify_logfile_operation(
                    redo_op=redo_op,
                    undo_op=undo_op,
                    attribute_type=attribute_type,
                    redo_data=redo_data,
                )
                if is_mft_op:
                    mft_op_count += 1
                if is_ts_mod:
                    ts_mod_count += 1

                if is_ts_mod:
                    event_type = "logfile_timestamp_update_indicator"
                elif is_mft_op:
                    event_type = "logfile_mft_operation"
                else:
                    event_type = "logfile_transaction"

                rec_id = f"logfile:{lsn or tx_id or row_num}"
                obj_name = file_name or redo_op or f"LSN_{lsn or row_num}"
                obj_path = file_path_str or file_name or f"FileRef_{file_ref or 'unknown'}"

                result.raw_events.append(
                    RawExtractedEvent(
                        source_artifact="ntfs_logfile_csv",
                        event_type=event_type,
                        object_name=obj_name,
                        object_path=obj_path,
                        original_timestamp=raw_ts,
                        timestamp_format="csv_datetime",
                        timestamp_type="logfile_transaction_timestamp",
                        extraction_method="parsed_logfile_csv_parser",
                        source_record_id=rec_id,
                        evidence_reference=f"{label}#row:{row_num}:lsn:{lsn or row_num}",
                        default_timezone_assumption="Assumed UTC (parsed $LogFile CSV export)",
                        metadata={
                            "lsn": lsn,
                            "transaction_id": tx_id,
                            "redo_operation": redo_op,
                            "undo_operation": undo_op,
                            "file_reference": file_ref,
                            "file_name": file_name,
                            "attribute_type": attribute_type,
                            "record_type": _get_val(row, col_map, "record_type"),
                            "redo_metadata": redo_data,
                            "undo_metadata": undo_data,
                            "is_mft_operation": is_mft_op,
                            "is_timestamp_modification_indicator": is_ts_mod,
                            "csv_row_number": row_num,
                            "source_format": "parsed_logfile_csv",
                            "raw_binary_logfile_parsed": False,
                        },
                    )
                )

            result.parser_metadata["mft_operations_detected"] = mft_op_count
            result.parser_metadata["timestamp_modification_indicators"] = ts_mod_count
            if result.records_scanned == 0:
                result.warnings.append(f"$LogFile CSV '{label}' contained headers only and 0 data rows.")

    except Exception as exc:
        result.errors.append(f"Failed to parse $LogFile CSV '{label}': {exc}")

    return result
