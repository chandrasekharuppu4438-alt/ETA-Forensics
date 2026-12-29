"""Windows Event Log (EVTX) Forensic Artifact Parser (Phase 4).

Uses python-evtx when installed in the runtime environment. When python-evtx is
not available, falls back transparently to a pure-Python EVTX binary chunk and
record header reader:
- Validates the 8-byte 'ElfFile\\x00' header and 64 KiB 'ElfChnk\\x00' chunks
- Reads EVTX event record headers (record magic 0x00002A2A, EventRecordID, FILETIME)
- Decodes embedded UTF-8 <Event> XML payloads when present
- Preserves authentic FILETIME + EventRecordID headers for compressed BinXML
  records while recording a clear runtime warning without fabricating fields

Never invents event descriptions or time-change indicators.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from forensic_engine.event_normalizer import ParserResult, RawExtractedEvent

PARSER_NAME = "evtx_parser"
EVTX_FILE_MAGIC = b"ElfFile\x00"
EVTX_CHUNK_MAGIC = b"ElfChnk\x00"
EVTX_RECORD_MAGIC = b"\x2a\x2a\x00\x00"

try:
    from Evtx.Evtx import Evtx as PythonEvtxReader  # type: ignore

    PYTHON_EVTX_AVAILABLE = True
except ImportError:
    PythonEvtxReader = None
    PYTHON_EVTX_AVAILABLE = False

# Authentic Windows Event IDs associated with system clock or time service updates
_TIME_CHANGE_EVENT_SPECS: Dict[int, Tuple[str, ...]] = {
    4616: ("microsoft-windows-security-auditing", "security"),
    1: ("microsoft-windows-kernel-general",),
    35: ("microsoft-windows-time-service", "w32time"),
    37: ("microsoft-windows-time-service", "w32time"),
    129: ("microsoft-windows-time-service", "w32time"),
    134: ("microsoft-windows-time-service", "w32time"),
    142: ("microsoft-windows-time-service", "w32time"),
    144: ("microsoft-windows-time-service", "w32time"),
}


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _detect_time_change_indicator(
    event_id: Optional[int],
    provider_name: str,
    event_data: Dict[str, str],
) -> Tuple[bool, Dict[str, str]]:
    """Flags system time-change indicators ONLY when supported by Event ID and Provider."""
    if event_id is None or event_id not in _TIME_CHANGE_EVENT_SPECS:
        return False, {}

    provider_lower = (provider_name or "").strip().lower()
    expected_providers = _TIME_CHANGE_EVENT_SPECS[event_id]
    if not any(exp in provider_lower for exp in expected_providers):
        return False, {}

    time_fields: Dict[str, str] = {}
    for key in ("PreviousTime", "OldTime", "NewTime", "ChangeReason", "ProcessName", "SubjectUserName"):
        if key in event_data and event_data[key]:
            time_fields[key] = event_data[key]
    return True, time_fields


def parse_evtx_event_xml(xml_text: str) -> Dict[str, Any]:
    """Parses a single Windows Event XML block safely without inventing descriptions."""
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise ValueError("Rejected XML payload containing forbidden DOCTYPE/ENTITY declaration.")

    root = ET.fromstring(xml_text)

    system_el = None
    event_data_el = None
    user_data_el = None
    rendering_info_el = None

    for child in root:
        name = _strip_ns(child.tag)
        if name == "System":
            system_el = child
        elif name == "EventData":
            event_data_el = child
        elif name == "UserData":
            user_data_el = child
        elif name == "RenderingInfo":
            rendering_info_el = child

    event_id: Optional[int] = None
    provider_name = ""
    computer_name = ""
    system_time = ""
    event_record_id = ""
    channel = ""
    level = ""
    user_id = ""

    if system_el is not None:
        for child in system_el:
            name = _strip_ns(child.tag)
            if name == "EventID" and child.text and child.text.strip().isdigit():
                event_id = int(child.text.strip())
            elif name == "Provider":
                provider_name = child.attrib.get("Name", "")
            elif name == "Computer" and child.text:
                computer_name = child.text.strip()
            elif name == "TimeCreated":
                system_time = child.attrib.get("SystemTime", "")
            elif name == "EventRecordID" and child.text:
                event_record_id = child.text.strip()
            elif name == "Channel" and child.text:
                channel = child.text.strip()
            elif name == "Level" and child.text:
                level = child.text.strip()
            elif name == "Security":
                user_id = child.attrib.get("UserID", "")

    event_data: Dict[str, str] = {}
    unnamed_idx = 0
    if event_data_el is not None:
        for data_child in event_data_el:
            tag = _strip_ns(data_child.tag)
            if tag == "Data":
                key = data_child.attrib.get("Name") or f"Data_{unnamed_idx}"
                unnamed_idx += 1
                event_data[key] = (data_child.text or "").strip()
            else:
                event_data[tag] = (data_child.text or "").strip()

    if user_data_el is not None:
        for nested in user_data_el.iter():
            if nested is user_data_el:
                continue
            text = (nested.text or "").strip()
            if text:
                event_data[_strip_ns(nested.tag)] = text

    # Extract event message ONLY if explicitly present in RenderingInfo; never fabricate one
    event_message = ""
    if rendering_info_el is not None:
        for rchild in rendering_info_el:
            if _strip_ns(rchild.tag) == "Message" and rchild.text:
                event_message = rchild.text.strip()
                break

    if not user_id:
        user_id = event_data.get("SubjectUserSid") or event_data.get("SubjectUserName") or ""

    is_time_change, time_change_details = _detect_time_change_indicator(
        event_id=event_id,
        provider_name=provider_name,
        event_data=event_data,
    )

    return {
        "event_id": event_id,
        "provider_name": provider_name,
        "computer_name": computer_name,
        "system_time": system_time,
        "event_record_id": event_record_id,
        "channel": channel,
        "level": level,
        "user_id": user_id,
        "event_message": event_message,
        "event_data": event_data,
        "event_xml": xml_text[:8000],
        "system_time_change_indicator": is_time_change,
        "time_change_details": time_change_details,
    }


def _build_xml_event(
    parsed: Dict[str, Any],
    label: str,
    extraction_method: str,
    fallback_record_id: str = "",
    fallback_filetime: Optional[int] = None,
) -> RawExtractedEvent:
    rec_id = parsed["event_record_id"] or fallback_record_id
    ev_id = parsed["event_id"]
    provider = parsed["provider_name"] or "UnknownProvider"
    is_time_change = bool(parsed["system_time_change_indicator"])
    event_type = "evtx_system_time_change" if is_time_change else "evtx_event"
    object_name = f"EventID {ev_id} ({provider})" if ev_id is not None else f"EVTX Record {rec_id}"
    object_path = (
        f"{parsed['computer_name']}/{parsed['channel']}"
        if parsed["computer_name"] or parsed["channel"]
        else label
    )

    raw_ts: Any = parsed["system_time"]
    ts_format = "iso8601"
    if not raw_ts and fallback_filetime is not None:
        raw_ts = fallback_filetime
        ts_format = "windows_filetime"

    return RawExtractedEvent(
        source_artifact="windows_evtx",
        event_type=event_type,
        object_name=object_name,
        object_path=object_path,
        original_timestamp=raw_ts,
        timestamp_format=ts_format,
        timestamp_type="evtx_time_created",
        extraction_method=extraction_method,
        source_record_id=f"evtx:{rec_id}",
        evidence_reference=f"{label}#record:{rec_id}",
        metadata={
            "windows_event_id": ev_id,
            "provider_name": parsed["provider_name"],
            "computer_name": parsed["computer_name"],
            "channel": parsed["channel"],
            "level": parsed["level"],
            "event_record_id": rec_id,
            "user_info": parsed["user_id"],
            "event_message": parsed["event_message"],
            "message_available": bool(parsed["event_message"]),
            "event_data": parsed["event_data"],
            "event_xml": parsed["event_xml"],
            "system_time_change_indicator": is_time_change,
            "time_change_details": parsed["time_change_details"],
        },
    )


def _parse_evtx_fallback_binary(data: bytes, label: str, result: ParserResult) -> None:
    """Pure-Python EVTX chunk/record header parser when python-evtx is not installed."""
    binxml_only_count = 0
    chunk_positions = []

    # Standard EVTX chunks begin at offset 4096 every 65536 bytes; also detect non-padded chunks
    pos = 0
    while True:
        idx = data.find(EVTX_CHUNK_MAGIC, pos)
        if idx == -1:
            break
        chunk_positions.append(idx)
        pos = idx + 8

    if not chunk_positions:
        result.warnings.append(
            f"EVTX file '{label}' has a valid 'ElfFile' header but contains no 'ElfChnk' event chunks."
        )
        return

    for chunk_offset in chunk_positions:
        # Standard chunk header is 512 bytes; records begin at chunk_offset + 512
        chunk_limit = min(len(data), chunk_offset + 65536)
        cursor = chunk_offset + 512
        if cursor >= chunk_limit:
            result.warnings.append(
                f"EVTX chunk at offset {chunk_offset} in '{label}' is truncated before record section."
            )
            continue

        while cursor + 24 <= chunk_limit:
            if data[cursor : cursor + 4] != EVTX_RECORD_MAGIC:
                break
            record_size = struct.unpack_from("<I", data, cursor + 4)[0]
            if record_size < 28 or cursor + record_size > chunk_limit:
                result.warnings.append(
                    f"Truncated or invalid EVTX record size ({record_size}) at offset {cursor} in '{label}'."
                )
                break

            record_id = struct.unpack_from("<Q", data, cursor + 8)[0]
            filetime = struct.unpack_from("<Q", data, cursor + 16)[0]
            payload = data[cursor + 24 : cursor + record_size - 4]
            result.records_scanned += 1

            # Check if payload contains uncompressed UTF-8 <Event XML (used in synthetic test EVTX)
            xml_start = payload.find(b"<Event")
            xml_end = payload.rfind(b"</Event>")
            if xml_start != -1 and xml_end != -1 and xml_end > xml_start:
                xml_bytes = payload[xml_start : xml_end + len(b"</Event>")]
                try:
                    xml_text = xml_bytes.decode("utf-8")
                    parsed = parse_evtx_event_xml(xml_text)
                    result.raw_events.append(
                        _build_xml_event(
                            parsed=parsed,
                            label=label,
                            extraction_method="evtx_stdlib_chunk_xml_parser",
                            fallback_record_id=str(record_id),
                            fallback_filetime=filetime,
                        )
                    )
                except Exception as exc:
                    result.warnings.append(
                        f"EVTX record {record_id} XML could not be parsed cleanly: {exc}"
                    )
            else:
                # Compressed BinXML record: preserve authentic binary header FILETIME & RecordID
                binxml_only_count += 1
                result.raw_events.append(
                    RawExtractedEvent(
                        source_artifact="windows_evtx",
                        event_type="evtx_binxml_record_header",
                        object_name=f"EVTX Record {record_id} (BinXML header)",
                        object_path=label,
                        original_timestamp=filetime,
                        timestamp_format="windows_filetime",
                        timestamp_type="evtx_record_header_filetime",
                        extraction_method="evtx_stdlib_binary_header_fallback",
                        source_record_id=f"evtx:{record_id}",
                        evidence_reference=f"{label}#record:{record_id}",
                        metadata={
                            "windows_event_id": None,
                            "provider_name": "",
                            "computer_name": "",
                            "event_record_id": str(record_id),
                            "user_info": "",
                            "event_message": "",
                            "message_available": False,
                            "binxml_decoded": False,
                            "system_time_change_indicator": False,
                            "note": (
                                "python-evtx is not installed in this runtime; extracted authentic "
                                "EventRecordID and Windows FILETIME from binary EVTX header without "
                                "decoding compressed BinXML body."
                            ),
                        },
                    )
                )

            cursor += record_size

    if binxml_only_count > 0:
        result.warnings.append(
            f"python-evtx is not installed in this environment: {binxml_only_count} compressed BinXML "
            "record(s) had authentic binary header timestamps and Record IDs extracted, while inner "
            "XML fields require installing python-evtx (pip install -r requirements.txt)."
        )


def parse_evtx_file(file_path: Path, evidence_label: str = "") -> ParserResult:
    """Extracts normalized Windows Event Log records from an EVTX file."""
    path = Path(file_path)
    label = evidence_label or path.name
    result = ParserResult(
        parser_name=PARSER_NAME,
        source_artifact="windows_evtx",
        parser_metadata={
            "python_evtx_available": PYTHON_EVTX_AVAILABLE,
            "backend": "python-evtx" if PYTHON_EVTX_AVAILABLE else "stdlib_evtx_fallback",
        },
    )

    if not path.exists() or not path.is_file():
        result.errors.append(f"EVTX file does not exist: {label}")
        return result

    file_size = path.stat().st_size
    if file_size == 0:
        result.errors.append(f"EVTX file '{label}' is empty (0 bytes).")
        return result

    with path.open("rb") as fh:
        header = fh.read(128)

    if len(header) < 8 or not header.startswith(EVTX_FILE_MAGIC):
        result.errors.append(
            f"Malformed EVTX file '{label}': missing required 'ElfFile' magic header."
        )
        return result

    if PYTHON_EVTX_AVAILABLE and PythonEvtxReader is not None:
        try:
            with PythonEvtxReader(str(path)) as evtx_log:
                for record in evtx_log.records():
                    result.records_scanned += 1
                    try:
                        xml_text = record.xml()
                        parsed = parse_evtx_event_xml(xml_text)
                        result.raw_events.append(
                            _build_xml_event(
                                parsed=parsed,
                                label=label,
                                extraction_method="python_evtx_xml_parser",
                                fallback_record_id=str(getattr(record, "record_num", lambda: "")()),
                            )
                        )
                    except Exception as rec_exc:
                        result.warnings.append(
                            f"Skipped malformed EVTX record #{result.records_scanned} in '{label}': {rec_exc}"
                        )
        except Exception as exc:
            result.errors.append(f"python-evtx failed to read '{label}': {exc}")
        return result

    # Pure-Python stdlib fallback
    try:
        data = path.read_bytes()
        _parse_evtx_fallback_binary(data, label, result)
    except Exception as exc:
        result.errors.append(f"EVTX binary fallback reader failed on '{label}': {exc}")

    return result
