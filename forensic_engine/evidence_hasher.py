"""SHA-256 integrity hashing, path confinement, and forensic evidence validation (Phase 3).

Design guarantees:
- Original evidence files are never modified during hashing or verification.
- Uploaded evidence is stored strictly read-only (0o444) inside a confined
  investigation directory with path-traversal enforcement.
- File content is validated via magic bytes and structural parsing (SQLite read-only
  URI, EVTX header, PDF header, UTF-8 JSON, UTF-8 CSV headers).
- Parsed NTFS CSV files are explicitly annotated as derived tool outputs, never
  presented as equivalent to raw NTFS binary journal files.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from database.models import (
    VALID_EVIDENCE_CATEGORIES,
    PathTraversalError,
    ValidationError,
    utc_now_iso,
)

SQLITE_MAGIC = b"SQLite format 3\x00"
EVTX_MAGIC = b"ElfFile\x00"
PDF_MAGIC = b"%PDF-"

ALLOWED_EXTENSIONS: FrozenSet[str] = frozenset(
    {"", ".sqlite", ".sqlite3", ".db", ".evtx", ".csv", ".json", ".pdf"}
)

CATEGORY_MIME_TYPES: Dict[str, str] = {
    "chrome_history_sqlite": "application/vnd.sqlite3",
    "chrome_cookies_sqlite": "application/vnd.sqlite3",
    "windows_evtx": "application/octet-stream",
    "ntfs_mft_csv": "text/csv",
    "ntfs_usn_csv": "text/csv",
    "ntfs_logfile_csv": "text/csv",
    "general_csv": "text/csv",
    "json_evidence": "application/json",
    "pdf_document": "application/pdf",
}

NTFS_CSV_CATEGORIES: FrozenSet[str] = frozenset(
    {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv"}
)

SAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")
TRAVERSAL_TOKENS = ("..", "/", "\\", "\x00")


@dataclass(frozen=True)
class EvidenceValidationResult:
    evidence_category: str
    mime_type: str
    file_size_bytes: int
    sanitized_filename: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IntegrityVerificationResult:
    status: str  # 'PASS' | 'FAIL' | 'MISSING'
    expected_sha256: str
    computed_sha256: str
    verified_at: str
    file_size_bytes: int
    is_read_only: bool
    notes: str = ""


def compute_bytes_sha256(data: bytes) -> str:
    """Computes lowercase hexadecimal SHA-256 digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def compute_file_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Computes streaming SHA-256 digest in read-only binary mode without altering the file."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def sanitize_filename(original_filename: str) -> str:
    """Validates and sanitizes an uploaded filename, rejecting traversal attempts."""
    if not original_filename or not original_filename.strip():
        raise ValidationError("Filename is required.")

    raw = original_filename.strip()
    if any(token in raw for token in TRAVERSAL_TOKENS):
        raise PathTraversalError(
            "Filename contains disallowed path traversal or separator characters."
        )
    if any(ord(ch) < 32 for ch in raw):
        raise ValidationError("Filename contains invalid control characters.")

    sanitized = SAFE_FILENAME_CHARS.sub("_", raw).strip("._")
    if not sanitized:
        raise ValidationError("Filename contains no valid alphanumeric characters.")
    if len(sanitized) > 150:
        stem, dot, ext = sanitized.rpartition(".")
        if dot and len(ext) <= 12:
            sanitized = f"{stem[: 149 - len(ext)]}.{ext}"
        else:
            sanitized = sanitized[:150]
    return sanitized


def ensure_confined_path(base_dir: Path, target_path: Path) -> Path:
    """Ensures target_path resolves strictly inside base_dir without symlink escape."""
    base_resolved = base_dir.resolve()
    target_resolved = target_path.resolve()
    try:
        target_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise PathTraversalError("Resolved storage path escapes the confined evidence directory.") from exc
    if target_resolved == base_resolved:
        raise PathTraversalError("Resolved storage path cannot point to the root directory.")
    return target_resolved


def set_file_read_only(file_path: Path) -> None:
    """Sets POSIX read-only permissions (0o444) on preserved forensic evidence."""
    os.chmod(file_path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def is_file_read_only(file_path: Path) -> bool:
    """Checks whether write permission bits are cleared on the stored evidence file."""
    mode = stat.S_IMODE(os.stat(file_path).st_mode)
    return (mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0


def _inspect_sqlite_tables(file_path: Path) -> Tuple[List[str], Optional[str]]:
    """Opens SQLite database strictly in read-only URI mode and detects Chrome schema."""
    uri = f"file:{file_path.resolve()}?mode=ro&immutable=1"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name ASC"
            ).fetchall()
            tables = [str(r[0]).lower() for r in rows]
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ValidationError(f"Invalid or unreadable SQLite database content: {exc}") from exc

    table_set = set(tables)
    if {"urls", "visits"} & table_set or "downloads" in table_set:
        return tables, "chrome_history_sqlite"
    if "cookies" in table_set:
        return tables, "chrome_cookies_sqlite"
    return tables, None


def _inspect_csv_structure(file_path: Path) -> Tuple[List[str], str]:
    """Validates UTF-8 CSV structure and detects MFTECmd/USN/LogFile header signatures."""
    try:
        with open(file_path, "rb") as raw_handle:
            sample_bytes = raw_handle.read(65536)
    except OSError as exc:
        raise ValidationError(f"Unable to read CSV file: {exc}") from exc

    if b"\x00" in sample_bytes:
        raise ValidationError("CSV validation failed: binary NUL bytes detected in file content.")

    try:
        sample_text = sample_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError("CSV validation failed: file is not valid UTF-8 text.") from exc

    reader = csv.reader(io.StringIO(sample_text))
    headers = next(reader, None)
    if not headers or not any(col.strip() for col in headers):
        raise ValidationError("CSV validation failed: missing or empty header row.")

    normalized_headers = [h.strip() for h in headers if h.strip()]
    lower_set = {h.lower() for h in normalized_headers}

    mft_markers = {"entrynumber", "created0x10", "created0x30", "lastmodified0x10", "si_created", "fn_created"}
    usn_markers = {"updatetimestamp", "updatereasons", "usn", "reason"}
    logfile_markers = {"lsn", "redooperation", "undooperation", "redoop", "undoop"}

    if len(lower_set & mft_markers) >= 2:
        return normalized_headers, "ntfs_mft_csv"
    if len(lower_set & usn_markers) >= 2:
        return normalized_headers, "ntfs_usn_csv"
    if len(lower_set & logfile_markers) >= 2:
        return normalized_headers, "ntfs_logfile_csv"
    return normalized_headers, "general_csv"


def _inspect_json_structure(file_path: Path) -> Dict[str, Any]:
    """Validates UTF-8 JSON syntax without logging raw payloads."""
    try:
        raw_text = file_path.read_text(encoding="utf-8-sig")
        parsed = json.loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"JSON validation failed: {exc}") from exc

    if isinstance(parsed, list):
        return {"json_root_type": "array", "top_level_items": len(parsed)}
    if isinstance(parsed, dict):
        return {"json_root_type": "object", "top_level_keys": len(parsed)}
    raise ValidationError("JSON evidence must contain a top-level JSON object or array.")


def validate_and_classify_evidence(
    file_path: Path,
    original_filename: str,
    declared_category: str = "auto",
    max_upload_bytes: int = 250 * 1024 * 1024,
) -> EvidenceValidationResult:
    """Validates size, extension, magic bytes, and structure for a staged evidence file."""
    sanitized = sanitize_filename(original_filename)
    ext = Path(sanitized).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValidationError(
            f"Unsupported evidence file extension '{ext}'. Supported formats: "
            "Chrome SQLite (.sqlite/.sqlite3/.db/History/Cookies), .evtx, .csv, .json, .pdf."
        )

    if not file_path.is_file():
        raise ValidationError("Staged evidence file does not exist.")

    size_bytes = file_path.stat().st_size
    if size_bytes <= 0:
        raise ValidationError("Evidence file is empty (0 bytes) and cannot be registered.")
    if size_bytes > max_upload_bytes:
        raise ValidationError(
            f"Evidence file exceeds maximum allowed size of {max_upload_bytes // (1024 * 1024)} MB."
        )

    cleaned_declared = (declared_category or "auto").strip().lower()
    if cleaned_declared != "auto" and cleaned_declared not in VALID_EVIDENCE_CATEGORIES:
        raise ValidationError(f"Unknown evidence category '{declared_category}'.")

    with open(file_path, "rb") as handle:
        header = handle.read(32)

    metadata: Dict[str, Any] = {"original_extension": ext or "(none)"}
    detected_category: Optional[str] = None

    if ext in {".sqlite", ".sqlite3", ".db", ""}:
        if not header.startswith(SQLITE_MAGIC):
            raise ValidationError(
                "Invalid SQLite content: missing 'SQLite format 3' file signature."
            )
        tables, chrome_subtype = _inspect_sqlite_tables(file_path)
        metadata["sqlite_table_count"] = len(tables)
        metadata["sqlite_tables_sample"] = tables[:12]

        if cleaned_declared in {"chrome_history_sqlite", "chrome_cookies_sqlite"}:
            if chrome_subtype != cleaned_declared:
                raise ValidationError(
                    f"SQLite schema mismatch: file does not match declared category '{cleaned_declared}'."
                )
            detected_category = cleaned_declared
        elif cleaned_declared == "auto":
            if chrome_subtype is None:
                raise ValidationError(
                    "SQLite file does not contain Chrome History (urls/visits/downloads) "
                    "or Chrome Cookies (cookies) tables."
                )
            detected_category = chrome_subtype
        else:
            raise ValidationError(
                f"File extension '{ext or '(none)'}' is incompatible with declared category '{cleaned_declared}'."
            )

    elif ext == ".evtx":
        if not header.startswith(EVTX_MAGIC):
            raise ValidationError("Invalid EVTX file: missing 'ElfFile' binary signature.")
        if cleaned_declared not in {"auto", "windows_evtx"}:
            raise ValidationError("EVTX files must use the 'windows_evtx' category.")
        detected_category = "windows_evtx"
        metadata["signature_verified"] = "ElfFile"

    elif ext == ".pdf":
        if not header.startswith(PDF_MAGIC):
            raise ValidationError("Invalid PDF document: missing '%PDF-' header signature.")
        if cleaned_declared not in {"auto", "pdf_document"}:
            raise ValidationError("PDF files must use the 'pdf_document' category.")
        detected_category = "pdf_document"
        metadata["signature_verified"] = "%PDF-"

    elif ext == ".json":
        if cleaned_declared not in {"auto", "json_evidence"}:
            raise ValidationError("JSON files must use the 'json_evidence' category.")
        metadata.update(_inspect_json_structure(file_path))
        detected_category = "json_evidence"

    elif ext == ".csv":
        headers, inferred_csv_category = _inspect_csv_structure(file_path)
        metadata["csv_column_count"] = len(headers)
        metadata["csv_columns_sample"] = headers[:15]

        csv_allowed = {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv", "general_csv"}
        if cleaned_declared == "auto":
            detected_category = inferred_csv_category
        elif cleaned_declared in csv_allowed:
            detected_category = cleaned_declared
        else:
            raise ValidationError(
                f"CSV file is incompatible with declared category '{cleaned_declared}'."
            )

        if detected_category in NTFS_CSV_CATEGORIES:
            metadata["is_derived_csv"] = True
            metadata["provenance_caveat"] = (
                "Parsed CSV export from external forensic tooling (e.g., MFTECmd/Plaso); "
                "not equivalent to raw binary NTFS $MFT/$UsnJrnl/$LogFile artifacts."
            )

    if detected_category is None:
        raise ValidationError("Unable to classify uploaded evidence file.")

    return EvidenceValidationResult(
        evidence_category=detected_category,
        mime_type=CATEGORY_MIME_TYPES.get(detected_category, "application/octet-stream"),
        file_size_bytes=size_bytes,
        sanitized_filename=sanitized,
        metadata=metadata,
    )


def verify_file_integrity(
    stored_path: Path,
    expected_sha256: str,
    base_upload_dir: Path,
) -> IntegrityVerificationResult:
    """Recalculates SHA-256 of a confined read-only evidence file and compares with expected hash."""
    verified_at = utc_now_iso()
    confined = ensure_confined_path(base_upload_dir, stored_path)

    if not confined.exists() or not confined.is_file():
        return IntegrityVerificationResult(
            status="MISSING",
            expected_sha256=expected_sha256,
            computed_sha256="",
            verified_at=verified_at,
            file_size_bytes=0,
            is_read_only=False,
            notes="Registered evidence file is missing from confined storage.",
        )

    computed = compute_file_sha256(confined)
    size_bytes = confined.stat().st_size
    read_only = is_file_read_only(confined)
    matched = computed.lower() == expected_sha256.lower()
    return IntegrityVerificationResult(
        status="PASS" if matched else "FAIL",
        expected_sha256=expected_sha256.lower(),
        computed_sha256=computed.lower(),
        verified_at=verified_at,
        file_size_bytes=size_bytes,
        is_read_only=read_only,
        notes=(
            "SHA-256 hash matches registered forensic baseline."
            if matched
            else "INTEGRITY MISMATCH: Current file SHA-256 differs from registered baseline."
        ),
    )
