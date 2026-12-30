"""SHA-256 integrity hashing, path confinement, and tamper verification for Phase 12 reports."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict

from database.models import ReportSecurityError, utc_now_iso

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def compute_bytes_sha256(payload: bytes) -> str:
    """Computes lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(payload).hexdigest()


def compute_file_sha256(file_path: Path) -> str:
    """Computes lowercase hex SHA-256 digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_safe_filename(filename: str, default: str = "forensic_report.bin") -> str:
    """Strips directory components and unsafe characters from a report filename."""
    base = Path(str(filename or "")).name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        return default
    return cleaned[:128]


def resolve_confined_report_path(reports_dir: Path, relative_storage_key: str) -> Path:
    """Resolves a relative report storage key strictly inside `reports_dir`."""
    raw = str(relative_storage_key or "").strip()
    if not raw or raw.startswith(("/", "\\")) or ".." in Path(raw).parts or ":" in raw:
        raise ReportSecurityError("Invalid report storage key: path traversal rejected.")

    root = reports_dir.resolve()
    candidate = (root / raw).resolve()
    if candidate != root and root not in candidate.parents:
        raise ReportSecurityError("Resolved report path escapes confined reports directory.")
    return candidate


def write_confined_report_file(
    reports_dir: Path,
    relative_storage_key: str,
    content: bytes,
) -> Dict[str, Any]:
    """Writes a report export inside `reports_dir` and returns its size and SHA-256 hash."""
    target = resolve_confined_report_path(reports_dir, relative_storage_key)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    sha256_hash = compute_bytes_sha256(content)
    return {
        "relative_storage_key": relative_storage_key,
        "safe_filename": target.name,
        "file_size_bytes": len(content),
        "sha256_hash": sha256_hash,
    }


def verify_export_file(
    reports_dir: Path,
    relative_storage_key: str,
    expected_sha256: str,
) -> Dict[str, Any]:
    """Independently verifies an exported report file against its expected SHA-256 hash."""
    checked_at = utc_now_iso()
    expected = (expected_sha256 or "").strip().lower()
    if not expected:
        return {
            "verification_status": "NOT VERIFIED",
            "expected_sha256": "",
            "observed_sha256": "",
            "tamper_detected": False,
            "verified_at": checked_at,
            "message": "No expected SHA-256 hash recorded.",
        }

    target = resolve_confined_report_path(reports_dir, relative_storage_key)
    if not target.exists() or not target.is_file():
        return {
            "verification_status": "MISSING",
            "expected_sha256": expected,
            "observed_sha256": "",
            "tamper_detected": False,
            "verified_at": checked_at,
            "message": "Exported report file is missing from confined storage.",
        }

    observed = compute_file_sha256(target)
    if observed == expected:
        return {
            "verification_status": "PASS",
            "expected_sha256": expected,
            "observed_sha256": observed,
            "tamper_detected": False,
            "verified_at": checked_at,
            "message": "SHA-256 integrity verified.",
        }

    return {
        "verification_status": "FAIL",
        "expected_sha256": expected,
        "observed_sha256": observed,
        "tamper_detected": True,
        "verified_at": checked_at,
        "message": "SHA-256 mismatch detected: report file has been modified.",
    }
