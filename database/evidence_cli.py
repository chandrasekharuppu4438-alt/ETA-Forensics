"""Structured JSON-over-stdin CLI bridge for Phase 3 Evidence Upload & Integrity.

Invoked safely via execFile/spawn('python3', ['-m', 'database.evidence_cli', '<command>'])
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

from database.evidence_repository import EvidenceRepository
from database.models import (
    DuplicateEvidenceError,
    EvidenceNotFoundError,
    InvestigationNotFoundError,
    PathTraversalError,
    ValidationError,
)


def _read_stdin_json() -> Dict[str, Any]:
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValidationError("Request payload must be a JSON object.")
    return parsed


def _emit(payload: Dict[str, Any], exit_code: int = 0) -> None:
    print(json.dumps(payload))
    sys.exit(exit_code)


def main() -> None:
    if len(sys.argv) < 2:
        _emit({"error": "Missing command", "code": "VALIDATION_ERROR"}, 1)

    command = sys.argv[1]
    repo = EvidenceRepository()

    try:
        payload = _read_stdin_json()

        if command == "summary":
            _emit({"summary": repo.get_dashboard_summary()})

        elif command == "list":
            items = repo.list_evidence(
                investigation_id=payload.get("investigation_id"),
                category=payload.get("category"),
                status=payload.get("status"),
                search=payload.get("search"),
                sort_by=str(payload.get("sort_by", "uploaded_at")),
                sort_dir=str(payload.get("sort_dir", "desc")),
            )
            _emit({"evidence": [item.to_dict() for item in items]})

        elif command == "get":
            ev_id = str(payload.get("evidence_id", ""))
            record = repo.get_evidence(ev_id)
            history = repo.get_verification_history(ev_id)
            _emit(
                {
                    "evidence": record.to_dict(),
                    "verification_history": [h.to_dict() for h in history],
                }
            )

        elif command == "ingest":
            staged_path = Path(str(payload.get("staged_path", "")))
            record = repo.register_evidence_from_path(
                investigation_id=str(payload.get("investigation_id", "")),
                source_path=staged_path,
                original_filename=str(payload.get("original_filename", "")),
                declared_category=str(payload.get("declared_category", "auto")),
                actor=str(payload.get("actor", "investigator")),
                notes=str(payload.get("notes", "")),
                allow_duplicate=bool(payload.get("allow_duplicate", False)),
                remove_source_on_success=True,
            )
            _emit({"evidence": record.to_dict()})

        elif command == "verify":
            ev_id = str(payload.get("evidence_id", ""))
            result = repo.verify_evidence(
                evidence_id=ev_id,
                actor=str(payload.get("actor", "investigator")),
                notes=str(payload.get("notes", "")),
            )
            history = repo.get_verification_history(ev_id)
            result["verification_history"] = [h.to_dict() for h in history]
            _emit(result)

        elif command == "download-info":
            ev_id = str(payload.get("evidence_id", ""))
            path, filename, mime = repo.resolve_download_target(ev_id)
            _emit({"path": str(path), "filename": filename, "mime_type": mime})

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except PathTraversalError as exc:
        _emit({"error": str(exc), "code": "PATH_TRAVERSAL"}, 2)
    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except DuplicateEvidenceError as exc:
        _emit(
            {
                "error": str(exc),
                "code": "DUPLICATE_EVIDENCE",
                "existing_evidence_id": exc.existing_evidence_id,
                "sha256_hash": exc.sha256_hash,
            },
            3,
        )
    except (EvidenceNotFoundError, InvestigationNotFoundError) as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Evidence operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
