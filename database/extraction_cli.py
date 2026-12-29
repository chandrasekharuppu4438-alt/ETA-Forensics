"""Structured JSON-over-stdin CLI bridge for Phase 4 Artifact Extraction.

Invoked safely via spawn('python3', ['-m', 'database.extraction_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.event_repository import EventRepository
from database.models import (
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
    repo = EventRepository()

    try:
        payload = _read_stdin_json()

        if command == "summary":
            _emit(
                {
                    "summary": repo.get_extraction_summary(
                        investigation_id=payload.get("investigation_id"),
                    )
                }
            )

        elif command == "run":
            result = repo.run_extraction(
                investigation_id=str(payload.get("investigation_id", "")),
                evidence_id=str(payload.get("evidence_id", "")),
                parser_choice=str(payload.get("parser_choice", "auto")),
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        elif command == "events":
            result = repo.list_events(
                investigation_id=payload.get("investigation_id"),
                evidence_id=payload.get("evidence_id"),
                source_artifact=payload.get("source_artifact"),
                event_type=payload.get("event_type"),
                extraction_status=payload.get("extraction_status"),
                search=payload.get("search"),
                limit=int(payload.get("limit", 200) or 200),
                offset=int(payload.get("offset", 0) or 0),
            )
            _emit(result)

        elif command == "runs":
            runs = repo.list_extraction_runs(
                investigation_id=payload.get("investigation_id"),
                evidence_id=payload.get("evidence_id"),
                limit=int(payload.get("limit", 50) or 50),
            )
            _emit({"runs": [r.to_dict() for r in runs]})

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except PathTraversalError as exc:
        _emit({"error": str(exc), "code": "PATH_TRAVERSAL"}, 2)
    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except (EvidenceNotFoundError, InvestigationNotFoundError) as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Extraction operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
