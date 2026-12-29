"""Structured JSON-over-stdin CLI bridge for Phase 5 Time-Anchor Identification.

Invoked safely via spawn('python3', ['-m', 'database.anchor_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.anchor_repository import AnchorNotFoundError, AnchorRepository
from database.models import InvestigationNotFoundError, ValidationError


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
    repo = AnchorRepository()

    try:
        payload = _read_stdin_json()

        if command == "detect":
            event_ids = payload.get("event_ids")
            if event_ids is not None and not isinstance(event_ids, list):
                raise ValidationError("event_ids must be an array of Event IDs.")
            result = repo.detect_anchors(
                investigation_id=str(payload.get("investigation_id", "")),
                event_ids=event_ids,
                matching_tolerance_seconds=float(payload.get("matching_tolerance_seconds", 300.0)),
                conflict_threshold_seconds=float(payload.get("conflict_threshold_seconds", 15.0)),
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        elif command == "import":
            result = repo.import_references(
                investigation_id=str(payload.get("investigation_id", "")),
                raw_content=str(payload.get("content", "")),
                filename=str(payload.get("filename", "references.json")),
                file_format=str(payload.get("format", "auto")),
                matching_tolerance_seconds=float(payload.get("matching_tolerance_seconds", 300.0)),
                conflict_threshold_seconds=float(payload.get("conflict_threshold_seconds", 15.0)),
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        elif command == "list":
            anchors = repo.list_anchors(
                investigation_id=payload.get("investigation_id"),
                anchor_type=payload.get("anchor_type"),
                detection_status=payload.get("detection_status"),
                confidence_level=payload.get("confidence_level"),
                search=payload.get("search"),
            )
            _emit({"anchors": [a.to_dict() for a in anchors]})

        elif command == "get":
            result = repo.get_anchor(str(payload.get("anchor_id", "")))
            _emit(result)

        elif command == "summary":
            _emit(
                {
                    "summary": repo.get_summary(
                        investigation_id=payload.get("investigation_id"),
                    )
                }
            )

        elif command == "offsets":
            _emit(
                repo.get_offsets(
                    investigation_id=payload.get("investigation_id"),
                    conflict_threshold_seconds=float(
                        payload.get("conflict_threshold_seconds", 15.0)
                    ),
                )
            )

        elif command == "correlations":
            _emit(
                repo.list_correlations(
                    investigation_id=payload.get("investigation_id"),
                    anchor_id=payload.get("anchor_id"),
                    classification=payload.get("classification"),
                    limit=int(payload.get("limit", 300) or 300),
                )
            )

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except AnchorNotFoundError as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except InvestigationNotFoundError as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except (ValueError, TypeError) as exc:
        _emit({"error": f"Invalid parameter value: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Time-anchor operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
