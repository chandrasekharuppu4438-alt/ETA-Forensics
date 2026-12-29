"""Structured JSON-over-stdin CLI bridge for Phase 9 Unified Forensic Timeline.

Invoked safely via spawn('python3', ['-m', 'database.timeline_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.models import InvestigationNotFoundError, ValidationError
from database.timeline_repository import TimelineEventNotFoundError, TimelineRepository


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
    repo = TimelineRepository()

    try:
        payload = _read_stdin_json()

        if command == "summary":
            _emit(
                repo.get_summary(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    force_refresh=bool(payload.get("force_refresh", False)),
                )
            )

        elif command == "events":
            _emit(
                repo.query_events(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    mode=payload.get("mode", "observed"),
                    date_from=payload.get("date_from"),
                    date_to=payload.get("date_to"),
                    time_from=payload.get("time_from"),
                    time_to=payload.get("time_to"),
                    event_category=payload.get("event_category"),
                    source_artifact=payload.get("source_artifact"),
                    evidence_id=payload.get("evidence_id"),
                    event_type=payload.get("event_type"),
                    file_path=payload.get("file_path"),
                    file_name=payload.get("file_name"),
                    anomaly_classification=payload.get("anomaly_classification"),
                    severity=payload.get("severity"),
                    boundary_id=payload.get("boundary_id"),
                    ntfs_rule_id=payload.get("ntfs_rule_id"),
                    ml_classification=payload.get("ml_classification"),
                    review_status=payload.get("review_status"),
                    search=payload.get("search"),
                    sort_by=payload.get("sort_by"),
                    sort_dir=payload.get("sort_dir", "asc"),
                    page=int(payload.get("page", 1) or 1),
                    page_size=int(payload.get("page_size", 50) or 50),
                    force_refresh=bool(payload.get("force_refresh", False)),
                )
            )

        elif command == "event-detail":
            _emit(
                repo.get_event_detail(
                    timeline_event_id=str(payload.get("timeline_event_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        elif command == "related":
            _emit(
                repo.get_related_events(
                    timeline_event_id=str(payload.get("timeline_event_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                    limit=int(payload.get("limit", 50) or 50),
                )
            )

        elif command == "boundaries":
            _emit(
                repo.get_boundaries(
                    investigation_id=str(payload.get("investigation_id") or ""),
                )
            )

        elif command == "sources":
            _emit(
                repo.get_sources(
                    investigation_id=str(payload.get("investigation_id") or ""),
                )
            )

        elif command == "export":
            _emit(
                repo.export_timeline_csv(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    actor=str(payload.get("actor") or "investigator"),
                    max_rows=int(payload.get("max_rows", 10000) or 10000),
                    mode=payload.get("mode", "observed"),
                    date_from=payload.get("date_from"),
                    date_to=payload.get("date_to"),
                    time_from=payload.get("time_from"),
                    time_to=payload.get("time_to"),
                    event_category=payload.get("event_category"),
                    source_artifact=payload.get("source_artifact"),
                    evidence_id=payload.get("evidence_id"),
                    event_type=payload.get("event_type"),
                    file_path=payload.get("file_path"),
                    file_name=payload.get("file_name"),
                    anomaly_classification=payload.get("anomaly_classification"),
                    severity=payload.get("severity"),
                    boundary_id=payload.get("boundary_id"),
                    ntfs_rule_id=payload.get("ntfs_rule_id"),
                    ml_classification=payload.get("ml_classification"),
                    review_status=payload.get("review_status"),
                    search=payload.get("search"),
                    sort_by=payload.get("sort_by"),
                    sort_dir=payload.get("sort_dir", "asc"),
                )
            )

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except (TimelineEventNotFoundError, InvestigationNotFoundError) as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except (ValueError, TypeError) as exc:
        _emit({"error": f"Invalid parameter value: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Timeline operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
