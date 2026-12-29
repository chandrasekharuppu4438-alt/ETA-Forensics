"""Structured JSON-over-stdin CLI bridge for Phase 6 Windowed Clock Offset & Temporal Boundary Analysis.

Invoked safely via spawn('python3', ['-m', 'database.temporal_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.models import InvestigationNotFoundError, ValidationError
from database.temporal_repository import (
    TemporalAnalysisRepository,
    TemporalRecordNotFoundError,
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
    repo = TemporalAnalysisRepository()

    try:
        payload = _read_stdin_json()

        if command == "run":
            result = repo.run_analysis(
                investigation_id=str(payload.get("investigation_id", "")),
                window_duration_seconds=float(payload.get("window_duration_seconds", 3600.0)),
                overlap_seconds=float(payload.get("overlap_seconds", 0.0)),
                min_anchor_count=int(payload.get("min_anchor_count", 2)),
                offset_change_threshold_seconds=float(
                    payload.get("offset_change_threshold_seconds", 15.0)
                ),
                uncertainty_threshold_seconds=float(
                    payload.get("uncertainty_threshold_seconds", 10.0)
                ),
                drift_rate_threshold_sec_per_hour=float(
                    payload.get("drift_rate_threshold_sec_per_hour", 2.0)
                ),
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        elif command == "summary":
            _emit(
                repo.get_summary(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                )
            )

        elif command == "windows":
            _emit(
                repo.list_windows(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    coverage_status=payload.get("coverage_status"),
                )
            )

        elif command == "boundaries":
            _emit(
                repo.list_boundaries(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    boundary_type=payload.get("boundary_type"),
                )
            )

        elif command == "anomalies":
            _emit(
                repo.list_anomalies(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    anomaly_type=payload.get("anomaly_type"),
                    severity=payload.get("severity"),
                    review_status=payload.get("review_status"),
                )
            )

        elif command == "review-anomaly":
            _emit(
                repo.update_anomaly_review(
                    anomaly_id=str(payload.get("anomaly_id", "")),
                    review_status=str(payload.get("review_status", "")),
                    review_notes=str(payload.get("review_notes", "")),
                    actor=str(payload.get("actor", "investigator")),
                )
            )

        elif command == "clock-model":
            _emit(
                repo.get_clock_model(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    include_event_estimates=bool(payload.get("include_event_estimates", True)),
                    event_limit=int(payload.get("event_limit", 200) or 200),
                )
            )

        elif command == "runs":
            _emit(
                {
                    "runs": repo.list_runs(
                        investigation_id=payload.get("investigation_id"),
                        limit=int(payload.get("limit", 25) or 25),
                    )
                }
            )

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except TemporalRecordNotFoundError as exc:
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
        _emit({"error": f"Temporal analysis operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
