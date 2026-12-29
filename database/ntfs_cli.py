"""Structured JSON-over-stdin CLI bridge for Phase 7 NTFS Manipulation Detection & Cross-Artifact Correlation.

Invoked safely via spawn('python3', ['-m', 'database.ntfs_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.models import InvestigationNotFoundError, ValidationError
from database.ntfs_repository import NTFSAnalysisRepository, NTFSRecordNotFoundError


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
    repo = NTFSAnalysisRepository()

    try:
        payload = _read_stdin_json()

        if command == "run":
            result = repo.run_analysis(
                investigation_id=str(payload.get("investigation_id", "")),
                discrepancy_threshold_seconds=float(
                    payload.get("discrepancy_threshold_seconds", 300.0)
                ),
                large_discrepancy_threshold_seconds=float(
                    payload.get("large_discrepancy_threshold_seconds", 86400.0)
                ),
                tunneling_window_seconds=float(payload.get("tunneling_window_seconds", 15.0)),
                repeated_metadata_threshold=int(payload.get("repeated_metadata_threshold", 3)),
                correlation_tolerance_seconds=float(
                    payload.get("correlation_tolerance_seconds", 300.0)
                ),
                actor=str(payload.get("actor", "investigator")),
                reference_now_utc=payload.get("reference_now_utc"),
            )
            _emit(result)

        elif command == "summary":
            _emit(
                repo.get_summary(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                )
            )

        elif command == "findings":
            _emit(
                repo.list_findings(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    rule_id=payload.get("rule_id"),
                    classification=payload.get("classification"),
                    severity=payload.get("severity"),
                    review_status=payload.get("review_status"),
                    search=payload.get("search"),
                    limit=int(payload.get("limit", 200) or 200),
                )
            )

        elif command == "finding-detail":
            _emit(
                repo.get_finding_detail(
                    finding_id=str(payload.get("finding_id", "")),
                    investigation_id=payload.get("investigation_id"),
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

        elif command == "correlations":
            _emit(
                repo.list_correlations(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    correlation_method=payload.get("correlation_method"),
                    artifact_type=payload.get("artifact_type"),
                    limit=int(payload.get("limit", 200) or 200),
                )
            )

        elif command == "review-finding":
            _emit(
                repo.review_finding(
                    finding_id=str(payload.get("finding_id", "")),
                    review_status=str(payload.get("review_status", "")),
                    reason=str(payload.get("reason", "")),
                    reviewer=str(payload.get("reviewer", "investigator")),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except NTFSRecordNotFoundError as exc:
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
        _emit({"error": f"NTFS analysis operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
