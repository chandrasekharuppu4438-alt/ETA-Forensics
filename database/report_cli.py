"""Structured JSON-over-stdin CLI bridge for Phase 12 Automated Forensic Reports."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.models import (
    InvestigationNotFoundError,
    ReportNotFoundError,
    ReportSecurityError,
    ValidationError,
)
from database.report_repository import ReportRepository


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
        _emit({"error": "Missing command", "code": "VALIDATION_ERROR"}, 2)

    command = sys.argv[1]
    repo = ReportRepository()

    try:
        payload = _read_stdin_json()

        if command == "validate":
            _emit(
                repo.validate_report(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    selected_sections=payload.get("selected_sections"),
                )
            )
        elif command == "preview":
            _emit(
                repo.preview_report(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    report_title=payload.get("report_title"),
                    selected_sections=payload.get("selected_sections"),
                    generated_by=str(payload.get("generated_by") or "investigator"),
                )
            )
        elif command == "generate":
            _emit(
                repo.generate_report(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    report_title=payload.get("report_title"),
                    selected_sections=payload.get("selected_sections"),
                    export_formats=payload.get("export_formats"),
                    csv_sections=payload.get("csv_sections"),
                    generated_by=str(payload.get("generated_by") or "investigator"),
                )
            )
        elif command == "list":
            _emit(repo.list_reports(investigation_id=str(payload.get("investigation_id") or "")))
        elif command == "details":
            _emit(
                repo.get_report_details(
                    report_id=str(payload.get("report_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                )
            )
        elif command == "download-info":
            _emit(
                repo.get_download_info(
                    report_id=str(payload.get("report_id") or ""),
                    export_format=str(payload.get("export_format") or ""),
                    csv_section=str(payload.get("csv_section") or ""),
                    investigation_id=payload.get("investigation_id"),
                )
            )
        elif command == "verify":
            _emit(
                repo.verify_report_integrity(
                    report_id=str(payload.get("report_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                    verified_by=str(payload.get("verified_by") or "investigator"),
                )
            )
        elif command == "review":
            _emit(
                repo.submit_review(
                    report_id=str(payload.get("report_id") or ""),
                    review_status=str(payload.get("review_status") or ""),
                    reviewer_name=str(payload.get("reviewer_name") or ""),
                    rationale=str(payload.get("rationale") or ""),
                    accepted_findings=payload.get("accepted_findings"),
                    rejected_findings=payload.get("rejected_findings"),
                    inconclusive_findings=payload.get("inconclusive_findings"),
                    investigation_id=payload.get("investigation_id"),
                )
            )
        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 2)

    except (ValidationError,) as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 1)
    except ReportSecurityError as exc:
        _emit({"error": str(exc), "code": "SECURITY_VIOLATION"}, 1)
    except (InvestigationNotFoundError, ReportNotFoundError) as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 1)
    except Exception as exc:  # pragma: no cover
        _emit({"error": str(exc), "code": "INTERNAL_ERROR"}, 1)


if __name__ == "__main__":
    main()
