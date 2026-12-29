"""Structured JSON-over-stdin CLI bridge for Phase 2 Investigation Management.

Invoked safely via execFile('python3', ['-m', 'database.cli', '<command>']) with
untrusted inputs passed exclusively over stdin JSON (never shell arguments).
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.models import (
    DuplicateInvestigationError,
    InvestigationNotFoundError,
    ValidationError,
)
from database.repository import InvestigationRepository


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
    repo = InvestigationRepository()

    try:
        payload = _read_stdin_json()

        if command == "generate-id":
            _emit({"investigation_id": repo.generate_unique_id()})

        elif command == "list":
            records = repo.list_investigations(
                search=payload.get("search"),
                status=payload.get("status"),
                case_type=payload.get("case_type"),
                date_from=payload.get("date_from"),
                date_to=payload.get("date_to"),
            )
            _emit({"investigations": [r.to_dict() for r in records]})

        elif command == "create":
            record = repo.create_investigation(
                case_title=str(payload.get("case_title", "")),
                investigator_name=str(payload.get("investigator_name", "")),
                case_description=str(payload.get("case_description", "")),
                case_type=str(payload.get("case_type", "")),
                investigation_status=str(payload.get("investigation_status", "open")),
                investigation_id=payload.get("investigation_id"),
                actor=payload.get("actor"),
            )
            _emit({"investigation": record.to_dict()})

        elif command == "get":
            inv_id = str(payload.get("investigation_id", ""))
            record = repo.get_investigation(inv_id)
            audits = repo.get_investigation_audit_logs(inv_id)
            evidence = repo.get_investigation_evidence(inv_id)
            _emit(
                {
                    "investigation": record.to_dict(),
                    "audit_logs": [a.to_dict() for a in audits],
                    "evidence_files": evidence,
                }
            )

        elif command == "update":
            inv_id = str(payload.get("investigation_id", ""))
            record = repo.update_investigation(
                investigation_id=inv_id,
                case_title=payload.get("case_title"),
                investigator_name=payload.get("investigator_name"),
                case_description=payload.get("case_description"),
                case_type=payload.get("case_type"),
                investigation_status=payload.get("investigation_status"),
                actor=str(payload.get("actor", "investigator")),
            )
            _emit({"investigation": record.to_dict()})

        elif command == "update-status":
            inv_id = str(payload.get("investigation_id", ""))
            record = repo.update_investigation_status(
                investigation_id=inv_id,
                new_status=str(payload.get("investigation_status", "")),
                actor=str(payload.get("actor", "investigator")),
                reason=str(payload.get("reason", "")),
            )
            _emit({"investigation": record.to_dict()})

        elif command == "delete":
            inv_id = str(payload.get("investigation_id", ""))
            confirm_id = str(payload.get("confirm_id", ""))
            result = repo.delete_investigation(
                investigation_id=inv_id,
                confirm_id=confirm_id,
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except DuplicateInvestigationError as exc:
        _emit({"error": str(exc), "code": "DUPLICATE_ID"}, 3)
    except InvestigationNotFoundError as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Database operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
