"""Structured JSON-over-stdin CLI bridge for Phase 11 Explainable Investigation AI.

Invoked safely via:
  spawn('python3', ['-m', 'database.investigation_ai_cli', '<command>'], { shell: false })
with JSON payloads passed exclusively over stdin.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.investigation_ai_repository import InvestigationAIRepository
from database.models import (
    InvestigationAINotFoundError,
    InvestigationAISecurityError,
    InvestigationNotFoundError,
    KnowledgeSecurityError,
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
        _emit({"error": "Missing command", "code": "VALIDATION_ERROR"}, 2)

    command = sys.argv[1]
    repo = InvestigationAIRepository()

    try:
        payload = _read_stdin_json()

        if command == "dashboard":
            _emit(repo.get_dashboard(investigation_id=str(payload.get("investigation_id") or "")))

        elif command == "summary":
            _emit(
                repo.get_summary(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    persist=bool(payload.get("persist", True)),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "recommendations":
            _emit(
                repo.get_recommendations(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    persist=bool(payload.get("persist", True)),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "prepare-chat":
            _emit(
                repo.prepare_chat(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    query=str(payload.get("query") or ""),
                    session_id=payload.get("session_id"),
                    include_rag=bool(payload.get("include_rag", True)),
                    include_private_docs=bool(payload.get("include_private_docs", True)),
                    rag_top_k=int(payload.get("rag_top_k", 5) or 5),
                    allow_external_ai=bool(payload.get("allow_external_ai", False)),
                    authorize_external_ai_for_case=bool(
                        payload.get("authorize_external_ai_for_case", False)
                    ),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "finalize-chat":
            _emit(
                repo.finalize_chat(
                    turn_id=str(payload.get("turn_id") or ""),
                    external_model_text=payload.get("external_model_text"),
                    external_model_name=payload.get("external_model_name"),
                    external_error=payload.get("external_error"),
                )
            )

        elif command == "chat":
            _emit(
                repo.chat(
                    investigation_id=str(payload.get("investigation_id") or ""),
                    query=str(payload.get("query") or ""),
                    session_id=payload.get("session_id"),
                    include_rag=bool(payload.get("include_rag", True)),
                    include_private_docs=bool(payload.get("include_private_docs", True)),
                    rag_top_k=int(payload.get("rag_top_k", 5) or 5),
                    allow_external_ai=bool(payload.get("allow_external_ai", False)),
                    authorize_external_ai_for_case=bool(
                        payload.get("authorize_external_ai_for_case", False)
                    ),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "list-sessions":
            _emit(
                repo.list_sessions(
                    investigation_id=payload.get("investigation_id"),
                    limit=int(payload.get("limit", 50) or 50),
                )
            )

        elif command == "get-session":
            _emit(
                repo.get_session(
                    session_id=str(payload.get("session_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        elif command == "clear-session":
            _emit(
                repo.clear_session(
                    session_id=str(payload.get("session_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "get-explanation":
            _emit(
                repo.get_explanation(
                    explanation_id=str(payload.get("explanation_id") or ""),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        elif command == "review-explanation":
            _emit(
                repo.review_explanation(
                    explanation_id=str(payload.get("explanation_id") or ""),
                    review_status=str(payload.get("review_status") or ""),
                    reviewer_name=str(payload.get("reviewer_name") or "Lead Investigator"),
                    reviewer_notes=str(payload.get("reviewer_notes") or ""),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        else:
            _emit(
                {"error": f"Unknown investigation-ai command: {command}", "code": "VALIDATION_ERROR"},
                2,
            )

    except (InvestigationNotFoundError, InvestigationAINotFoundError) as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except (InvestigationAISecurityError, KnowledgeSecurityError) as exc:
        _emit({"error": str(exc), "code": "SECURITY_VIOLATION"}, 3)
    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except (ValueError, TypeError) as exc:
        _emit({"error": f"Invalid parameter value: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Investigation AI operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
