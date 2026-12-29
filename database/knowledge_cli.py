"""Structured JSON-over-stdin CLI bridge for Phase 10 RAG Forensic Knowledge Assistant.

Invoked safely via spawn('python3', ['-m', 'database.knowledge_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any, Dict

from database.knowledge_repository import KnowledgeRepository
from database.models import (
    InvestigationNotFoundError,
    KnowledgeConversationNotFoundError,
    KnowledgeDocumentNotFoundError,
    KnowledgeSecurityError,
    PathTraversalError,
    ValidationError,
)
from forensic_engine.rag.embeddings import EmbeddingCompatibilityError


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
    repo = KnowledgeRepository()

    try:
        payload = _read_stdin_json()

        if command == "list-categories":
            _emit(repo.list_categories())

        elif command == "create-category":
            _emit(
                repo.create_category(
                    display_name=str(payload.get("display_name") or ""),
                    description=str(payload.get("description") or ""),
                    slug=payload.get("slug"),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "upload":
            filename = str(payload.get("original_filename") or "")
            staged_path = payload.get("staged_path")
            raw_bytes: bytes
            if staged_path:
                p = Path(str(staged_path))
                if not p.is_file():
                    raise ValidationError("Staged upload file not found.")
                raw_bytes = p.read_bytes()
            elif payload.get("content_base64"):
                raw_bytes = base64.b64decode(str(payload["content_base64"]))
            elif payload.get("content_text") is not None:
                raw_bytes = str(payload["content_text"]).encode("utf-8")
            else:
                raise ValidationError("Upload payload must include file content.")

            _emit(
                repo.upload_document_bytes(
                    filename=filename,
                    raw_bytes=raw_bytes,
                    title=payload.get("title"),
                    category_slug=str(payload.get("category_slug") or "digital_forensics_fundamentals"),
                    document_type=str(payload.get("document_type") or "uploaded_reference"),
                    author=payload.get("author"),
                    publisher=payload.get("publisher"),
                    publication_date=payload.get("publication_date"),
                    source_url=payload.get("source_url"),
                    document_version=payload.get("document_version"),
                    verification_status=str(payload.get("verification_status") or "unverified"),
                    access_scope=str(payload.get("access_scope") or "public_knowledge"),
                    investigation_id=payload.get("investigation_id"),
                    uploaded_by=str(payload.get("uploaded_by") or "Lead Investigator"),
                    notes=payload.get("notes"),
                    auto_index=bool(payload.get("auto_index", True)),
                )
            )

        elif command == "list-documents":
            _emit(
                repo.list_documents(
                    category_slug=payload.get("category_slug"),
                    document_type=payload.get("document_type"),
                    verification_status=payload.get("verification_status"),
                    index_status=payload.get("index_status"),
                    access_scope=payload.get("access_scope"),
                    investigation_id=payload.get("investigation_id"),
                    search=payload.get("search"),
                )
            )

        elif command == "get-document":
            _emit(
                repo.get_document_detail(
                    document_id=str(payload.get("document_id") or ""),
                    include_chunks=bool(payload.get("include_chunks", True)),
                )
            )

        elif command == "verify-document":
            _emit(repo.verify_document(document_id=str(payload.get("document_id") or "")))

        elif command == "update-document":
            doc_id = str(payload.get("document_id") or "")
            actor = str(payload.get("actor") or "Lead Investigator")
            update_fields = {
                k: v
                for k, v in payload.items()
                if k
                in {
                    "title",
                    "category_slug",
                    "document_type",
                    "author",
                    "publisher",
                    "publication_date",
                    "source_url",
                    "document_version",
                    "verification_status",
                    "notes",
                }
            }
            _emit(repo.update_document(document_id=doc_id, actor=actor, **update_fields))

        elif command == "delete-document":
            _emit(
                repo.delete_document(
                    document_id=str(payload.get("document_id") or ""),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "index":
            doc_ids = payload.get("document_ids")
            if doc_ids is not None and not isinstance(doc_ids, list):
                raise ValidationError("document_ids must be a list of document IDs.")
            _emit(
                repo.run_index(
                    document_ids=doc_ids,
                    rebuild=bool(payload.get("rebuild", False)),
                    chunk_size=int(payload["chunk_size"]) if payload.get("chunk_size") is not None else None,
                    chunk_overlap=int(payload["chunk_overlap"]) if payload.get("chunk_overlap") is not None else None,
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "index-status":
            _emit(repo.get_index_status())

        elif command == "chat":
            _emit(
                repo.chat(
                    query=str(payload.get("query") or ""),
                    mode=str(payload.get("mode") or "general"),
                    investigation_id=payload.get("investigation_id"),
                    conversation_id=payload.get("conversation_id"),
                    top_k=int(payload.get("top_k", 5) or 5),
                    similarity_threshold=(
                        float(payload["similarity_threshold"])
                        if payload.get("similarity_threshold") is not None
                        else None
                    ),
                    category_slug=payload.get("category_slug"),
                    document_type=payload.get("document_type"),
                    verification_status=payload.get("verification_status"),
                    document_id=payload.get("document_id"),
                    include_private_docs=bool(payload.get("include_private_docs", False)),
                    allow_external_ai=bool(payload.get("allow_external_ai", False)),
                    authorize_external_ai_for_case=bool(payload.get("authorize_external_ai_for_case", False)),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "prepare-chat":
            _emit(
                repo.prepare_chat(
                    query=str(payload.get("query") or ""),
                    mode=str(payload.get("mode") or "general"),
                    investigation_id=payload.get("investigation_id"),
                    conversation_id=payload.get("conversation_id"),
                    top_k=int(payload.get("top_k", 5) or 5),
                    similarity_threshold=(
                        float(payload["similarity_threshold"])
                        if payload.get("similarity_threshold") is not None
                        else None
                    ),
                    category_slug=payload.get("category_slug"),
                    document_type=payload.get("document_type"),
                    verification_status=payload.get("verification_status"),
                    document_id=payload.get("document_id"),
                    include_private_docs=bool(payload.get("include_private_docs", False)),
                    allow_external_ai=bool(payload.get("allow_external_ai", False)),
                    authorize_external_ai_for_case=bool(payload.get("authorize_external_ai_for_case", False)),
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

        elif command == "list-conversations":
            _emit(
                repo.list_conversations(
                    mode=payload.get("mode"),
                    investigation_id=payload.get("investigation_id"),
                    limit=int(payload.get("limit", 50) or 50),
                )
            )

        elif command == "get-conversation":
            _emit(repo.get_conversation(conversation_id=str(payload.get("conversation_id") or "")))

        elif command == "delete-conversation":
            _emit(
                repo.delete_conversation(
                    conversation_id=str(payload.get("conversation_id") or ""),
                    actor=str(payload.get("actor") or "Lead Investigator"),
                )
            )

        elif command == "get-source":
            _emit(repo.get_source(source_id=str(payload.get("source_id") or "")))

        else:
            _emit({"error": f"Unknown knowledge command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except (
        KnowledgeDocumentNotFoundError,
        KnowledgeConversationNotFoundError,
        InvestigationNotFoundError,
    ) as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except PathTraversalError as exc:
        _emit({"error": str(exc), "code": "PATH_TRAVERSAL"}, 2)
    except KnowledgeSecurityError as exc:
        _emit({"error": str(exc), "code": "SECURITY_VIOLATION"}, 3)
    except (ValidationError, EmbeddingCompatibilityError) as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except (ValueError, TypeError) as exc:
        _emit({"error": f"Invalid parameter value: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"Knowledge operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
