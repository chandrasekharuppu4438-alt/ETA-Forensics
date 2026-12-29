"""Trusted forensic knowledge document lifecycle and category manager (Phase 10).

Aligned strictly with SQLite schema v10 (`knowledge_categories`,
`knowledge_documents`, `knowledge_chunks`) and `database/models.py`.
"""

from __future__ import annotations

import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from database.db import DatabaseManager
from database.models import (
    InvestigationNotFoundError,
    KNOWLEDGE_RELIABILITY_TIERS,
    KnowledgeCategoryRecord,
    KnowledgeDocumentNotFoundError,
    KnowledgeDocumentRecord,
    KnowledgeSecurityError,
    VALID_KNOWLEDGE_ACCESS_SCOPES,
    VALID_KNOWLEDGE_DOCUMENT_TYPES,
    VALID_KNOWLEDGE_VERIFICATION_STATUSES,
    ValidationError,
    utc_now_iso,
)
from forensic_engine.evidence_hasher import (
    compute_file_sha256,
    ensure_confined_path,
    sanitize_filename,
)
from forensic_engine.rag.document_loader import (
    LoadedDocumentContent,
    load_document_from_bytes,
    store_knowledge_document_readonly,
)


def _validate_optional_url(url: Optional[str]) -> Optional[str]:
    if not url or not url.strip():
        return None
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValidationError(
            "source_url must be a valid http:// or https:// URL when provided."
        )
    return cleaned[:500]


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    if len(slug) < 2:
        raise ValidationError("Category slug must contain at least 2 alphanumeric characters.")
    return slug[:64]


class KnowledgeManager:
    """Manages trusted knowledge documents, categories, SHA-256 integrity, and previews."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        knowledge_docs_dir: Path,
        max_doc_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        self.db_manager = db_manager
        self.knowledge_docs_dir = Path(knowledge_docs_dir).resolve()
        self.knowledge_docs_dir.mkdir(parents=True, exist_ok=True)
        self.max_doc_bytes = int(max_doc_bytes)

    def list_categories(self) -> List[Dict[str, Any]]:
        with self.db_manager.connect() as conn:
            rows = conn.execute(
                """
                SELECT c.*, COUNT(d.document_id) AS doc_count
                FROM knowledge_categories c
                LEFT JOIN knowledge_documents d ON d.category_slug = c.slug
                GROUP BY c.category_id
                ORDER BY c.is_system_default DESC, c.name ASC
                """
            ).fetchall()
        items: List[Dict[str, Any]] = []
        for r in rows:
            rec = KnowledgeCategoryRecord(
                category_id=str(r["category_id"]),
                slug=str(r["slug"]),
                name=str(r["name"]),
                description=str(r["description"]),
                is_system_default=bool(r["is_system_default"]),
                created_by=str(r["created_by"]),
                created_at=str(r["created_at"]),
            )
            d = rec.to_dict()
            d["display_name"] = rec.name
            d["document_count"] = int(r["doc_count"] or 0)
            items.append(d)
        return items

    def create_category(
        self,
        display_name: str,
        description: str = "",
        slug: Optional[str] = None,
        created_by: str = "investigator",
    ) -> Dict[str, Any]:
        clean_name = (display_name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 100:
            raise ValidationError("Category name must be between 2 and 100 characters.")
        clean_slug = _slugify(slug or clean_name)
        cat_id = f"KCAT-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()

        with self.db_manager.connect() as conn:
            existing = conn.execute(
                "SELECT category_id FROM knowledge_categories WHERE slug = ? OR name = ?",
                (clean_slug, clean_name),
            ).fetchone()
            if existing is not None:
                raise ValidationError(f"Knowledge category '{clean_name}' ({clean_slug}) already exists.")
            conn.execute(
                """
                INSERT INTO knowledge_categories (
                    category_id, slug, name, description, is_system_default, created_by, created_at
                ) VALUES (?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    cat_id,
                    clean_slug,
                    clean_name,
                    (description or "").strip()[:500],
                    (created_by or "investigator").strip()[:120],
                    now,
                ),
            )
        rec = KnowledgeCategoryRecord(
            category_id=cat_id,
            slug=clean_slug,
            name=clean_name,
            description=(description or "").strip()[:500],
            is_system_default=False,
            created_by=(created_by or "investigator").strip()[:120],
            created_at=now,
        )
        d = rec.to_dict()
        d["display_name"] = rec.name
        d["document_count"] = 0
        return d

    def ingest_document_bytes(
        self,
        filename: str,
        raw_bytes: bytes,
        title: Optional[str] = None,
        category_slug: str = "digital_forensics_fundamentals",
        document_type: str = "uploaded_reference",
        author: Optional[str] = None,
        publisher: Optional[str] = None,
        publication_date: Optional[str] = None,
        source_url: Optional[str] = None,
        document_version: Optional[str] = None,
        verification_status: str = "unverified",
        access_scope: str = "public_knowledge",
        investigation_id: Optional[str] = None,
        uploaded_by: str = "Lead Investigator",
        notes: Optional[str] = None,
    ) -> Tuple[KnowledgeDocumentRecord, LoadedDocumentContent]:
        """Validates, stores read-only, SHA-256 hashes, and registers a knowledge document."""
        clean_filename = sanitize_filename(filename)

        doc_type = (document_type or "uploaded_reference").strip().lower()
        if doc_type not in VALID_KNOWLEDGE_DOCUMENT_TYPES:
            raise ValidationError(
                f"Invalid document_type '{doc_type}'. Allowed: {sorted(VALID_KNOWLEDGE_DOCUMENT_TYPES)}."
            )

        ver_status = (verification_status or "unverified").strip().lower()
        if ver_status not in VALID_KNOWLEDGE_VERIFICATION_STATUSES:
            raise ValidationError(
                f"Invalid verification_status '{ver_status}'. Allowed: {sorted(VALID_KNOWLEDGE_VERIFICATION_STATUSES)}."
            )

        scope = (access_scope or "public_knowledge").strip().lower()
        if scope not in VALID_KNOWLEDGE_ACCESS_SCOPES:
            raise ValidationError(
                f"Invalid access_scope '{scope}'. Allowed: {sorted(VALID_KNOWLEDGE_ACCESS_SCOPES)}."
            )

        inv_id: Optional[str] = None
        if scope == "investigation_private":
            if not investigation_id or not investigation_id.strip():
                raise ValidationError(
                    "investigation_id is required for 'investigation_private' knowledge documents."
                )
            inv_id = investigation_id.strip()
            self._verify_investigation_exists(inv_id)

        cat_slug = (category_slug or "digital_forensics_fundamentals").strip().lower()
        self._verify_category_exists(cat_slug)
        validated_url = _validate_optional_url(source_url)

        loaded = load_document_from_bytes(
            filename=clean_filename,
            raw_bytes=raw_bytes,
            max_bytes=self.max_doc_bytes,
        )
        if not loaded.full_text.strip():
            raise ValidationError(
                "No extractable text content was found in the uploaded document."
            )

        # Reject duplicate identical SHA-256 bytes in the same scope
        with self.db_manager.connect() as conn:
            if scope == "investigation_private":
                dup = conn.execute(
                    """
                    SELECT document_id, document_title FROM knowledge_documents
                    WHERE sha256_hash = ? AND access_scope = ? AND investigation_id = ?
                    """,
                    (loaded.sha256_hash, scope, inv_id),
                ).fetchone()
            else:
                dup = conn.execute(
                    """
                    SELECT document_id, document_title FROM knowledge_documents
                    WHERE sha256_hash = ? AND access_scope = 'public_knowledge'
                    """,
                    (loaded.sha256_hash,),
                ).fetchone()
            if dup is not None:
                raise ValidationError(
                    f"Duplicate document rejected: an identical file (SHA-256 {loaded.sha256_hash[:12]}...) "
                    f"is already registered as '{dup['document_title']}' ({dup['document_id']})."
                )

        doc_id = f"KDOC-{uuid.uuid4().hex[:10].upper()}"
        stored_filename, stored_path, verified_sha = store_knowledge_document_readonly(
            raw_bytes=raw_bytes,
            target_root=self.knowledge_docs_dir,
            document_id=doc_id,
            original_filename=clean_filename,
            access_scope=scope,
            investigation_id=inv_id,
        )
        if verified_sha != loaded.sha256_hash:
            raise KnowledgeSecurityError(
                "SHA-256 verification mismatch immediately after read-only document write."
            )

        final_title = (
            (title or "").strip()
            or (loaded.detected_title or "").strip()
            or Path(clean_filename).stem.replace("_", " ").strip()
        )[:200]
        clean_author = (author or "").strip()[:160] or None
        clean_publisher = (publisher or "").strip()[:160] or None
        clean_pub_date = (publication_date or "").strip()[:40] or None
        clean_version = (document_version or "").strip()[:40] or None
        clean_notes = (notes or "").strip()[:1000] or None
        rel_tier = int(KNOWLEDGE_RELIABILITY_TIERS.get(doc_type, 5))
        now = utc_now_iso()

        meta = {
            "extractor_backend": loaded.extractor_backend,
            "page_count": loaded.page_count,
            "total_chars": len(loaded.full_text),
            "block_count": len(loaded.blocks),
            "notes": clean_notes,
        }

        with self.db_manager.connect() as conn:
            conn.execute(
                """
                INSERT INTO knowledge_documents (
                    document_id, document_title, original_filename, stored_filename, storage_path,
                    file_format, mime_type, file_size_bytes, author, publisher, source_url,
                    publication_date, document_type, document_version, category_slug,
                    reliability_tier, sha256_hash, ingestion_timestamp, verification_status,
                    access_scope, investigation_id, index_status, chunk_count,
                    extraction_warnings_json, metadata_json, uploaded_by, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, 'pending', 0,
                    ?, ?, ?, ?, ?
                )
                """,
                (
                    doc_id,
                    final_title,
                    clean_filename,
                    stored_filename,
                    str(stored_path),
                    loaded.file_format,
                    loaded.mime_type,
                    loaded.file_size_bytes,
                    clean_author,
                    clean_publisher,
                    validated_url,
                    clean_pub_date,
                    doc_type,
                    clean_version,
                    cat_slug,
                    rel_tier,
                    verified_sha,
                    now,
                    ver_status,
                    scope,
                    inv_id,
                    json.dumps(loaded.warnings),
                    json.dumps(meta),
                    (uploaded_by or "Lead Investigator").strip()[:120],
                    now,
                    now,
                ),
            )

        return self.get_document(doc_id), loaded

    def get_document(self, document_id: str) -> KnowledgeDocumentRecord:
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT * FROM knowledge_documents WHERE document_id = ?",
                (document_id,),
            ).fetchone()
        if row is None:
            raise KnowledgeDocumentNotFoundError(
                f"Knowledge document '{document_id}' was not found."
            )
        return self._row_to_document(row)

    def list_documents(
        self,
        category_slug: Optional[str] = None,
        document_type: Optional[str] = None,
        verification_status: Optional[str] = None,
        index_status: Optional[str] = None,
        access_scope: Optional[str] = None,
        investigation_id: Optional[str] = None,
        search_text: Optional[str] = None,
    ) -> List[KnowledgeDocumentRecord]:
        clauses: List[str] = []
        params: List[Any] = []

        if category_slug:
            clauses.append("category_slug = ?")
            params.append(category_slug)
        if document_type:
            clauses.append("document_type = ?")
            params.append(document_type)
        if verification_status:
            clauses.append("verification_status = ?")
            params.append(verification_status)
        if index_status:
            clauses.append("index_status = ?")
            params.append(index_status)
        if access_scope:
            clauses.append("access_scope = ?")
            params.append(access_scope)
        if investigation_id:
            clauses.append("(access_scope = 'public_knowledge' OR investigation_id = ?)")
            params.append(investigation_id)
        elif not access_scope:
            clauses.append("access_scope = 'public_knowledge'")

        if search_text and search_text.strip():
            like = f"%{search_text.strip()}%"
            clauses.append("(document_title LIKE ? OR original_filename LIKE ? OR author LIKE ?)")
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM knowledge_documents
            {where}
            ORDER BY reliability_tier ASC, created_at DESC
        """
        with self.db_manager.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_document(r) for r in rows]

    def verify_document_integrity(self, document_id: str) -> Dict[str, Any]:
        doc = self.get_document(document_id)
        path = ensure_confined_path(self.knowledge_docs_dir, Path(doc.storage_path))
        if not path.is_file():
            return {
                "document_id": document_id,
                "exists": False,
                "integrity_valid": False,
                "expected_sha256": doc.sha256_hash,
                "computed_sha256": None,
                "message": "Stored knowledge document file is missing from confined storage.",
            }
        computed = compute_file_sha256(path)
        valid = computed == doc.sha256_hash
        return {
            "document_id": document_id,
            "exists": True,
            "integrity_valid": valid,
            "expected_sha256": doc.sha256_hash,
            "computed_sha256": computed,
            "message": "SHA-256 verified intact." if valid else "SHA-256 mismatch detected!",
        }

    def update_document_metadata(
        self,
        document_id: str,
        title: Optional[str] = None,
        category_slug: Optional[str] = None,
        document_type: Optional[str] = None,
        author: Optional[str] = None,
        publisher: Optional[str] = None,
        publication_date: Optional[str] = None,
        source_url: Optional[str] = None,
        document_version: Optional[str] = None,
        verification_status: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> KnowledgeDocumentRecord:
        current = self.get_document(document_id)
        updates: Dict[str, Any] = {"updated_at": utc_now_iso()}

        if title is not None and title.strip():
            updates["document_title"] = title.strip()[:200]
        if category_slug is not None:
            cat = category_slug.strip().lower()
            self._verify_category_exists(cat)
            updates["category_slug"] = cat
        if document_type is not None:
            dt = document_type.strip().lower()
            if dt not in VALID_KNOWLEDGE_DOCUMENT_TYPES:
                raise ValidationError(f"Invalid document_type '{dt}'.")
            updates["document_type"] = dt
            updates["reliability_tier"] = int(KNOWLEDGE_RELIABILITY_TIERS.get(dt, 5))
        if author is not None:
            updates["author"] = author.strip()[:160] or None
        if publisher is not None:
            updates["publisher"] = publisher.strip()[:160] or None
        if publication_date is not None:
            updates["publication_date"] = publication_date.strip()[:40] or None
        if source_url is not None:
            updates["source_url"] = _validate_optional_url(source_url)
        if document_version is not None:
            updates["document_version"] = document_version.strip()[:40] or None
        if verification_status is not None:
            vs = verification_status.strip().lower()
            if vs not in VALID_KNOWLEDGE_VERIFICATION_STATUSES:
                raise ValidationError(f"Invalid verification_status '{vs}'.")
            updates["verification_status"] = vs
        if notes is not None:
            new_meta = dict(current.metadata)
            new_meta["notes"] = notes.strip()[:1000] or None
            updates["metadata_json"] = json.dumps(new_meta)

        set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
        params = list(updates.values()) + [current.document_id]
        with self.db_manager.connect() as conn:
            conn.execute(
                f"UPDATE knowledge_documents SET {set_clause} WHERE document_id = ?",
                tuple(params),
            )
            if "category_slug" in updates:
                conn.execute(
                    "UPDATE knowledge_chunks SET category_slug = ? WHERE document_id = ?",
                    (updates["category_slug"], current.document_id),
                )
            if "document_title" in updates:
                conn.execute(
                    "UPDATE knowledge_chunks SET document_title = ? WHERE document_id = ?",
                    (updates["document_title"], current.document_id),
                )
        return self.get_document(document_id)

    def get_document_chunks(
        self,
        document_id: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        self.get_document(document_id)
        with self.db_manager.connect() as conn:
            rows = conn.execute(
                """
                SELECT chunk_id, document_id, chunk_index, document_title, section_title,
                       page_number, source_location, content_hash, chunk_text, char_count,
                       token_estimate, access_scope, investigation_id, category_slug,
                       metadata_json, created_at
                FROM knowledge_chunks
                WHERE document_id = ?
                ORDER BY chunk_index ASC
                LIMIT ?
                """,
                (document_id, max(1, min(int(limit), 500))),
            ).fetchall()
        items: List[Dict[str, Any]] = []
        for r in rows:
            try:
                meta = json.loads(r["metadata_json"] or "{}")
            except Exception:
                meta = {}
            items.append(
                {
                    "chunk_id": str(r["chunk_id"]),
                    "document_id": str(r["document_id"]),
                    "chunk_index": int(r["chunk_index"]),
                    "document_title": str(r["document_title"]),
                    "section_title": str(r["section_title"]),
                    "page_number": r["page_number"],
                    "source_location": str(r["source_location"]),
                    "content_hash": str(r["content_hash"]),
                    "chunk_text": str(r["chunk_text"]),
                    "char_count": int(r["char_count"]),
                    "token_estimate": int(r["token_estimate"]),
                    "access_scope": str(r["access_scope"]),
                    "investigation_id": r["investigation_id"],
                    "category_slug": str(r["category_slug"]),
                    "metadata": meta,
                    "created_at": str(r["created_at"]),
                }
            )
        return items

    def get_source_by_id(self, source_id: str) -> Dict[str, Any]:
        """Resolves either a chunk_id (`CHK-...`) or document_id (`KDOC-...`) without exposing disk paths."""
        clean_id = (source_id or "").strip()
        if not clean_id:
            raise ValidationError("source_id is required.")

        with self.db_manager.connect() as conn:
            chunk_row = conn.execute(
                """
                SELECT c.*, d.document_title AS doc_title, d.author, d.publisher,
                       d.publication_date, d.source_url, d.document_type, d.document_version,
                       d.reliability_tier, d.verification_status, d.file_format,
                       d.sha256_hash AS doc_sha256, d.original_filename
                FROM knowledge_chunks c
                JOIN knowledge_documents d ON d.document_id = c.document_id
                WHERE c.chunk_id = ?
                """,
                (clean_id,),
            ).fetchone()
            if chunk_row is not None:
                try:
                    cmeta = json.loads(chunk_row["metadata_json"] or "{}")
                except Exception:
                    cmeta = {}
                return {
                    "source_type": "chunk",
                    "chunk_id": str(chunk_row["chunk_id"]),
                    "document_id": str(chunk_row["document_id"]),
                    "document_title": str(chunk_row["doc_title"]),
                    "original_filename": str(chunk_row["original_filename"]),
                    "file_format": str(chunk_row["file_format"]),
                    "document_sha256": str(chunk_row["doc_sha256"]),
                    "chunk_index": int(chunk_row["chunk_index"]),
                    "section_title": str(chunk_row["section_title"]),
                    "page_number": chunk_row["page_number"],
                    "source_location": str(chunk_row["source_location"]),
                    "content_hash": str(chunk_row["content_hash"]),
                    "chunk_text": str(chunk_row["chunk_text"]),
                    "char_count": int(chunk_row["char_count"]),
                    "token_estimate": int(chunk_row["token_estimate"]),
                    "author": chunk_row["author"],
                    "publisher": chunk_row["publisher"],
                    "publication_date": chunk_row["publication_date"],
                    "source_url": chunk_row["source_url"],
                    "document_type": str(chunk_row["document_type"]),
                    "document_version": chunk_row["document_version"],
                    "reliability_tier": int(chunk_row["reliability_tier"]),
                    "verification_status": str(chunk_row["verification_status"]),
                    "access_scope": str(chunk_row["access_scope"]),
                    "investigation_id": chunk_row["investigation_id"],
                    "category_slug": str(chunk_row["category_slug"]),
                    "metadata": cmeta,
                }

        doc = self.get_document(clean_id)
        chunks = self.get_document_chunks(clean_id, limit=50)
        return {
            "source_type": "document",
            "document": doc.to_dict(include_internal_path=False),
            "chunks": chunks,
        }

    def delete_document_files_and_db(self, document_id: str) -> Dict[str, Any]:
        """Safely deletes a document record, its chunks, and its confined read-only file."""
        doc = self.get_document(document_id)
        stored_path = ensure_confined_path(self.knowledge_docs_dir, Path(doc.storage_path))

        with self.db_manager.connect() as conn:
            chunk_cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM knowledge_chunks WHERE document_id = ?",
                (document_id,),
            ).fetchone()["cnt"]
            conn.execute(
                "DELETE FROM knowledge_documents WHERE document_id = ?",
                (document_id,),
            )

        file_removed = False
        if stored_path.is_file():
            try:
                os.chmod(stored_path, stat.S_IRUSR | stat.S_IWUSR)
                stored_path.unlink()
                file_removed = True
            except OSError:
                file_removed = False

        return {
            "document_id": document_id,
            "document_title": doc.document_title,
            "title": doc.document_title,
            "chunks_deleted": int(chunk_cnt or 0),
            "file_removed": file_removed,
        }

    def _verify_category_exists(self, slug: str) -> None:
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT category_id FROM knowledge_categories WHERE slug = ?",
                (slug,),
            ).fetchone()
        if row is None:
            raise ValidationError(f"Unknown knowledge category slug '{slug}'.")

    def _verify_investigation_exists(self, investigation_id: str) -> None:
        with self.db_manager.connect() as conn:
            row = conn.execute(
                "SELECT investigation_id FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        if row is None:
            raise InvestigationNotFoundError(
                f"Investigation '{investigation_id}' does not exist."
            )

    @staticmethod
    def _row_to_document(row: Any) -> KnowledgeDocumentRecord:
        try:
            meta = json.loads(row["metadata_json"] or "{}")
        except Exception:
            meta = {}
        try:
            warnings = json.loads(row["extraction_warnings_json"] or "[]")
        except Exception:
            warnings = []
        return KnowledgeDocumentRecord(
            document_id=str(row["document_id"]),
            document_title=str(row["document_title"]),
            original_filename=str(row["original_filename"]),
            stored_filename=str(row["stored_filename"]),
            storage_path=str(row["storage_path"]),
            file_format=str(row["file_format"]),
            mime_type=str(row["mime_type"]),
            file_size_bytes=int(row["file_size_bytes"]),
            sha256_hash=str(row["sha256_hash"]),
            author=row["author"],
            publisher=row["publisher"],
            source_url=row["source_url"],
            publication_date=row["publication_date"],
            document_type=str(row["document_type"]),
            document_version=row["document_version"],
            category_slug=str(row["category_slug"]),
            reliability_tier=int(row["reliability_tier"]),
            ingestion_timestamp=str(row["ingestion_timestamp"]),
            verification_status=str(row["verification_status"]),
            access_scope=str(row["access_scope"]),
            investigation_id=row["investigation_id"],
            index_status=str(row["index_status"]),
            chunk_count=int(row["chunk_count"] or 0),
            embedding_model=str(row["embedding_model"] or ""),
            embedding_model_version=str(row["embedding_model_version"] or ""),
            index_version=str(row["index_version"] or ""),
            last_indexed_at=row["last_indexed_at"],
            extraction_warnings=warnings if isinstance(warnings, list) else [],
            metadata=meta if isinstance(meta, dict) else {},
            uploaded_by=str(row["uploaded_by"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )
