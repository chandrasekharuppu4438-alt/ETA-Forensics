"""Confined vector database for ETA-Forensics Phase 10 RAG.

Supports FAISS (`faiss.IndexFlatIP`) when `faiss` + `numpy` are installed, and
falls back transparently to an exact cosine-similarity flat index stored as
SHA-256-verified JSON (`index_store.etarag.json`) strictly inside the confined
`data/processed/rag_index/` directory.

Security guarantees:
- Zero `pickle` / arbitrary executable serialization.
- SHA-256 integrity verification on every load (`KnowledgeSecurityError` on tampering).
- Embedding model version & dimension validation on load and search.
- Strict separation between `public_knowledge` and `investigation_private` vectors.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import KnowledgeSecurityError, ValidationError, utc_now_iso
from forensic_engine.evidence_hasher import ensure_confined_path
from forensic_engine.rag.embeddings import EmbeddingCompatibilityError

try:  # pragma: no cover - optional native FAISS dependency
    import faiss as _faiss  # type: ignore
    import numpy as _np  # type: ignore

    FAISS_AVAILABLE = True
except Exception:  # pragma: no cover
    _faiss = None
    _np = None
    FAISS_AVAILABLE = False


INDEX_FORMAT_VERSION = "etaf-rag-index-v1.0"
INDEX_FILENAME = "index_store.etarag.json"
FAISS_BIN_FILENAME = "vectors.faiss"


@dataclass
class VectorRecord:
    """Single indexed chunk vector with scope and filter metadata."""

    chunk_id: str
    document_id: str
    vector: List[float]
    access_scope: str = "public_knowledge"
    investigation_id: Optional[str] = None
    category_slug: str = "digital_forensics_fundamentals"
    document_type: str = "uploaded_reference"
    verification_status: str = "unverified"
    reliability_tier: int = 5
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VectorSearchHit:
    """Vector similarity search hit returned by ForensicVectorStore."""

    chunk_id: str
    document_id: str
    similarity: float
    access_scope: str
    investigation_id: Optional[str]
    category_slug: str
    document_type: str
    verification_status: str
    reliability_tier: int
    metadata: Dict[str, Any] = field(default_factory=dict)


class ForensicVectorStore:
    """Confined, integrity-checked vector store supporting incremental updates and rebuilds."""

    def __init__(
        self,
        index_dir: Path,
        embedding_model: str,
        embedding_model_version: str,
        dimension: int,
    ) -> None:
        self.index_dir = Path(index_dir).resolve()
        self.index_dir.mkdir(parents=True, exist_ok=True)
        self.embedding_model = embedding_model
        self.embedding_model_version = embedding_model_version
        self.dimension = int(dimension)
        self.vector_backend = "faiss_index_flat_ip" if FAISS_AVAILABLE else "pure_python_cosine_v1"
        self.index_version = INDEX_FORMAT_VERSION
        self.updated_at: Optional[str] = None
        self.index_sha256: str = ""
        self._records: Dict[str, VectorRecord] = {}
        self._faiss_index: Any = None
        self._faiss_id_order: List[str] = []

        if self._json_path.is_file():
            self.load()

    @property
    def _json_path(self) -> Path:
        return ensure_confined_path(self.index_dir, self.index_dir / INDEX_FILENAME)

    @property
    def _faiss_path(self) -> Path:
        return ensure_confined_path(self.index_dir, self.index_dir / FAISS_BIN_FILENAME)

    @property
    def vector_count(self) -> int:
        return len(self._records)

    @property
    def document_ids(self) -> List[str]:
        return sorted({rec.document_id for rec in self._records.values()})

    @staticmethod
    def _compute_payload_sha256(core_payload: Dict[str, Any]) -> str:
        canonical = json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _rebuild_faiss_in_memory(self) -> None:
        if not FAISS_AVAILABLE or _faiss is None or _np is None:
            self._faiss_index = None
            self._faiss_id_order = []
            return
        index = _faiss.IndexFlatIP(self.dimension)  # pragma: no cover
        ordered_ids = sorted(self._records.keys())
        if ordered_ids:
            matrix = _np.array(
                [self._records[cid].vector for cid in ordered_ids],
                dtype=_np.float32,
            )
            index.add(matrix)
        self._faiss_index = index
        self._faiss_id_order = ordered_ids

    def add_vectors(self, records: Sequence[VectorRecord], persist: bool = True) -> int:
        """Incrementally adds or updates chunk vectors with strict dimension checks."""
        added = 0
        for rec in records:
            if len(rec.vector) != self.dimension:
                raise EmbeddingCompatibilityError(
                    f"Vector dimension mismatch for chunk '{rec.chunk_id}': "
                    f"got {len(rec.vector)}, expected {self.dimension}."
                )
            if rec.access_scope == "investigation_private" and not rec.investigation_id:
                raise KnowledgeSecurityError(
                    f"Private chunk '{rec.chunk_id}' must carry an explicit investigation_id."
                )
            self._records[rec.chunk_id] = rec
            added += 1
        self._rebuild_faiss_in_memory()
        if persist:
            self.save()
        return added

    def delete_document(self, document_id: str, persist: bool = True) -> int:
        """Removes all vectors belonging to a document and updates index persistence."""
        to_delete = [cid for cid, rec in self._records.items() if rec.document_id == document_id]
        for cid in to_delete:
            del self._records[cid]
        self._rebuild_faiss_in_memory()
        if persist:
            self.save()
        return len(to_delete)

    def rebuild(self, records: Sequence[VectorRecord], persist: bool = True) -> int:
        """Replaces the entire vector index deterministically."""
        self._records = {}
        return self.add_vectors(records, persist=persist)

    def save(self) -> str:
        """Persists the vector store atomically with a SHA-256 integrity envelope."""
        now = utc_now_iso()
        serialized_records = [
            {
                "chunk_id": rec.chunk_id,
                "document_id": rec.document_id,
                "vector": rec.vector,
                "access_scope": rec.access_scope,
                "investigation_id": rec.investigation_id,
                "category_slug": rec.category_slug,
                "document_type": rec.document_type,
                "verification_status": rec.verification_status,
                "reliability_tier": rec.reliability_tier,
                "metadata": rec.metadata,
            }
            for _, rec in sorted(self._records.items())
        ]
        core_payload = {
            "index_format_version": INDEX_FORMAT_VERSION,
            "vector_backend": self.vector_backend,
            "embedding_model": self.embedding_model,
            "embedding_model_version": self.embedding_model_version,
            "dimension": self.dimension,
            "updated_at": now,
            "records": serialized_records,
        }
        digest = self._compute_payload_sha256(core_payload)
        envelope = {
            "integrity_sha256": digest,
            "payload": core_payload,
        }

        tmp_path = ensure_confined_path(self.index_dir, self.index_dir / f".{INDEX_FILENAME}.tmp")
        tmp_path.write_text(json.dumps(envelope, separators=(",", ":")), encoding="utf-8")
        tmp_path.replace(self._json_path)

        if FAISS_AVAILABLE and _faiss is not None and self._faiss_index is not None:  # pragma: no cover
            _faiss.write_index(self._faiss_index, str(self._faiss_path))

        self.updated_at = now
        self.index_sha256 = digest
        return digest

    def load(self, strict_model_check: bool = True) -> None:
        """Loads and SHA-256-verifies the persisted vector index."""
        path = self._json_path
        if not path.is_file():
            self._records = {}
            self.index_sha256 = ""
            return

        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise KnowledgeSecurityError(f"Corrupted vector index JSON file: {exc}") from exc

        if not isinstance(envelope, dict) or "integrity_sha256" not in envelope or "payload" not in envelope:
            raise KnowledgeSecurityError("Vector index missing required SHA-256 integrity envelope.")

        core_payload = envelope["payload"]
        expected_sha = str(envelope["integrity_sha256"])
        computed_sha = self._compute_payload_sha256(core_payload)
        if computed_sha != expected_sha:
            raise KnowledgeSecurityError(
                "Vector index SHA-256 integrity verification failed (possible tampering or corruption)."
            )

        stored_dim = int(core_payload.get("dimension", 0))
        stored_model_ver = str(core_payload.get("embedding_model_version", ""))
        if strict_model_check:
            if stored_dim != self.dimension:
                raise EmbeddingCompatibilityError(
                    f"Persisted vector index dimension ({stored_dim}) does not match "
                    f"active embedding model dimension ({self.dimension})."
                )
            if stored_model_ver != self.embedding_model_version:
                raise EmbeddingCompatibilityError(
                    f"Persisted vector index embedding version '{stored_model_ver}' does not match "
                    f"active version '{self.embedding_model_version}'. Trigger a full index rebuild."
                )

        loaded_records: Dict[str, VectorRecord] = {}
        for item in core_payload.get("records", []):
            vec = [float(x) for x in item.get("vector", [])]
            if len(vec) != stored_dim:
                raise KnowledgeSecurityError(
                    f"Vector dimension corruption for chunk '{item.get('chunk_id')}'."
                )
            cid = str(item["chunk_id"])
            loaded_records[cid] = VectorRecord(
                chunk_id=cid,
                document_id=str(item["document_id"]),
                vector=vec,
                access_scope=str(item.get("access_scope", "public_knowledge")),
                investigation_id=item.get("investigation_id"),
                category_slug=str(item.get("category_slug", "digital_forensics_fundamentals")),
                document_type=str(item.get("document_type", "uploaded_reference")),
                verification_status=str(item.get("verification_status", "unverified")),
                reliability_tier=int(item.get("reliability_tier", 5)),
                metadata=dict(item.get("metadata") or {}),
            )

        self._records = loaded_records
        self.updated_at = core_payload.get("updated_at")
        self.index_sha256 = expected_sha
        self._rebuild_faiss_in_memory()

    def verify_integrity(self) -> Dict[str, Any]:
        """Verifies persisted vector store integrity and embedding model compatibility."""
        if not self._json_path.is_file():
            return {
                "exists": False,
                "integrity_valid": True,
                "model_compatible": True,
                "vector_count": 0,
                "document_count": 0,
                "index_sha256": "",
                "status": "empty",
            }
        try:
            self.load(strict_model_check=True)
            return {
                "exists": True,
                "integrity_valid": True,
                "model_compatible": True,
                "vector_count": len(self._records),
                "document_count": len(self.document_ids),
                "index_sha256": self.index_sha256,
                "updated_at": self.updated_at,
                "vector_backend": self.vector_backend,
                "embedding_model_version": self.embedding_model_version,
                "dimension": self.dimension,
                "status": "healthy",
            }
        except EmbeddingCompatibilityError as exc:
            return {
                "exists": True,
                "integrity_valid": True,
                "model_compatible": False,
                "vector_count": len(self._records),
                "document_count": len(self.document_ids),
                "index_sha256": self.index_sha256,
                "status": "rebuild_required",
                "error": str(exc),
            }
        except KnowledgeSecurityError as exc:
            return {
                "exists": True,
                "integrity_valid": False,
                "model_compatible": False,
                "vector_count": 0,
                "document_count": 0,
                "index_sha256": "",
                "status": "integrity_failed",
                "error": str(exc),
            }

    def _matches_scope_and_filters(
        self,
        rec: VectorRecord,
        allowed_scopes: Sequence[str],
        investigation_id: Optional[str],
        category_slug: Optional[str],
        document_type: Optional[str],
        verification_status: Optional[str],
        document_id: Optional[str],
    ) -> bool:
        if rec.access_scope not in allowed_scopes:
            return False
        # Strict investigation isolation: private docs ONLY match their exact investigation
        if rec.access_scope == "investigation_private":
            if not investigation_id or rec.investigation_id != investigation_id:
                return False
        if category_slug and rec.category_slug != category_slug:
            return False
        if document_type and rec.document_type != document_type:
            return False
        if verification_status and rec.verification_status != verification_status:
            return False
        if document_id and rec.document_id != document_id:
            return False
        return True

    def search(
        self,
        query_vector: Sequence[float],
        top_k: int = 5,
        allowed_scopes: Sequence[str] = ("public_knowledge",),
        investigation_id: Optional[str] = None,
        category_slug: Optional[str] = None,
        document_type: Optional[str] = None,
        verification_status: Optional[str] = None,
        document_id: Optional[str] = None,
        min_similarity: float = 0.0,
    ) -> List[VectorSearchHit]:
        """Performs scope-isolated, metadata-filtered cosine similarity search."""
        if len(query_vector) != self.dimension:
            raise EmbeddingCompatibilityError(
                f"Query vector dimension ({len(query_vector)}) does not match index ({self.dimension})."
            )
        if not self._records:
            return []

        scored: List[VectorSearchHit] = []
        if FAISS_AVAILABLE and _np is not None and self._faiss_index is not None and self._faiss_id_order:  # pragma: no cover
            q = _np.array([query_vector], dtype=_np.float32)
            k_scan = min(len(self._faiss_id_order), max(top_k * 8, 50))
            dists, idxs = self._faiss_index.search(q, k_scan)
            for sim_val, pos in zip(dists[0], idxs[0]):
                if pos < 0 or pos >= len(self._faiss_id_order):
                    continue
                cid = self._faiss_id_order[int(pos)]
                rec = self._records.get(cid)
                if rec is None:
                    continue
                sim = float(sim_val)
                if sim < min_similarity:
                    continue
                if not self._matches_scope_and_filters(
                    rec, allowed_scopes, investigation_id, category_slug,
                    document_type, verification_status, document_id
                ):
                    continue
                scored.append(
                    VectorSearchHit(
                        chunk_id=rec.chunk_id,
                        document_id=rec.document_id,
                        similarity=round(sim, 6),
                        access_scope=rec.access_scope,
                        investigation_id=rec.investigation_id,
                        category_slug=rec.category_slug,
                        document_type=rec.document_type,
                        verification_status=rec.verification_status,
                        reliability_tier=rec.reliability_tier,
                        metadata=dict(rec.metadata),
                    )
                )
        else:
            q_list = [float(x) for x in query_vector]
            for rec in self._records.values():
                if not self._matches_scope_and_filters(
                    rec, allowed_scopes, investigation_id, category_slug,
                    document_type, verification_status, document_id
                ):
                    continue
                sim = sum(a * b for a, b in zip(q_list, rec.vector))
                if sim < min_similarity:
                    continue
                scored.append(
                    VectorSearchHit(
                        chunk_id=rec.chunk_id,
                        document_id=rec.document_id,
                        similarity=round(float(sim), 6),
                        access_scope=rec.access_scope,
                        investigation_id=rec.investigation_id,
                        category_slug=rec.category_slug,
                        document_type=rec.document_type,
                        verification_status=rec.verification_status,
                        reliability_tier=rec.reliability_tier,
                        metadata=dict(rec.metadata),
                    )
                )

        scored.sort(key=lambda h: (-h.similarity, h.reliability_tier, h.chunk_id))
        return scored[: max(1, top_k)]
