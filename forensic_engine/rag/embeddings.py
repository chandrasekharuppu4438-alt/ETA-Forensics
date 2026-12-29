"""Local semantic embedding engine for ETA-Forensics Phase 10 RAG.

Guarantees local-only embedding generation so confidential investigation data is
never transmitted to external embedding APIs.

Backends:
1. `sentence_transformers`: Uses local `SentenceTransformer` when installed and
   available without requiring external transmission of documents.
2. `local_semantic_forensic_384`: Reproducible, deterministic 384-dimensional
   L2-normalized semantic vector space combining domain-aware digital forensics
   concept axes with signed word unigram, bigram, and character subword n-gram
   projections. Always discloses the active backend and model version.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import ValidationError
from forensic_engine.evidence_hasher import ensure_confined_path

try:  # pragma: no cover - optional heavy ML dependency
    from sentence_transformers import SentenceTransformer as _SentenceTransformer  # type: ignore

    SENTENCE_TRANSFORMERS_AVAILABLE = True
except Exception:  # pragma: no cover
    _SentenceTransformer = None
    SENTENCE_TRANSFORMERS_AVAILABLE = False


class EmbeddingCompatibilityError(ValidationError):
    """Raised when embedding dimensions or model versions are incompatible."""


LOCAL_FALLBACK_DIMENSION = 384
LOCAL_FALLBACK_VERSION = "local-semantic-forensic-v1.0-d384"

_TOKEN_RE = re.compile(r"\$[a-zA-Z0-9_]+|[a-zA-Z0-9][a-zA-Z0-9_.:/-]*")
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "been", "by", "can", "do",
        "does", "for", "from", "had", "has", "have", "how", "if", "in", "into",
        "is", "it", "its", "may", "not", "of", "on", "or", "should", "such",
        "that", "the", "their", "them", "then", "there", "these", "they", "this",
        "to", "was", "were", "what", "when", "where", "which", "who", "why",
        "will", "with", "would",
    }
)

# Domain semantic equivalence groups mapped onto shared semantic concept axes so
# semantically related forensic queries (e.g., "timestomping" <-> "$SI vs $FN" <->
# "SetFileTime") align strongly even in stdlib-only environments.
FORENSIC_CONCEPT_CLUSTERS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (
        "concept_mft_si_fn",
        (
            "mft", "$mft", "standard_information", "$standard_information", "$si", "0x10",
            "file_name", "$file_name", "$fn", "0x30", "mace", "macb", "btime", "mtime",
            "ctime", "atime", "entry_modified", "created0x10", "created0x30", "mftecmd",
        ),
    ),
    (
        "concept_timestomping",
        (
            "timestomp", "timestomping", "manipulation", "tampering", "backdating",
            "backdated", "forged", "setfiletime", "ntsetinformationfile", "zeroed",
            "subsecond", "nanosecond", "antiforensic", "anti-forensic", "chronological",
            "inversion",
        ),
    ),
    (
        "concept_usn_journal",
        (
            "usn", "$usnjrnl", "usnjrnl", "$j", "basic_info_change", "reason", "reasons",
            "update_sequence_number", "journal", "data_overwrite", "data_extend",
            "file_create", "file_delete", "close", "metadata",
        ),
    ),
    (
        "concept_logfile",
        (
            "logfile", "$logfile", "lsn", "redo", "undo", "transaction", "updateresidentvalue",
            "setnewattributesizes", "restart", "ntfs_log", "journal_transaction",
        ),
    ),
    (
        "concept_ntfs_tunneling",
        (
            "tunneling", "tunnel", "15s", "15", "seconds", "short_name", "copy",
            "file_copy", "move", "volume", "benign", "legitimate", "false_positive",
        ),
    ),
    (
        "concept_evtx_clock",
        (
            "evtx", "eventlog", "event", "4616", "kernel-general", "w32time", "ntp",
            "sntp", "synchronization", "sync", "time_service", "system_time", "clock_change",
            "security", "provider", "filetime",
        ),
    ),
    (
        "concept_time_anchors",
        (
            "anchor", "anchors", "time_anchor", "time-anchor", "anchoring", "non-anchoring",
            "vanini", "external", "reference", "remote", "local", "corroboration",
            "timezone", "iana", "utc", "offset",
        ),
    ),
    (
        "concept_clock_drift_boundary",
        (
            "skew", "drift", "clock_offset", "clock_skew", "clock_drift", "window",
            "windowed", "sliding", "piecewise", "boundary", "boundaries", "transition",
            "abrupt", "gradual", "extrapolation", "uncertainty", "quadrature", "wls", "mad",
        ),
    ),
    (
        "concept_isolation_forest",
        (
            "isolation", "forest", "isolation_forest", "iforest", "liu", "unsupervised",
            "anomaly", "anomalies", "outlier", "rarity", "path_length", "contamination",
            "perturbation", "z-score", "percentile", "feature", "ml", "machine_learning",
        ),
    ),
    (
        "concept_evidence_integrity",
        (
            "sha256", "sha-256", "hash", "hashing", "integrity", "custody", "chain",
            "read-only", "readonly", "immutable", "verification", "audit", "tamper",
            "iso", "27037", "nist", "800-86", "swgde",
        ),
    ),
    (
        "concept_timeline",
        (
            "timeline", "chronological", "reconstruction", "supertimeline", "plaso",
            "observed", "estimated", "corrected", "comparative", "correlation",
            "chrome", "webkit", "1601", "browser", "history", "downloads",
        ),
    ),
    (
        "concept_reporting_xai",
        (
            "report", "reporting", "pdf", "explainable", "explanation", "xai",
            "citation", "citations", "grounding", "rag", "evidence-grounded",
            "non-accusatory", "limitation", "limitations", "hypothesis", "alternative",
        ),
    ),
)

_TOKEN_TO_CONCEPTS: Dict[str, List[str]] = {}
for _cname, _terms in FORENSIC_CONCEPT_CLUSTERS:
    for _term in _terms:
        _TOKEN_TO_CONCEPTS.setdefault(_term.lower(), []).append(_cname)


def _tokenize_forensic_text(text: str) -> List[str]:
    raw_tokens = [m.group(0).lower() for m in _TOKEN_RE.finditer(text)]
    tokens: List[str] = []
    for tok in raw_tokens:
        cleaned = tok.strip(".:/-")
        if len(cleaned) < 2 or cleaned in _STOPWORDS:
            continue
        tokens.append(cleaned)
    return tokens


def _hash_bucket_and_sign(key: str, dimension: int) -> Tuple[int, float]:
    digest = hashlib.blake2b(key.encode("utf-8"), digest_size=8).digest()
    val = int.from_bytes(digest, "big")
    bucket = val % dimension
    sign = 1.0 if ((val >> 32) & 1) == 0 else -1.0
    return bucket, sign


def _embed_text_local_semantic(text: str, dimension: int = LOCAL_FALLBACK_DIMENSION) -> List[float]:
    """Computes a deterministic L2-normalized forensic semantic vector."""
    vec = [0.0] * dimension
    tokens = _tokenize_forensic_text(text)
    if not tokens:
        return vec

    # Sub-linear term frequency weighting
    tf: Dict[str, int] = {}
    for tok in tokens:
        tf[tok] = tf.get(tok, 0) + 1

    for tok, count in tf.items():
        weight = 1.0 + math.log(1.0 + count)
        # 1. Exact token projection (2 signed hash probes for collision reduction)
        b1, s1 = _hash_bucket_and_sign(f"w1:{tok}", dimension)
        b2, s2 = _hash_bucket_and_sign(f"w2:{tok}", dimension)
        vec[b1] += s1 * weight * 1.4
        vec[b2] += s2 * weight * 0.8

        # 2. Stem prefix projection (helps match "manipulate" / "manipulation" / "manipulated")
        if len(tok) >= 5:
            stem = tok[:5]
            bs, ss = _hash_bucket_and_sign(f"st:{stem}", dimension)
            vec[bs] += ss * weight * 0.75

        # 3. Character 3-gram subwords for technical identifiers and morphological variants
        if len(tok) >= 4:
            padded = f"<{tok}>"
            for i in range(0, min(len(padded) - 2, 16)):
                ng = padded[i : i + 3]
                bn, sn = _hash_bucket_and_sign(f"ng:{ng}", dimension)
                vec[bn] += sn * weight * 0.25

        # 4. Forensic concept cluster projection (strong semantic alignment)
        concepts = _TOKEN_TO_CONCEPTS.get(tok, [])
        for concept in concepts:
            bc1, sc1 = _hash_bucket_and_sign(f"c1:{concept}", dimension)
            bc2, sc2 = _hash_bucket_and_sign(f"c2:{concept}", dimension)
            vec[bc1] += sc1 * weight * 1.6
            vec[bc2] += sc2 * weight * 1.1

    # 5. Word bigrams for multi-word forensic phrases (e.g., "time anchor", "clock offset")
    for idx in range(len(tokens) - 1):
        bg = f"{tokens[idx]}_{tokens[idx + 1]}"
        bb, sb = _hash_bucket_and_sign(f"bg:{bg}", dimension)
        vec[bb] += sb * 0.9

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        inv = 1.0 / norm
        vec = [round(v * inv, 6) for v in vec]
    return vec


@dataclass(frozen=True)
class EmbeddingModelDescriptor:
    """Versioned metadata describing the active local embedding engine."""

    model_name: str
    model_version: str
    backend: str
    dimension: int
    is_local: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "backend": self.backend,
            "dimension": self.dimension,
            "is_local": self.is_local,
        }


class ForensicEmbeddingEngine:
    """Configurable local embedding generator with caching and compatibility checks."""

    def __init__(
        self,
        model_name: str = "sentence-transformers/all-MiniLM-L6-v2",
        cache_dir: Optional[Path] = None,
        prefer_sentence_transformers: bool = True,
        expected_dimension: Optional[int] = None,
    ) -> None:
        self.requested_model_name = (model_name or "sentence-transformers/all-MiniLM-L6-v2").strip()
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self._st_model: Any = None
        self._memory_cache: Dict[str, List[float]] = {}
        self._disk_cache_loaded = False

        # Attempt local SentenceTransformer only if installed & offline/local loading succeeds
        if (
            prefer_sentence_transformers
            and SENTENCE_TRANSFORMERS_AVAILABLE
            and _SentenceTransformer is not None
            and os.getenv("ETA_FORCE_LOCAL_EMBEDDING_FALLBACK", "false").lower() != "true"
        ):  # pragma: no cover
            try:
                self._st_model = _SentenceTransformer(self.requested_model_name, local_files_only=True)
                dim = int(self._st_model.get_sentence_embedding_dimension())
                self.descriptor = EmbeddingModelDescriptor(
                    model_name=self.requested_model_name,
                    model_version=f"st:{self.requested_model_name}:d{dim}",
                    backend="sentence_transformers",
                    dimension=dim,
                    is_local=True,
                )
            except Exception:
                self._st_model = None
                self.descriptor = self._build_fallback_descriptor()
        else:
            self.descriptor = self._build_fallback_descriptor()

        if expected_dimension is not None and expected_dimension != self.descriptor.dimension:
            raise EmbeddingCompatibilityError(
                f"Embedding dimension mismatch: expected {expected_dimension}, "
                f"active model '{self.descriptor.model_version}' produces {self.descriptor.dimension}."
            )

    def _build_fallback_descriptor(self) -> EmbeddingModelDescriptor:
        safe_tag = re.sub(r"[^a-zA-Z0-9._-]+", "_", self.requested_model_name)[:48]
        return EmbeddingModelDescriptor(
            model_name=self.requested_model_name,
            model_version=f"{LOCAL_FALLBACK_VERSION}:{safe_tag}",
            backend="local_semantic_forensic_384",
            dimension=LOCAL_FALLBACK_DIMENSION,
            is_local=True,
        )

    @property
    def dimension(self) -> int:
        return self.descriptor.dimension

    @property
    def model_version(self) -> str:
        return self.descriptor.model_version

    def validate_compatibility(self, expected_model_version: str, expected_dimension: int) -> None:
        """Validates that a persisted index matches this embedding engine."""
        if expected_dimension != self.descriptor.dimension:
            raise EmbeddingCompatibilityError(
                f"Incompatible vector dimension: index requires {expected_dimension}, "
                f"current embedding model outputs {self.descriptor.dimension}."
            )
        if expected_model_version and expected_model_version != self.descriptor.model_version:
            raise EmbeddingCompatibilityError(
                f"Incompatible embedding model version: index built with '{expected_model_version}', "
                f"active engine uses '{self.descriptor.model_version}'. Rebuild the index."
            )

    def _cache_file_path(self) -> Optional[Path]:
        if self.cache_dir is None:
            return None
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        key_hash = hashlib.sha256(self.descriptor.model_version.encode("utf-8")).hexdigest()[:12]
        return ensure_confined_path(self.cache_dir, self.cache_dir / f"emb_cache_{key_hash}.json")

    def _load_disk_cache(self) -> None:
        if self._disk_cache_loaded:
            return
        self._disk_cache_loaded = True
        cache_path = self._cache_file_path()
        if cache_path is None or not cache_path.is_file():
            return
        try:
            payload = json.loads(cache_path.read_text(encoding="utf-8"))
            if (
                isinstance(payload, dict)
                and payload.get("model_version") == self.descriptor.model_version
                and payload.get("dimension") == self.descriptor.dimension
                and isinstance(payload.get("vectors"), dict)
            ):
                for k, v in payload["vectors"].items():
                    if isinstance(v, list) and len(v) == self.descriptor.dimension:
                        self._memory_cache[str(k)] = [float(x) for x in v]
        except Exception:
            # Corrupted cache is safely ignored and regenerated deterministically
            pass

    def _persist_disk_cache(self) -> None:
        cache_path = self._cache_file_path()
        if cache_path is None:
            return
        # Cap cache size conservatively to avoid unbounded disk growth
        items = list(self._memory_cache.items())[-5000:]
        payload = {
            "model_version": self.descriptor.model_version,
            "dimension": self.descriptor.dimension,
            "vectors": dict(items),
        }
        cache_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")

    def validate_vector(self, vector: Sequence[float]) -> List[float]:
        if len(vector) != self.descriptor.dimension:
            raise EmbeddingCompatibilityError(
                f"Vector length {len(vector)} does not match expected dimension {self.descriptor.dimension}."
            )
        cleaned = [float(x) for x in vector]
        if any(math.isnan(x) or math.isinf(x) for x in cleaned):
            raise EmbeddingCompatibilityError("Embedding vector contains NaN or Inf values.")
        return cleaned

    def embed_texts(self, texts: Sequence[str], use_cache: bool = True) -> List[List[float]]:
        """Generates L2-normalized local embeddings for a batch of texts."""
        if not texts:
            return []
        if use_cache:
            self._load_disk_cache()

        results: List[Optional[List[float]]] = [None] * len(texts)
        uncached_indices: List[int] = []
        uncached_texts: List[str] = []
        hashes: List[str] = []

        for idx, text in enumerate(texts):
            norm = text or ""
            h = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            hashes.append(h)
            if use_cache and h in self._memory_cache:
                results[idx] = self._memory_cache[h]
            else:
                uncached_indices.append(idx)
                uncached_texts.append(norm)

        if uncached_texts:
            if self._st_model is not None:  # pragma: no cover
                encoded = self._st_model.encode(
                    uncached_texts,
                    normalize_embeddings=True,
                    show_progress_bar=False,
                )
                computed = [self.validate_vector(row.tolist()) for row in encoded]
            else:
                computed = [
                    self.validate_vector(_embed_text_local_semantic(t, self.descriptor.dimension))
                    for t in uncached_texts
                ]

            for local_i, global_i in enumerate(uncached_indices):
                vec = computed[local_i]
                results[global_i] = vec
                if use_cache:
                    self._memory_cache[hashes[global_i]] = vec

            if use_cache:
                self._persist_disk_cache()

        return [r if r is not None else [0.0] * self.descriptor.dimension for r in results]

    def embed_query(self, query: str) -> List[float]:
        """Generates a single L2-normalized embedding for a user query."""
        if not query or not query.strip():
            raise ValidationError("Query text cannot be empty.")
        return self.embed_texts([query.strip()], use_cache=False)[0]
