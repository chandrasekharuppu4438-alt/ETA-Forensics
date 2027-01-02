"""Centralized configuration management for ETA-Forensics.

Loads environment variables safely (with optional .env support when python-dotenv
is available), resolves canonical storage paths, defines supported forensic
evidence formats, and enforces read-only integrity policies.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Dict, FrozenSet, Tuple

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional in stdlib-only environments
    load_dotenv = None


PROJECT_ROOT = Path(__file__).resolve().parent.parent

if load_dotenv is not None:
    load_dotenv(PROJECT_ROOT / ".env", override=False)


def _resolve_path(env_var: str, default_relative: str) -> Path:
    raw = os.getenv(env_var, default_relative).strip()
    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    return (PROJECT_ROOT / candidate).resolve()


def _parse_bool(env_var: str, default: bool = False) -> bool:
    raw = os.getenv(env_var)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(env_var: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(env_var)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
        return max(value, minimum)
    except ValueError:
        return default


def _parse_float(env_var: str, default: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
    raw = os.getenv(env_var)
    if raw is None:
        return default
    try:
        value = float(raw.strip())
        return min(max(value, minimum), maximum)
    except ValueError:
        return default


@dataclass(frozen=True)
class AppSettings:
    """Immutable application settings for ETA-Forensics."""

    app_name: str = "ETA-Forensics"
    app_full_title: str = (
        "An Explainable AI-Assisted Framework for Automated Time-Anchor "
        "Identification and Temporal Anomaly Analysis in Digital Forensics"
    )
    app_version: str = "0.12.0-phase12"
    schema_version: int = 12

    case_types: Tuple[str, ...] = (
        "General Digital Forensics",
        "Timestamp Manipulation Investigation",
        "Clock Skew & Timeline Reconstruction",
        "Browser & User Activity Analysis",
        "Incident Response & Intrusion",
        "Insider Threat Investigation",
        "Academic / Controlled Experiment",
    )

    project_root: Path = PROJECT_ROOT
    data_dir: Path = field(default_factory=lambda: _resolve_path("ETA_DATA_DIR", "data"))
    # Database configuration (SQLite preserved as backup/migration source; MongoDB Atlas primary when configured)
    db_path: Path = field(default_factory=lambda: _resolve_path("ETA_DB_PATH", "data/eta_forensics.db"))
    mongodb_uri: str = field(default_factory=lambda: os.getenv("MONGODB_URI", "").strip())
    mongodb_database: str = field(default_factory=lambda: os.getenv("MONGODB_DATABASE", "eta_forensics").strip() or "eta_forensics")
    db_backend: str = field(default_factory=lambda: os.getenv("ETA_DB_BACKEND", "auto").strip().lower() or "auto")
    upload_dir: Path = field(default_factory=lambda: _resolve_path("ETA_UPLOAD_DIR", "data/uploads"))
    processed_dir: Path = field(default_factory=lambda: _resolve_path("ETA_PROCESSED_DIR", "data/processed"))
    ml_models_dir: Path = field(
        default_factory=lambda: _resolve_path("ETA_ML_MODELS_DIR", "data/processed/ml_models")
    )
    synthetic_dir: Path = field(default_factory=lambda: _resolve_path("ETA_SYNTHETIC_DIR", "data/synthetic"))
    knowledge_base_dir: Path = field(
        default_factory=lambda: _resolve_path("ETA_KNOWLEDGE_BASE_DIR", "data/knowledge_base")
    )
    knowledge_docs_dir: Path = field(
        default_factory=lambda: _resolve_path("ETA_KNOWLEDGE_DOCS_DIR", "data/knowledge_base/documents")
    )
    rag_index_dir: Path = field(
        default_factory=lambda: _resolve_path("ETA_RAG_INDEX_DIR", "data/processed/rag_index")
    )
    reports_dir: Path = field(
        default_factory=lambda: _resolve_path("ETA_REPORTS_DIR", "data/reports")
    )

    # Evidence ingestion & integrity constraints
    max_upload_mb: int = field(default_factory=lambda: _parse_int("ETA_MAX_UPLOAD_MB", 250, minimum=1))
    max_knowledge_doc_mb: int = field(
        default_factory=lambda: _parse_int("ETA_MAX_KNOWLEDGE_DOC_MB", 25, minimum=1)
    )
    enforce_read_only_uploads: bool = True
    hash_algorithm: str = "sha256"

    # Machine learning defaults (Phase 8)
    isolation_forest_contamination: float = field(
        default_factory=lambda: _parse_float("ETA_IF_CONTAMINATION", 0.05, minimum=0.001, maximum=0.5)
    )
    isolation_forest_random_state: int = field(
        default_factory=lambda: _parse_int("ETA_IF_RANDOM_STATE", 42, minimum=0)
    )

    # RAG & Gemini defaults (Phase 10–11)
    gemini_model: str = field(default_factory=lambda: os.getenv("ETA_GEMINI_MODEL", "gemini-helium"))
    embedding_model: str = field(
        default_factory=lambda: os.getenv("ETA_EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
    )
    rag_chunk_size: int = field(default_factory=lambda: _parse_int("ETA_RAG_CHUNK_SIZE", 1000, minimum=100))
    rag_chunk_overlap: int = field(default_factory=lambda: _parse_int("ETA_RAG_CHUNK_OVERLAP", 150, minimum=0))
    rag_top_k: int = field(default_factory=lambda: _parse_int("ETA_RAG_TOP_K", 5, minimum=1))
    rag_similarity_threshold: float = field(
        default_factory=lambda: _parse_float("ETA_RAG_SIMILARITY_THRESHOLD", 0.18, minimum=0.0, maximum=1.0)
    )
    allow_external_ai: bool = field(default_factory=lambda: _parse_bool("ETA_ALLOW_EXTERNAL_AI", False))

    log_level: str = field(default_factory=lambda: os.getenv("ETA_LOG_LEVEL", "INFO").upper())

    supported_evidence_types: Dict[str, FrozenSet[str]] = field(
        default_factory=lambda: {
            "chrome_history_sqlite": frozenset({".sqlite", ".sqlite3", ".db", ""}),
            "chrome_cookies_sqlite": frozenset({".sqlite", ".sqlite3", ".db", ""}),
            "windows_evtx": frozenset({".evtx"}),
            "ntfs_mft_csv": frozenset({".csv"}),
            "ntfs_usn_csv": frozenset({".csv"}),
            "ntfs_logfile_csv": frozenset({".csv"}),
            "general_csv": frozenset({".csv"}),
            "json_evidence": frozenset({".json"}),
            "pdf_document": frozenset({".pdf"}),
        }
    )

    navigation_pages: Tuple[str, ...] = (
        "Dashboard",
        "Investigations",
        "Evidence Upload",
        "Artifact Extraction",
        "Time Anchor Analysis",
        "Clock Offset Analysis",
        "NTFS Manipulation Detection",
        "ML Anomaly Detection",
        "Forensic Timeline",
        "AI Knowledge Assistant",
        "Investigation AI Assistant",
        "Investigation Reports",
        "Experimental Validation",
        "Benchmark Results",
        "Settings and Documentation",
    )

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def max_knowledge_doc_bytes(self) -> int:
        return self.max_knowledge_doc_mb * 1024 * 1024

    @property
    def gemini_api_key_configured(self) -> bool:
        """Returns True if GEMINI_API_KEY is present and not a placeholder."""
        key = os.getenv("GEMINI_API_KEY", "").strip()
        return bool(key and key != "MY_GEMINI_API_KEY")

    @property
    def mongodb_configured(self) -> bool:
        """Returns True if MONGODB_URI is set and not a template placeholder."""
        uri = (self.mongodb_uri or os.getenv("MONGODB_URI", "")).strip()
        if not uri:
            return False
        lower = uri.lower()
        return "<username>" not in lower and "<password>" not in lower and "<cluster>" not in lower

    @property
    def redacted_mongodb_uri(self) -> str:
        """Returns MONGODB_URI with any credentials masked for safe logging."""
        uri = (self.mongodb_uri or os.getenv("MONGODB_URI", "")).strip()
        if not uri:
            return ""
        if "://" in uri and "@" in uri:
            scheme, rest = uri.split("://", 1)
            _, host_part = rest.split("@", 1)
            return f"{scheme}://***:***@{host_part}"
        return uri

    def ensure_directories(self) -> None:
        """Creates all required storage directories idempotently."""
        for directory in (
            self.data_dir,
            self.db_path.parent,
            self.upload_dir,
            self.processed_dir,
            self.ml_models_dir,
            self.rag_index_dir,
            self.reports_dir,
            self.synthetic_dir,
            self.knowledge_base_dir,
            self.knowledge_docs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def configure_logging(self) -> None:
        """Initializes structured standard logging."""
        level = getattr(logging, self.log_level, logging.INFO)
        logging.basicConfig(
            level=level,
            format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        )


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Returns cached application settings and ensures directories exist."""
    settings = AppSettings()
    settings.ensure_directories()
    return settings
