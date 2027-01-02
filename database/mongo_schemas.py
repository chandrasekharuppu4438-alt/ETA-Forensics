"""MongoDB Atlas collection schemas, unique identifiers, and index definitions.

Maps all 53 SQLite v12 tables to canonical MongoDB collections while preserving
unique identifiers, SHA-256 evidence/report integrity hashes, investigation-level
isolation keys, and strict separation between observed and estimated corrected
timestamps.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class IndexSpec:
    """Declarative index specification for a MongoDB collection."""

    keys: Tuple[Tuple[str, int], ...]
    unique: bool = False
    name: Optional[str] = None


# Canonical mapping from every SQLite v12 table to its MongoDB collection and primary key
SQLITE_TO_MONGO_COLLECTION_MAP: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "schema_migrations": ("schema_migrations", ("version",)),
    "investigations": ("investigations", ("investigation_id",)),
    "evidence_files": ("evidence_files", ("evidence_id",)),
    "evidence_verifications": ("evidence_verifications", ("verification_id",)),
    "extraction_runs": ("extraction_runs", ("run_id",)),
    "forensic_events": ("forensic_events", ("event_id",)),
    "time_anchors": ("time_anchors", ("anchor_id",)),
    "clock_offset_estimates": ("clock_offset_estimates", ("estimate_id",)),
    "anchor_correlations": ("anchor_correlations", ("correlation_id",)),
    "temporal_analysis_runs": ("temporal_analysis_runs", ("run_id",)),
    "temporal_windows": ("temporal_windows", ("window_id",)),
    "temporal_boundaries": ("temporal_boundaries", ("boundary_id",)),
    "temporal_anomalies": ("temporal_anomalies", ("anomaly_id",)),
    "clock_model_segments": ("clock_model_segments", ("segment_id",)),
    "ntfs_analysis_runs": ("ntfs_analysis_runs", ("run_id",)),
    "ntfs_detection_findings": ("ntfs_detection_findings", ("finding_id",)),
    "ntfs_record_correlations": ("ntfs_record_correlations", ("correlation_id",)),
    "ntfs_rule_results": ("ntfs_rule_results", ("rule_result_id",)),
    "ntfs_investigator_reviews": ("ntfs_investigator_reviews", ("review_id",)),
    "ml_analysis_runs": ("ml_analysis_runs", ("run_id",)),
    "ml_models": ("ml_models", ("model_id",)),
    "temporal_anomaly_predictions": ("temporal_anomaly_predictions", ("prediction_id",)),
    "ml_feature_snapshots": ("ml_feature_snapshots", ("snapshot_id",)),
    "ml_anomaly_explanations": ("ml_anomaly_explanations", ("explanation_id",)),
    "ml_forensic_correlations": ("ml_forensic_correlations", ("correlation_id",)),
    "timeline_snapshots": ("timeline_snapshots", ("snapshot_id",)),
    "timeline_events_cache": ("timeline_events_cache", ("timeline_event_id",)),
    "knowledge_categories": ("knowledge_categories", ("category_id",)),
    "knowledge_documents": ("knowledge_documents", ("document_id",)),
    "knowledge_chunks": ("knowledge_chunks", ("chunk_id",)),
    "knowledge_index_runs": ("knowledge_index_runs", ("run_id",)),
    "knowledge_conversations": ("knowledge_conversations", ("conversation_id",)),
    "knowledge_messages": ("knowledge_messages", ("message_id",)),
    "knowledge_retrieval_logs": ("knowledge_retrieval_logs", ("retrieval_id",)),
    "ai_investigation_sessions": ("ai_investigation_sessions", ("session_id",)),
    "ai_investigation_messages": ("ai_investigation_messages", ("message_id",)),
    "ai_investigation_explanations": ("ai_investigation_explanations", ("explanation_id",)),
    "ai_evidence_relationships": ("ai_evidence_relationships", ("relationship_id",)),
    "ai_investigation_summaries": ("ai_investigation_summaries", ("summary_id",)),
    "ai_recommendations": ("ai_recommendations", ("recommendation_id",)),
    "forensic_reports": ("forensic_reports", ("report_id",)),
    "forensic_report_sections": ("forensic_report_sections", ("section_id",)),
    "forensic_report_generations": ("forensic_report_generations", ("generation_id",)),
    "forensic_report_integrity": ("forensic_report_integrity", ("integrity_id",)),
    "forensic_report_reviews": ("forensic_report_reviews", ("review_id",)),
    "forensic_report_exports": ("forensic_report_exports", ("export_id",)),
    # Legacy / summary compatibility tables
    "clock_offsets": ("clock_offsets", ("offset_id",)),
    "ntfs_findings": ("ntfs_findings", ("finding_id",)),
    "ml_anomalies": ("ml_anomalies", ("anomaly_id",)),
    "rag_documents": ("rag_documents", ("doc_id",)),
    "explanations": ("explanations", ("explanation_id",)),
    "reports": ("reports", ("report_id",)),
    "audit_logs": ("audit_logs", ("log_id",)),
}


MONGO_COLLECTIONS: Tuple[str, ...] = tuple(
    dict.fromkeys(
        [col for col, _ in SQLITE_TO_MONGO_COLLECTION_MAP.values()] + ["migration_runs"]
    )
)


COLLECTION_INDEXES: Dict[str, List[IndexSpec]] = {
    "schema_migrations": [IndexSpec((("version", 1),), unique=True)],
    "investigations": [
        IndexSpec((("investigation_id", 1),), unique=True),
        IndexSpec((("status", 1), ("updated_at", -1))),
    ],
    "evidence_files": [
        IndexSpec((("evidence_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("sha256_hash", 1)), unique=True),
        IndexSpec((("investigation_id", 1), ("uploaded_at", -1))),
    ],
    "evidence_verifications": [
        IndexSpec((("verification_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("evidence_id", 1), ("verified_at", -1))),
    ],
    "extraction_runs": [
        IndexSpec((("run_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("evidence_id", 1), ("completed_at", -1))),
    ],
    "forensic_events": [
        IndexSpec((("event_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("observed_timestamp_utc", 1))),
        IndexSpec((("investigation_id", 1), ("evidence_id", 1))),
    ],
    "time_anchors": [
        IndexSpec((("anchor_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("anchor_type", 1))),
    ],
    "clock_offset_estimates": [
        IndexSpec((("estimate_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("anchor_id", 1))),
    ],
    "anchor_correlations": [
        IndexSpec((("correlation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("event_id", 1))),
    ],
    "temporal_analysis_runs": [
        IndexSpec((("run_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("created_at", -1))),
    ],
    "temporal_windows": [
        IndexSpec((("window_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("run_id", 1))),
    ],
    "temporal_boundaries": [
        IndexSpec((("boundary_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("run_id", 1))),
    ],
    "temporal_anomalies": [
        IndexSpec((("anomaly_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("severity", 1))),
    ],
    "clock_model_segments": [
        IndexSpec((("segment_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("run_id", 1))),
    ],
    "ntfs_analysis_runs": [
        IndexSpec((("run_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("created_at", -1))),
    ],
    "ntfs_detection_findings": [
        IndexSpec((("finding_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("severity", 1))),
    ],
    "ntfs_record_correlations": [
        IndexSpec((("correlation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("finding_id", 1))),
    ],
    "ntfs_rule_results": [
        IndexSpec((("rule_result_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("run_id", 1))),
    ],
    "ntfs_investigator_reviews": [
        IndexSpec((("review_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("finding_id", 1))),
    ],
    "ml_analysis_runs": [
        IndexSpec((("run_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("created_at", -1))),
    ],
    "ml_models": [
        IndexSpec((("model_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1),)),
    ],
    "temporal_anomaly_predictions": [
        IndexSpec((("prediction_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("run_id", 1))),
    ],
    "ml_feature_snapshots": [
        IndexSpec((("snapshot_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("prediction_id", 1))),
    ],
    "ml_anomaly_explanations": [
        IndexSpec((("explanation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("prediction_id", 1))),
    ],
    "ml_forensic_correlations": [
        IndexSpec((("correlation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("prediction_id", 1))),
    ],
    "timeline_snapshots": [
        IndexSpec((("snapshot_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("created_at", -1))),
    ],
    "timeline_events_cache": [
        IndexSpec((("timeline_event_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("observed_timestamp_utc", 1))),
    ],
    "knowledge_categories": [IndexSpec((("category_id", 1),), unique=True)],
    "knowledge_documents": [
        IndexSpec((("document_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("sha256_hash", 1))),
    ],
    "knowledge_chunks": [
        IndexSpec((("chunk_id", 1),), unique=True),
        IndexSpec((("document_id", 1), ("chunk_index", 1))),
    ],
    "knowledge_index_runs": [IndexSpec((("run_id", 1),), unique=True)],
    "knowledge_conversations": [
        IndexSpec((("conversation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1),)),
    ],
    "knowledge_messages": [
        IndexSpec((("message_id", 1),), unique=True),
        IndexSpec((("conversation_id", 1), ("created_at", 1))),
    ],
    "knowledge_retrieval_logs": [
        IndexSpec((("retrieval_id", 1),), unique=True),
        IndexSpec((("conversation_id", 1),)),
    ],
    "ai_investigation_sessions": [
        IndexSpec((("session_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("updated_at", -1))),
    ],
    "ai_investigation_messages": [
        IndexSpec((("message_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("session_id", 1), ("created_at", 1))),
    ],
    "ai_investigation_explanations": [
        IndexSpec((("explanation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("session_id", 1))),
    ],
    "ai_evidence_relationships": [
        IndexSpec((("relationship_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1),)),
    ],
    "ai_investigation_summaries": [
        IndexSpec((("summary_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("generated_at", -1))),
    ],
    "ai_recommendations": [
        IndexSpec((("recommendation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("priority", 1))),
    ],
    "forensic_reports": [
        IndexSpec((("report_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("generated_at", -1))),
    ],
    "forensic_report_sections": [
        IndexSpec((("section_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("report_id", 1))),
    ],
    "forensic_report_generations": [
        IndexSpec((("generation_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("report_id", 1))),
    ],
    "forensic_report_integrity": [
        IndexSpec((("integrity_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("report_id", 1))),
    ],
    "forensic_report_reviews": [
        IndexSpec((("review_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("report_id", 1))),
    ],
    "forensic_report_exports": [
        IndexSpec((("export_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("report_id", 1))),
    ],
    "audit_logs": [
        IndexSpec((("log_id", 1),), unique=True),
        IndexSpec((("investigation_id", 1), ("timestamp", -1))),
    ],
    "migration_runs": [IndexSpec((("migration_id", 1),), unique=True)],
}


_URI_CRED_RE = re.compile(r"(mongodb(?:\+srv)?://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)


def redact_mongo_uri(text: str) -> str:
    """Masks username/password in MongoDB URIs for safe logging and error messages."""
    return _URI_CRED_RE.sub(r"\1***:***@", str(text))


def ensure_timestamp_separation(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Ensures observed timestamps and estimated corrected timestamps remain distinct fields."""
    result = dict(doc)
    if "observed_timestamp_utc" in result and "corrected_timestamp_utc" in result:
        # Never overwrite observed_timestamp_utc with corrected_timestamp_utc
        result["timestamp_provenance"] = {
            "observed_preserved": True,
            "has_estimated_correction": result.get("corrected_timestamp_utc") is not None,
        }
    return result
