"""SQLite database initialization, safe schema migrations, and metrics queries.

Provides a zero-external-dependency SQLite foundation using Python's built-in
sqlite3 module with foreign-key enforcement, WAL mode, idempotent schema
migrations (v1 -> v2), and auditable operation logging.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from config.settings import AppSettings, get_settings
from database.models import (
    AI_EVIDENCE_DISTINCTION_LABELS,
    AI_EXPLANATION_REVIEW_STATUS_LABELS,
    AI_QUESTION_CATEGORY_LABELS,
    AI_RECOMMENDATION_PRIORITY_LABELS,
    ANCHOR_TYPE_LABELS,
    BOUNDARY_TYPE_LABELS,
    DEFAULT_CASE_TYPES,
    DEFAULT_KNOWLEDGE_CATEGORIES,
    DRIFT_CLASSIFICATION_LABELS,
    EVIDENCE_CATEGORY_LABELS,
    EXTRACTION_MODULE_LABELS,
    KNOWLEDGE_ACCESS_SCOPE_LABELS,
    KNOWLEDGE_CHAT_MODE_LABELS,
    KNOWLEDGE_DOCUMENT_TYPE_LABELS,
    KNOWLEDGE_INDEX_STATUS_LABELS,
    KNOWLEDGE_VERIFICATION_STATUS_LABELS,
    ML_CLASSIFICATION_LABELS,
    ML_CORRELATION_LABELS,
    ML_REVIEW_STATUS_LABELS,
    NTFS_CLASSIFICATION_LABELS,
    NTFS_REVIEW_STATUS_LABELS,
    NTFS_SEVERITY_LABELS,
    TEMPORAL_ANOMALY_TYPE_LABELS,
    TIMELINE_EVENT_CATEGORY_LABELS,
    TIMELINE_GROUP_TYPE_LABELS,
    TIMELINE_MODE_LABELS,
    TIMELINE_TIMESTAMP_STATUS_LABELS,
    VALID_INVESTIGATION_STATUSES,
    utc_now_iso,
)


EXPECTED_TABLES: Tuple[str, ...] = (
    "schema_migrations",
    "investigations",
    "evidence_files",
    "evidence_verifications",
    "extraction_runs",
    "forensic_events",
    "time_anchors",
    "clock_offset_estimates",
    "anchor_correlations",
    "temporal_analysis_runs",
    "temporal_windows",
    "temporal_boundaries",
    "temporal_anomalies",
    "clock_model_segments",
    "ntfs_analysis_runs",
    "ntfs_detection_findings",
    "ntfs_record_correlations",
    "ntfs_rule_results",
    "ntfs_investigator_reviews",
    "ml_analysis_runs",
    "ml_models",
    "temporal_anomaly_predictions",
    "ml_feature_snapshots",
    "ml_anomaly_explanations",
    "ml_forensic_correlations",
    "timeline_snapshots",
    "timeline_events_cache",
    "knowledge_categories",
    "knowledge_documents",
    "knowledge_chunks",
    "knowledge_index_runs",
    "knowledge_conversations",
    "knowledge_messages",
    "knowledge_retrieval_logs",
    "ai_investigation_sessions",
    "ai_investigation_messages",
    "ai_investigation_explanations",
    "ai_evidence_relationships",
    "ai_investigation_summaries",
    "ai_recommendations",
    "forensic_reports",
    "forensic_report_sections",
    "forensic_report_generations",
    "forensic_report_integrity",
    "forensic_report_reviews",
    "forensic_report_exports",
    "clock_offsets",
    "ntfs_findings",
    "ml_anomalies",
    "rag_documents",
    "explanations",
    "reports",
    "audit_logs",
)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    description TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    case_title TEXT NOT NULL,
    investigator_name TEXT NOT NULL,
    investigator_id TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    case_description TEXT NOT NULL DEFAULT '',
    case_type TEXT NOT NULL DEFAULT 'General Digital Forensics',
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'under_review', 'completed', 'archived')),
    investigation_status TEXT NOT NULL DEFAULT 'open'
        CHECK (investigation_status IN ('open', 'in_progress', 'under_review', 'completed', 'archived')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_files (
    evidence_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    filename TEXT NOT NULL DEFAULT '',
    stored_filename TEXT NOT NULL DEFAULT '',
    stored_path TEXT NOT NULL,
    storage_path TEXT NOT NULL DEFAULT '',
    artifact_type TEXT NOT NULL,
    evidence_type TEXT NOT NULL DEFAULT '',
    evidence_category TEXT NOT NULL DEFAULT '',
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    file_size_bytes INTEGER NOT NULL CHECK (file_size_bytes >= 0),
    file_size INTEGER NOT NULL DEFAULT 0 CHECK (file_size >= 0),
    sha256_hash TEXT NOT NULL,
    is_read_only INTEGER NOT NULL DEFAULT 1 CHECK (is_read_only IN (0, 1)),
    validation_status TEXT NOT NULL DEFAULT 'validated',
    verification_status TEXT NOT NULL DEFAULT 'pending',
    parser_status TEXT NOT NULL DEFAULT 'pending',
    uploaded_at TEXT NOT NULL,
    last_verified_at TEXT,
    last_verified_hash TEXT,
    verification_count INTEGER NOT NULL DEFAULT 0,
    is_duplicate INTEGER NOT NULL DEFAULT 0 CHECK (is_duplicate IN (0, 1)),
    duplicate_of_evidence_id TEXT,
    notes TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_verifications (
    verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    computed_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'MISSING')),
    verified_at TEXT NOT NULL,
    verified_by TEXT NOT NULL DEFAULT 'investigator',
    notes TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS extraction_runs (
    run_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    parser_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed', 'completed_with_warnings', 'failed')),
    events_extracted INTEGER NOT NULL DEFAULT 0,
    records_scanned INTEGER NOT NULL DEFAULT 0,
    warnings_count INTEGER NOT NULL DEFAULT 0,
    errors_count INTEGER NOT NULL DEFAULT 0,
    warnings_json TEXT NOT NULL DEFAULT '[]',
    errors_json TEXT NOT NULL DEFAULT '[]',
    sha256_before TEXT NOT NULL DEFAULT '',
    sha256_after TEXT NOT NULL DEFAULT '',
    integrity_preserved INTEGER NOT NULL DEFAULT 1 CHECK (integrity_preserved IN (0, 1)),
    actor TEXT NOT NULL DEFAULT 'investigator',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_events (
    event_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    extraction_run_id TEXT,
    source_artifact TEXT NOT NULL,
    event_type TEXT NOT NULL,
    object_name TEXT NOT NULL DEFAULT '',
    object_path TEXT NOT NULL DEFAULT '',
    original_timestamp TEXT NOT NULL,
    normalized_utc TEXT NOT NULL,
    normalized_timestamp_utc TEXT NOT NULL DEFAULT '',
    estimated_utc TEXT,
    timezone_info TEXT NOT NULL DEFAULT 'UTC',
    timezone_assumption TEXT NOT NULL DEFAULT 'UTC',
    timestamp_type TEXT NOT NULL,
    extraction_method TEXT NOT NULL,
    source_record_id TEXT NOT NULL DEFAULT '',
    parser_status TEXT NOT NULL DEFAULT 'parsed',
    extraction_status TEXT NOT NULL DEFAULT 'parsed',
    evidence_reference TEXT NOT NULL DEFAULT '',
    raw_payload_json TEXT NOT NULL DEFAULT '{}',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    extracted_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS time_anchors (
    anchor_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT,
    event_id TEXT,
    forensic_event_id TEXT,
    anchor_scope TEXT NOT NULL
        CHECK (anchor_scope IN ('local', 'remote', 'manual_reference')),
    anchoring_classification TEXT NOT NULL
        CHECK (anchoring_classification IN ('anchoring_event', 'non_anchoring_event')),
    anchor_type TEXT NOT NULL DEFAULT 'trusted_third_party_record',
    source_description TEXT NOT NULL DEFAULT '',
    system_timestamp TEXT NOT NULL DEFAULT '',
    system_timestamp_utc TEXT NOT NULL,
    reference_timestamp TEXT NOT NULL DEFAULT '',
    external_timestamp_utc TEXT NOT NULL,
    reference_timezone TEXT NOT NULL DEFAULT 'UTC',
    reference_source TEXT NOT NULL DEFAULT '',
    clock_skew_seconds REAL NOT NULL,
    calculated_offset_seconds REAL,
    estimated_corrected_timestamp TEXT,
    source_name TEXT NOT NULL,
    source_reliability TEXT NOT NULL,
    anchor_reliability TEXT NOT NULL,
    matching_method TEXT NOT NULL DEFAULT '',
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    confidence_score REAL NOT NULL CHECK (confidence_score >= 0.0 AND confidence_score <= 1.0),
    uncertainty_seconds REAL NOT NULL DEFAULT 0.0,
    supporting_evidence_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    explanation_json TEXT NOT NULL DEFAULT '{}',
    detection_status TEXT NOT NULL DEFAULT 'candidate',
    reference_fingerprint TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL DEFAULT '',
    retrieved_at_utc TEXT,
    evidence_reference TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE SET NULL,
    FOREIGN KEY (event_id) REFERENCES forensic_events(event_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS clock_offset_estimates (
    estimate_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    anchor_count INTEGER NOT NULL DEFAULT 0,
    valid_anchor_count INTEGER NOT NULL DEFAULT 0,
    mean_offset_seconds REAL,
    median_offset_seconds REAL,
    min_offset_seconds REAL,
    max_offset_seconds REAL,
    std_dev_seconds REAL,
    offset_variation_seconds REAL,
    weighted_mean_offset_seconds REAL,
    propagated_uncertainty_seconds REAL,
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    has_conflicts INTEGER NOT NULL DEFAULT 0 CHECK (has_conflicts IN (0, 1)),
    outlier_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    computed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS anchor_correlations (
    correlation_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    anchor_id TEXT,
    forensic_event_id TEXT,
    classification TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    matching_tolerance_seconds REAL NOT NULL DEFAULT 300.0,
    time_delta_seconds REAL,
    observed_timestamp_utc TEXT NOT NULL DEFAULT '',
    reference_timestamp_utc TEXT,
    applied_offset_seconds REAL,
    estimated_corrected_timestamp_utc TEXT,
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    uncertainty_seconds REAL,
    supporting_event_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (anchor_id) REFERENCES time_anchors(anchor_id) ON DELETE CASCADE,
    FOREIGN KEY (forensic_event_id) REFERENCES forensic_events(event_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS temporal_analysis_runs (
    run_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    window_duration_seconds REAL NOT NULL,
    overlap_seconds REAL NOT NULL DEFAULT 0.0,
    min_anchor_count INTEGER NOT NULL DEFAULT 2,
    offset_change_threshold_seconds REAL NOT NULL DEFAULT 15.0,
    uncertainty_threshold_seconds REAL NOT NULL DEFAULT 10.0,
    drift_rate_threshold_sec_per_hour REAL NOT NULL DEFAULT 2.0,
    window_count INTEGER NOT NULL DEFAULT 0,
    supported_window_count INTEGER NOT NULL DEFAULT 0,
    boundary_count INTEGER NOT NULL DEFAULT 0,
    anomaly_count INTEGER NOT NULL DEFAULT 0,
    segment_count INTEGER NOT NULL DEFAULT 0,
    drift_classification TEXT NOT NULL DEFAULT 'insufficient_evidence',
    drift_rate_sec_per_hour REAL,
    drift_rate_sec_per_day REAL,
    drift_summary_json TEXT NOT NULL DEFAULT '{}',
    limitations TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'investigator',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS temporal_windows (
    window_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    window_index INTEGER NOT NULL DEFAULT 0,
    window_mode TEXT NOT NULL DEFAULT 'fixed',
    window_start_utc TEXT NOT NULL,
    window_end_utc TEXT NOT NULL,
    window_duration_seconds REAL NOT NULL,
    overlap_seconds REAL NOT NULL DEFAULT 0.0,
    anchor_count INTEGER NOT NULL DEFAULT 0,
    valid_anchor_count INTEGER NOT NULL DEFAULT 0,
    mean_offset_seconds REAL,
    median_offset_seconds REAL,
    weighted_offset_seconds REAL,
    standard_deviation_seconds REAL,
    mad_seconds REAL,
    uncertainty_seconds REAL,
    offset_min_seconds REAL,
    offset_max_seconds REAL,
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    coverage_status TEXT NOT NULL DEFAULT 'insufficient_coverage',
    measurement_basis TEXT NOT NULL DEFAULT 'insufficient',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES temporal_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS temporal_boundaries (
    boundary_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    boundary_type TEXT NOT NULL,
    boundary_start_utc TEXT NOT NULL,
    boundary_end_utc TEXT NOT NULL,
    earliest_possible_time TEXT NOT NULL,
    latest_possible_time TEXT NOT NULL,
    estimated_transition_time TEXT,
    transition_time_uncertainty REAL,
    is_observed_system_event INTEGER NOT NULL DEFAULT 0 CHECK (is_observed_system_event IN (0, 1)),
    previous_offset_seconds REAL,
    next_offset_seconds REAL,
    offset_change_seconds REAL,
    uncertainty_seconds REAL,
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    detection_method TEXT NOT NULL DEFAULT '',
    supporting_event_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    explanation TEXT NOT NULL DEFAULT '',
    explanation_json TEXT NOT NULL DEFAULT '{}',
    limitations TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES temporal_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS temporal_anomalies (
    anomaly_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    anomaly_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    window_id TEXT,
    boundary_id TEXT,
    observed_start_utc TEXT NOT NULL DEFAULT '',
    observed_end_utc TEXT NOT NULL DEFAULT '',
    affected_event_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    observed_value TEXT NOT NULL DEFAULT '',
    expected_value TEXT NOT NULL DEFAULT '',
    threshold_used TEXT NOT NULL DEFAULT '',
    uncertainty_seconds REAL,
    explanation TEXT NOT NULL DEFAULT '',
    explanation_json TEXT NOT NULL DEFAULT '{}',
    alternative_explanations_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    review_status TEXT NOT NULL DEFAULT 'unreviewed',
    review_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES temporal_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (window_id) REFERENCES temporal_windows(window_id) ON DELETE SET NULL,
    FOREIGN KEY (boundary_id) REFERENCES temporal_boundaries(boundary_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS clock_model_segments (
    segment_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    segment_index INTEGER NOT NULL DEFAULT 0,
    segment_start_utc TEXT NOT NULL,
    segment_end_utc TEXT NOT NULL,
    segment_type TEXT NOT NULL,
    base_offset_seconds REAL,
    drift_rate_sec_per_hour REAL,
    drift_rate_sec_per_day REAL,
    reference_epoch_utc TEXT,
    uncertainty_seconds REAL,
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    is_supported INTEGER NOT NULL DEFAULT 0 CHECK (is_supported IN (0, 1)),
    extrapolation_warning TEXT NOT NULL DEFAULT '',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_window_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES temporal_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS clock_offsets (
    offset_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    window_start_utc TEXT NOT NULL,
    window_end_utc TEXT NOT NULL,
    estimated_skew_seconds REAL,
    uncertainty_seconds REAL,
    skew_direction TEXT NOT NULL DEFAULT 'undetermined',
    confidence_level TEXT NOT NULL DEFAULT 'insufficient_evidence',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    clock_change_event_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'undetermined',
    notes TEXT NOT NULL DEFAULT '',
    computed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ntfs_findings (
    finding_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    event_id TEXT,
    object_path TEXT NOT NULL,
    detection_method TEXT NOT NULL,
    indicator_category TEXT NOT NULL
        CHECK (indicator_category IN (
            'direct_indicator',
            'indirect_indicator',
            'suspicious',
            'corroborated',
            'inconclusive',
            'unavailable'
        )),
    si_timestamps_json TEXT NOT NULL DEFAULT '{}',
    fn_timestamps_json TEXT NOT NULL DEFAULT '{}',
    journal_corroboration_json TEXT NOT NULL DEFAULT '{}',
    tunneling_risk TEXT NOT NULL DEFAULT 'none_observed',
    limitations TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (event_id) REFERENCES forensic_events(event_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ntfs_analysis_runs (
    run_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    discrepancy_threshold_seconds REAL NOT NULL DEFAULT 300.0,
    large_discrepancy_threshold_seconds REAL NOT NULL DEFAULT 86400.0,
    tunneling_window_seconds REAL NOT NULL DEFAULT 15.0,
    repeated_metadata_threshold INTEGER NOT NULL DEFAULT 3,
    correlation_tolerance_seconds REAL NOT NULL DEFAULT 300.0,
    mft_records_analyzed INTEGER NOT NULL DEFAULT 0,
    usn_records_analyzed INTEGER NOT NULL DEFAULT 0,
    logfile_records_analyzed INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    strong_indicator_count INTEGER NOT NULL DEFAULT 0,
    correlations_count INTEGER NOT NULL DEFAULT 0,
    artifact_coverage_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    limitations TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'investigator',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ntfs_detection_findings (
    finding_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    classification TEXT NOT NULL
        CHECK (classification IN (
            'no_anomaly_detected',
            'informational_indicator',
            'suspicious_timestamp_pattern',
            'strong_cross_artifact_indicator',
            'insufficient_evidence',
            'analysis_error'
        )),
    severity TEXT NOT NULL DEFAULT 'informational'
        CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    confidence_level TEXT NOT NULL DEFAULT 'insufficient',
    confidence_rationale TEXT NOT NULL DEFAULT '',
    file_name TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    file_reference TEXT NOT NULL DEFAULT '',
    sequence_number TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    finding_fingerprint TEXT NOT NULL DEFAULT '',
    supporting_artifacts_json TEXT NOT NULL DEFAULT '[]',
    supporting_record_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_event_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_boundary_ids_json TEXT NOT NULL DEFAULT '[]',
    timestamps_compared_json TEXT NOT NULL DEFAULT '{}',
    calculated_difference_seconds REAL,
    explanation_json TEXT NOT NULL DEFAULT '{}',
    alternative_explanations_json TEXT NOT NULL DEFAULT '[]',
    limitations TEXT NOT NULL DEFAULT '',
    review_status TEXT NOT NULL DEFAULT 'pending_review'
        CHECK (review_status IN (
            'pending_review',
            'under_review',
            'accepted_indicator',
            'rejected_indicator',
            'inconclusive'
        )),
    reviewer_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES ntfs_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ntfs_record_correlations (
    correlation_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    file_name TEXT NOT NULL DEFAULT '',
    file_reference TEXT NOT NULL DEFAULT '',
    sequence_number TEXT NOT NULL DEFAULT '',
    source_artifact_a TEXT NOT NULL,
    source_record_a TEXT NOT NULL,
    source_artifact_b TEXT NOT NULL,
    source_record_b TEXT NOT NULL,
    correlation_method TEXT NOT NULL,
    time_tolerance_seconds REAL NOT NULL DEFAULT 300.0,
    time_delta_seconds REAL,
    supporting_fields_json TEXT NOT NULL DEFAULT '{}',
    source_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    confidence_level TEXT NOT NULL DEFAULT 'medium',
    confidence_explanation TEXT NOT NULL DEFAULT '',
    limitations TEXT NOT NULL DEFAULT '',
    independent_sources_count INTEGER NOT NULL DEFAULT 2,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES ntfs_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ntfs_rule_results (
    rule_result_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    required_artifacts_json TEXT NOT NULL DEFAULT '[]',
    available_artifacts_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'executed',
    classification TEXT NOT NULL DEFAULT 'no_anomaly_detected',
    records_evaluated INTEGER NOT NULL DEFAULT 0,
    findings_triggered INTEGER NOT NULL DEFAULT 0,
    conditions_summary TEXT NOT NULL DEFAULT '',
    limitations TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES ntfs_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ntfs_investigator_reviews (
    review_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL
        CHECK (new_status IN (
            'pending_review',
            'under_review',
            'accepted_indicator',
            'rejected_indicator',
            'inconclusive'
        )),
    reviewer TEXT NOT NULL DEFAULT 'investigator',
    reason TEXT NOT NULL DEFAULT '',
    reviewed_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES ntfs_detection_findings(finding_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ml_analysis_runs (
    run_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    run_type TEXT NOT NULL CHECK (run_type IN ('training', 'prediction')),
    status TEXT NOT NULL DEFAULT 'completed'
        CHECK (status IN ('completed', 'completed_with_warnings', 'failed')),
    model_id TEXT,
    model_version TEXT NOT NULL DEFAULT '',
    training_run_id TEXT,
    feature_schema_version TEXT NOT NULL DEFAULT 'etaf-ml-v1.0',
    records_analyzed INTEGER NOT NULL DEFAULT 0,
    feature_count INTEGER NOT NULL DEFAULT 0,
    anomalies_detected INTEGER NOT NULL DEFAULT 0,
    high_anomaly_count INTEGER NOT NULL DEFAULT 0,
    unusual_pattern_count INTEGER NOT NULL DEFAULT 0,
    normal_pattern_count INTEGER NOT NULL DEFAULT 0,
    insufficient_coverage_count INTEGER NOT NULL DEFAULT 0,
    prediction_error_count INTEGER NOT NULL DEFAULT 0,
    correlations_count INTEGER NOT NULL DEFAULT 0,
    config_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    limitations TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'investigator',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ml_models (
    model_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    training_run_id TEXT NOT NULL,
    model_version TEXT NOT NULL,
    backend TEXT NOT NULL,
    feature_schema_version TEXT NOT NULL DEFAULT 'etaf-ml-v1.0',
    selected_features_json TEXT NOT NULL DEFAULT '[]',
    config_json TEXT NOT NULL DEFAULT '{}',
    preprocessing_json TEXT NOT NULL DEFAULT '{}',
    baseline_stats_json TEXT NOT NULL DEFAULT '{}',
    training_sample_count INTEGER NOT NULL DEFAULT 0,
    feature_count INTEGER NOT NULL DEFAULT 0,
    artifact_filename TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'trained'
        CHECK (status IN ('trained', 'superseded', 'invalidated')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_by TEXT NOT NULL DEFAULT 'investigator',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (training_run_id) REFERENCES ml_analysis_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS temporal_anomaly_predictions (
    prediction_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    model_version TEXT NOT NULL,
    record_key TEXT NOT NULL,
    primary_event_id TEXT,
    observed_timestamp_utc TEXT NOT NULL DEFAULT '',
    source_artifact TEXT NOT NULL DEFAULT '',
    object_name TEXT NOT NULL DEFAULT '',
    anomaly_score REAL,
    raw_decision_score REAL,
    anomaly_rank INTEGER,
    anomaly_classification TEXT NOT NULL
        CHECK (anomaly_classification IN (
            'normal_pattern',
            'unusual_pattern',
            'high_anomaly_score',
            'insufficient_feature_coverage',
            'prediction_error'
        )),
    feature_coverage_ratio REAL NOT NULL DEFAULT 0.0,
    missing_feature_count INTEGER NOT NULL DEFAULT 0,
    feature_contributions_json TEXT NOT NULL DEFAULT '[]',
    related_event_ids_json TEXT NOT NULL DEFAULT '[]',
    related_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    related_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    related_ntfs_finding_ids_json TEXT NOT NULL DEFAULT '[]',
    review_status TEXT NOT NULL DEFAULT 'pending_review'
        CHECK (review_status IN (
            'pending_review',
            'under_review',
            'accepted_indicator',
            'rejected_indicator',
            'inconclusive'
        )),
    reviewer_name TEXT NOT NULL DEFAULT '',
    reviewer_notes TEXT NOT NULL DEFAULT '',
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES ml_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES ml_models(model_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ml_feature_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    record_key TEXT NOT NULL,
    primary_event_id TEXT,
    feature_schema_version TEXT NOT NULL DEFAULT 'etaf-ml-v1.0',
    observed_timestamp_utc TEXT NOT NULL DEFAULT '',
    feature_values_json TEXT NOT NULL DEFAULT '{}',
    missing_flags_json TEXT NOT NULL DEFAULT '{}',
    feature_coverage_ratio REAL NOT NULL DEFAULT 0.0,
    source_metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES ml_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ml_anomaly_explanations (
    explanation_id TEXT PRIMARY KEY,
    prediction_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    unusual_features_json TEXT NOT NULL DEFAULT '[]',
    baseline_comparison_json TEXT NOT NULL DEFAULT '[]',
    perturbation_sensitivity_json TEXT NOT NULL DEFAULT '[]',
    explanation_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (prediction_id) REFERENCES temporal_anomaly_predictions(prediction_id) ON DELETE CASCADE,
    FOREIGN KEY (run_id) REFERENCES ml_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ml_forensic_correlations (
    correlation_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    prediction_id TEXT,
    correlation_type TEXT NOT NULL
        CHECK (correlation_type IN (
            'ml_supported_by_ntfs',
            'ml_supported_by_clock_behavior',
            'ml_without_rule_support',
            'rule_not_detected_by_ml',
            'conflicting_evidence',
            'insufficient_coverage'
        )),
    ml_classification TEXT NOT NULL DEFAULT 'not_evaluated',
    rule_classification TEXT NOT NULL DEFAULT 'none',
    related_event_ids_json TEXT NOT NULL DEFAULT '[]',
    related_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    related_boundary_ids_json TEXT NOT NULL DEFAULT '[]',
    related_ntfs_finding_ids_json TEXT NOT NULL DEFAULT '[]',
    independent_evidence_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    limitations TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES ml_analysis_runs(run_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (prediction_id) REFERENCES temporal_anomaly_predictions(prediction_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS timeline_snapshots (
    investigation_id TEXT PRIMARY KEY,
    source_fingerprint TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    boundary_count INTEGER NOT NULL DEFAULT 0,
    anomaly_count INTEGER NOT NULL DEFAULT 0,
    correlation_group_count INTEGER NOT NULL DEFAULT 0,
    coverage_json TEXT NOT NULL DEFAULT '{}',
    built_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS timeline_events_cache (
    timeline_event_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_artifact TEXT NOT NULL,
    source_evidence_id TEXT,
    source_record_id TEXT NOT NULL DEFAULT '',
    forensic_event_id TEXT,
    event_type TEXT NOT NULL DEFAULT '',
    event_category TEXT NOT NULL DEFAULT 'system_event',
    object_name TEXT NOT NULL DEFAULT '',
    object_path TEXT NOT NULL DEFAULT '',
    file_reference TEXT NOT NULL DEFAULT '',
    observed_timestamp_utc TEXT,
    estimated_corrected_timestamp_utc TEXT,
    estimated_time_earliest_utc TEXT,
    estimated_time_latest_utc TEXT,
    timestamp_status TEXT NOT NULL DEFAULT 'observed_valid',
    clock_offset_seconds REAL,
    uncertainty_seconds REAL,
    clock_model_segment_id TEXT,
    clock_model_confidence TEXT NOT NULL DEFAULT 'insufficient',
    boundary_period_id TEXT,
    anomaly_classification TEXT NOT NULL DEFAULT 'none',
    ml_classification TEXT NOT NULL DEFAULT 'not_evaluated',
    ntfs_rule_ids_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL DEFAULT 'informational',
    severity_rank INTEGER NOT NULL DEFAULT 0,
    review_status TEXT NOT NULL DEFAULT 'not_applicable',
    is_anomaly INTEGER NOT NULL DEFAULT 0 CHECK (is_anomaly IN (0, 1)),
    is_uncertain INTEGER NOT NULL DEFAULT 0 CHECK (is_uncertain IN (0, 1)),
    supporting_anchor_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_ntfs_finding_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_ml_prediction_ids_json TEXT NOT NULL DEFAULT '[]',
    supporting_boundary_ids_json TEXT NOT NULL DEFAULT '[]',
    explanation_summary TEXT NOT NULL DEFAULT '',
    uncertainty_details_json TEXT NOT NULL DEFAULT '{}',
    source_provenance_json TEXT NOT NULL DEFAULT '{}',
    group_id TEXT NOT NULL DEFAULT '',
    group_type TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (source_evidence_id) REFERENCES evidence_files(evidence_id) ON DELETE SET NULL,
    FOREIGN KEY (forensic_event_id) REFERENCES forensic_events(event_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ml_anomalies (
    anomaly_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    model_name TEXT NOT NULL DEFAULT 'IsolationForest',
    anomaly_score REAL NOT NULL,
    threshold REAL NOT NULL,
    classification TEXT NOT NULL CHECK (classification IN ('normal', 'unusual')),
    feature_values_json TEXT NOT NULL DEFAULT '{}',
    feature_attributions_json TEXT NOT NULL DEFAULT '{}',
    supporting_references_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (event_id) REFERENCES forensic_events(event_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rag_documents (
    document_id TEXT PRIMARY KEY,
    investigation_id TEXT,
    title TEXT NOT NULL,
    source_type TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    indexed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS knowledge_categories (
    category_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    is_system_default INTEGER NOT NULL DEFAULT 0 CHECK (is_system_default IN (0, 1)),
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_documents (
    document_id TEXT PRIMARY KEY,
    document_title TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL DEFAULT '',
    storage_path TEXT NOT NULL DEFAULT '',
    file_format TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'text/plain',
    file_size_bytes INTEGER NOT NULL CHECK (file_size_bytes >= 0),
    author TEXT,
    publisher TEXT,
    source_url TEXT,
    publication_date TEXT,
    document_type TEXT NOT NULL DEFAULT 'uploaded_reference',
    document_version TEXT,
    category_slug TEXT NOT NULL DEFAULT 'digital_forensics_fundamentals',
    reliability_tier INTEGER NOT NULL DEFAULT 5,
    sha256_hash TEXT NOT NULL,
    ingestion_timestamp TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (verification_status IN (
            'unverified', 'pending_review', 'verified_authoritative', 'deprecated', 'rejected'
        )),
    access_scope TEXT NOT NULL DEFAULT 'public_knowledge'
        CHECK (access_scope IN ('public_knowledge', 'investigation_private')),
    investigation_id TEXT,
    index_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (index_status IN ('pending', 'indexed', 'failed', 'deleted')),
    chunk_count INTEGER NOT NULL DEFAULT 0,
    embedding_model TEXT NOT NULL DEFAULT '',
    embedding_model_version TEXT NOT NULL DEFAULT '',
    index_version TEXT NOT NULL DEFAULT '',
    last_indexed_at TEXT,
    extraction_warnings_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    uploaded_by TEXT NOT NULL DEFAULT 'investigator',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS knowledge_chunks (
    chunk_id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL DEFAULT 0,
    document_title TEXT NOT NULL,
    section_title TEXT NOT NULL DEFAULT '',
    page_number INTEGER,
    source_location TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL,
    chunk_text TEXT NOT NULL,
    char_count INTEGER NOT NULL DEFAULT 0,
    token_estimate INTEGER NOT NULL DEFAULT 0,
    access_scope TEXT NOT NULL DEFAULT 'public_knowledge'
        CHECK (access_scope IN ('public_knowledge', 'investigation_private')),
    investigation_id TEXT,
    category_slug TEXT NOT NULL DEFAULT 'digital_forensics_fundamentals',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (document_id) REFERENCES knowledge_documents(document_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS knowledge_index_runs (
    run_id TEXT PRIMARY KEY,
    run_type TEXT NOT NULL DEFAULT 'incremental'
        CHECK (run_type IN ('incremental', 'full_rebuild', 'delete_reindex')),
    status TEXT NOT NULL DEFAULT 'completed'
        CHECK (status IN ('completed', 'completed_with_warnings', 'failed')),
    embedding_model TEXT NOT NULL DEFAULT '',
    embedding_model_version TEXT NOT NULL DEFAULT '',
    embedding_backend TEXT NOT NULL DEFAULT '',
    vector_dimension INTEGER NOT NULL DEFAULT 384,
    vector_backend TEXT NOT NULL DEFAULT '',
    index_version TEXT NOT NULL DEFAULT '',
    documents_processed INTEGER NOT NULL DEFAULT 0,
    chunks_indexed INTEGER NOT NULL DEFAULT 0,
    index_sha256 TEXT NOT NULL DEFAULT '',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    error_message TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'investigator',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_conversations (
    conversation_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'general' CHECK (mode IN ('general', 'investigation')),
    investigation_id TEXT,
    external_ai_authorized INTEGER NOT NULL DEFAULT 0 CHECK (external_ai_authorized IN (0, 1)),
    investigation_context_authorized INTEGER NOT NULL DEFAULT 0
        CHECK (investigation_context_authorized IN (0, 1)),
    created_by TEXT NOT NULL DEFAULT 'investigator',
    message_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS knowledge_messages (
    message_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'general' CHECK (mode IN ('general', 'investigation')),
    investigation_id TEXT,
    generation_mode TEXT NOT NULL DEFAULT 'retrieval_only',
    model_used TEXT NOT NULL DEFAULT '',
    insufficient_context INTEGER NOT NULL DEFAULT 0 CHECK (insufficient_context IN (0, 1)),
    has_conflicting_sources INTEGER NOT NULL DEFAULT 0 CHECK (has_conflicting_sources IN (0, 1)),
    citations_json TEXT NOT NULL DEFAULT '[]',
    retrieved_chunks_json TEXT NOT NULL DEFAULT '[]',
    verification_summary_json TEXT NOT NULL DEFAULT '{}',
    privacy_flags_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES knowledge_conversations(conversation_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS knowledge_retrieval_logs (
    retrieval_id TEXT PRIMARY KEY,
    conversation_id TEXT,
    message_id TEXT,
    investigation_id TEXT,
    mode TEXT NOT NULL DEFAULT 'general',
    query_text TEXT NOT NULL,
    top_k INTEGER NOT NULL DEFAULT 5,
    similarity_threshold REAL NOT NULL DEFAULT 0.18,
    filters_json TEXT NOT NULL DEFAULT '{}',
    retrieved_chunk_ids_json TEXT NOT NULL DEFAULT '[]',
    retrieved_document_ids_json TEXT NOT NULL DEFAULT '[]',
    top_similarity REAL,
    insufficient_context INTEGER NOT NULL DEFAULT 0 CHECK (insufficient_context IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES knowledge_conversations(conversation_id) ON DELETE SET NULL,
    FOREIGN KEY (message_id) REFERENCES knowledge_messages(message_id) ON DELETE SET NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_investigation_sessions (
    session_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    title TEXT NOT NULL,
    external_ai_authorized INTEGER NOT NULL DEFAULT 0 CHECK (external_ai_authorized IN (0, 1)),
    message_count INTEGER NOT NULL DEFAULT 0,
    summary_text TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'investigator',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_investigation_explanations (
    explanation_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    session_id TEXT,
    message_id TEXT,
    question_text TEXT NOT NULL DEFAULT '',
    question_category TEXT NOT NULL DEFAULT 'investigation_summary',
    generation_mode TEXT NOT NULL DEFAULT 'local_grounded',
    model_used TEXT NOT NULL DEFAULT '',
    insufficient_evidence INTEGER NOT NULL DEFAULT 0 CHECK (insufficient_evidence IN (0, 1)),
    source_record_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    explanation_structure_json TEXT NOT NULL DEFAULT '{}',
    knowledge_citations_json TEXT NOT NULL DEFAULT '[]',
    verification_report_json TEXT NOT NULL DEFAULT '{}',
    limitations_json TEXT NOT NULL DEFAULT '[]',
    review_status TEXT NOT NULL DEFAULT 'pending_review'
        CHECK (review_status IN ('pending_review', 'accepted', 'rejected', 'inconclusive')),
    reviewer_name TEXT NOT NULL DEFAULT '',
    reviewer_notes TEXT NOT NULL DEFAULT '',
    reviewed_at TEXT,
    review_history_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (session_id) REFERENCES ai_investigation_sessions(session_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ai_investigation_messages (
    message_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content TEXT NOT NULL,
    question_category TEXT NOT NULL DEFAULT 'investigation_summary',
    explanation_id TEXT,
    generation_mode TEXT NOT NULL DEFAULT 'local_grounded',
    model_used TEXT NOT NULL DEFAULT '',
    insufficient_evidence INTEGER NOT NULL DEFAULT 0 CHECK (insufficient_evidence IN (0, 1)),
    source_record_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    knowledge_citations_json TEXT NOT NULL DEFAULT '[]',
    limitations_json TEXT NOT NULL DEFAULT '[]',
    privacy_flags_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES ai_investigation_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (explanation_id) REFERENCES ai_investigation_explanations(explanation_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ai_evidence_relationships (
    relationship_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    explanation_id TEXT,
    relationship_type TEXT NOT NULL DEFAULT 'supporting_independent',
    correlation_basis TEXT NOT NULL DEFAULT 'identifier',
    source_module_a TEXT NOT NULL DEFAULT '',
    source_record_id_a TEXT NOT NULL DEFAULT '',
    source_module_b TEXT NOT NULL DEFAULT '',
    source_record_id_b TEXT NOT NULL DEFAULT '',
    evidence_distinction TEXT NOT NULL DEFAULT 'correlated_evidence',
    independent_sources_count INTEGER NOT NULL DEFAULT 1,
    duplicate_suppressed_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    limitations TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (explanation_id) REFERENCES ai_investigation_explanations(explanation_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS ai_investigation_summaries (
    summary_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    overview_json TEXT NOT NULL DEFAULT '{}',
    completed_modules_json TEXT NOT NULL DEFAULT '[]',
    pending_modules_json TEXT NOT NULL DEFAULT '[]',
    summary_sections_json TEXT NOT NULL DEFAULT '{}',
    source_record_ids_json TEXT NOT NULL DEFAULT '[]',
    limitations_json TEXT NOT NULL DEFAULT '[]',
    model_used TEXT NOT NULL DEFAULT 'local_deterministic_aggregator',
    created_by TEXT NOT NULL DEFAULT 'investigator',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_recommendations (
    recommendation_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    explanation_id TEXT,
    gap_code TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('high', 'medium', 'low')),
    title TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    suggested_action TEXT NOT NULL DEFAULT '',
    supporting_record_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'completed', 'dismissed')),
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (explanation_id) REFERENCES ai_investigation_explanations(explanation_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS explanations (
    explanation_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    event_id TEXT,
    finding_summary TEXT NOT NULL,
    detected_inconsistency TEXT NOT NULL DEFAULT '',
    detection_method TEXT NOT NULL DEFAULT '',
    evidence_source TEXT NOT NULL DEFAULT '',
    supporting_timestamps_json TEXT NOT NULL DEFAULT '{}',
    clock_offset_summary TEXT NOT NULL DEFAULT '',
    ml_anomaly_score REAL,
    rag_explanation TEXT NOT NULL DEFAULT '',
    confidence_level TEXT NOT NULL DEFAULT 'preliminary',
    alternative_explanations TEXT NOT NULL DEFAULT '',
    limitations TEXT NOT NULL DEFAULT '',
    verification_steps TEXT NOT NULL DEFAULT '',
    citations_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    FOREIGN KEY (event_id) REFERENCES forensic_events(event_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    report_format TEXT NOT NULL CHECK (report_format IN ('pdf', 'csv', 'json')),
    output_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    generated_by TEXT NOT NULL DEFAULT 'investigator',
    generated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_reports (
    report_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    version_number INTEGER NOT NULL CHECK (version_number >= 1),
    report_title TEXT NOT NULL,
    report_status TEXT NOT NULL DEFAULT 'generated'
        CHECK (report_status IN ('draft', 'generated', 'verified', 'under_review', 'reviewed', 'tampered', 'failed')),
    primary_format TEXT NOT NULL DEFAULT 'pdf' CHECK (primary_format IN ('pdf', 'html', 'csv')),
    selected_sections_json TEXT NOT NULL DEFAULT '[]',
    missing_sections_json TEXT NOT NULL DEFAULT '[]',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    validation_summary_json TEXT NOT NULL DEFAULT '{}',
    source_record_refs_json TEXT NOT NULL DEFAULT '{}',
    report_payload_json TEXT NOT NULL DEFAULT '{}',
    sha256_hash TEXT NOT NULL DEFAULT '',
    review_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending', 'accepted', 'rejected', 'inconclusive', 'needs_corroboration')),
    generated_by TEXT NOT NULL DEFAULT 'investigator',
    generated_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    UNIQUE (investigation_id, version_number)
);

CREATE TABLE IF NOT EXISTS forensic_report_sections (
    section_record_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    section_key TEXT NOT NULL,
    section_title TEXT NOT NULL,
    section_order INTEGER NOT NULL DEFAULT 1,
    is_included INTEGER NOT NULL DEFAULT 1 CHECK (is_included IN (0, 1)),
    availability_status TEXT NOT NULL DEFAULT 'available'
        CHECK (availability_status IN ('available', 'partial', 'missing', 'not_verified')),
    record_count INTEGER NOT NULL DEFAULT 0,
    warnings_json TEXT NOT NULL DEFAULT '[]',
    content_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (report_id) REFERENCES forensic_reports(report_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_report_generations (
    generation_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    version_number INTEGER NOT NULL CHECK (version_number >= 1),
    requested_formats_json TEXT NOT NULL DEFAULT '[]',
    generation_status TEXT NOT NULL DEFAULT 'completed'
        CHECK (generation_status IN ('started', 'completed', 'failed')),
    validation_status TEXT NOT NULL DEFAULT 'passed'
        CHECK (validation_status IN ('passed', 'passed_with_warnings', 'failed')),
    error_message TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    generated_by TEXT NOT NULL DEFAULT 'investigator',
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    FOREIGN KEY (report_id) REFERENCES forensic_reports(report_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_report_integrity (
    integrity_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    export_id TEXT NOT NULL DEFAULT '',
    export_format TEXT NOT NULL CHECK (export_format IN ('pdf', 'html', 'csv')),
    expected_sha256 TEXT NOT NULL,
    observed_sha256 TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'NOT VERIFIED'
        CHECK (verification_status IN ('PASS', 'FAIL', 'MISSING', 'NOT VERIFIED')),
    tamper_detected INTEGER NOT NULL DEFAULT 0 CHECK (tamper_detected IN (0, 1)),
    verified_by TEXT NOT NULL DEFAULT 'system',
    verified_at TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (report_id) REFERENCES forensic_reports(report_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_report_reviews (
    review_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    review_status TEXT NOT NULL
        CHECK (review_status IN ('pending', 'accepted', 'rejected', 'inconclusive', 'needs_corroboration')),
    reviewer_name TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    accepted_findings_json TEXT NOT NULL DEFAULT '[]',
    rejected_findings_json TEXT NOT NULL DEFAULT '[]',
    inconclusive_findings_json TEXT NOT NULL DEFAULT '[]',
    reviewed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (report_id) REFERENCES forensic_reports(report_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS forensic_report_exports (
    export_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    export_format TEXT NOT NULL CHECK (export_format IN ('pdf', 'html', 'csv')),
    csv_section TEXT NOT NULL DEFAULT '',
    safe_filename TEXT NOT NULL,
    relative_storage_key TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (file_size_bytes >= 0),
    sha256_hash TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'investigator',
    created_at TEXT NOT NULL,
    FOREIGN KEY (report_id) REFERENCES forensic_reports(report_id) ON DELETE CASCADE,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT,
    action TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system',
    module TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    timestamp TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_investigation ON evidence_files(investigation_id);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence_files(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_events_investigation_utc ON forensic_events(investigation_id, normalized_utc);
CREATE INDEX IF NOT EXISTS idx_events_evidence ON forensic_events(evidence_id);
CREATE INDEX IF NOT EXISTS idx_anchors_investigation ON time_anchors(investigation_id);
CREATE INDEX IF NOT EXISTS idx_ntfs_investigation ON ntfs_findings(investigation_id);
CREATE INDEX IF NOT EXISTS idx_ml_investigation ON ml_anomalies(investigation_id, classification);
CREATE INDEX IF NOT EXISTS idx_audit_investigation ON audit_logs(investigation_id, created_at);
"""


class DatabaseManager:
    """Manages SQLite connections, safe schema migrations, and forensic queries."""

    def __init__(self, db_path: Path, schema_version: int = 12) -> None:
        self.db_path = Path(db_path)
        self.schema_version = schema_version

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yields a configured SQLite connection with automatic transaction handling."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(row["name"]) for row in rows}

    def _apply_safe_v2_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 2 columns to pre-existing Phase 1 tables without data loss."""
        inv_cols = self._table_columns(conn, "investigations")
        if "case_description" not in inv_cols:
            conn.execute("ALTER TABLE investigations ADD COLUMN case_description TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE investigations SET case_description = description WHERE case_description = ''")
        if "case_type" not in inv_cols:
            conn.execute(
                "ALTER TABLE investigations ADD COLUMN case_type TEXT NOT NULL DEFAULT 'General Digital Forensics'"
            )
        if "investigation_status" not in inv_cols:
            conn.execute(
                "ALTER TABLE investigations ADD COLUMN investigation_status TEXT NOT NULL DEFAULT 'open'"
            )
            conn.execute("UPDATE investigations SET investigation_status = status")

        audit_cols = self._table_columns(conn, "audit_logs")
        if "description" not in audit_cols:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN description TEXT NOT NULL DEFAULT ''")
        if "timestamp" not in audit_cols:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN timestamp TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE audit_logs SET timestamp = created_at WHERE timestamp = ''")

        ev_cols = self._table_columns(conn, "evidence_files")
        if "filename" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN filename TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE evidence_files SET filename = original_filename WHERE filename = ''")
        if "evidence_type" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN evidence_type TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE evidence_files SET evidence_type = artifact_type WHERE evidence_type = ''")
        if "file_size" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN file_size INTEGER NOT NULL DEFAULT 0")
            conn.execute("UPDATE evidence_files SET file_size = file_size_bytes WHERE file_size = 0")
        if "verification_status" not in ev_cols:
            conn.execute(
                "ALTER TABLE evidence_files ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'pending'"
            )
            conn.execute(
                "UPDATE evidence_files SET verification_status = validation_status WHERE verification_status = 'pending'"
            )

        conn.execute("CREATE INDEX IF NOT EXISTS idx_investigations_status ON investigations(investigation_status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at)")

    def _apply_safe_v3_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 3 evidence storage, MIME, and verification tracking columns."""
        ev_cols = self._table_columns(conn, "evidence_files")
        if "stored_filename" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN stored_filename TEXT NOT NULL DEFAULT ''")
        if "storage_path" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN storage_path TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE evidence_files SET storage_path = stored_path WHERE storage_path = ''")
        if "evidence_category" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN evidence_category TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE evidence_files SET evidence_category = artifact_type WHERE evidence_category = ''")
        if "mime_type" not in ev_cols:
            conn.execute(
                "ALTER TABLE evidence_files ADD COLUMN mime_type TEXT NOT NULL DEFAULT 'application/octet-stream'"
            )
        if "last_verified_at" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN last_verified_at TEXT")
        if "last_verified_hash" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN last_verified_hash TEXT")
        if "verification_count" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN verification_count INTEGER NOT NULL DEFAULT 0")
        if "is_duplicate" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN is_duplicate INTEGER NOT NULL DEFAULT 0")
        if "duplicate_of_evidence_id" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN duplicate_of_evidence_id TEXT")
        if "notes" not in ev_cols:
            conn.execute("ALTER TABLE evidence_files ADD COLUMN notes TEXT NOT NULL DEFAULT ''")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_category ON evidence_files(evidence_category)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_verification ON evidence_files(verification_status)")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_verifications_evidence ON evidence_verifications(evidence_id, verified_at)"
        )

    def _apply_safe_v4_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 4 unified forensic_events fields and extraction indexes."""
        fe_cols = self._table_columns(conn, "forensic_events")
        if "extraction_run_id" not in fe_cols:
            conn.execute("ALTER TABLE forensic_events ADD COLUMN extraction_run_id TEXT")
        if "object_name" not in fe_cols:
            conn.execute("ALTER TABLE forensic_events ADD COLUMN object_name TEXT NOT NULL DEFAULT ''")
        if "normalized_timestamp_utc" not in fe_cols:
            conn.execute(
                "ALTER TABLE forensic_events ADD COLUMN normalized_timestamp_utc TEXT NOT NULL DEFAULT ''"
            )
            conn.execute(
                "UPDATE forensic_events SET normalized_timestamp_utc = normalized_utc WHERE normalized_timestamp_utc = ''"
            )
        if "timezone_assumption" not in fe_cols:
            conn.execute(
                "ALTER TABLE forensic_events ADD COLUMN timezone_assumption TEXT NOT NULL DEFAULT 'UTC'"
            )
            conn.execute(
                "UPDATE forensic_events SET timezone_assumption = timezone_info WHERE timezone_assumption = 'UTC'"
            )
        if "source_record_id" not in fe_cols:
            conn.execute("ALTER TABLE forensic_events ADD COLUMN source_record_id TEXT NOT NULL DEFAULT ''")
        if "extraction_status" not in fe_cols:
            conn.execute(
                "ALTER TABLE forensic_events ADD COLUMN extraction_status TEXT NOT NULL DEFAULT 'parsed'"
            )
            conn.execute(
                "UPDATE forensic_events SET extraction_status = parser_status WHERE extraction_status = 'parsed'"
            )
        if "metadata_json" not in fe_cols:
            conn.execute("ALTER TABLE forensic_events ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'")
            conn.execute(
                "UPDATE forensic_events SET metadata_json = raw_payload_json WHERE metadata_json = '{}'"
            )
        if "extracted_at" not in fe_cols:
            conn.execute("ALTER TABLE forensic_events ADD COLUMN extracted_at TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE forensic_events SET extracted_at = created_at WHERE extracted_at = ''")

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_source_type ON forensic_events(investigation_id, source_artifact, event_type)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_normalized_ts ON forensic_events(normalized_timestamp_utc)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_run ON forensic_events(extraction_run_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_runs_investigation ON extraction_runs(investigation_id, completed_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_runs_evidence ON extraction_runs(evidence_id, completed_at)"
        )

    def _apply_safe_v5_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 5 time-anchor provenance, offset, and correlation columns/indexes."""
        ta_cols = self._table_columns(conn, "time_anchors")
        additions = [
            ("forensic_event_id", "TEXT"),
            ("anchor_type", "TEXT NOT NULL DEFAULT 'trusted_third_party_record'"),
            ("source_description", "TEXT NOT NULL DEFAULT ''"),
            ("system_timestamp", "TEXT NOT NULL DEFAULT ''"),
            ("reference_timestamp", "TEXT NOT NULL DEFAULT ''"),
            ("reference_timezone", "TEXT NOT NULL DEFAULT 'UTC'"),
            ("reference_source", "TEXT NOT NULL DEFAULT ''"),
            ("calculated_offset_seconds", "REAL"),
            ("estimated_corrected_timestamp", "TEXT"),
            ("matching_method", "TEXT NOT NULL DEFAULT ''"),
            ("confidence_level", "TEXT NOT NULL DEFAULT 'insufficient'"),
            ("uncertainty_seconds", "REAL NOT NULL DEFAULT 0.0"),
            ("supporting_evidence_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("limitations", "TEXT NOT NULL DEFAULT ''"),
            ("explanation_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("detection_status", "TEXT NOT NULL DEFAULT 'candidate'"),
            ("reference_fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ]
        for col_name, col_def in additions:
            if col_name not in ta_cols:
                conn.execute(f"ALTER TABLE time_anchors ADD COLUMN {col_name} {col_def}")

        conn.execute(
            "UPDATE time_anchors SET forensic_event_id = event_id WHERE forensic_event_id IS NULL AND event_id IS NOT NULL"
        )
        conn.execute(
            "UPDATE time_anchors SET system_timestamp = system_timestamp_utc WHERE system_timestamp = ''"
        )
        conn.execute(
            "UPDATE time_anchors SET reference_timestamp = external_timestamp_utc WHERE reference_timestamp = ''"
        )
        conn.execute(
            "UPDATE time_anchors SET reference_source = source_name WHERE reference_source = ''"
        )

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_anchors_type_status ON time_anchors(investigation_id, anchor_type, detection_status)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_anchors_fingerprint ON time_anchors(investigation_id, reference_fingerprint)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_offset_estimates_inv ON clock_offset_estimates(investigation_id, computed_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_correlations_inv_cls ON anchor_correlations(investigation_id, classification)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_correlations_anchor ON anchor_correlations(anchor_id)"
        )

    def _apply_safe_v6_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 6 indexes for windowed offset, boundary, anomaly, and clock model tables."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_temporal_runs_inv ON temporal_analysis_runs(investigation_id, completed_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_temporal_windows_run ON temporal_windows(investigation_id, run_id, window_index)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_temporal_boundaries_run ON temporal_boundaries(investigation_id, run_id, boundary_start_utc)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_temporal_anomalies_run ON temporal_anomalies(investigation_id, run_id, anomaly_type, severity)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_clock_segments_run ON clock_model_segments(investigation_id, run_id, segment_index)"
        )

    def _apply_safe_v7_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 7 indexes for NTFS manipulation detection, correlations, rules, and reviews."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_runs_inv ON ntfs_analysis_runs(investigation_id, completed_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_det_findings_run ON ntfs_detection_findings(investigation_id, run_id, rule_id, severity)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_det_findings_cls ON ntfs_detection_findings(investigation_id, classification, review_status)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_det_findings_fp ON ntfs_detection_findings(investigation_id, run_id, finding_fingerprint)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_corr_run ON ntfs_record_correlations(investigation_id, run_id, file_reference)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_rules_run ON ntfs_rule_results(investigation_id, run_id, rule_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ntfs_reviews_finding ON ntfs_investigator_reviews(finding_id, reviewed_at)"
        )

    def _apply_safe_v8_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 8 indexes for Isolation Forest models, runs, predictions, snapshots, explanations, and correlations."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_runs_inv ON ml_analysis_runs(investigation_id, run_type, completed_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_models_inv ON ml_models(investigation_id, is_active, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_preds_run ON temporal_anomaly_predictions(investigation_id, run_id, anomaly_classification)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_preds_rank ON temporal_anomaly_predictions(investigation_id, run_id, anomaly_rank)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_snapshots_run ON ml_feature_snapshots(investigation_id, run_id, record_key)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_expl_pred ON ml_anomaly_explanations(prediction_id, investigation_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ml_corr_run ON ml_forensic_correlations(investigation_id, run_id, correlation_type)"
        )

    def _apply_safe_v9_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely adds Phase 9 reproducible timeline cache indexes without duplicating evidence."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_obs ON timeline_events_cache(investigation_id, observed_timestamp_utc)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_est ON timeline_events_cache(investigation_id, estimated_corrected_timestamp_utc)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_cat_src ON timeline_events_cache(investigation_id, event_category, source_artifact)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_sev_anom ON timeline_events_cache(investigation_id, is_anomaly, severity_rank)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_evid ON timeline_events_cache(investigation_id, source_evidence_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_fref ON timeline_events_cache(investigation_id, file_reference)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_feid ON timeline_events_cache(investigation_id, forensic_event_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tl_inv_group ON timeline_events_cache(investigation_id, group_id)"
        )

    def _apply_safe_v10_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely ensures Phase 10 RAG knowledge tables, indexes, and 15 forensic domains."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kdoc_scope_inv ON knowledge_documents(access_scope, investigation_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kdoc_cat_status ON knowledge_documents(category_slug, index_status)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kdoc_sha256 ON knowledge_documents(sha256_hash)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kchunk_doc_idx ON knowledge_chunks(document_id, chunk_index)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kchunk_scope_inv ON knowledge_chunks(access_scope, investigation_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kchunk_cat ON knowledge_chunks(category_slug)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kconv_mode_inv ON knowledge_conversations(mode, investigation_id, updated_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kmsg_conv_created ON knowledge_messages(conversation_id, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kret_conv_created ON knowledge_retrieval_logs(conversation_id, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_kidx_started ON knowledge_index_runs(started_at)"
        )

        now = utc_now_iso()
        for idx, cat in enumerate(DEFAULT_KNOWLEDGE_CATEGORIES, start=1):
            conn.execute(
                """
                INSERT OR IGNORE INTO knowledge_categories (
                    category_id, slug, name, description, is_system_default, created_by, created_at
                ) VALUES (?, ?, ?, ?, 1, 'system', ?)
                """,
                (
                    f"KCAT-SYS-{idx:02d}",
                    cat["slug"],
                    cat["name"],
                    cat["description"],
                    now,
                ),
            )

    def _apply_safe_v11_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely ensures Phase 11 Explainable Investigation AI tables and performance indexes."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_sess_inv_upd ON ai_investigation_sessions(investigation_id, updated_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_msg_sess_crt ON ai_investigation_messages(session_id, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_msg_inv ON ai_investigation_messages(investigation_id, question_category)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_expl_inv_rev ON ai_investigation_explanations(investigation_id, review_status, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_expl_sess ON ai_investigation_explanations(session_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_rel_inv_type ON ai_evidence_relationships(investigation_id, relationship_type)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_sum_inv_crt ON ai_investigation_summaries(investigation_id, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_rec_inv_prio ON ai_recommendations(investigation_id, priority, status)"
        )

    def _apply_safe_v12_migrations(self, conn: sqlite3.Connection) -> None:
        """Safely ensures Phase 12 Automated Forensic Report Generation tables and indexes."""
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_fr_inv_ver ON forensic_reports(investigation_id, version_number DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_fr_inv_status ON forensic_reports(investigation_id, report_status, generated_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_frs_rep_ord ON forensic_report_sections(report_id, section_order)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_frg_rep_time ON forensic_report_generations(report_id, completed_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_fri_rep_time ON forensic_report_integrity(report_id, verified_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_frr_rep_time ON forensic_report_reviews(report_id, reviewed_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_fre_rep_fmt ON forensic_report_exports(report_id, export_format, csv_section)"
        )

    def initialize(self) -> Dict[str, Any]:
        """Creates core tables, runs safe migrations idempotently, and tracks schema version."""
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            self._apply_safe_v2_migrations(conn)
            self._apply_safe_v3_migrations(conn)
            self._apply_safe_v4_migrations(conn)
            self._apply_safe_v5_migrations(conn)
            self._apply_safe_v6_migrations(conn)
            self._apply_safe_v7_migrations(conn)
            self._apply_safe_v8_migrations(conn)
            self._apply_safe_v9_migrations(conn)
            self._apply_safe_v10_migrations(conn)
            self._apply_safe_v11_migrations(conn)
            self._apply_safe_v12_migrations(conn)

            existing = conn.execute(
                "SELECT version FROM schema_migrations WHERE version = ?",
                (self.schema_version,),
            ).fetchone()
            migrated = False
            now = utc_now_iso()
            if existing is None:
                if self.schema_version == 1:
                    desc = "Phase 1 baseline forensic relational schema"
                    action = "database_initialized"
                elif self.schema_version == 2:
                    desc = "Phase 2 investigation management, audit log, and evidence registry schema"
                    action = "schema_migrated_v2"
                elif self.schema_version == 3:
                    desc = "Phase 3 evidence upload, integrity verification history, and read-only custody schema"
                    action = "schema_migrated_v3"
                elif self.schema_version == 4:
                    desc = "Phase 4 automated artifact extraction, extraction runs, and unified event normalization schema"
                    action = "schema_migrated_v4"
                elif self.schema_version == 5:
                    desc = "Phase 5 time-anchor identification, clock offset estimates, and anchor correlation schema"
                    action = "schema_migrated_v5"
                elif self.schema_version == 6:
                    desc = "Phase 6 windowed clock offset, temporal boundary, anomaly, and piecewise clock model schema"
                    action = "schema_migrated_v6"
                elif self.schema_version == 7:
                    desc = "Phase 7 advanced NTFS timestamp manipulation detection, cross-artifact correlation, and investigator review schema"
                    action = "schema_migrated_v7"
                elif self.schema_version == 8:
                    desc = "Phase 8 Isolation Forest temporal anomaly detection, feature snapshots, explanations, and cross-module correlation schema"
                    action = "schema_migrated_v8"
                elif self.schema_version == 9:
                    desc = "Phase 9 unified interactive forensic timeline reproducible snapshot and indexed event cache schema"
                    action = "schema_migrated_v9"
                elif self.schema_version == 10:
                    desc = (
                        "Phase 10 Retrieval-Augmented Generation (RAG) forensic knowledge base, "
                        "chunking, indexing, citations, and isolated conversation schema"
                    )
                    action = "schema_migrated_v10"
                elif self.schema_version == 11:
                    desc = (
                        "Phase 11 Explainable AI-Assisted Digital Forensic Investigation sessions, "
                        "messages, explanations, evidence relationships, summaries, and recommendations schema"
                    )
                    action = "schema_migrated_v11"
                else:
                    desc = (
                        "Phase 12 Automated Forensic Report Generation, versioned exports, "
                        "SHA-256 integrity verification, and investigator review schema"
                    )
                    action = f"schema_migrated_v{self.schema_version}"
                conn.execute(
                    """
                    INSERT INTO schema_migrations (version, description, applied_at)
                    VALUES (?, ?, ?)
                    """,
                    (self.schema_version, desc, now),
                )
                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        investigation_id, action, description, actor, module, details_json, timestamp, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        None,
                        action,
                        desc,
                        "system",
                        "database.db",
                        json.dumps({"schema_version": self.schema_version}),
                        now,
                        now,
                    ),
                )
                migrated = True

            tables = self._list_tables(conn)
            return {
                "db_path": str(self.db_path),
                "schema_version": self.schema_version,
                "newly_migrated": migrated,
                "table_count": len(tables),
                "tables": tables,
            }

    @staticmethod
    def _list_tables(conn: sqlite3.Connection) -> List[str]:
        rows = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name ASC
            """
        ).fetchall()
        return [str(row["name"]) for row in rows]

    def record_audit_event(
        self,
        action: str,
        module: str,
        actor: str = "system",
        investigation_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        description: str = "",
    ) -> int:
        """Persists an auditable system or investigator operation."""
        now = utc_now_iso()
        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    investigation_id, action, description, actor, module, details_json, timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    action,
                    description,
                    actor,
                    module,
                    json.dumps(details or {}, sort_keys=True),
                    now,
                    now,
                ),
            )
            return int(cursor.lastrowid or 0)

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        """Calculates live investigation and pipeline statistics from SQLite."""
        self.initialize()
        with self.connect() as conn:
            def _count(query: str, params: Tuple[Any, ...] = ()) -> int:
                row = conn.execute(query, params).fetchone()
                return int(row[0]) if row else 0

            tables = self._list_tables(conn)
            recent_investigations = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT
                        i.investigation_id,
                        i.case_title,
                        i.investigator_name,
                        i.case_type,
                        i.case_description,
                        i.investigation_status,
                        i.status,
                        i.created_at,
                        i.updated_at,
                        (SELECT COUNT(*) FROM evidence_files e WHERE e.investigation_id = i.investigation_id)
                            AS evidence_count
                    FROM investigations i
                    ORDER BY i.updated_at DESC
                    LIMIT 10
                    """
                ).fetchall()
            ]
            recent_activity = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT
                        log_id,
                        investigation_id,
                        action,
                        description,
                        actor,
                        module,
                        details_json,
                        COALESCE(NULLIF(timestamp, ''), created_at) AS timestamp,
                        created_at
                    FROM audit_logs
                    ORDER BY log_id DESC
                    LIMIT 12
                    """
                ).fetchall()
            ]
            status_rows = conn.execute(
                """
                SELECT investigation_status, COUNT(*) AS cnt
                FROM investigations
                GROUP BY investigation_status
                """
            ).fetchall()
            status_breakdown = {s: 0 for s in VALID_INVESTIGATION_STATUSES}
            for row in status_rows:
                key = str(row["investigation_status"])
                status_breakdown[key] = int(row["cnt"])

            migration_row = conn.execute(
                "SELECT version, description, applied_at FROM schema_migrations ORDER BY version DESC LIMIT 1"
            ).fetchone()

            return {
                "counts": {
                    "total_investigations": _count("SELECT COUNT(*) FROM investigations"),
                    "uploaded_evidence_files": _count("SELECT COUNT(*) FROM evidence_files"),
                    "verified_evidence_files": _count(
                        "SELECT COUNT(*) FROM evidence_files WHERE verification_status = 'verified'"
                    ),
                    "integrity_failures": _count(
                        "SELECT COUNT(*) FROM evidence_files WHERE verification_status IN ('failed', 'missing')"
                    ),
                    "extracted_forensic_events": _count("SELECT COUNT(*) FROM forensic_events"),
                    "identified_time_anchors": _count("SELECT COUNT(*) FROM time_anchors"),
                    "temporal_windows": _count("SELECT COUNT(*) FROM temporal_windows"),
                    "temporal_boundaries": _count("SELECT COUNT(*) FROM temporal_boundaries"),
                    "temporal_anomalies": _count("SELECT COUNT(*) FROM temporal_anomalies"),
                    "detected_anomalies": (
                        _count("SELECT COUNT(*) FROM ml_anomalies WHERE classification = 'unusual'")
                        + _count("SELECT COUNT(*) FROM temporal_anomalies")
                        + _count(
                            """
                            SELECT COUNT(*) FROM temporal_anomaly_predictions
                            WHERE anomaly_classification IN ('unusual_pattern', 'high_anomaly_score')
                            """
                        )
                    ),
                    "manipulation_indicators": (
                        _count(
                            """
                            SELECT COUNT(*) FROM ntfs_findings
                            WHERE indicator_category IN (
                                'direct_indicator', 'indirect_indicator', 'suspicious', 'corroborated'
                            )
                            """
                        )
                        + _count(
                            """
                            SELECT COUNT(*) FROM ntfs_detection_findings
                            WHERE classification IN (
                                'suspicious_timestamp_pattern', 'strong_cross_artifact_indicator'
                            )
                            """
                        )
                    ),
                    "ntfs_analysis_runs": _count("SELECT COUNT(*) FROM ntfs_analysis_runs"),
                    "ntfs_detection_findings": _count("SELECT COUNT(*) FROM ntfs_detection_findings"),
                    "ml_models": _count("SELECT COUNT(*) FROM ml_models"),
                    "ml_analysis_runs": _count("SELECT COUNT(*) FROM ml_analysis_runs"),
                    "ml_anomaly_predictions": _count(
                        """
                        SELECT COUNT(*) FROM temporal_anomaly_predictions
                        WHERE anomaly_classification IN ('unusual_pattern', 'high_anomaly_score')
                        """
                    ),
                    "indexed_rag_documents": (
                        _count("SELECT COUNT(*) FROM rag_documents")
                        + _count(
                            "SELECT COUNT(*) FROM knowledge_documents WHERE index_status = 'indexed'"
                        )
                    ),
                    "knowledge_documents": _count(
                        "SELECT COUNT(*) FROM knowledge_documents WHERE index_status != 'deleted'"
                    ),
                    "knowledge_chunks": _count("SELECT COUNT(*) FROM knowledge_chunks"),
                    "knowledge_conversations": _count("SELECT COUNT(*) FROM knowledge_conversations"),
                    "ai_investigation_sessions": _count("SELECT COUNT(*) FROM ai_investigation_sessions"),
                    "ai_investigation_explanations": _count("SELECT COUNT(*) FROM ai_investigation_explanations"),
                    "ai_recommendations": _count("SELECT COUNT(*) FROM ai_recommendations"),
                    "generated_reports": (
                        _count("SELECT COUNT(*) FROM reports")
                        + _count("SELECT COUNT(*) FROM forensic_reports")
                    ),
                    "audit_log_entries": _count("SELECT COUNT(*) FROM audit_logs"),
                },
                "status_breakdown": status_breakdown,
                "database": {
                    "path": str(self.db_path),
                    "sqlite_version": sqlite3.sqlite_version,
                    "schema_version": int(migration_row["version"]) if migration_row else 0,
                    "schema_applied_at": str(migration_row["applied_at"]) if migration_row else None,
                    "tables": tables,
                    "table_count": len(tables),
                    "foreign_keys_enabled": True,
                    "journal_mode": "wal",
                },
                "recent_investigations": recent_investigations,
                "recent_activity": recent_activity,
            }


def get_database_manager(settings: Optional[AppSettings] = None) -> DatabaseManager:
    resolved = settings or get_settings()
    return DatabaseManager(db_path=resolved.db_path, schema_version=resolved.schema_version)


def init_database(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Convenience helper to initialize the configured or custom SQLite database."""
    settings = get_settings()
    manager = DatabaseManager(
        db_path=db_path or settings.db_path,
        schema_version=settings.schema_version,
    )
    return manager.initialize()


def get_dashboard_metrics(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Returns real computed database statistics without hardcoded values."""
    settings = get_settings()
    manager = DatabaseManager(
        db_path=db_path or settings.db_path,
        schema_version=settings.schema_version,
    )
    return manager.get_dashboard_metrics()


def _cli() -> None:
    parser = argparse.ArgumentParser(description="ETA-Forensics SQLite database utility")
    parser.add_argument("--init", action="store_true", help="Initialize or migrate the SQLite schema")
    parser.add_argument("--status-json", action="store_true", help="Emit live database status as JSON")
    args = parser.parse_args()

    settings = get_settings()
    manager = get_database_manager(settings)
    if args.init:
        result = manager.initialize()
        print(json.dumps(result, indent=2))
    elif args.status_json:
        payload = manager.get_dashboard_metrics()
        payload["settings"] = {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "max_upload_mb": settings.max_upload_mb,
            "enforce_read_only_uploads": settings.enforce_read_only_uploads,
            "hash_algorithm": settings.hash_algorithm,
            "gemini_model": settings.gemini_model,
            "gemini_api_key_configured": settings.gemini_api_key_configured,
            "allow_external_ai": settings.allow_external_ai,
            "navigation_pages": list(settings.navigation_pages),
            "case_types": list(DEFAULT_CASE_TYPES),
            "valid_statuses": list(VALID_INVESTIGATION_STATUSES),
            "evidence_categories": EVIDENCE_CATEGORY_LABELS,
            "extraction_modules": EXTRACTION_MODULE_LABELS,
            "anchor_types": ANCHOR_TYPE_LABELS,
            "boundary_types": BOUNDARY_TYPE_LABELS,
            "temporal_anomaly_types": TEMPORAL_ANOMALY_TYPE_LABELS,
            "drift_classifications": DRIFT_CLASSIFICATION_LABELS,
            "ntfs_classifications": NTFS_CLASSIFICATION_LABELS,
            "ntfs_severities": NTFS_SEVERITY_LABELS,
            "ntfs_review_statuses": NTFS_REVIEW_STATUS_LABELS,
            "ml_classifications": ML_CLASSIFICATION_LABELS,
            "ml_correlations": ML_CORRELATION_LABELS,
            "ml_review_statuses": ML_REVIEW_STATUS_LABELS,
            "timeline_modes": TIMELINE_MODE_LABELS,
            "timeline_event_categories": TIMELINE_EVENT_CATEGORY_LABELS,
            "timeline_timestamp_statuses": TIMELINE_TIMESTAMP_STATUS_LABELS,
            "timeline_group_types": TIMELINE_GROUP_TYPE_LABELS,
            "knowledge_document_types": KNOWLEDGE_DOCUMENT_TYPE_LABELS,
            "knowledge_verification_statuses": KNOWLEDGE_VERIFICATION_STATUS_LABELS,
            "knowledge_access_scopes": KNOWLEDGE_ACCESS_SCOPE_LABELS,
            "knowledge_index_statuses": KNOWLEDGE_INDEX_STATUS_LABELS,
            "knowledge_chat_modes": KNOWLEDGE_CHAT_MODE_LABELS,
            "ai_question_categories": AI_QUESTION_CATEGORY_LABELS,
            "ai_explanation_review_statuses": AI_EXPLANATION_REVIEW_STATUS_LABELS,
            "ai_evidence_distinctions": AI_EVIDENCE_DISTINCTION_LABELS,
            "ai_recommendation_priorities": AI_RECOMMENDATION_PRIORITY_LABELS,
            "embedding_model": settings.embedding_model,
            "rag_chunk_size": settings.rag_chunk_size,
            "rag_chunk_overlap": settings.rag_chunk_overlap,
            "rag_top_k": settings.rag_top_k,
            "rag_similarity_threshold": settings.rag_similarity_threshold,
        }
        print(json.dumps(payload, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    _cli()
