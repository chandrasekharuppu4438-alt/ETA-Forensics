"""Domain dataclasses, enumerations, and typed exceptions for ETA-Forensics."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional, Tuple


def utc_now_iso() -> str:
    """Returns current UTC timestamp formatted as ISO-8601 with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class ForensicDatabaseError(Exception):
    """Base exception for ETA-Forensics persistence layer errors."""


class ValidationError(ForensicDatabaseError):
    """Raised when investigation or record fields fail domain validation."""


class DuplicateInvestigationError(ForensicDatabaseError):
    """Raised when attempting to create an investigation with an existing ID."""


class InvestigationNotFoundError(ForensicDatabaseError):
    """Raised when a requested investigation ID does not exist."""


class EvidenceNotFoundError(ForensicDatabaseError):
    """Raised when a requested evidence ID does not exist."""


class DuplicateEvidenceError(ForensicDatabaseError):
    """Raised when an evidence file with an identical SHA-256 already exists in the case."""

    def __init__(self, message: str, existing_evidence_id: str = "", sha256_hash: str = "") -> None:
        super().__init__(message)
        self.existing_evidence_id = existing_evidence_id
        self.sha256_hash = sha256_hash


class PathTraversalError(ForensicDatabaseError):
    """Raised when a filename or path escapes the confined forensic storage directory."""


class InvestigationStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    UNDER_REVIEW = "under_review"
    COMPLETED = "completed"
    ARCHIVED = "archived"


VALID_INVESTIGATION_STATUSES: Tuple[str, ...] = tuple(s.value for s in InvestigationStatus)

STATUS_LABELS: Dict[str, str] = {
    InvestigationStatus.OPEN.value: "Open",
    InvestigationStatus.IN_PROGRESS.value: "In Progress",
    InvestigationStatus.UNDER_REVIEW.value: "Under Review",
    InvestigationStatus.COMPLETED.value: "Completed",
    InvestigationStatus.ARCHIVED.value: "Archived",
}

DEFAULT_CASE_TYPES: Tuple[str, ...] = (
    "General Digital Forensics",
    "Timestamp Manipulation Investigation",
    "Clock Skew & Timeline Reconstruction",
    "Browser & User Activity Analysis",
    "Incident Response & Intrusion",
    "Insider Threat Investigation",
    "Academic / Controlled Experiment",
)

EVIDENCE_CATEGORY_LABELS: Dict[str, str] = {
    "chrome_history_sqlite": "Chrome History (SQLite)",
    "chrome_cookies_sqlite": "Chrome Cookies (SQLite)",
    "windows_evtx": "Windows Event Log (EVTX)",
    "ntfs_mft_csv": "NTFS $MFT (Parsed CSV)",
    "ntfs_usn_csv": "NTFS $UsnJrnl (Parsed CSV)",
    "ntfs_logfile_csv": "NTFS $LogFile (Parsed CSV)",
    "general_csv": "General Forensic CSV",
    "json_evidence": "JSON Evidence",
    "pdf_document": "PDF Forensic Document",
}

VALID_EVIDENCE_CATEGORIES: Tuple[str, ...] = tuple(EVIDENCE_CATEGORY_LABELS.keys())

EXTRACTION_MODULE_LABELS: Dict[str, str] = {
    "auto": "Auto-select Parser (by Evidence Category)",
    "chrome_parser": "Chrome SQLite Parser (History / Downloads / Cookies)",
    "evtx_parser": "Windows Event Log Parser (EVTX)",
    "mft_parser": "NTFS $MFT CSV Parser (MFTECmd Compatible)",
    "usn_parser": "NTFS $UsnJrnl CSV Parser",
    "logfile_parser": "NTFS $LogFile CSV Parser",
}

ANCHOR_TYPE_LABELS: Dict[str, str] = {
    "system_clock_sync": "System Clock Synchronization Event",
    "ntp_sync_record": "NTP Synchronization Record",
    "windows_time_service": "Windows Time-Service Event (W32Time)",
    "external_server_timestamp": "External Server Timestamp",
    "authenticated_service_log": "Authenticated Application / Service Log",
    "network_derived_timestamp": "Network-Derived Timestamp",
    "trusted_third_party_record": "Trusted Third-Party Reference Record",
}

VALID_ANCHOR_TYPES: Tuple[str, ...] = tuple(ANCHOR_TYPE_LABELS.keys())

CORRELATION_CLASSIFICATION_LABELS: Dict[str, str] = {
    "matching_event": "Matching Event",
    "potential_anchoring_event": "Potential Anchoring Event",
    "non_anchoring_event": "Non-Anchoring Event",
    "insufficient_reference_evidence": "Insufficient Reference Evidence",
    "conflicting_references": "Conflicting References",
    "timezone_uncertainty": "Timezone Uncertainty",
    "unreliable_anchor": "Unreliable Anchor",
}

VALID_CORRELATION_CLASSIFICATIONS: Tuple[str, ...] = tuple(
    CORRELATION_CLASSIFICATION_LABELS.keys()
)

BOUNDARY_TYPE_LABELS: Dict[str, str] = {
    "stable_period_start": "Stable Offset Period Start",
    "stable_period_end": "Stable Offset Period End",
    "abrupt_offset_transition": "Abrupt Clock Offset Transition",
    "gradual_drift_transition": "Gradual Drift Transition",
    "clock_sync_event": "Observed Clock Synchronization Event",
    "system_time_change_event": "Observed System Time-Change Event",
    "uncertain_transition": "Uncertain Transition Interval",
}

VALID_BOUNDARY_TYPES: Tuple[str, ...] = tuple(BOUNDARY_TYPE_LABELS.keys())

TEMPORAL_ANOMALY_TYPE_LABELS: Dict[str, str] = {
    "abrupt_clock_offset_change": "Abrupt Clock Offset Change",
    "gradual_clock_drift": "Gradual Clock Drift",
    "inconsistent_clock_offset": "Inconsistent Clock Offset",
    "conflicting_time_anchors": "Conflicting Time Anchors",
    "unexpected_timestamp_sequence": "Unexpected Timestamp Sequence",
    "timestamp_outside_supported_clock_period": "Timestamp Outside Supported Clock Period",
    "temporal_boundary_uncertainty": "Temporal Boundary Uncertainty",
    "insufficient_temporal_evidence": "Insufficient Temporal Evidence",
}

VALID_TEMPORAL_ANOMALY_TYPES: Tuple[str, ...] = tuple(TEMPORAL_ANOMALY_TYPE_LABELS.keys())

DRIFT_CLASSIFICATION_LABELS: Dict[str, str] = {
    "stable_clock_offset": "Stable Clock Offset",
    "gradual_clock_drift": "Gradual Clock Drift",
    "abrupt_clock_offset_change": "Abrupt Clock Offset Change",
    "conflicting_reference_measurements": "Conflicting Reference Measurements",
    "insufficient_evidence": "Insufficient Evidence",
}

VALID_DRIFT_CLASSIFICATIONS: Tuple[str, ...] = tuple(DRIFT_CLASSIFICATION_LABELS.keys())

VALID_ANOMALY_SEVERITIES: Tuple[str, ...] = ("info", "low", "medium", "high")

VALID_REVIEW_STATUSES: Tuple[str, ...] = (
    "unreviewed",
    "under_review",
    "acknowledged",
    "explained_benign",
    "escalated",
)

SEGMENT_TYPE_LABELS: Dict[str, str] = {
    "stable_offset": "Stable Clock Offset Segment",
    "gradual_drift": "Gradual Clock Drift Segment",
    "insufficient_evidence": "Insufficient Evidence Period",
    "conflicting_period": "Conflicting Reference Period",
}

VALID_SEGMENT_TYPES: Tuple[str, ...] = tuple(SEGMENT_TYPE_LABELS.keys())

NTFS_CLASSIFICATION_LABELS: Dict[str, str] = {
    "no_anomaly_detected": "No Anomaly Detected",
    "informational_indicator": "Informational Indicator",
    "suspicious_timestamp_pattern": "Suspicious Timestamp Pattern",
    "strong_cross_artifact_indicator": "Strong Cross-Artifact Indicator",
    "insufficient_evidence": "Insufficient Evidence",
    "analysis_error": "Analysis Error",
}

VALID_NTFS_CLASSIFICATIONS: Tuple[str, ...] = tuple(NTFS_CLASSIFICATION_LABELS.keys())

NTFS_SEVERITY_LABELS: Dict[str, str] = {
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}

VALID_NTFS_SEVERITIES: Tuple[str, ...] = tuple(NTFS_SEVERITY_LABELS.keys())

NTFS_REVIEW_STATUS_LABELS: Dict[str, str] = {
    "pending_review": "Pending Review",
    "under_review": "Under Review",
    "accepted_indicator": "Accepted Indicator",
    "rejected_indicator": "Rejected Indicator",
    "inconclusive": "Inconclusive",
}

VALID_NTFS_REVIEW_STATUSES: Tuple[str, ...] = tuple(NTFS_REVIEW_STATUS_LABELS.keys())

ML_CLASSIFICATION_LABELS: Dict[str, str] = {
    "normal_pattern": "Normal Pattern",
    "unusual_pattern": "Unusual Pattern",
    "high_anomaly_score": "High Anomaly Score",
    "insufficient_feature_coverage": "Insufficient Feature Coverage",
    "prediction_error": "Prediction Error",
}

VALID_ML_CLASSIFICATIONS: Tuple[str, ...] = tuple(ML_CLASSIFICATION_LABELS.keys())

ML_CORRELATION_LABELS: Dict[str, str] = {
    "ml_supported_by_ntfs": "ML Anomaly Supported by NTFS Findings",
    "ml_supported_by_clock_behavior": "ML Anomaly Supported by Clock Behavior",
    "ml_without_rule_support": "ML Anomaly Without Rule-Based Support",
    "rule_not_detected_by_ml": "Rule-Based Indicator Not Detected by ML",
    "conflicting_evidence": "Conflicting Evidence",
    "insufficient_coverage": "Insufficient Coverage",
}

VALID_ML_CORRELATIONS: Tuple[str, ...] = tuple(ML_CORRELATION_LABELS.keys())

ML_REVIEW_STATUS_LABELS: Dict[str, str] = {
    "pending_review": "Pending Review",
    "under_review": "Under Review",
    "accepted_indicator": "Accepted Indicator",
    "rejected_indicator": "Rejected Indicator",
    "inconclusive": "Inconclusive",
}

VALID_ML_REVIEW_STATUSES: Tuple[str, ...] = tuple(ML_REVIEW_STATUS_LABELS.keys())

ML_RUN_TYPE_LABELS: Dict[str, str] = {
    "training": "Model Training",
    "prediction": "Anomaly Prediction",
}

VALID_ML_RUN_TYPES: Tuple[str, ...] = tuple(ML_RUN_TYPE_LABELS.keys())

TIMELINE_MODE_LABELS: Dict[str, str] = {
    "observed": "Observed Timeline (Phase 4 Normalized UTC)",
    "corrected": "Estimated Corrected Timeline (Phase 6 Clock Model)",
    "comparative": "Comparative Timeline (Observed vs. Estimated Corrected)",
    "anomaly": "Anomaly Timeline (NTFS Findings, Clock & ML Anomalies)",
    "evidence_source": "Evidence Source Timeline (Grouped by Artifact Track)",
}

VALID_TIMELINE_MODES: Tuple[str, ...] = tuple(TIMELINE_MODE_LABELS.keys())

TIMELINE_EVENT_CATEGORY_LABELS: Dict[str, str] = {
    "browser_activity": "Browser Activity",
    "system_event": "Windows System Event",
    "file_system": "NTFS File System ($MFT)",
    "ntfs_journal": "NTFS Journal ($UsnJrnl / $LogFile)",
    "time_anchor": "Time Anchor / Reference",
    "clock_boundary": "Temporal Clock Boundary",
    "clock_anomaly": "Temporal Clock Anomaly",
    "ntfs_manipulation_indicator": "NTFS Manipulation Indicator",
    "ml_anomaly": "ML Isolation Forest Anomaly",
}

VALID_TIMELINE_EVENT_CATEGORIES: Tuple[str, ...] = tuple(TIMELINE_EVENT_CATEGORY_LABELS.keys())

TIMELINE_TIMESTAMP_STATUS_LABELS: Dict[str, str] = {
    "observed_valid": "Observed UTC (No Clock Correction Applied)",
    "observed_with_supported_correction": "Observed UTC + Supported Clock-Model Correction",
    "observed_unsupported_correction": "Observed UTC (Correction Withheld — Outside Supported Period)",
    "observed_conflicting_clock": "Observed UTC (Correction Withheld — Conflicting Clock References)",
    "observed_unknown_timezone": "Observed Timestamp (Timezone Unverified / Unknown)",
    "observed_insufficient_reference": "Observed UTC (Insufficient External Reference Evidence)",
    "transition_interval_only": "Uncertain Transition Interval (Algorithmic Bounds)",
    "missing_or_invalid_timestamp": "Missing or Invalid Timestamp (Not Placed on Axis)",
}

VALID_TIMELINE_TIMESTAMP_STATUSES: Tuple[str, ...] = tuple(TIMELINE_TIMESTAMP_STATUS_LABELS.keys())

TIMELINE_GROUP_TYPE_LABELS: Dict[str, str] = {
    "file_activity_sequence": "File Activity Sequence",
    "browser_activity_sequence": "Browser Activity Sequence",
    "system_clock_change_sequence": "System Clock Change Sequence",
    "ntfs_metadata_modification_sequence": "NTFS Metadata Modification Sequence",
    "suspicious_temporal_activity_sequence": "Suspicious Temporal Activity Sequence",
    "correlated_multi_artifact_sequence": "Correlated Multi-Artifact Sequence",
}

VALID_TIMELINE_GROUP_TYPES: Tuple[str, ...] = tuple(TIMELINE_GROUP_TYPE_LABELS.keys())

TIMELINE_SEVERITY_LABELS: Dict[str, str] = {
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}

VALID_TIMELINE_SEVERITIES: Tuple[str, ...] = tuple(TIMELINE_SEVERITY_LABELS.keys())

TIMELINE_SEVERITY_RANKS: Dict[str, int] = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Phase 10 — RAG Forensic Knowledge Assistant Catalogs & Enums
DEFAULT_KNOWLEDGE_CATEGORIES: Tuple[Dict[str, str], ...] = (
    {
        "slug": "digital_forensics_fundamentals",
        "name": "Digital Forensics Fundamentals",
        "description": "Core forensic methodology, preservation, order of volatility, and scientific principles.",
    },
    {
        "slug": "windows_event_log_forensics",
        "name": "Windows Event Log Forensics",
        "description": "EVTX structures, Security/System/W32Time event IDs, and log analysis practices.",
    },
    {
        "slug": "ntfs_filesystem_forensics",
        "name": "NTFS File System Forensics",
        "description": "NTFS internal structures, attributes, file system tunneling, and volume behavior.",
    },
    {
        "slug": "mft_and_mace_timestamps",
        "name": "MFT and MACE Timestamps",
        "description": "$MFT $STANDARD_INFORMATION (0x10) vs. $FILE_NAME (0x30) MACB/MACE timestamp rules.",
    },
    {
        "slug": "usn_journal_analysis",
        "name": "USN Journal Analysis",
        "description": "$UsnJrnl:$J update sequence numbers, reason flags (e.g., BASIC_INFO_CHANGE), and sequencing.",
    },
    {
        "slug": "logfile_analysis",
        "name": "$LogFile Analysis",
        "description": "NTFS transactional $LogFile LSN records, redo/undo operations, and metadata updates.",
    },
    {
        "slug": "system_clock_and_time_sync",
        "name": "System Clock and Time Synchronization",
        "description": "OS timekeeping, NTP/SNTP, Windows Time Service (W32Time), and timezone interpretation.",
    },
    {
        "slug": "time_anchors",
        "name": "Time Anchors",
        "description": "Local and remote time anchors, anchoring vs. non-anchoring events, and external reference correlation.",
    },
    {
        "slug": "clock_drift_and_offset_analysis",
        "name": "Clock Drift and Offset Analysis",
        "description": "Signed clock offset modeling, windowed skew estimation, gradual drift, and temporal boundaries.",
    },
    {
        "slug": "temporal_anomaly_detection",
        "name": "Temporal Anomaly Detection",
        "description": "Rule-based and statistical temporal inconsistency detection and uncertainty quantification.",
    },
    {
        "slug": "isolation_forest",
        "name": "Isolation Forest",
        "description": "Unsupervised isolation trees, path-length rarity scoring, feature engineering, and perturbation XAI.",
    },
    {
        "slug": "evidence_integrity_and_custody",
        "name": "Evidence Integrity and Chain of Custody",
        "description": "Cryptographic hashing (SHA-256), read-only evidence preservation, and audit trails.",
    },
    {
        "slug": "forensic_timeline_reconstruction",
        "name": "Forensic Timeline Reconstruction",
        "description": "Super-timelines, observed vs. estimated corrected UTC separation, and cross-artifact correlation.",
    },
    {
        "slug": "forensic_reporting",
        "name": "Forensic Reporting",
        "description": "Court-defensible forensic documentation, uncertainty disclosure, and non-accusatory language.",
    },
    {
        "slug": "forensic_investigation_standards",
        "name": "Forensic Investigation Standards",
        "description": "ISO/IEC 27037, NIST SP 800-86, SWGDE, and peer-reviewed forensic methodology standards.",
    },
)

KNOWLEDGE_DOCUMENT_TYPE_LABELS: Dict[str, str] = {
    "official_os_filesystem_doc": "Official OS / Filesystem Documentation",
    "official_tool_doc": "Official Forensic Tool Documentation",
    "peer_reviewed_research": "Peer-Reviewed Digital Forensic Research",
    "academic_publication": "Academic Publication",
    "technical_specification": "Official Technical Specification",
    "forensic_procedure": "Approved Forensic Procedure / SOP",
    "technical_documentation": "Technical Documentation",
    "uploaded_reference": "Uploaded Reference Document",
}

VALID_KNOWLEDGE_DOCUMENT_TYPES: Tuple[str, ...] = tuple(KNOWLEDGE_DOCUMENT_TYPE_LABELS.keys())

KNOWLEDGE_RELIABILITY_TIERS: Dict[str, int] = {
    "official_os_filesystem_doc": 1,
    "official_tool_doc": 2,
    "peer_reviewed_research": 3,
    "technical_specification": 2,
    "academic_publication": 4,
    "forensic_procedure": 3,
    "technical_documentation": 5,
    "uploaded_reference": 5,
}

KNOWLEDGE_VERIFICATION_STATUS_LABELS: Dict[str, str] = {
    "unverified": "Unverified (Uploaded — Pending Review)",
    "pending_review": "Pending Administrator Review",
    "verified_authoritative": "Verified Authoritative Source",
    "deprecated": "Deprecated Reference",
    "rejected": "Rejected / Excluded",
}

VALID_KNOWLEDGE_VERIFICATION_STATUSES: Tuple[str, ...] = tuple(
    KNOWLEDGE_VERIFICATION_STATUS_LABELS.keys()
)

KNOWLEDGE_ACCESS_SCOPE_LABELS: Dict[str, str] = {
    "public_knowledge": "Public Forensic Knowledge Base",
    "investigation_private": "Investigation-Scoped Private Reference",
}

VALID_KNOWLEDGE_ACCESS_SCOPES: Tuple[str, ...] = tuple(KNOWLEDGE_ACCESS_SCOPE_LABELS.keys())

KNOWLEDGE_INDEX_STATUS_LABELS: Dict[str, str] = {
    "pending": "Pending Indexing",
    "indexed": "Indexed",
    "failed": "Indexing Failed",
    "deleted": "Deleted",
}

VALID_KNOWLEDGE_INDEX_STATUSES: Tuple[str, ...] = tuple(KNOWLEDGE_INDEX_STATUS_LABELS.keys())

KNOWLEDGE_CHAT_MODE_LABELS: Dict[str, str] = {
    "general": "General Forensic Knowledge Mode",
    "investigation": "Investigation Context Mode",
}

VALID_KNOWLEDGE_CHAT_MODES: Tuple[str, ...] = tuple(KNOWLEDGE_CHAT_MODE_LABELS.keys())

SUPPORTED_KNOWLEDGE_FORMATS: Dict[str, Tuple[str, ...]] = {
    "pdf": (".pdf",),
    "docx": (".docx",),
    "txt": (".txt",),
    "markdown": (".md", ".markdown"),
    "html": (".html", ".htm"),
}

NTFS_RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "NTFS-001": {
        "rule_id": "NTFS-001",
        "rule_name": "SI/FN Timestamp Discrepancy",
        "description": (
            "Evaluates differences between $STANDARD_INFORMATION (0x10) and $FILE_NAME (0x30) "
            "MACE timestamps while filtering legitimate copy, rename, and normal modification behavior."
        ),
        "required_artifacts": ["ntfs_mft_csv"],
    },
    "NTFS-002": {
        "rule_id": "NTFS-002",
        "rule_name": "Chronological Inconsistency",
        "description": (
            "Checks internal MACE chronological constraints, implausible future/epoch timestamps, "
            "and monotonic USN/LogFile record-order inconsistencies."
        ),
        "required_artifacts": ["ntfs_mft_csv"],
    },
    "NTFS-003": {
        "rule_id": "NTFS-003",
        "rule_name": "USN Basic Information Change",
        "description": (
            "Examines $UsnJrnl BASIC_INFO_CHANGE records in the context of co-occurring reason flags "
            "and MFT metadata without treating BASIC_INFO_CHANGE alone as proof of timestomping."
        ),
        "required_artifacts": ["ntfs_usn_csv"],
    },
    "NTFS-004": {
        "rule_id": "NTFS-004",
        "rule_name": "Repeated Metadata Modification",
        "description": (
            "Detects repeated metadata-only update bursts on the same file reference across "
            "$UsnJrnl or $LogFile parsed CSV records."
        ),
        "required_artifacts": ["ntfs_usn_csv"],
    },
    "NTFS-005": {
        "rule_id": "NTFS-005",
        "rule_name": "MFT and Journal Conflict",
        "description": (
            "Identifies inconsistencies between $MFT $SI timestamps and correlated $UsnJrnl "
            "creation or metadata-change timestamps."
        ),
        "required_artifacts": ["ntfs_mft_csv", "ntfs_usn_csv"],
    },
    "NTFS-006": {
        "rule_id": "NTFS-006",
        "rule_name": "LogFile Transaction Correlation",
        "description": (
            "Correlates parsed $LogFile CSV metadata and $STANDARD_INFORMATION update transactions "
            "with $MFT and $UsnJrnl records while disclosing parsed-CSV provenance."
        ),
        "required_artifacts": ["ntfs_logfile_csv"],
    },
    "NTFS-007": {
        "rule_id": "NTFS-007",
        "rule_name": "Time-Anchor Conflict",
        "description": (
            "Compares NTFS file timestamps against sufficiently supported Phase 5 external time "
            "anchors and flags anchor contradictions or unsupported external conflicts."
        ),
        "required_artifacts": ["ntfs_mft_csv", "time_anchors"],
    },
    "NTFS-008": {
        "rule_id": "NTFS-008",
        "rule_name": "Clock-Boundary-Aware Discrepancy",
        "description": (
            "Evaluates whether an apparent timestamp discrepancy aligns with a supported Phase 6 "
            "clock-offset transition or observed system clock-change boundary."
        ),
        "required_artifacts": ["ntfs_mft_csv", "temporal_boundaries"],
    },
    "NTFS-009": {
        "rule_id": "NTFS-009",
        "rule_name": "Cross-Artifact Suspicious Pattern",
        "description": (
            "Synthesizes corroborating suspicious indicators across multiple independent artifact "
            "sources without double-counting duplicate representations."
        ),
        "required_artifacts": ["ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv"],
    },
    "NTFS-010": {
        "rule_id": "NTFS-010",
        "rule_name": "Insufficient Forensic Coverage",
        "description": (
            "Explicitly records missing NTFS artifacts, incomplete $SI/$FN attribute pairs, "
            "or absent Phase 5/6 temporal baselines that constrain forensic conclusions."
        ),
        "required_artifacts": [],
    },
}


class AnchorScope(str, Enum):
    LOCAL = "local"
    REMOTE = "remote"
    MANUAL_REFERENCE = "manual_reference"


class IndicatorCategory(str, Enum):
    DIRECT_INDICATOR = "direct_indicator"
    INDIRECT_INDICATOR = "indirect_indicator"
    SUSPICIOUS = "suspicious"
    CORROBORATED = "corroborated"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"


@dataclass
class InvestigationRecord:
    investigation_id: str
    case_title: str
    investigator_name: str
    case_description: str = ""
    case_type: str = DEFAULT_CASE_TYPES[0]
    investigation_status: str = InvestigationStatus.OPEN.value
    investigator_id: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    evidence_count: int = 0

    @property
    def description(self) -> str:
        """Backward-compatible alias for Phase 1 consumers."""
        return self.case_description

    @property
    def status(self) -> str:
        """Backward-compatible alias for Phase 1 consumers."""
        return self.investigation_status

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "case_title": self.case_title,
            "investigator_name": self.investigator_name,
            "investigator_id": self.investigator_id,
            "case_description": self.case_description,
            "description": self.case_description,
            "case_type": self.case_type,
            "investigation_status": self.investigation_status,
            "status": self.investigation_status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "evidence_count": self.evidence_count,
        }


@dataclass
class EvidenceFileRecord:
    evidence_id: str
    investigation_id: str
    original_filename: str
    stored_path: str
    artifact_type: str
    file_size_bytes: int
    sha256_hash: str
    stored_filename: str = ""
    mime_type: str = "application/octet-stream"
    is_read_only: bool = True
    validation_status: str = "validated"
    verification_status: str = "verified"
    parser_status: str = "pending"
    uploaded_at: str = field(default_factory=utc_now_iso)
    last_verified_at: Optional[str] = None
    last_verified_hash: Optional[str] = None
    verification_count: int = 0
    is_duplicate: bool = False
    duplicate_of_evidence_id: Optional[str] = None
    notes: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def filename(self) -> str:
        return self.original_filename

    @property
    def evidence_type(self) -> str:
        return self.artifact_type

    @property
    def evidence_category(self) -> str:
        return self.artifact_type

    @property
    def file_size(self) -> int:
        return self.file_size_bytes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "investigation_id": self.investigation_id,
            "original_filename": self.original_filename,
            "filename": self.original_filename,
            "stored_filename": self.stored_filename,
            "storage_path": self.stored_path,
            "stored_path": self.stored_path,
            "evidence_category": self.artifact_type,
            "evidence_type": self.artifact_type,
            "category_label": EVIDENCE_CATEGORY_LABELS.get(self.artifact_type, self.artifact_type),
            "mime_type": self.mime_type,
            "file_size": self.file_size_bytes,
            "file_size_bytes": self.file_size_bytes,
            "sha256_hash": self.sha256_hash,
            "is_read_only": self.is_read_only,
            "validation_status": self.validation_status,
            "verification_status": self.verification_status,
            "parser_status": self.parser_status,
            "uploaded_at": self.uploaded_at,
            "last_verified_at": self.last_verified_at,
            "last_verified_hash": self.last_verified_hash,
            "verification_count": self.verification_count,
            "is_duplicate": self.is_duplicate,
            "duplicate_of_evidence_id": self.duplicate_of_evidence_id,
            "notes": self.notes,
            "metadata": self.metadata,
        }


@dataclass
class EvidenceVerificationRecord:
    verification_id: Optional[int]
    evidence_id: str
    investigation_id: str
    expected_sha256: str
    computed_sha256: str
    status: str
    verified_at: str = field(default_factory=utc_now_iso)
    verified_by: str = "investigator"
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verification_id": self.verification_id,
            "evidence_id": self.evidence_id,
            "investigation_id": self.investigation_id,
            "expected_sha256": self.expected_sha256,
            "computed_sha256": self.computed_sha256,
            "status": self.status,
            "verified_at": self.verified_at,
            "verified_by": self.verified_by,
            "notes": self.notes,
        }


@dataclass
class ForensicEventRecord:
    event_id: str
    investigation_id: str
    evidence_id: str
    source_artifact: str
    event_type: str
    object_path: str
    original_timestamp: str
    normalized_utc: str
    timestamp_type: str
    extraction_method: str
    object_name: str = ""
    timezone_assumption: str = "UTC"
    source_record_id: str = ""
    extraction_status: str = "parsed"
    parser_status: str = "parsed"
    timezone_info: str = "UTC"
    estimated_utc: Optional[str] = None
    evidence_reference: str = ""
    extraction_run_id: Optional[str] = None
    extracted_at: str = field(default_factory=utc_now_iso)
    raw_payload: Dict[str, Any] = field(default_factory=dict)

    @property
    def normalized_timestamp_utc(self) -> str:
        return self.normalized_utc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "investigation_id": self.investigation_id,
            "evidence_id": self.evidence_id,
            "extraction_run_id": self.extraction_run_id,
            "source_artifact": self.source_artifact,
            "event_type": self.event_type,
            "object_name": self.object_name,
            "object_path": self.object_path,
            "original_timestamp": self.original_timestamp,
            "normalized_timestamp_utc": self.normalized_utc,
            "normalized_utc": self.normalized_utc,
            "estimated_utc": self.estimated_utc,
            "timezone_assumption": self.timezone_assumption or self.timezone_info,
            "timestamp_type": self.timestamp_type,
            "extraction_method": self.extraction_method,
            "source_record_id": self.source_record_id,
            "extraction_status": self.extraction_status or self.parser_status,
            "evidence_reference": self.evidence_reference,
            "extracted_at": self.extracted_at,
            "metadata": self.raw_payload,
        }


@dataclass
class ExtractionRunRecord:
    run_id: str
    investigation_id: str
    evidence_id: str
    parser_name: str
    status: str
    events_extracted: int = 0
    records_scanned: int = 0
    warnings_count: int = 0
    errors_count: int = 0
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sha256_before: str = ""
    sha256_after: str = ""
    integrity_preserved: bool = True
    actor: str = "investigator"
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "evidence_id": self.evidence_id,
            "parser_name": self.parser_name,
            "status": self.status,
            "events_extracted": self.events_extracted,
            "records_scanned": self.records_scanned,
            "warnings_count": self.warnings_count,
            "errors_count": self.errors_count,
            "warnings": self.warnings,
            "errors": self.errors,
            "sha256_before": self.sha256_before,
            "sha256_after": self.sha256_after,
            "integrity_preserved": self.integrity_preserved,
            "actor": self.actor,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


@dataclass
class TimeAnchorRecord:
    anchor_id: str
    investigation_id: str
    evidence_id: Optional[str]
    event_id: Optional[str]
    anchor_scope: str
    anchoring_classification: str
    system_timestamp_utc: str
    external_timestamp_utc: str
    clock_skew_seconds: float
    source_name: str
    source_reliability: str
    anchor_reliability: str
    confidence_score: float
    provenance: str = ""
    retrieved_at_utc: Optional[str] = None
    evidence_reference: str = ""
    # Phase 5 extended fields
    anchor_type: str = "trusted_third_party_record"
    source_description: str = ""
    system_timestamp: str = ""
    reference_timestamp: str = ""
    reference_timezone: str = "UTC"
    reference_source: str = ""
    matching_method: str = ""
    confidence_level: str = "insufficient"
    uncertainty_seconds: float = 0.0
    calculated_offset_seconds: Optional[float] = None
    estimated_corrected_timestamp: Optional[str] = None
    supporting_evidence: list[str] = field(default_factory=list)
    limitations: str = ""
    explanation: Dict[str, Any] = field(default_factory=dict)
    detection_status: str = "candidate"
    reference_fingerprint: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    @property
    def forensic_event_id(self) -> Optional[str]:
        return self.event_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "anchor_id": self.anchor_id,
            "investigation_id": self.investigation_id,
            "evidence_id": self.evidence_id,
            "forensic_event_id": self.event_id,
            "event_id": self.event_id,
            "anchor_type": self.anchor_type,
            "anchor_type_label": ANCHOR_TYPE_LABELS.get(self.anchor_type, self.anchor_type),
            "anchor_scope": self.anchor_scope,
            "anchoring_classification": self.anchoring_classification,
            "source_description": self.source_description or self.provenance,
            "system_timestamp": self.system_timestamp or self.system_timestamp_utc,
            "system_timestamp_utc": self.system_timestamp_utc,
            "reference_timestamp": self.reference_timestamp or self.external_timestamp_utc,
            "external_timestamp_utc": self.external_timestamp_utc,
            "reference_timezone": self.reference_timezone,
            "reference_source": self.reference_source or self.source_name,
            "source_name": self.source_name,
            "source_reliability": self.source_reliability,
            "anchor_reliability": self.anchor_reliability,
            "matching_method": self.matching_method,
            "confidence_level": self.confidence_level,
            "confidence_score": self.confidence_score,
            "uncertainty_seconds": self.uncertainty_seconds,
            "calculated_offset_seconds": self.calculated_offset_seconds,
            "clock_skew_seconds": self.clock_skew_seconds,
            "estimated_corrected_timestamp": self.estimated_corrected_timestamp,
            "supporting_evidence": self.supporting_evidence,
            "limitations": self.limitations,
            "explanation": self.explanation,
            "detection_status": self.detection_status,
            "evidence_reference": self.evidence_reference,
            "provenance": self.provenance,
            "retrieved_at_utc": self.retrieved_at_utc,
            "reference_fingerprint": self.reference_fingerprint,
            "created_at": self.created_at,
        }


@dataclass
class ClockOffsetEstimateRecord:
    estimate_id: str
    investigation_id: str
    anchor_count: int
    valid_anchor_count: int
    mean_offset_seconds: Optional[float]
    median_offset_seconds: Optional[float]
    min_offset_seconds: Optional[float]
    max_offset_seconds: Optional[float]
    std_dev_seconds: Optional[float]
    offset_variation_seconds: Optional[float]
    weighted_mean_offset_seconds: Optional[float]
    propagated_uncertainty_seconds: Optional[float]
    confidence_level: str
    has_conflicts: bool = False
    outlier_anchor_ids: list[str] = field(default_factory=list)
    supporting_anchor_ids: list[str] = field(default_factory=list)
    limitations: str = ""
    computed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "estimate_id": self.estimate_id,
            "investigation_id": self.investigation_id,
            "anchor_count": self.anchor_count,
            "valid_anchor_count": self.valid_anchor_count,
            "mean_offset_seconds": self.mean_offset_seconds,
            "median_offset_seconds": self.median_offset_seconds,
            "min_offset_seconds": self.min_offset_seconds,
            "max_offset_seconds": self.max_offset_seconds,
            "std_dev_seconds": self.std_dev_seconds,
            "offset_variation_seconds": self.offset_variation_seconds,
            "weighted_mean_offset_seconds": self.weighted_mean_offset_seconds,
            "propagated_uncertainty_seconds": self.propagated_uncertainty_seconds,
            "confidence_level": self.confidence_level,
            "has_conflicts": self.has_conflicts,
            "outlier_anchor_ids": self.outlier_anchor_ids,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "limitations": self.limitations,
            "computed_at": self.computed_at,
        }


@dataclass
class AnchorCorrelationRecord:
    correlation_id: str
    investigation_id: str
    anchor_id: Optional[str]
    forensic_event_id: Optional[str]
    classification: str
    reason: str
    matching_tolerance_seconds: float
    time_delta_seconds: Optional[float]
    observed_timestamp_utc: str
    reference_timestamp_utc: Optional[str]
    applied_offset_seconds: Optional[float]
    estimated_corrected_timestamp_utc: Optional[str]
    confidence_level: str
    uncertainty_seconds: Optional[float]
    supporting_event_ids: list[str] = field(default_factory=list)
    limitations: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "investigation_id": self.investigation_id,
            "anchor_id": self.anchor_id,
            "forensic_event_id": self.forensic_event_id,
            "classification": self.classification,
            "classification_label": CORRELATION_CLASSIFICATION_LABELS.get(
                self.classification, self.classification
            ),
            "reason": self.reason,
            "matching_tolerance_seconds": self.matching_tolerance_seconds,
            "time_delta_seconds": self.time_delta_seconds,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "reference_timestamp_utc": self.reference_timestamp_utc,
            "applied_offset_seconds": self.applied_offset_seconds,
            "estimated_corrected_timestamp_utc": self.estimated_corrected_timestamp_utc,
            "confidence_level": self.confidence_level,
            "uncertainty_seconds": self.uncertainty_seconds,
            "supporting_event_ids": self.supporting_event_ids,
            "limitations": self.limitations,
            "created_at": self.created_at,
        }


@dataclass
class AuditLogRecord:
    action: str
    module: str
    description: str = ""
    actor: str = "system"
    investigation_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)
    log_id: Optional[int] = None

    @property
    def timestamp(self) -> str:
        return self.created_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_id": self.log_id,
            "investigation_id": self.investigation_id,
            "action": self.action,
            "description": self.description,
            "actor": self.actor,
            "module": self.module,
            "details": self.details,
            "timestamp": self.created_at,
            "created_at": self.created_at,
        }


@dataclass
class TemporalAnalysisRunRecord:
    run_id: str
    investigation_id: str
    window_duration_seconds: float
    overlap_seconds: float = 0.0
    min_anchor_count: int = 2
    offset_change_threshold_seconds: float = 15.0
    uncertainty_threshold_seconds: float = 10.0
    drift_rate_threshold_sec_per_hour: float = 2.0
    window_count: int = 0
    supported_window_count: int = 0
    boundary_count: int = 0
    anomaly_count: int = 0
    segment_count: int = 0
    drift_classification: str = "insufficient_evidence"
    drift_rate_sec_per_hour: Optional[float] = None
    drift_rate_sec_per_day: Optional[float] = None
    drift_summary: Dict[str, Any] = field(default_factory=dict)
    limitations: str = ""
    actor: str = "investigator"
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "window_duration_seconds": self.window_duration_seconds,
            "overlap_seconds": self.overlap_seconds,
            "min_anchor_count": self.min_anchor_count,
            "offset_change_threshold_seconds": self.offset_change_threshold_seconds,
            "uncertainty_threshold_seconds": self.uncertainty_threshold_seconds,
            "drift_rate_threshold_sec_per_hour": self.drift_rate_threshold_sec_per_hour,
            "window_count": self.window_count,
            "supported_window_count": self.supported_window_count,
            "boundary_count": self.boundary_count,
            "anomaly_count": self.anomaly_count,
            "segment_count": self.segment_count,
            "drift_classification": self.drift_classification,
            "drift_classification_label": DRIFT_CLASSIFICATION_LABELS.get(
                self.drift_classification, self.drift_classification
            ),
            "drift_rate_sec_per_hour": self.drift_rate_sec_per_hour,
            "drift_rate_sec_per_day": self.drift_rate_sec_per_day,
            "drift_summary": self.drift_summary,
            "limitations": self.limitations,
            "actor": self.actor,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


@dataclass
class TemporalWindowRecord:
    window_id: str
    run_id: str
    investigation_id: str
    window_index: int
    window_start_utc: str
    window_end_utc: str
    window_duration_seconds: float
    anchor_count: int = 0
    valid_anchor_count: int = 0
    window_mode: str = "fixed"
    overlap_seconds: float = 0.0
    mean_offset_seconds: Optional[float] = None
    median_offset_seconds: Optional[float] = None
    weighted_offset_seconds: Optional[float] = None
    standard_deviation_seconds: Optional[float] = None
    mad_seconds: Optional[float] = None
    uncertainty_seconds: Optional[float] = None
    offset_min_seconds: Optional[float] = None
    offset_max_seconds: Optional[float] = None
    confidence_level: str = "insufficient"
    coverage_status: str = "insufficient_coverage"
    measurement_basis: str = "insufficient"
    supporting_anchor_ids: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "window_id": self.window_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "window_index": self.window_index,
            "window_mode": self.window_mode,
            "window_start_utc": self.window_start_utc,
            "window_end_utc": self.window_end_utc,
            "window_duration_seconds": self.window_duration_seconds,
            "overlap_seconds": self.overlap_seconds,
            "anchor_count": self.anchor_count,
            "valid_anchor_count": self.valid_anchor_count,
            "mean_offset_seconds": self.mean_offset_seconds,
            "median_offset_seconds": self.median_offset_seconds,
            "weighted_offset_seconds": self.weighted_offset_seconds,
            "standard_deviation_seconds": self.standard_deviation_seconds,
            "mad_seconds": self.mad_seconds,
            "uncertainty_seconds": self.uncertainty_seconds,
            "offset_min_seconds": self.offset_min_seconds,
            "offset_max_seconds": self.offset_max_seconds,
            "confidence_level": self.confidence_level,
            "coverage_status": self.coverage_status,
            "measurement_basis": self.measurement_basis,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "warnings": self.warnings,
            "created_at": self.created_at,
        }


@dataclass
class TemporalBoundaryRecord:
    boundary_id: str
    run_id: str
    investigation_id: str
    boundary_type: str
    boundary_start_utc: str
    boundary_end_utc: str
    earliest_possible_time: str
    latest_possible_time: str
    estimated_transition_time: Optional[str] = None
    transition_time_uncertainty: Optional[float] = None
    is_observed_system_event: bool = False
    previous_offset_seconds: Optional[float] = None
    next_offset_seconds: Optional[float] = None
    offset_change_seconds: Optional[float] = None
    uncertainty_seconds: Optional[float] = None
    confidence_level: str = "insufficient"
    detection_method: str = ""
    supporting_event_ids: list[str] = field(default_factory=list)
    supporting_anchor_ids: list[str] = field(default_factory=list)
    explanation: str = ""
    explanation_details: Dict[str, Any] = field(default_factory=dict)
    limitations: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "boundary_id": self.boundary_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "boundary_type": self.boundary_type,
            "boundary_type_label": BOUNDARY_TYPE_LABELS.get(self.boundary_type, self.boundary_type),
            "boundary_start_utc": self.boundary_start_utc,
            "boundary_end_utc": self.boundary_end_utc,
            "earliest_possible_time": self.earliest_possible_time,
            "latest_possible_time": self.latest_possible_time,
            "estimated_transition_time": self.estimated_transition_time,
            "transition_time_uncertainty": self.transition_time_uncertainty,
            "is_observed_system_event": self.is_observed_system_event,
            "previous_offset_seconds": self.previous_offset_seconds,
            "next_offset_seconds": self.next_offset_seconds,
            "offset_change_seconds": self.offset_change_seconds,
            "uncertainty_seconds": self.uncertainty_seconds,
            "confidence_level": self.confidence_level,
            "detection_method": self.detection_method,
            "supporting_event_ids": self.supporting_event_ids,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "explanation": self.explanation,
            "explanation_details": self.explanation_details,
            "limitations": self.limitations,
            "created_at": self.created_at,
        }


@dataclass
class TemporalAnomalyRecord:
    anomaly_id: str
    run_id: str
    investigation_id: str
    anomaly_type: str
    severity: str
    confidence_level: str
    window_id: Optional[str] = None
    boundary_id: Optional[str] = None
    observed_start_utc: str = ""
    observed_end_utc: str = ""
    affected_event_ids: list[str] = field(default_factory=list)
    supporting_anchor_ids: list[str] = field(default_factory=list)
    observed_value: str = ""
    expected_value: str = ""
    threshold_used: str = ""
    uncertainty_seconds: Optional[float] = None
    explanation: str = ""
    explanation_details: Dict[str, Any] = field(default_factory=dict)
    alternative_explanations: list[str] = field(default_factory=list)
    limitations: str = ""
    review_status: str = "unreviewed"
    review_notes: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "anomaly_id": self.anomaly_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "anomaly_type": self.anomaly_type,
            "anomaly_type_label": TEMPORAL_ANOMALY_TYPE_LABELS.get(self.anomaly_type, self.anomaly_type),
            "severity": self.severity,
            "confidence_level": self.confidence_level,
            "window_id": self.window_id,
            "boundary_id": self.boundary_id,
            "observed_start_utc": self.observed_start_utc,
            "observed_end_utc": self.observed_end_utc,
            "affected_event_ids": self.affected_event_ids,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "observed_value": self.observed_value,
            "expected_value": self.expected_value,
            "threshold_used": self.threshold_used,
            "uncertainty_seconds": self.uncertainty_seconds,
            "explanation": self.explanation,
            "explanation_details": self.explanation_details,
            "alternative_explanations": self.alternative_explanations,
            "limitations": self.limitations,
            "review_status": self.review_status,
            "review_notes": self.review_notes,
            "created_at": self.created_at,
        }


@dataclass
class ClockModelSegmentRecord:
    segment_id: str
    run_id: str
    investigation_id: str
    segment_index: int
    segment_start_utc: str
    segment_end_utc: str
    segment_type: str
    base_offset_seconds: Optional[float] = None
    drift_rate_sec_per_hour: Optional[float] = None
    drift_rate_sec_per_day: Optional[float] = None
    reference_epoch_utc: Optional[str] = None
    uncertainty_seconds: Optional[float] = None
    confidence_level: str = "insufficient"
    is_supported: bool = False
    extrapolation_warning: str = ""
    supporting_anchor_ids: list[str] = field(default_factory=list)
    supporting_window_ids: list[str] = field(default_factory=list)
    limitations: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "segment_id": self.segment_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "segment_index": self.segment_index,
            "segment_start_utc": self.segment_start_utc,
            "segment_end_utc": self.segment_end_utc,
            "segment_type": self.segment_type,
            "segment_type_label": SEGMENT_TYPE_LABELS.get(self.segment_type, self.segment_type),
            "base_offset_seconds": self.base_offset_seconds,
            "drift_rate_sec_per_hour": self.drift_rate_sec_per_hour,
            "drift_rate_sec_per_day": self.drift_rate_sec_per_day,
            "reference_epoch_utc": self.reference_epoch_utc,
            "uncertainty_seconds": self.uncertainty_seconds,
            "confidence_level": self.confidence_level,
            "is_supported": self.is_supported,
            "extrapolation_warning": self.extrapolation_warning,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "supporting_window_ids": self.supporting_window_ids,
            "limitations": self.limitations,
            "created_at": self.created_at,
        }


@dataclass
class NTFSAnalysisRunRecord:
    run_id: str
    investigation_id: str
    status: str = "completed"
    discrepancy_threshold_seconds: float = 300.0
    large_discrepancy_threshold_seconds: float = 86400.0
    tunneling_window_seconds: float = 15.0
    repeated_metadata_threshold: int = 3
    correlation_tolerance_seconds: float = 300.0
    mft_records_analyzed: int = 0
    usn_records_analyzed: int = 0
    logfile_records_analyzed: int = 0
    findings_count: int = 0
    suspicious_count: int = 0
    strong_indicator_count: int = 0
    correlations_count: int = 0
    artifact_coverage: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    limitations: str = ""
    actor: str = "investigator"
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "status": self.status,
            "discrepancy_threshold_seconds": self.discrepancy_threshold_seconds,
            "large_discrepancy_threshold_seconds": self.large_discrepancy_threshold_seconds,
            "tunneling_window_seconds": self.tunneling_window_seconds,
            "repeated_metadata_threshold": self.repeated_metadata_threshold,
            "correlation_tolerance_seconds": self.correlation_tolerance_seconds,
            "mft_records_analyzed": self.mft_records_analyzed,
            "usn_records_analyzed": self.usn_records_analyzed,
            "logfile_records_analyzed": self.logfile_records_analyzed,
            "findings_count": self.findings_count,
            "suspicious_count": self.suspicious_count,
            "strong_indicator_count": self.strong_indicator_count,
            "correlations_count": self.correlations_count,
            "artifact_coverage": self.artifact_coverage,
            "summary": self.summary,
            "limitations": self.limitations,
            "actor": self.actor,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


@dataclass
class NTFSDetectionFindingRecord:
    finding_id: str
    run_id: str
    investigation_id: str
    rule_id: str
    rule_name: str
    classification: str
    severity: str
    confidence_level: str
    confidence_rationale: str = ""
    evidence_id: Optional[str] = None
    file_name: str = ""
    file_path: str = ""
    file_reference: str = ""
    sequence_number: str = ""
    summary: str = ""
    finding_fingerprint: str = ""
    supporting_artifacts: list[str] = field(default_factory=list)
    supporting_record_ids: list[str] = field(default_factory=list)
    supporting_event_ids: list[str] = field(default_factory=list)
    supporting_anchor_ids: list[str] = field(default_factory=list)
    supporting_boundary_ids: list[str] = field(default_factory=list)
    timestamps_compared: Dict[str, Any] = field(default_factory=dict)
    calculated_difference_seconds: Optional[float] = None
    explanation: Dict[str, Any] = field(default_factory=dict)
    alternative_explanations: list[str] = field(default_factory=list)
    limitations: str = ""
    review_status: str = "pending_review"
    reviewer_notes: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "evidence_id": self.evidence_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "classification": self.classification,
            "classification_label": NTFS_CLASSIFICATION_LABELS.get(
                self.classification, self.classification
            ),
            "severity": self.severity,
            "severity_label": NTFS_SEVERITY_LABELS.get(self.severity, self.severity),
            "confidence_level": self.confidence_level,
            "confidence_rationale": self.confidence_rationale,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "file_reference": self.file_reference,
            "sequence_number": self.sequence_number,
            "summary": self.summary,
            "finding_fingerprint": self.finding_fingerprint,
            "supporting_artifacts": self.supporting_artifacts,
            "supporting_record_ids": self.supporting_record_ids,
            "supporting_event_ids": self.supporting_event_ids,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "supporting_boundary_ids": self.supporting_boundary_ids,
            "timestamps_compared": self.timestamps_compared,
            "calculated_difference_seconds": self.calculated_difference_seconds,
            "explanation": self.explanation,
            "alternative_explanations": self.alternative_explanations,
            "limitations": self.limitations,
            "review_status": self.review_status,
            "review_status_label": NTFS_REVIEW_STATUS_LABELS.get(
                self.review_status, self.review_status
            ),
            "reviewer_notes": self.reviewer_notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class NTFSRecordCorrelationRecord:
    correlation_id: str
    run_id: str
    investigation_id: str
    file_name: str
    file_reference: str
    sequence_number: str
    source_artifact_a: str
    source_record_a: str
    source_artifact_b: str
    source_record_b: str
    correlation_method: str
    time_tolerance_seconds: float
    time_delta_seconds: Optional[float] = None
    supporting_fields: Dict[str, Any] = field(default_factory=dict)
    source_artifact_ids: list[str] = field(default_factory=list)
    confidence_level: str = "medium"
    confidence_explanation: str = ""
    limitations: str = ""
    independent_sources_count: int = 2
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "file_name": self.file_name,
            "file_reference": self.file_reference,
            "sequence_number": self.sequence_number,
            "source_artifact_a": self.source_artifact_a,
            "source_record_a": self.source_record_a,
            "source_artifact_b": self.source_artifact_b,
            "source_record_b": self.source_record_b,
            "correlation_method": self.correlation_method,
            "time_tolerance_seconds": self.time_tolerance_seconds,
            "time_delta_seconds": self.time_delta_seconds,
            "supporting_fields": self.supporting_fields,
            "source_artifact_ids": self.source_artifact_ids,
            "confidence_level": self.confidence_level,
            "confidence_explanation": self.confidence_explanation,
            "limitations": self.limitations,
            "independent_sources_count": self.independent_sources_count,
            "created_at": self.created_at,
        }


@dataclass
class NTFSRuleResultRecord:
    rule_result_id: str
    run_id: str
    investigation_id: str
    rule_id: str
    rule_name: str
    description: str
    required_artifacts: list[str] = field(default_factory=list)
    available_artifacts: list[str] = field(default_factory=list)
    status: str = "executed"
    classification: str = "no_anomaly_detected"
    records_evaluated: int = 0
    findings_triggered: int = 0
    conditions_summary: str = ""
    limitations: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_result_id": self.rule_result_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "description": self.description,
            "required_artifacts": self.required_artifacts,
            "available_artifacts": self.available_artifacts,
            "status": self.status,
            "classification": self.classification,
            "classification_label": NTFS_CLASSIFICATION_LABELS.get(
                self.classification, self.classification
            ),
            "records_evaluated": self.records_evaluated,
            "findings_triggered": self.findings_triggered,
            "conditions_summary": self.conditions_summary,
            "limitations": self.limitations,
            "created_at": self.created_at,
        }


@dataclass
class NTFSInvestigatorReviewRecord:
    review_id: Optional[int]
    finding_id: str
    investigation_id: str
    previous_status: str
    new_status: str
    reviewer: str = "investigator"
    reason: str = ""
    reviewed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "review_id": self.review_id,
            "finding_id": self.finding_id,
            "investigation_id": self.investigation_id,
            "previous_status": self.previous_status,
            "new_status": self.new_status,
            "new_status_label": NTFS_REVIEW_STATUS_LABELS.get(self.new_status, self.new_status),
            "reviewer": self.reviewer,
            "reason": self.reason,
            "reviewed_at": self.reviewed_at,
        }


@dataclass
class MLAnalysisRunRecord:
    run_id: str
    investigation_id: str
    run_type: str  # 'training' | 'prediction'
    status: str = "completed"
    model_id: Optional[str] = None
    model_version: str = ""
    training_run_id: Optional[str] = None
    feature_schema_version: str = "etaf-ml-v1.0"
    records_analyzed: int = 0
    feature_count: int = 0
    anomalies_detected: int = 0
    high_anomaly_count: int = 0
    unusual_pattern_count: int = 0
    normal_pattern_count: int = 0
    insufficient_coverage_count: int = 0
    prediction_error_count: int = 0
    correlations_count: int = 0
    config: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    limitations: str = ""
    actor: str = "investigator"
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "run_type": self.run_type,
            "run_type_label": ML_RUN_TYPE_LABELS.get(self.run_type, self.run_type),
            "status": self.status,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "training_run_id": self.training_run_id,
            "feature_schema_version": self.feature_schema_version,
            "records_analyzed": self.records_analyzed,
            "feature_count": self.feature_count,
            "anomalies_detected": self.anomalies_detected,
            "high_anomaly_count": self.high_anomaly_count,
            "unusual_pattern_count": self.unusual_pattern_count,
            "normal_pattern_count": self.normal_pattern_count,
            "insufficient_coverage_count": self.insufficient_coverage_count,
            "prediction_error_count": self.prediction_error_count,
            "correlations_count": self.correlations_count,
            "config": self.config,
            "summary": self.summary,
            "limitations": self.limitations,
            "actor": self.actor,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


@dataclass
class MLModelRecord:
    model_id: str
    investigation_id: str
    training_run_id: str
    model_version: str
    backend: str
    feature_schema_version: str = "etaf-ml-v1.0"
    selected_features: list[str] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)
    preprocessing: Dict[str, Any] = field(default_factory=dict)
    baseline_stats: Dict[str, Any] = field(default_factory=dict)
    training_sample_count: int = 0
    feature_count: int = 0
    artifact_filename: str = ""
    artifact_sha256: str = ""
    status: str = "trained"
    is_active: bool = True
    created_by: str = "investigator"
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self, include_internal_filename: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model_id": self.model_id,
            "investigation_id": self.investigation_id,
            "training_run_id": self.training_run_id,
            "model_version": self.model_version,
            "backend": self.backend,
            "feature_schema_version": self.feature_schema_version,
            "selected_features": self.selected_features,
            "config": self.config,
            "preprocessing": self.preprocessing,
            "baseline_stats": self.baseline_stats,
            "training_sample_count": self.training_sample_count,
            "feature_count": self.feature_count,
            "artifact_sha256": self.artifact_sha256,
            "status": self.status,
            "is_active": self.is_active,
            "created_by": self.created_by,
            "created_at": self.created_at,
        }
        if include_internal_filename:
            payload["artifact_filename"] = self.artifact_filename
        return payload


@dataclass
class TemporalAnomalyPredictionRecord:
    prediction_id: str
    run_id: str
    investigation_id: str
    model_id: str
    model_version: str
    record_key: str
    primary_event_id: Optional[str] = None
    observed_timestamp_utc: str = ""
    source_artifact: str = ""
    object_name: str = ""
    anomaly_score: Optional[float] = None
    raw_decision_score: Optional[float] = None
    anomaly_rank: Optional[int] = None
    anomaly_classification: str = "normal_pattern"
    feature_coverage_ratio: float = 0.0
    missing_feature_count: int = 0
    feature_contributions: list[Dict[str, Any]] = field(default_factory=list)
    related_event_ids: list[str] = field(default_factory=list)
    related_evidence_ids: list[str] = field(default_factory=list)
    related_anchor_ids: list[str] = field(default_factory=list)
    related_ntfs_finding_ids: list[str] = field(default_factory=list)
    review_status: str = "pending_review"
    reviewer_name: str = ""
    reviewer_notes: str = ""
    reviewed_at: Optional[str] = None
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prediction_id": self.prediction_id,
            "analysis_run_id": self.run_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "record_key": self.record_key,
            "primary_event_id": self.primary_event_id,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "source_artifact": self.source_artifact,
            "object_name": self.object_name,
            "anomaly_score": self.anomaly_score,
            "raw_decision_score": self.raw_decision_score,
            "anomaly_rank": self.anomaly_rank,
            "anomaly_classification": self.anomaly_classification,
            "anomaly_classification_label": ML_CLASSIFICATION_LABELS.get(
                self.anomaly_classification, self.anomaly_classification
            ),
            "feature_coverage_ratio": self.feature_coverage_ratio,
            "missing_feature_count": self.missing_feature_count,
            "feature_contributions_or_proxies": self.feature_contributions,
            "related_event_ids": self.related_event_ids,
            "related_evidence_ids": self.related_evidence_ids,
            "related_anchor_ids": self.related_anchor_ids,
            "related_ntfs_finding_ids": self.related_ntfs_finding_ids,
            "review_status": self.review_status,
            "review_status_label": ML_REVIEW_STATUS_LABELS.get(
                self.review_status, self.review_status
            ),
            "reviewer_name": self.reviewer_name,
            "reviewer_notes": self.reviewer_notes,
            "reviewed_at": self.reviewed_at,
            "created_at": self.created_at,
        }


@dataclass
class MLFeatureSnapshotRecord:
    snapshot_id: str
    run_id: str
    investigation_id: str
    record_key: str
    primary_event_id: Optional[str] = None
    feature_schema_version: str = "etaf-ml-v1.0"
    observed_timestamp_utc: str = ""
    feature_values: Dict[str, Optional[float]] = field(default_factory=dict)
    missing_flags: Dict[str, bool] = field(default_factory=dict)
    feature_coverage_ratio: float = 0.0
    source_metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "record_key": self.record_key,
            "primary_event_id": self.primary_event_id,
            "feature_schema_version": self.feature_schema_version,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "feature_values": self.feature_values,
            "missing_flags": self.missing_flags,
            "feature_coverage_ratio": self.feature_coverage_ratio,
            "source_metadata": self.source_metadata,
            "created_at": self.created_at,
        }


@dataclass
class MLAnomalyExplanationRecord:
    explanation_id: str
    prediction_id: str
    run_id: str
    investigation_id: str
    model_id: str
    unusual_features: list[Dict[str, Any]] = field(default_factory=list)
    baseline_comparison: list[Dict[str, Any]] = field(default_factory=list)
    perturbation_sensitivity: list[Dict[str, Any]] = field(default_factory=list)
    explanation: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "explanation_id": self.explanation_id,
            "prediction_id": self.prediction_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "model_id": self.model_id,
            "unusual_features": self.unusual_features,
            "baseline_comparison": self.baseline_comparison,
            "perturbation_sensitivity": self.perturbation_sensitivity,
            "explanation": self.explanation,
            "created_at": self.created_at,
        }


@dataclass
class MLForensicCorrelationRecord:
    correlation_id: str
    run_id: str
    investigation_id: str
    prediction_id: Optional[str] = None
    correlation_type: str = "insufficient_coverage"
    ml_classification: str = "not_evaluated"
    rule_classification: str = "none"
    related_event_ids: list[str] = field(default_factory=list)
    related_anchor_ids: list[str] = field(default_factory=list)
    related_boundary_ids: list[str] = field(default_factory=list)
    related_ntfs_finding_ids: list[str] = field(default_factory=list)
    independent_evidence_count: int = 0
    summary: str = ""
    limitations: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "run_id": self.run_id,
            "investigation_id": self.investigation_id,
            "prediction_id": self.prediction_id,
            "correlation_type": self.correlation_type,
            "correlation_type_label": ML_CORRELATION_LABELS.get(
                self.correlation_type, self.correlation_type
            ),
            "ml_classification": self.ml_classification,
            "ml_classification_label": ML_CLASSIFICATION_LABELS.get(
                self.ml_classification, self.ml_classification
            ),
            "rule_classification": self.rule_classification,
            "related_event_ids": self.related_event_ids,
            "related_anchor_ids": self.related_anchor_ids,
            "related_boundary_ids": self.related_boundary_ids,
            "related_ntfs_finding_ids": self.related_ntfs_finding_ids,
            "independent_evidence_count": self.independent_evidence_count,
            "summary": self.summary,
            "limitations": self.limitations,
            "created_at": self.created_at,
        }


@dataclass
class TimelineEventRecord:
    """Unified Phase 9 forensic timeline event record preserving observed vs. estimated separation."""

    timeline_event_id: str
    investigation_id: str
    source_type: str
    source_artifact: str
    source_record_id: str
    event_type: str
    event_category: str
    source_evidence_id: Optional[str] = None
    forensic_event_id: Optional[str] = None
    object_name: str = ""
    object_path: str = ""
    file_reference: str = ""
    observed_timestamp_utc: Optional[str] = None
    estimated_corrected_timestamp_utc: Optional[str] = None
    estimated_time_earliest_utc: Optional[str] = None
    estimated_time_latest_utc: Optional[str] = None
    timestamp_status: str = "observed_valid"
    clock_offset_seconds: Optional[float] = None
    uncertainty_seconds: Optional[float] = None
    clock_model_segment_id: Optional[str] = None
    clock_model_confidence: str = "insufficient"
    boundary_period_id: Optional[str] = None
    anomaly_classification: str = "none"
    ml_classification: str = "not_evaluated"
    ntfs_rule_ids: list[str] = field(default_factory=list)
    severity: str = "informational"
    severity_rank: int = 0
    review_status: str = "not_applicable"
    is_anomaly: bool = False
    is_uncertain: bool = False
    supporting_anchor_ids: list[str] = field(default_factory=list)
    supporting_ntfs_finding_ids: list[str] = field(default_factory=list)
    supporting_ml_prediction_ids: list[str] = field(default_factory=list)
    supporting_boundary_ids: list[str] = field(default_factory=list)
    explanation_summary: str = ""
    uncertainty_details: Dict[str, Any] = field(default_factory=dict)
    source_provenance: Dict[str, Any] = field(default_factory=dict)
    group_id: str = ""
    group_type: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timeline_event_id": self.timeline_event_id,
            "investigation_id": self.investigation_id,
            "source_type": self.source_type,
            "source_artifact": self.source_artifact,
            "source_evidence_id": self.source_evidence_id,
            "source_record_id": self.source_record_id,
            "forensic_event_id": self.forensic_event_id,
            "event_type": self.event_type,
            "event_category": self.event_category,
            "event_category_label": TIMELINE_EVENT_CATEGORY_LABELS.get(
                self.event_category, self.event_category
            ),
            "object_name": self.object_name,
            "object_path": self.object_path,
            "file_reference": self.file_reference,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "estimated_corrected_timestamp_utc": self.estimated_corrected_timestamp_utc,
            "estimated_time_earliest_utc": self.estimated_time_earliest_utc,
            "estimated_time_latest_utc": self.estimated_time_latest_utc,
            "timestamp_status": self.timestamp_status,
            "timestamp_status_label": TIMELINE_TIMESTAMP_STATUS_LABELS.get(
                self.timestamp_status, self.timestamp_status
            ),
            "clock_offset_seconds": self.clock_offset_seconds,
            "uncertainty_seconds": self.uncertainty_seconds,
            "clock_model_segment_id": self.clock_model_segment_id,
            "clock_model_confidence": self.clock_model_confidence,
            "boundary_period_id": self.boundary_period_id,
            "anomaly_classification": self.anomaly_classification,
            "ml_classification": self.ml_classification,
            "ntfs_rule_ids": self.ntfs_rule_ids,
            "severity": self.severity,
            "severity_label": TIMELINE_SEVERITY_LABELS.get(self.severity, self.severity),
            "severity_rank": self.severity_rank,
            "review_status": self.review_status,
            "is_anomaly": self.is_anomaly,
            "is_uncertain": self.is_uncertain,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "supporting_ntfs_finding_ids": self.supporting_ntfs_finding_ids,
            "supporting_ml_prediction_ids": self.supporting_ml_prediction_ids,
            "supporting_boundary_ids": self.supporting_boundary_ids,
            "explanation_summary": self.explanation_summary,
            "uncertainty_details": self.uncertainty_details,
            "source_provenance": self.source_provenance,
            "group_id": self.group_id,
            "group_type": self.group_type,
            "group_type_label": TIMELINE_GROUP_TYPE_LABELS.get(self.group_type, self.group_type),
            "created_at": self.created_at,
        }


class KnowledgeDocumentNotFoundError(ForensicDatabaseError):
    """Raised when a requested RAG knowledge document does not exist or is out of scope."""


class KnowledgeConversationNotFoundError(ForensicDatabaseError):
    """Raised when a requested RAG conversation does not exist or is out of scope."""


class KnowledgeSecurityError(ForensicDatabaseError):
    """Raised on unauthorized scope access, tampered vector index, or unsafe document content."""


@dataclass
class KnowledgeCategoryRecord:
    category_id: str
    slug: str
    name: str
    description: str = ""
    is_system_default: bool = True
    created_by: str = "system"
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category_id": self.category_id,
            "slug": self.slug,
            "name": self.name,
            "description": self.description,
            "is_system_default": self.is_system_default,
            "created_by": self.created_by,
            "created_at": self.created_at,
        }


@dataclass
class KnowledgeDocumentRecord:
    document_id: str
    document_title: str
    original_filename: str
    file_format: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    stored_filename: str = ""
    storage_path: str = ""
    author: Optional[str] = None
    publisher: Optional[str] = None
    source_url: Optional[str] = None
    publication_date: Optional[str] = None
    document_type: str = "uploaded_reference"
    document_version: Optional[str] = None
    category_slug: str = "digital_forensics_fundamentals"
    reliability_tier: int = 5
    ingestion_timestamp: str = field(default_factory=utc_now_iso)
    verification_status: str = "unverified"
    access_scope: str = "public_knowledge"
    investigation_id: Optional[str] = None
    index_status: str = "pending"
    chunk_count: int = 0
    embedding_model: str = ""
    embedding_model_version: str = ""
    index_version: str = ""
    last_indexed_at: Optional[str] = None
    extraction_warnings: list[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    uploaded_by: str = "investigator"
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self, include_internal_path: bool = False) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "document_id": self.document_id,
            "document_title": self.document_title,
            "original_filename": self.original_filename,
            "file_format": self.file_format,
            "mime_type": self.mime_type,
            "file_size_bytes": self.file_size_bytes,
            "author": self.author,
            "publisher": self.publisher,
            "source_url": self.source_url,
            "publication_date": self.publication_date,
            "document_type": self.document_type,
            "document_type_label": KNOWLEDGE_DOCUMENT_TYPE_LABELS.get(
                self.document_type, self.document_type
            ),
            "document_version": self.document_version,
            "category_slug": self.category_slug,
            "reliability_tier": self.reliability_tier,
            "sha256_hash": self.sha256_hash,
            "ingestion_timestamp": self.ingestion_timestamp,
            "verification_status": self.verification_status,
            "verification_status_label": KNOWLEDGE_VERIFICATION_STATUS_LABELS.get(
                self.verification_status, self.verification_status
            ),
            "access_scope": self.access_scope,
            "access_scope_label": KNOWLEDGE_ACCESS_SCOPE_LABELS.get(
                self.access_scope, self.access_scope
            ),
            "investigation_id": self.investigation_id,
            "index_status": self.index_status,
            "index_status_label": KNOWLEDGE_INDEX_STATUS_LABELS.get(
                self.index_status, self.index_status
            ),
            "chunk_count": self.chunk_count,
            "embedding_model": self.embedding_model,
            "embedding_model_version": self.embedding_model_version,
            "index_version": self.index_version,
            "last_indexed_at": self.last_indexed_at,
            "extraction_warnings": self.extraction_warnings,
            "metadata": self.metadata,
            "uploaded_by": self.uploaded_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if include_internal_path:
            payload["stored_filename"] = self.stored_filename
            payload["storage_path"] = self.storage_path
        return payload


@dataclass
class KnowledgeChunkRecord:
    chunk_id: str
    document_id: str
    chunk_index: int
    document_title: str
    section_title: str
    page_number: Optional[int]
    source_location: str
    content_hash: str
    chunk_text: str
    char_count: int = 0
    token_estimate: int = 0
    access_scope: str = "public_knowledge"
    investigation_id: Optional[str] = None
    category_slug: str = "digital_forensics_fundamentals"
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "document_id": self.document_id,
            "chunk_index": self.chunk_index,
            "document_title": self.document_title,
            "section_title": self.section_title,
            "page_number": self.page_number,
            "source_location": self.source_location,
            "content_hash": self.content_hash,
            "chunk_text": self.chunk_text,
            "char_count": self.char_count,
            "token_estimate": self.token_estimate,
            "access_scope": self.access_scope,
            "investigation_id": self.investigation_id,
            "category_slug": self.category_slug,
            "metadata": self.metadata,
            "created_at": self.created_at,
        }


@dataclass
class KnowledgeIndexRunRecord:
    run_id: str
    run_type: str = "incremental"
    status: str = "completed"
    embedding_model: str = ""
    embedding_model_version: str = ""
    embedding_backend: str = ""
    vector_dimension: int = 384
    vector_backend: str = ""
    index_version: str = ""
    documents_processed: int = 0
    chunks_indexed: int = 0
    index_sha256: str = ""
    warnings: list[str] = field(default_factory=list)
    error_message: str = ""
    actor: str = "investigator"
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "run_type": self.run_type,
            "status": self.status,
            "embedding_model": self.embedding_model,
            "embedding_model_version": self.embedding_model_version,
            "embedding_backend": self.embedding_backend,
            "vector_dimension": self.vector_dimension,
            "vector_backend": self.vector_backend,
            "index_version": self.index_version,
            "documents_processed": self.documents_processed,
            "chunks_indexed": self.chunks_indexed,
            "index_sha256": self.index_sha256,
            "warnings": self.warnings,
            "error_message": self.error_message,
            "actor": self.actor,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


@dataclass
class KnowledgeConversationRecord:
    conversation_id: str
    title: str
    mode: str = "general"
    investigation_id: Optional[str] = None
    external_ai_authorized: bool = False
    investigation_context_authorized: bool = False
    created_by: str = "investigator"
    message_count: int = 0
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "conversation_id": self.conversation_id,
            "title": self.title,
            "mode": self.mode,
            "mode_label": KNOWLEDGE_CHAT_MODE_LABELS.get(self.mode, self.mode),
            "investigation_id": self.investigation_id,
            "external_ai_authorized": self.external_ai_authorized,
            "investigation_context_authorized": self.investigation_context_authorized,
            "created_by": self.created_by,
            "message_count": self.message_count,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class KnowledgeMessageRecord:
    message_id: str
    conversation_id: str
    role: str
    content: str
    mode: str = "general"
    investigation_id: Optional[str] = None
    generation_mode: str = "retrieval_only"
    model_used: str = ""
    insufficient_context: bool = False
    has_conflicting_sources: bool = False
    citations: list[Dict[str, Any]] = field(default_factory=list)
    retrieved_chunks: list[Dict[str, Any]] = field(default_factory=list)
    verification_summary: Dict[str, Any] = field(default_factory=dict)
    privacy_flags: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "message_id": self.message_id,
            "conversation_id": self.conversation_id,
            "role": self.role,
            "content": self.content,
            "mode": self.mode,
            "investigation_id": self.investigation_id,
            "generation_mode": self.generation_mode,
            "model_used": self.model_used,
            "insufficient_context": self.insufficient_context,
            "has_conflicting_sources": self.has_conflicting_sources,
            "citations": self.citations,
            "retrieved_chunks": self.retrieved_chunks,
            "verification_summary": self.verification_summary,
            "privacy_flags": self.privacy_flags,
            "created_at": self.created_at,
        }


# ---------------------------------------------------------------------------
# Phase 11 — Explainable AI-Assisted Investigation Models & Catalogs
# ---------------------------------------------------------------------------

AI_QUESTION_CATEGORY_LABELS: Dict[str, str] = {
    "investigation_summary": "Investigation Summary",
    "evidence_integrity": "Evidence Integrity & Custody",
    "timestamp_interpretation": "Timestamp Interpretation",
    "clock_offset_explanation": "Clock-Offset Explanation",
    "time_anchor_explanation": "Time-Anchor Explanation",
    "temporal_anomaly_explanation": "Temporal Anomaly Explanation",
    "ntfs_timestamp_analysis": "NTFS Timestamp Analysis",
    "usn_journal_interpretation": "USN Journal Interpretation",
    "logfile_interpretation": "$LogFile Interpretation",
    "ml_anomaly_explanation": "ML Anomaly Explanation",
    "event_correlation": "Event Correlation",
    "timeline_reconstruction": "Timeline Reconstruction",
    "evidence_gap_identification": "Evidence Gap Identification",
    "alternative_explanation_analysis": "Alternative Explanation Analysis",
    "further_investigation_recommendations": "Further Investigation Recommendations",
    "general_forensic_knowledge": "General Forensic Knowledge",
}

VALID_AI_QUESTION_CATEGORIES: Tuple[str, ...] = tuple(AI_QUESTION_CATEGORY_LABELS.keys())

AI_EXPLANATION_REVIEW_STATUS_LABELS: Dict[str, str] = {
    "pending_review": "Pending Investigator Review",
    "accepted": "Accepted Explanation",
    "rejected": "Rejected Explanation",
    "inconclusive": "Marked Inconclusive",
}

VALID_AI_EXPLANATION_REVIEW_STATUSES: Tuple[str, ...] = tuple(
    AI_EXPLANATION_REVIEW_STATUS_LABELS.keys()
)

AI_EVIDENCE_DISTINCTION_LABELS: Dict[str, str] = {
    "observed_evidence": "Directly Observed Evidence",
    "deterministic_finding": "Rule-Based Forensic Indicator",
    "statistical_anomaly": "Statistical Anomaly",
    "ml_anomaly": "ML Isolation Anomaly (Advisory)",
    "correlated_evidence": "Correlated Cross-Artifact Evidence",
    "investigator_reviewed": "Investigator-Reviewed Finding",
    "confirmed_observation": "Confirmed Forensic Observation",
    "retrieved_knowledge": "Retrieved Forensic Knowledge",
}

AI_RECOMMENDATION_PRIORITY_LABELS: Dict[str, str] = {
    "high": "High Priority",
    "medium": "Medium Priority",
    "low": "Low Priority",
}

VALID_AI_RECOMMENDATION_PRIORITIES: Tuple[str, ...] = tuple(
    AI_RECOMMENDATION_PRIORITY_LABELS.keys()
)


class InvestigationAINotFoundError(ForensicDatabaseError):
    """Raised when a Phase 11 AI session, explanation, summary, or recommendation is not found."""


class InvestigationAISecurityError(KnowledgeSecurityError):
    """Raised on cross-investigation scope violation, session hijack, or unauthorized external AI."""


@dataclass
class AIInvestigationSessionRecord:
    session_id: str
    investigation_id: str
    title: str
    external_ai_authorized: bool = False
    message_count: int = 0
    summary_text: str = ""
    created_by: str = "investigator"
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "investigation_id": self.investigation_id,
            "title": self.title,
            "external_ai_authorized": self.external_ai_authorized,
            "message_count": self.message_count,
            "summary_text": self.summary_text,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class AIInvestigationMessageRecord:
    message_id: str
    session_id: str
    investigation_id: str
    role: str
    content: str
    question_category: str = "investigation_summary"
    explanation_id: Optional[str] = None
    generation_mode: str = "local_grounded"
    model_used: str = ""
    insufficient_evidence: bool = False
    source_record_ids: list[str] = field(default_factory=list)
    evidence_refs: list[Dict[str, Any]] = field(default_factory=list)
    knowledge_citations: list[Dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    privacy_flags: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "message_id": self.message_id,
            "session_id": self.session_id,
            "investigation_id": self.investigation_id,
            "role": self.role,
            "content": self.content,
            "question_category": self.question_category,
            "question_category_label": AI_QUESTION_CATEGORY_LABELS.get(
                self.question_category, self.question_category
            ),
            "explanation_id": self.explanation_id,
            "generation_mode": self.generation_mode,
            "model_used": self.model_used,
            "insufficient_evidence": self.insufficient_evidence,
            "source_record_ids": self.source_record_ids,
            "evidence_refs": self.evidence_refs,
            "knowledge_citations": self.knowledge_citations,
            "limitations": self.limitations,
            "privacy_flags": self.privacy_flags,
            "created_at": self.created_at,
        }


@dataclass
class AIInvestigationExplanationRecord:
    explanation_id: str
    investigation_id: str
    session_id: Optional[str] = None
    message_id: Optional[str] = None
    question_text: str = ""
    question_category: str = "investigation_summary"
    generation_mode: str = "local_grounded"
    model_used: str = ""
    insufficient_evidence: bool = False
    source_record_ids: list[str] = field(default_factory=list)
    evidence_refs: list[Dict[str, Any]] = field(default_factory=list)
    explanation_structure: Dict[str, Any] = field(default_factory=dict)
    knowledge_citations: list[Dict[str, Any]] = field(default_factory=list)
    verification_report: Dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    review_status: str = "pending_review"
    reviewer_name: str = ""
    reviewer_notes: str = ""
    reviewed_at: Optional[str] = None
    review_history: list[Dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "explanation_id": self.explanation_id,
            "investigation_id": self.investigation_id,
            "session_id": self.session_id,
            "message_id": self.message_id,
            "question_text": self.question_text,
            "question_category": self.question_category,
            "question_category_label": AI_QUESTION_CATEGORY_LABELS.get(
                self.question_category, self.question_category
            ),
            "generation_mode": self.generation_mode,
            "model_used": self.model_used,
            "insufficient_evidence": self.insufficient_evidence,
            "source_record_ids": self.source_record_ids,
            "evidence_refs": self.evidence_refs,
            "explanation_structure": self.explanation_structure,
            "knowledge_citations": self.knowledge_citations,
            "verification_report": self.verification_report,
            "limitations": self.limitations,
            "review_status": self.review_status,
            "review_status_label": AI_EXPLANATION_REVIEW_STATUS_LABELS.get(
                self.review_status, self.review_status
            ),
            "reviewer_name": self.reviewer_name,
            "reviewer_notes": self.reviewer_notes,
            "reviewed_at": self.reviewed_at,
            "review_history": self.review_history,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class AIEvidenceRelationshipRecord:
    relationship_id: str
    investigation_id: str
    explanation_id: Optional[str] = None
    relationship_type: str = "supporting_independent"
    correlation_basis: str = "identifier"
    source_module_a: str = ""
    source_record_id_a: str = ""
    source_module_b: str = ""
    source_record_id_b: str = ""
    evidence_distinction: str = "correlated_evidence"
    independent_sources_count: int = 1
    duplicate_suppressed_count: int = 0
    summary: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    limitations: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "relationship_id": self.relationship_id,
            "investigation_id": self.investigation_id,
            "explanation_id": self.explanation_id,
            "relationship_type": self.relationship_type,
            "correlation_basis": self.correlation_basis,
            "source_module_a": self.source_module_a,
            "source_record_id_a": self.source_record_id_a,
            "source_module_b": self.source_module_b,
            "source_record_id_b": self.source_record_id_b,
            "evidence_distinction": self.evidence_distinction,
            "evidence_distinction_label": AI_EVIDENCE_DISTINCTION_LABELS.get(
                self.evidence_distinction, self.evidence_distinction
            ),
            "independent_sources_count": self.independent_sources_count,
            "duplicate_suppressed_count": self.duplicate_suppressed_count,
            "summary": self.summary,
            "details": self.details,
            "limitations": self.limitations,
            "created_at": self.created_at,
        }


@dataclass
class AIInvestigationSummaryRecord:
    summary_id: str
    investigation_id: str
    overview: Dict[str, Any] = field(default_factory=dict)
    completed_modules: list[str] = field(default_factory=list)
    pending_modules: list[str] = field(default_factory=list)
    summary_sections: Dict[str, Any] = field(default_factory=dict)
    source_record_ids: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    model_used: str = "local_deterministic_aggregator"
    created_by: str = "investigator"
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary_id": self.summary_id,
            "investigation_id": self.investigation_id,
            "overview": self.overview,
            "completed_modules": self.completed_modules,
            "pending_modules": self.pending_modules,
            "summary_sections": self.summary_sections,
            "source_record_ids": self.source_record_ids,
            "limitations": self.limitations,
            "model_used": self.model_used,
            "created_by": self.created_by,
            "created_at": self.created_at,
        }


@dataclass
class AIRecommendationRecord:
    recommendation_id: str
    investigation_id: str
    explanation_id: Optional[str] = None
    gap_code: str = ""
    category: str = ""
    priority: str = "medium"
    title: str = ""
    rationale: str = ""
    suggested_action: str = ""
    supporting_record_ids: list[str] = field(default_factory=list)
    status: str = "open"
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recommendation_id": self.recommendation_id,
            "investigation_id": self.investigation_id,
            "explanation_id": self.explanation_id,
            "gap_code": self.gap_code,
            "category": self.category,
            "priority": self.priority,
            "priority_label": AI_RECOMMENDATION_PRIORITY_LABELS.get(self.priority, self.priority),
            "title": self.title,
            "rationale": self.rationale,
            "suggested_action": self.suggested_action,
            "supporting_record_ids": self.supporting_record_ids,
            "status": self.status,
            "created_at": self.created_at,
        }


# ---------------------------------------------------------------------------
# Phase 12: Automated Forensic Report Generation
# ---------------------------------------------------------------------------


class ReportNotFoundError(ForensicDatabaseError):
    """Raised when a requested forensic report or export does not exist."""


class ReportSecurityError(ForensicDatabaseError):
    """Raised when a report path, filename, or cross-case check fails security validation."""


REPORT_DISCLAIMER_TEXT: str = (
    "This report is an investigative technical aid. Automated findings and statistical anomalies "
    "do not independently establish intentional manipulation, criminal conduct, or legal proof. "
    "Final conclusions require qualified human investigator review and appropriate corroboration."
)

VALID_REPORT_FORMATS: Tuple[str, ...] = ("pdf", "html", "csv")

VALID_REPORT_STATUSES: Tuple[str, ...] = (
    "draft",
    "generated",
    "verified",
    "under_review",
    "reviewed",
    "tampered",
    "failed",
)

VALID_REPORT_REVIEW_STATUSES: Tuple[str, ...] = (
    "pending",
    "accepted",
    "rejected",
    "inconclusive",
    "needs_corroboration",
)

VALID_CSV_EXPORT_SECTIONS: Tuple[str, ...] = (
    "evidence_inventory",
    "timeline_events",
    "time_anchors",
    "clock_offsets",
    "ntfs_findings",
    "ml_anomalies",
    "investigator_reviews",
)

REPORT_SECTION_ORDER: Tuple[str, ...] = (
    "cover_page",
    "executive_summary",
    "investigation_details",
    "evidence_inventory",
    "artifact_extraction",
    "time_anchor_analysis",
    "clock_offset_analysis",
    "ntfs_timestamp_analysis",
    "ml_anomaly_analysis",
    "timeline_reconstruction",
    "rag_knowledge_references",
    "explainable_ai_findings",
    "evidence_gaps_recommendations",
    "limitations_disclaimers",
    "investigator_review",
    "appendices",
)

REPORT_SECTION_LABELS: Dict[str, str] = {
    "cover_page": "1. Cover Page",
    "executive_summary": "2. Executive Summary",
    "investigation_details": "3. Investigation Details",
    "evidence_inventory": "4. Evidence Inventory and Chain of Custody",
    "artifact_extraction": "5. Artifact Extraction Results",
    "time_anchor_analysis": "6. Time Anchor Analysis",
    "clock_offset_analysis": "7. Clock Offset and Temporal Boundary Analysis",
    "ntfs_timestamp_analysis": "8. NTFS Timestamp Analysis",
    "ml_anomaly_analysis": "9. Machine Learning Anomaly Analysis",
    "timeline_reconstruction": "10. Timeline and Event Reconstruction",
    "rag_knowledge_references": "11. RAG Knowledge References",
    "explainable_ai_findings": "12. Explainable AI Investigation Findings",
    "evidence_gaps_recommendations": "13. Evidence Gaps and Recommendations",
    "limitations_disclaimers": "14. Limitations and Disclaimers",
    "investigator_review": "15. Investigator Review",
    "appendices": "16. Appendices",
}







