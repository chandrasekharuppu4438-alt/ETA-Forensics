"""Reusable Forensic Temporal Feature Engineering Engine (Phase 8).

Extracts transparent, non-leaking numerical feature vectors from:
  - Phase 4 `forensic_events` (observed timestamps preserved immutably)
  - Phase 5 `time_anchors` and `clock_offset_estimates`
  - Phase 6 `temporal_windows`, `temporal_boundaries`, and `clock_model_segments`
  - Phase 7 `ntfs_detection_findings` and `ntfs_record_correlations`

Forensic & Statistical Guarantees:
  - Investigation IDs, case metadata, and ground-truth/rule labels are NEVER
    included as model features or training targets.
  - Missing evidence is represented explicitly as `None` with companion boolean
    `missing_flags` and `feature_coverage_ratio`; missing evidence is NEVER
    silently coerced to `0.0` as if it were normal activity.
  - Exact duplicate forensic event records are deduplicated so duplicates never
    distort event frequencies or masquerade as independent evidence.
  - Original raw and normalized UTC timestamps are preserved untouched.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

FEATURE_SCHEMA_VERSION = "etaf-ml-v1.0"

# Excluded identifiers / potential leakage keys that must never enter model features
FORBIDDEN_LEAKAGE_FIELDS: FrozenSet[str] = frozenset(
    {
        "investigation_id",
        "case_title",
        "case_type",
        "investigator_name",
        "ground_truth",
        "is_malicious",
        "label",
        "target",
        "ntfs_classification",
        "rule_classification",
        "review_status",
    }
)


@dataclass(frozen=True)
class FeatureDefinition:
    name: str
    group: str
    unit: str
    description: str
    source: str
    derivation: str
    scaling_strategy: str  # 'none' | 'robust_iqr' | 'log1p_robust'
    missing_strategy: str  # 'median_plus_indicator'

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "group": self.group,
            "unit": self.unit,
            "description": self.description,
            "source": self.source,
            "derivation": self.derivation,
            "scaling_strategy": self.scaling_strategy,
            "missing_strategy": self.missing_strategy,
        }


FEATURE_CATALOG: Tuple[FeatureDefinition, ...] = (
    # Group A: Timestamp features (9)
    FeatureDefinition(
        name="hour_of_day",
        group="A. Timestamp Features",
        unit="hours [0, 24)",
        description="Fractional UTC hour of day of the observed event timestamp.",
        source="Phase 4 forensic_events",
        derivation="hour + minute/60 + second/3600 from observed normalized UTC timestamp.",
        scaling_strategy="none",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="day_of_week",
        group="A. Timestamp Features",
        unit="day index [0=Mon .. 6=Sun]",
        description="Day of week of the observed event timestamp in UTC.",
        source="Phase 4 forensic_events",
        derivation="datetime.weekday() from observed normalized UTC timestamp.",
        scaling_strategy="none",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="time_diff_related_events_sec",
        group="A. Timestamp Features",
        unit="seconds",
        description="Absolute time difference to the nearest chronologically adjacent event in the investigation.",
        source="Phase 4 forensic_events",
        derivation="min(|t_i - t_{i-1}|, |t_{i+1} - t_i|) over deduplicated chronologically sorted events.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="file_op_interval_sec",
        group="A. Timestamp Features",
        unit="seconds",
        description="Absolute time interval to the nearest prior or subsequent operation on the same file/object.",
        source="Phase 4 forensic_events",
        derivation="min adjacent |delta_t| across deduplicated events sharing the same normalized file/object key.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="event_frequency_per_hour",
        group="A. Timestamp Features",
        unit="events / hour",
        description="Local event density within a +/- 30 minute sliding neighborhood around the event timestamp.",
        source="Phase 4 forensic_events",
        derivation="Count of deduplicated events within [t - 1800s, t + 1800s].",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="timestamp_sequence_irregularity",
        group="A. Timestamp Features",
        unit="count",
        description="Count of timestamp sequence irregularities (parse errors, out-of-order record IDs, or future-dated markers).",
        source="Phase 4 forensic_events",
        derivation="Sum of timestamp_error status, negative record-ID monotonicity deltas, and implausible future/pre-1990 flags.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="timezone_uncertainty_indicator",
        group="A. Timestamp Features",
        unit="binary [0, 1]",
        description="Indicates whether the event or nearest reference carries ambiguous/assumed timezone metadata.",
        source="Phase 4 forensic_events & Phase 5 time_anchors",
        derivation="1.0 if timezone_assumption is unspecified/local/ambiguous or nearest anchor has timezone uncertainty; else 0.0.",
        scaling_strategy="none",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="clock_offset_magnitude_sec",
        group="A. Timestamp Features",
        unit="seconds",
        description="Absolute magnitude of the applicable Phase 5/6 signed clock offset near the event timestamp.",
        source="Phase 5 time_anchors & Phase 6 clock_model_segments",
        derivation="|offset_seconds| from covering clock model segment or nearest validated anchor; None if unavailable.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="clock_offset_variation_sec",
        group="A. Timestamp Features",
        unit="seconds",
        description="Range/variation of clock offsets observed in the covering window or investigation anchor set.",
        source="Phase 5 clock_offset_estimates & Phase 6 temporal_windows",
        derivation="offset_variation_seconds from covering temporal window or Phase 5 aggregate estimate; None if unavailable.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    # Group B: NTFS features (7)
    FeatureDefinition(
        name="si_fn_timestamp_diff_sec",
        group="B. NTFS Features",
        unit="seconds",
        description="Maximum absolute difference between $STANDARD_INFORMATION (0x10) and $FILE_NAME (0x30) timestamps for the file.",
        source="Phase 4 NTFS $MFT CSV events",
        derivation="max(|SI_ts - FN_ts|) across MACE fields for the same file reference/name; None if MFT SI/FN pair unavailable.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="basic_info_change_count",
        group="B. NTFS Features",
        unit="count",
        description="Number of $UsnJrnl BASIC_INFO_CHANGE records associated with the file.",
        source="Phase 4 NTFS $UsnJrnl CSV events",
        derivation="Count of deduplicated USN records with BASIC_INFO_CHANGE flag for the file; None if no USN evidence exists.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="metadata_mod_frequency",
        group="B. NTFS Features",
        unit="events / hour",
        description="Rate of metadata-only modification records for the file within a 1-hour window around the event.",
        source="Phase 4 NTFS $UsnJrnl & $LogFile CSV events",
        derivation="Count of USN BASIC_INFO_CHANGE and LogFile $SI updates for the file within +/- 1800s; None if no journal data.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="mft_usn_correlation_count",
        group="B. NTFS Features",
        unit="count",
        description="Count of cross-artifact MFT/USN correlations linked to this file.",
        source="Phase 7 ntfs_record_correlations & Phase 4 NTFS events",
        derivation="Count of unique MFT-to-USN correlation links for the file; None if neither MFT nor USN artifacts are present.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="logfile_tx_indicator_count",
        group="B. NTFS Features",
        unit="count",
        description="Count of parsed $LogFile transaction records indicating $STANDARD_INFORMATION or timestamp updates for the file.",
        source="Phase 4 NTFS $LogFile CSV events",
        derivation="Count of deduplicated LogFile timestamp/MFT indicator records for the file; None if no LogFile CSV exists.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="timestamp_ordering_violations",
        group="B. NTFS Features",
        unit="count",
        description="Count of structural NTFS timestamp ordering violations (e.g., SI_Created < FN_Created, SI_Modified < SI_Created with non-copy pattern, or USN/LSN inversion).",
        source="Phase 4 NTFS $MFT / $UsnJrnl / $LogFile events",
        derivation="Count of structural chronological inversions observed for the file; None if no NTFS artifacts exist.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="ntfs_artifact_coverage",
        group="B. NTFS Features",
        unit="ratio [0, 1]",
        description="Fraction of the 3 NTFS artifact families ($MFT, $UsnJrnl, $LogFile) present for this file/investigation.",
        source="Phase 4 forensic_events",
        derivation="(has_mft + has_usn + has_logfile) / 3.0.",
        scaling_strategy="none",
        missing_strategy="median_plus_indicator",
    ),
    # Group C: Temporal analysis features (7)
    FeatureDefinition(
        name="window_clock_offset_sec",
        group="C. Temporal Analysis Features",
        unit="seconds",
        description="Weighted mean clock offset of the Phase 6 temporal window covering this event.",
        source="Phase 6 temporal_windows",
        derivation="weighted_mean_offset_seconds (or mean) of covering Phase 6 window; None if unanchored.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="window_offset_std_sec",
        group="C. Temporal Analysis Features",
        unit="seconds",
        description="Standard deviation of clock offsets inside the covering Phase 6 temporal window.",
        source="Phase 6 temporal_windows",
        derivation="std_dev_seconds of covering Phase 6 window; None if unavailable.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="clock_drift_rate_sec_per_hr",
        group="C. Temporal Analysis Features",
        unit="seconds / hour",
        description="Estimated clock drift slope from the covering Phase 6 clock model segment.",
        source="Phase 6 clock_model_segments",
        derivation="drift_rate_sec_per_hour of covering clock model segment; None if unsupported.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="temporal_boundary_proximity_sec",
        group="C. Temporal Analysis Features",
        unit="seconds",
        description="Absolute time distance from this event to the nearest Phase 6 temporal boundary.",
        source="Phase 6 temporal_boundaries",
        derivation="min(|event_ts - boundary_time|) across Phase 6 boundaries; None if no boundaries exist.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="clock_model_uncertainty_sec",
        group="C. Temporal Analysis Features",
        unit="seconds",
        description="Propagated uncertainty of the covering Phase 6 clock model segment or Phase 5 anchor.",
        source="Phase 6 clock_model_segments & Phase 5 time_anchors",
        derivation="uncertainty_seconds from covering segment or nearest anchor; None if unavailable.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="anchor_coverage_ratio",
        group="C. Temporal Analysis Features",
        unit="ratio [0, 1]",
        description="Proportion of nearby validated Phase 5 anchors within +/- 1 hour relative to a nominal 3-anchor baseline.",
        source="Phase 5 time_anchors",
        derivation="min(1.0, nearby_valid_anchors / 3.0); None if investigation has zero anchors.",
        scaling_strategy="none",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="conflicting_reference_count",
        group="C. Temporal Analysis Features",
        unit="count",
        description="Number of conflicting time-anchor pairs or conflict-flagged windows covering this event.",
        source="Phase 5 time_anchors & Phase 6 temporal_windows",
        derivation="Count of conflict-flagged windows covering event plus local anchor pairs disagreeing by > 15s; None if no anchors exist.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    # Group D: Cross-artifact features (4)
    FeatureDefinition(
        name="supporting_artifact_types_count",
        group="D. Cross-Artifact Features",
        unit="count",
        description="Count of distinct forensic artifact sources observed for the same file or within +/- 300s.",
        source="Phase 4 forensic_events",
        derivation="Count of distinct source_artifact families matching the file or within +/- 300s of event.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="event_correlation_density",
        group="D. Cross-Artifact Features",
        unit="links / event",
        description="Number of deduplicated cross-artifact links (NTFS correlations + nearby anchors + nearby boundaries) touching this event.",
        source="Phase 5/6/7 read-only context",
        derivation="Count of distinct linked anchors, boundaries, and cross-artifact record correlations for the event.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="cross_artifact_timestamp_disagreement_sec",
        group="D. Cross-Artifact Features",
        unit="seconds",
        description="Maximum absolute timestamp disagreement across different artifact sources referencing the same file/object.",
        source="Phase 4 forensic_events",
        derivation="max(t) - min(t) across distinct source_artifact types referencing the same normalized file key; None if single source.",
        scaling_strategy="log1p_robust",
        missing_strategy="median_plus_indicator",
    ),
    FeatureDefinition(
        name="related_suspicious_indicator_count",
        group="D. Cross-Artifact Features",
        unit="count",
        description="Count of independent structural anomaly cues observed across raw artifacts (e.g., zeroed subseconds, SI<FN gap > 300s, isolated BASIC_INFO_CHANGE, LogFile $SI update, large clock jump > 60s). Does NOT consume Phase 7 classification labels.",
        source="Phase 4/5/6 raw structural measurements",
        derivation="Sum of independent structural cues computed strictly from raw timestamps, flags, and offsets.",
        scaling_strategy="robust_iqr",
        missing_strategy="median_plus_indicator",
    ),
)

FEATURE_CATALOG_BY_NAME: Dict[str, FeatureDefinition] = {f.name: f for f in FEATURE_CATALOG}
DEFAULT_FEATURE_NAMES: Tuple[str, ...] = tuple(f.name for f in FEATURE_CATALOG)


@dataclass
class ExtractedFeatureRecord:
    record_key: str
    primary_event_id: str
    observed_timestamp_utc: str
    original_timestamp: str
    source_artifact: str
    event_type: str
    object_name: str
    object_path: str
    raw_features: Dict[str, Optional[float]]
    missing_flags: Dict[str, bool]
    feature_coverage_ratio: float
    missing_feature_count: int
    related_event_ids: List[str] = field(default_factory=list)
    related_evidence_ids: List[str] = field(default_factory=list)
    related_anchor_ids: List[str] = field(default_factory=list)
    related_boundary_ids: List[str] = field(default_factory=list)
    related_ntfs_finding_ids: List[str] = field(default_factory=list)
    source_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_key": self.record_key,
            "primary_event_id": self.primary_event_id,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "original_timestamp": self.original_timestamp,
            "source_artifact": self.source_artifact,
            "event_type": self.event_type,
            "object_name": self.object_name,
            "object_path": self.object_path,
            "feature_values": self.raw_features,
            "missing_flags": self.missing_flags,
            "feature_coverage_ratio": round(self.feature_coverage_ratio, 4),
            "missing_feature_count": self.missing_feature_count,
            "related_event_ids": self.related_event_ids,
            "related_evidence_ids": self.related_evidence_ids,
            "related_anchor_ids": self.related_anchor_ids,
            "related_boundary_ids": self.related_boundary_ids,
            "related_ntfs_finding_ids": self.related_ntfs_finding_ids,
            "source_metadata": self.source_metadata,
        }


@dataclass
class FeatureExtractionResult:
    feature_schema_version: str
    feature_names: List[str]
    feature_catalog: List[Dict[str, Any]]
    records: List[ExtractedFeatureRecord]
    feature_summary: List[Dict[str, Any]]
    duplicates_removed: int = 0
    total_input_events: int = 0
    warnings: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feature_schema_version": self.feature_schema_version,
            "feature_names": self.feature_names,
            "feature_count": len(self.feature_names),
            "feature_catalog": self.feature_catalog,
            "records_count": len(self.records),
            "total_input_events": self.total_input_events,
            "duplicates_removed": self.duplicates_removed,
            "feature_summary": self.feature_summary,
            "warnings": self.warnings,
            "limitations": self.limitations,
        }


def parse_utc_timestamp(raw: Any) -> Optional[datetime]:
    """Parses ISO-8601 UTC timestamp strings strictly without modifying source data."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                dt = None
        if dt is None:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_json(val: Any) -> Dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _safe_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
        return num if math.isfinite(num) else None
    except (TypeError, ValueError):
        return None


def _normalize_file_key(event: Dict[str, Any], meta: Dict[str, Any]) -> str:
    """Computes a stable identifier-first file/object key for cross-event grouping."""
    entry_num = str(
        meta.get("mft_entry_number")
        or meta.get("entry_number")
        or meta.get("file_reference")
        or ""
    ).strip()
    seq_num = str(meta.get("sequence_number") or meta.get("mft_sequence_number") or "").strip()
    if entry_num and seq_num:
        return f"mft:{entry_num}:{seq_num}"
    if entry_num:
        return f"mft:{entry_num}"
    obj_path = str(event.get("object_path") or "").strip().lower().replace("/", "\\")
    if obj_path:
        return f"path:{obj_path}"
    obj_name = str(event.get("object_name") or "").strip().lower()
    if obj_name:
        return f"name:{obj_name}"
    return f"event:{event.get('event_id') or 'unknown'}"


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * pct
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def validate_selected_features(selected_features: Optional[Sequence[str]]) -> List[str]:
    """Validates feature selection against FEATURE_CATALOG and blocks leakage fields."""
    if not selected_features:
        return list(DEFAULT_FEATURE_NAMES)
    cleaned: List[str] = []
    seen: Set[str] = set()
    for name in selected_features:
        key = str(name or "").strip()
        if not key:
            continue
        if key in FORBIDDEN_LEAKAGE_FIELDS:
            raise ValueError(f"Feature '{key}' is forbidden to prevent data leakage.")
        if key not in FEATURE_CATALOG_BY_NAME:
            raise ValueError(f"Unknown feature '{key}' not in schema '{FEATURE_SCHEMA_VERSION}'.")
        if key not in seen:
            seen.add(key)
            cleaned.append(key)
    if not cleaned:
        raise ValueError("At least one valid feature must be selected.")
    return cleaned


def extract_temporal_features(
    forensic_events: Sequence[Dict[str, Any]],
    time_anchors: Optional[Sequence[Dict[str, Any]]] = None,
    clock_offset_estimates: Optional[Sequence[Dict[str, Any]]] = None,
    temporal_windows: Optional[Sequence[Dict[str, Any]]] = None,
    temporal_boundaries: Optional[Sequence[Dict[str, Any]]] = None,
    clock_model_segments: Optional[Sequence[Dict[str, Any]]] = None,
    ntfs_findings: Optional[Sequence[Dict[str, Any]]] = None,
    ntfs_correlations: Optional[Sequence[Dict[str, Any]]] = None,
    selected_features: Optional[Sequence[str]] = None,
) -> FeatureExtractionResult:
    """Builds transparent, missing-aware feature vectors from Phase 4–7 forensic records.

    Original events and timestamps are read-only and never mutated.
    """
    feature_names = validate_selected_features(selected_features)
    catalog_dicts = [FEATURE_CATALOG_BY_NAME[n].to_dict() for n in feature_names]
    warnings: List[str] = []
    limitations: List[str] = []

    raw_events = list(forensic_events or [])
    anchors = list(time_anchors or [])
    estimates = list(clock_offset_estimates or [])
    windows = list(temporal_windows or [])
    boundaries = list(temporal_boundaries or [])
    segments = list(clock_model_segments or [])
    findings = list(ntfs_findings or [])
    correlations = list(ntfs_correlations or [])

    if not raw_events:
        warnings.append("No forensic events available for feature extraction.")
        limitations.append("Empty event dataset: no ML features or predictions can be computed.")
        return FeatureExtractionResult(
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            feature_names=feature_names,
            feature_catalog=catalog_dicts,
            records=[],
            feature_summary=[],
            duplicates_removed=0,
            total_input_events=0,
            warnings=warnings,
            limitations=limitations,
        )

    # 1. Deduplicate exact duplicate forensic event observations
    dedup_events: List[Tuple[Dict[str, Any], Dict[str, Any], Optional[datetime], str]] = []
    seen_fp: Set[Tuple[str, str, str, str, str]] = set()
    duplicates_removed = 0
    for ev in raw_events:
        meta = _safe_json(ev.get("metadata_json") if "metadata_json" in ev else ev.get("metadata"))
        ts_str = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        fp = (
            str(ev.get("source_artifact") or "").strip().lower(),
            str(ev.get("event_type") or "").strip().lower(),
            str(ev.get("object_name") or "").strip().lower(),
            ts_str,
            str(ev.get("source_record_id") or "").strip(),
        )
        if fp in seen_fp:
            duplicates_removed += 1
            continue
        seen_fp.add(fp)
        dt = parse_utc_timestamp(ts_str)
        file_key = _normalize_file_key(ev, meta)
        dedup_events.append((ev, meta, dt, file_key))

    if duplicates_removed > 0:
        warnings.append(
            f"Deduplicated {duplicates_removed} duplicate forensic event record(s) before feature extraction."
        )

    # Sort deterministically by timestamp then event_id
    dedup_events.sort(
        key=lambda item: (
            item[2].timestamp() if item[2] is not None else float("inf"),
            str(item[0].get("event_id") or ""),
        )
    )

    # 2. Pre-index artifact coverage, per-file timestamps, NTFS indicators, anchors, windows, boundaries, segments
    artifact_families_in_case: Set[str] = {
        str(ev.get("source_artifact") or "").strip().lower() for ev, _, _, _ in dedup_events
    }
    case_has_mft = "ntfs_mft_csv" in artifact_families_in_case
    case_has_usn = "ntfs_usn_csv" in artifact_families_in_case
    case_has_logfile = "ntfs_logfile_csv" in artifact_families_in_case
    case_has_any_ntfs = case_has_mft or case_has_usn or case_has_logfile

    if not case_has_any_ntfs:
        limitations.append("No parsed NTFS CSV artifacts ($MFT/$UsnJrnl/$LogFile) present; NTFS features recorded as missing.")
    if not anchors:
        limitations.append("No Phase 5 validated time anchors present; clock-offset and anchor-coverage features recorded as missing.")
    if not windows and not boundaries and not segments:
        limitations.append("No Phase 6 temporal analysis results present; window/drift/boundary features recorded as missing.")

    # Per-file aggregations
    file_timestamps: Dict[str, List[float]] = defaultdict(list)
    file_artifacts: Dict[str, Set[str]] = defaultdict(set)
    file_artifact_ts: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    file_mft_si_ts: Dict[str, Dict[str, float]] = defaultdict(dict)
    file_mft_fn_ts: Dict[str, Dict[str, float]] = defaultdict(dict)
    file_usn_bic_times: Dict[str, List[float]] = defaultdict(list)
    file_usn_isolated_bic: Dict[str, int] = defaultdict(int)
    file_usn_seq_order: Dict[str, List[Tuple[int, float]]] = defaultdict(list)
    file_logfile_tx_times: Dict[str, List[float]] = defaultdict(list)
    file_logfile_lsn_order: Dict[str, List[Tuple[int, float]]] = defaultdict(list)
    file_zero_subsec: Dict[str, bool] = defaultdict(bool)
    file_event_ids: Dict[str, List[str]] = defaultdict(list)
    file_evidence_ids: Dict[str, Set[str]] = defaultdict(set)

    valid_epoch_list: List[float] = []
    for ev, meta, dt, fkey in dedup_events:
        eid = str(ev.get("event_id") or "")
        evid_id = str(ev.get("evidence_id") or "")
        src = str(ev.get("source_artifact") or "").strip().lower()
        etype = str(ev.get("event_type") or "").strip().lower()
        ts_type = str(ev.get("timestamp_type") or "").strip().upper()
        file_event_ids[fkey].append(eid)
        if evid_id:
            file_evidence_ids[fkey].add(evid_id)
        if src:
            file_artifacts[fkey].add(src)
        if dt is not None:
            ep = dt.timestamp()
            valid_epoch_list.append(ep)
            file_timestamps[fkey].append(ep)
            if src:
                file_artifact_ts[fkey][src].append(ep)
            if dt.microsecond == 0 and src == "ntfs_mft_csv" and ts_type.startswith("$SI"):
                file_zero_subsec[fkey] = True

            # MFT SI vs FN capture
            if src == "ntfs_mft_csv":
                if "SI_CREATED" in ts_type or etype == "mft_si_created":
                    file_mft_si_ts[fkey]["created"] = ep
                elif "SI_MODIFIED" in ts_type or etype == "mft_si_modified":
                    file_mft_si_ts[fkey]["modified"] = ep
                elif "SI_MFT_CHANGED" in ts_type or etype == "mft_si_mft_changed":
                    file_mft_si_ts[fkey]["mft_changed"] = ep
                elif "SI_ACCESSED" in ts_type or etype == "mft_si_accessed":
                    file_mft_si_ts[fkey]["accessed"] = ep
                elif "FN_CREATED" in ts_type or etype == "mft_fn_created":
                    file_mft_fn_ts[fkey]["created"] = ep
                elif "FN_MODIFIED" in ts_type or etype == "mft_fn_modified":
                    file_mft_fn_ts[fkey]["modified"] = ep
                elif "FN_MFT_CHANGED" in ts_type or etype == "mft_fn_mft_changed":
                    file_mft_fn_ts[fkey]["mft_changed"] = ep
                elif "FN_ACCESSED" in ts_type or etype == "mft_fn_accessed":
                    file_mft_fn_ts[fkey]["accessed"] = ep

            # USN BASIC_INFO_CHANGE & ordering
            if src == "ntfs_usn_csv":
                reasons_raw = str(meta.get("update_reasons") or meta.get("reason_flags") or "").upper()
                is_bic = bool(meta.get("basic_info_change_indicator")) or ("BASIC_INFO_CHANGE" in reasons_raw) or (etype == "usn_basic_info_change")
                if is_bic:
                    file_usn_bic_times[fkey].append(ep)
                    has_data_write = any(
                        tok in reasons_raw
                        for tok in ("DATA_EXTEND", "DATA_OVERWRITE", "DATA_TRUNCATION", "FILE_CREATE")
                    )
                    if not has_data_write:
                        file_usn_isolated_bic[fkey] += 1
                usn_num = _safe_float(meta.get("usn") or meta.get("update_sequence_number") or ev.get("source_record_id"))
                if usn_num is not None:
                    file_usn_seq_order[fkey].append((int(usn_num), ep))

            # LogFile transaction indicators & LSN ordering
            if src == "ntfs_logfile_csv":
                attr = str(meta.get("attribute_type") or meta.get("attribute_name") or "").upper()
                is_ts_mod = bool(meta.get("is_timestamp_modification_indicator")) or ("$STANDARD_INFORMATION" in attr) or ("0X10" in attr)
                if is_ts_mod or bool(meta.get("is_mft_operation")):
                    file_logfile_tx_times[fkey].append(ep)
                lsn_num = _safe_float(meta.get("lsn") or ev.get("source_record_id"))
                if lsn_num is not None:
                    file_logfile_lsn_order[fkey].append((int(lsn_num), ep))

    for fkey in file_timestamps:
        file_timestamps[fkey].sort()

    # Precompute per-file SI/FN max diff & structural ordering violations
    file_si_fn_diff: Dict[str, Optional[float]] = {}
    file_ordering_violations: Dict[str, int] = {}
    file_is_legit_copy: Dict[str, bool] = {}
    for fkey in file_event_ids:
        si = file_mft_si_ts.get(fkey, {})
        fn = file_mft_fn_ts.get(fkey, {})
        diffs: List[float] = []
        for slot in ("created", "modified", "mft_changed", "accessed"):
            if slot in si and slot in fn:
                diffs.append(abs(si[slot] - fn[slot]))
        file_si_fn_diff[fkey] = max(diffs) if diffs else None

        # Detect legitimate Windows file copy signature: SI_Modified < SI_Created and SI_Created ~= FN_Created (within 5s)
        is_copy = (
            "created" in si
            and "modified" in si
            and "created" in fn
            and si["modified"] < si["created"]
            and abs(si["created"] - fn["created"]) <= 5.0
        )
        file_is_legit_copy[fkey] = is_copy

        violations = 0
        if "created" in si and "created" in fn and (si["created"] + 15.0) < fn["created"]:
            # SI_Created earlier than FN_Created beyond 15s tunneling window
            violations += 1
        if "created" in si and "modified" in si and si["modified"] < si["created"] and not is_copy:
            violations += 1
        if "created" in si and "mft_changed" in si and si["mft_changed"] + 5.0 < si["created"]:
            violations += 1
        # USN monotonic ordering violations
        usn_pairs = sorted(file_usn_seq_order.get(fkey, []), key=lambda p: p[0])
        for idx in range(1, len(usn_pairs)):
            if usn_pairs[idx][1] + 1.0 < usn_pairs[idx - 1][1]:
                violations += 1
        # LSN monotonic ordering violations
        lsn_pairs = sorted(file_logfile_lsn_order.get(fkey, []), key=lambda p: p[0])
        for idx in range(1, len(lsn_pairs)):
            if lsn_pairs[idx][1] + 1.0 < lsn_pairs[idx - 1][1]:
                violations += 1
        file_ordering_violations[fkey] = violations

    # Pre-index Phase 5 anchors
    parsed_anchors: List[Tuple[Dict[str, Any], float, Optional[float], float, bool]] = []
    for anc in anchors:
        dt_a = parse_utc_timestamp(anc.get("system_timestamp_utc") or anc.get("system_timestamp") or anc.get("external_timestamp_utc"))
        if dt_a is None:
            continue
        off = _safe_float(anc.get("calculated_offset_seconds"))
        if off is None:
            off = _safe_float(anc.get("clock_skew_seconds"))
        unc = _safe_float(anc.get("uncertainty_seconds")) or 0.0
        tz_unc = str(anc.get("reference_timezone") or "").strip().lower() in ("", "unknown", "ambiguous", "local")
        parsed_anchors.append((anc, dt_a.timestamp(), off, unc, tz_unc))

    # Precompute Phase 5 aggregate estimate variation
    agg_offset_variation: Optional[float] = None
    if estimates:
        latest_est = estimates[0]
        agg_offset_variation = _safe_float(latest_est.get("offset_variation_seconds"))
    elif len([a for a in parsed_anchors if a[2] is not None]) >= 2:
        offs = [float(a[2]) for a in parsed_anchors if a[2] is not None]
        agg_offset_variation = max(offs) - min(offs)

    # Pre-index Phase 6 windows, boundaries, segments
    parsed_windows: List[Tuple[Dict[str, Any], float, float]] = []
    for w in windows:
        ws = parse_utc_timestamp(w.get("window_start_utc"))
        we = parse_utc_timestamp(w.get("window_end_utc"))
        if ws is not None and we is not None:
            parsed_windows.append((w, ws.timestamp(), we.timestamp()))

    parsed_boundaries: List[Tuple[Dict[str, Any], float]] = []
    for b in boundaries:
        bt = parse_utc_timestamp(
            b.get("estimated_transition_time")
            or b.get("boundary_start_utc")
            or b.get("earliest_possible_time")
        )
        if bt is not None:
            parsed_boundaries.append((b, bt.timestamp()))

    parsed_segments: List[Tuple[Dict[str, Any], float, float]] = []
    for s in segments:
        ss = parse_utc_timestamp(s.get("segment_start_utc") or s.get("start_time_utc"))
        se = parse_utc_timestamp(s.get("segment_end_utc") or s.get("end_time_utc"))
        if ss is not None and se is not None:
            parsed_segments.append((s, ss.timestamp(), se.timestamp()))

    # Pre-index Phase 7 correlations & finding IDs (strictly for linkage/provenance, NOT label features)
    corr_count_by_file: Dict[str, int] = defaultdict(int)
    for c in correlations:
        ref = str(c.get("file_reference") or "").strip()
        seq = str(c.get("sequence_number") or "").strip()
        fname = str(c.get("file_name") or "").strip().lower()
        if ref and seq:
            corr_count_by_file[f"mft:{ref}:{seq}"] += 1
        if ref:
            corr_count_by_file[f"mft:{ref}"] += 1
        if fname:
            corr_count_by_file[f"name:{fname}"] += 1

    finding_ids_by_event: Dict[str, Set[str]] = defaultdict(set)
    finding_ids_by_file: Dict[str, Set[str]] = defaultdict(set)
    for fnd in findings:
        fid = str(fnd.get("finding_id") or "")
        if not fid:
            continue
        ev_ids = fnd.get("supporting_event_ids")
        if isinstance(ev_ids, str):
            try:
                ev_ids = json.loads(ev_ids)
            except json.JSONDecodeError:
                ev_ids = []
        for eid in (ev_ids or []):
            finding_ids_by_event[str(eid)].add(fid)
        ref = str(fnd.get("file_reference") or "").strip()
        seq = str(fnd.get("sequence_number") or "").strip()
        fname = str(fnd.get("file_name") or "").strip().lower()
        if ref and seq:
            finding_ids_by_file[f"mft:{ref}:{seq}"].add(fid)
        if ref:
            finding_ids_by_file[f"mft:{ref}"].add(fid)
        if fname:
            finding_ids_by_file[f"name:{fname}"].add(fid)

    # 3. Build per-event feature vectors
    records: List[ExtractedFeatureRecord] = []
    sorted_valid_epochs = sorted(valid_epoch_list)
    now_epoch = datetime.now(timezone.utc).timestamp()

    for idx, (ev, meta, dt, fkey) in enumerate(dedup_events):
        event_id = str(ev.get("event_id") or f"EVT-IDX-{idx}")
        evidence_id = str(ev.get("evidence_id") or "")
        src = str(ev.get("source_artifact") or "").strip().lower()
        etype = str(ev.get("event_type") or "").strip()
        obj_name = str(ev.get("object_name") or "").strip()
        obj_path = str(ev.get("object_path") or "").strip()
        orig_ts = str(ev.get("original_timestamp") or "")
        norm_ts = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "")
        ext_status = str(ev.get("extraction_status") or ev.get("parser_status") or "parsed").lower()
        tz_assumption = str(ev.get("timezone_assumption") or ev.get("timezone_info") or "").strip().lower()

        ep: Optional[float] = dt.timestamp() if dt is not None else None

        # --- Group A: Timestamp features ---
        hour_of_day: Optional[float] = None
        day_of_week: Optional[float] = None
        time_diff_related: Optional[float] = None
        file_op_interval: Optional[float] = None
        event_freq_hr: Optional[float] = None
        seq_irregularity: float = 0.0
        tz_uncertainty: Optional[float] = None

        if ext_status == "timestamp_error" or dt is None:
            seq_irregularity += 1.0
        if dt is not None and ep is not None:
            hour_of_day = round(dt.hour + dt.minute / 60.0 + dt.second / 3600.0, 4)
            day_of_week = float(dt.weekday())
            if dt.year < 1990 or ep > (now_epoch + 86400.0 * 365.0):
                seq_irregularity += 1.0

            # Time diff to nearest adjacent event in case
            if len(sorted_valid_epochs) >= 2:
                # Binary search via simple neighbor scan on sorted dedup_events
                prev_dt = dedup_events[idx - 1][2] if idx > 0 else None
                next_dt = dedup_events[idx + 1][2] if idx + 1 < len(dedup_events) else None
                deltas = []
                if prev_dt is not None:
                    deltas.append(abs(ep - prev_dt.timestamp()))
                if next_dt is not None:
                    deltas.append(abs(next_dt.timestamp() - ep))
                if deltas:
                    time_diff_related = round(min(deltas), 4)

            # File operation interval
            f_eps = file_timestamps.get(fkey, [])
            if len(f_eps) >= 2:
                nearest_f = [abs(ep - other) for other in f_eps if abs(ep - other) > 0.0]
                if nearest_f:
                    file_op_interval = round(min(nearest_f), 4)
                else:
                    file_op_interval = 0.0

            # Event frequency per hour (+/- 1800s)
            cnt_hr = sum(1 for other_ep in sorted_valid_epochs if abs(other_ep - ep) <= 1800.0)
            event_freq_hr = float(cnt_hr)

        tz_ambiguous = tz_assumption in ("", "unknown", "local", "assumed_local", "ambiguous", "none")

        # Anchor / window / segment / boundary lookups
        covering_segment: Optional[Dict[str, Any]] = None
        covering_window: Optional[Dict[str, Any]] = None
        nearby_anchors: List[Tuple[Dict[str, Any], float, Optional[float], float, bool]] = []
        nearest_anchor: Optional[Tuple[Dict[str, Any], float, Optional[float], float, bool]] = None
        nearest_anchor_dist = float("inf")

        if ep is not None:
            for seg, ss, se in parsed_segments:
                if ss <= ep <= se:
                    covering_segment = seg
                    break
            for win, ws, we in parsed_windows:
                if ws <= ep <= we:
                    covering_window = win
                    break
            for item in parsed_anchors:
                dist = abs(ep - item[1])
                if dist <= 3600.0:
                    nearby_anchors.append(item)
                if dist < nearest_anchor_dist:
                    nearest_anchor_dist = dist
                    nearest_anchor = item

        tz_uncertainty = 1.0 if (tz_ambiguous or (nearest_anchor is not None and nearest_anchor[4])) else 0.0

        clock_offset_mag: Optional[float] = None
        if covering_segment is not None and _safe_float(covering_segment.get("base_offset_seconds")) is not None:
            clock_offset_mag = abs(float(covering_segment["base_offset_seconds"]))
        elif covering_window is not None and _safe_float(covering_window.get("weighted_mean_offset_seconds")) is not None:
            clock_offset_mag = abs(float(covering_window["weighted_mean_offset_seconds"]))
        elif nearest_anchor is not None and nearest_anchor[2] is not None and nearest_anchor_dist <= 86400.0:
            clock_offset_mag = abs(float(nearest_anchor[2]))

        clock_offset_var: Optional[float] = None
        if covering_window is not None and _safe_float(covering_window.get("offset_variation_seconds")) is not None:
            clock_offset_var = float(covering_window["offset_variation_seconds"])
        elif agg_offset_variation is not None:
            clock_offset_var = float(agg_offset_variation)

        # --- Group B: NTFS features ---
        si_fn_diff = file_si_fn_diff.get(fkey)
        basic_info_change_cnt: Optional[float] = (
            float(len(file_usn_bic_times.get(fkey, []))) if case_has_usn else None
        )
        metadata_mod_freq: Optional[float] = None
        if (case_has_usn or case_has_logfile) and ep is not None:
            md_times = file_usn_bic_times.get(fkey, []) + file_logfile_tx_times.get(fkey, [])
            metadata_mod_freq = float(sum(1 for t in md_times if abs(t - ep) <= 1800.0))

        mft_usn_corr_cnt: Optional[float] = None
        if case_has_mft or case_has_usn:
            c_val = corr_count_by_file.get(fkey, 0)
            if c_val == 0 and obj_name:
                c_val = corr_count_by_file.get(f"name:{obj_name.lower()}", 0)
            if c_val == 0 and ("ntfs_mft_csv" in file_artifacts[fkey] and "ntfs_usn_csv" in file_artifacts[fkey]):
                c_val = 1
            mft_usn_corr_cnt = float(c_val)

        logfile_tx_cnt: Optional[float] = (
            float(len(file_logfile_tx_times.get(fkey, []))) if case_has_logfile else None
        )
        ordering_viol: Optional[float] = (
            float(file_ordering_violations.get(fkey, 0)) if case_has_any_ntfs else None
        )
        ntfs_art_cov: float = round(
            (
                (1.0 if "ntfs_mft_csv" in file_artifacts[fkey] else (0.5 if case_has_mft else 0.0))
                + (1.0 if "ntfs_usn_csv" in file_artifacts[fkey] else (0.5 if case_has_usn else 0.0))
                + (1.0 if "ntfs_logfile_csv" in file_artifacts[fkey] else (0.5 if case_has_logfile else 0.0))
            )
            / 3.0,
            4,
        )

        # --- Group C: Temporal analysis features ---
        win_offset: Optional[float] = None
        win_std: Optional[float] = None
        if covering_window is not None:
            win_offset = _safe_float(
                covering_window.get("weighted_mean_offset_seconds")
                if covering_window.get("weighted_mean_offset_seconds") is not None
                else covering_window.get("mean_offset_seconds")
            )
            win_std = _safe_float(covering_window.get("std_dev_seconds"))

        drift_rate: Optional[float] = None
        if covering_segment is not None:
            drift_rate = _safe_float(covering_segment.get("drift_rate_sec_per_hour"))
            if drift_rate is None and str(covering_segment.get("segment_type") or "") == "stable_offset":
                drift_rate = 0.0

        boundary_prox: Optional[float] = None
        near_boundary_ids: List[str] = []
        if ep is not None and parsed_boundaries:
            b_dists = [(abs(ep - bt), str(b.get("boundary_id") or "")) for b, bt in parsed_boundaries]
            b_dists.sort(key=lambda x: x[0])
            boundary_prox = round(b_dists[0][0], 4)
            near_boundary_ids = [bid for d, bid in b_dists if d <= 3600.0 and bid]

        model_unc: Optional[float] = None
        if covering_segment is not None and _safe_float(covering_segment.get("uncertainty_seconds")) is not None:
            model_unc = float(covering_segment["uncertainty_seconds"])
        elif covering_window is not None and _safe_float(covering_window.get("propagated_uncertainty_seconds")) is not None:
            model_unc = float(covering_window["propagated_uncertainty_seconds"])
        elif nearest_anchor is not None:
            model_unc = float(nearest_anchor[3])

        anchor_cov_ratio: Optional[float] = None
        conflicting_ref_cnt: Optional[float] = None
        if parsed_anchors:
            valid_nearby = [a for a in nearby_anchors if a[2] is not None]
            anchor_cov_ratio = round(min(1.0, len(valid_nearby) / 3.0), 4)
            c_refs = 0
            if covering_window is not None and bool(covering_window.get("has_conflicts")):
                c_refs += 1
            for i_a in range(len(valid_nearby)):
                for j_a in range(i_a + 1, len(valid_nearby)):
                    if abs(float(valid_nearby[i_a][2]) - float(valid_nearby[j_a][2])) > 15.0:
                        c_refs += 1
            conflicting_ref_cnt = float(c_refs)

        # --- Group D: Cross-artifact features ---
        nearby_artifact_types: Set[str] = set(file_artifacts.get(fkey, set()))
        if ep is not None:
            for other_ev, _, other_dt, _ in dedup_events:
                if other_dt is not None and abs(other_dt.timestamp() - ep) <= 300.0:
                    other_src = str(other_ev.get("source_artifact") or "").strip().lower()
                    if other_src:
                        nearby_artifact_types.add(other_src)
        supporting_art_cnt = float(len(nearby_artifact_types))

        related_anchor_ids = [str(a[0].get("anchor_id") or "") for a in nearby_anchors if a[0].get("anchor_id")]
        event_corr_density = float(
            len(set(related_anchor_ids))
            + len(set(near_boundary_ids))
            + int(mft_usn_corr_cnt or 0)
        )

        # Cross-artifact timestamp disagreement for the same file across distinct source types
        cross_art_disagreement: Optional[float] = None
        art_ts_map = file_artifact_ts.get(fkey, {})
        if len(art_ts_map) >= 2:
            all_file_ts = [t for ts_list in art_ts_map.values() for t in ts_list]
            if all_file_ts:
                cross_art_disagreement = round(max(all_file_ts) - min(all_file_ts), 4)
        elif si_fn_diff is not None:
            cross_art_disagreement = round(si_fn_diff, 4)

        # Structural anomaly cue count (strictly raw structural cues, NO Phase 7 rule label leakage!)
        structural_cues = 0
        if si_fn_diff is not None and si_fn_diff > 300.0 and not file_is_legit_copy.get(fkey, False):
            structural_cues += 1
        if file_zero_subsec.get(fkey, False):
            structural_cues += 1
        if file_usn_isolated_bic.get(fkey, 0) >= 1:
            structural_cues += 1
        if len(file_logfile_tx_times.get(fkey, [])) >= 1:
            structural_cues += 1
        if (ordering_viol or 0.0) >= 1.0:
            structural_cues += 1
        if clock_offset_mag is not None and clock_offset_mag >= 60.0:
            structural_cues += 1
        if conflicting_ref_cnt is not None and conflicting_ref_cnt >= 1.0:
            structural_cues += 1
        if seq_irregularity >= 1.0:
            structural_cues += 1

        all_raw_features: Dict[str, Optional[float]] = {
            "hour_of_day": hour_of_day,
            "day_of_week": day_of_week,
            "time_diff_related_events_sec": time_diff_related,
            "file_op_interval_sec": file_op_interval,
            "event_frequency_per_hour": event_freq_hr,
            "timestamp_sequence_irregularity": seq_irregularity,
            "timezone_uncertainty_indicator": tz_uncertainty,
            "clock_offset_magnitude_sec": clock_offset_mag,
            "clock_offset_variation_sec": clock_offset_var,
            "si_fn_timestamp_diff_sec": round(si_fn_diff, 4) if si_fn_diff is not None else None,
            "basic_info_change_count": basic_info_change_cnt,
            "metadata_mod_frequency": metadata_mod_freq,
            "mft_usn_correlation_count": mft_usn_corr_cnt,
            "logfile_tx_indicator_count": logfile_tx_cnt,
            "timestamp_ordering_violations": ordering_viol,
            "ntfs_artifact_coverage": ntfs_art_cov,
            "window_clock_offset_sec": round(win_offset, 4) if win_offset is not None else None,
            "window_offset_std_sec": round(win_std, 4) if win_std is not None else None,
            "clock_drift_rate_sec_per_hr": round(drift_rate, 6) if drift_rate is not None else None,
            "temporal_boundary_proximity_sec": boundary_prox,
            "clock_model_uncertainty_sec": round(model_unc, 4) if model_unc is not None else None,
            "anchor_coverage_ratio": anchor_cov_ratio,
            "conflicting_reference_count": conflicting_ref_cnt,
            "supporting_artifact_types_count": supporting_art_cnt,
            "event_correlation_density": event_corr_density,
            "cross_artifact_timestamp_disagreement_sec": cross_art_disagreement,
            "related_suspicious_indicator_count": float(structural_cues),
        }

        selected_raw = {k: all_raw_features[k] for k in feature_names}
        missing_flags = {k: (selected_raw[k] is None) for k in feature_names}
        missing_cnt = sum(1 for is_m in missing_flags.values() if is_m)
        cov_ratio = (len(feature_names) - missing_cnt) / float(len(feature_names))

        # Provenance linkage to Phase 7 finding IDs (kept strictly OUTSIDE model feature vector)
        linked_findings = set(finding_ids_by_event.get(event_id, set())) | set(finding_ids_by_file.get(fkey, set()))
        if obj_name:
            linked_findings |= set(finding_ids_by_file.get(f"name:{obj_name.lower()}", set()))

        rel_events = sorted(set([event_id] + file_event_ids.get(fkey, [])[:10]))
        rel_evidence = sorted(set(([evidence_id] if evidence_id else []) + list(file_evidence_ids.get(fkey, set()))))

        records.append(
            ExtractedFeatureRecord(
                record_key=f"{fkey}::{event_id}",
                primary_event_id=event_id,
                observed_timestamp_utc=norm_ts,
                original_timestamp=orig_ts,
                source_artifact=src,
                event_type=etype,
                object_name=obj_name,
                object_path=obj_path,
                raw_features=selected_raw,
                missing_flags=missing_flags,
                feature_coverage_ratio=cov_ratio,
                missing_feature_count=missing_cnt,
                related_event_ids=rel_events,
                related_evidence_ids=rel_evidence,
                related_anchor_ids=sorted(set(related_anchor_ids)),
                related_boundary_ids=sorted(set(near_boundary_ids)),
                related_ntfs_finding_ids=sorted(linked_findings),
                source_metadata={
                    "file_key": fkey,
                    "extraction_status": ext_status,
                    "timezone_assumption": tz_assumption or "unspecified",
                    "legitimate_copy_signature": file_is_legit_copy.get(fkey, False),
                },
            )
        )

    # 4. Compute per-feature summary distributions across extracted records
    feature_summary: List[Dict[str, Any]] = []
    total_recs = len(records)
    for fname in feature_names:
        fdef = FEATURE_CATALOG_BY_NAME[fname]
        vals = sorted(
            float(r.raw_features[fname])
            for r in records
            if r.raw_features[fname] is not None
        )
        non_missing = len(vals)
        missing_n = total_recs - non_missing
        if vals:
            mean_v = sum(vals) / non_missing
            var_v = sum((v - mean_v) ** 2 for v in vals) / non_missing
            std_v = math.sqrt(var_v)
            med_v = _percentile(vals, 0.5)
            p25_v = _percentile(vals, 0.25)
            p75_v = _percentile(vals, 0.75)
            min_v = vals[0]
            max_v = vals[-1]
        else:
            mean_v = std_v = med_v = p25_v = p75_v = min_v = max_v = None

        feature_summary.append(
            {
                "name": fdef.name,
                "group": fdef.group,
                "unit": fdef.unit,
                "description": fdef.description,
                "source": fdef.source,
                "derivation": fdef.derivation,
                "scaling_strategy": fdef.scaling_strategy,
                "missing_strategy": fdef.missing_strategy,
                "non_missing_count": non_missing,
                "missing_count": missing_n,
                "missing_rate": round(missing_n / float(total_recs), 4) if total_recs else 1.0,
                "min": round(min_v, 4) if min_v is not None else None,
                "p25": round(p25_v, 4) if p25_v is not None else None,
                "median": round(med_v, 4) if med_v is not None else None,
                "p75": round(p75_v, 4) if p75_v is not None else None,
                "max": round(max_v, 4) if max_v is not None else None,
                "mean": round(mean_v, 4) if mean_v is not None else None,
                "std": round(std_v, 4) if std_v is not None else None,
            }
        )

    return FeatureExtractionResult(
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_names=feature_names,
        feature_catalog=catalog_dicts,
        records=records,
        feature_summary=feature_summary,
        duplicates_removed=duplicates_removed,
        total_input_events=len(raw_events),
        warnings=warnings,
        limitations=limitations,
    )
