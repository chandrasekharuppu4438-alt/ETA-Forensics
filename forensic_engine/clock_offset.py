"""Clock Offset Calculation & Uncertainty Propagation Engine (Phase 5).

Implements Vanini et al. (2024) clock-skew sign convention:
    Clock Offset = Reference Timestamp (UTC) - System Timestamp (UTC)

- Positive offset (+Delta): system clock ran BEHIND reference time.
- Negative offset (-Delta): system clock ran AHEAD of reference time.
- Estimated Corrected Timestamp = Observed System Timestamp + Clock Offset.

Strictly preserves every observed original and normalized UTC timestamp and
never mutates or overwrites observed forensic event timestamps.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class IndividualOffsetResult:
    """Result of calculating Clock Offset for a single observed/reference pair."""

    system_timestamp_utc: str
    reference_timestamp_utc: str
    clock_offset_seconds: float
    direction: str  # "system_behind_reference" | "system_ahead_of_reference" | "aligned_within_uncertainty"
    uncertainty_seconds: float
    estimated_corrected_timestamp_utc: str
    formula: str = "Clock Offset = Reference Timestamp (UTC) - System Timestamp (UTC)"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "system_timestamp_utc": self.system_timestamp_utc,
            "reference_timestamp_utc": self.reference_timestamp_utc,
            "clock_offset_seconds": self.clock_offset_seconds,
            "direction": self.direction,
            "uncertainty_seconds": self.uncertainty_seconds,
            "estimated_corrected_timestamp_utc": self.estimated_corrected_timestamp_utc,
            "formula": self.formula,
        }


@dataclass
class AggregateOffsetSummary:
    """Multi-anchor clock offset comparison, uncertainty propagation, and outlier analysis."""

    anchor_count: int
    valid_anchor_count: int
    mean_offset_seconds: Optional[float] = None
    median_offset_seconds: Optional[float] = None
    min_offset_seconds: Optional[float] = None
    max_offset_seconds: Optional[float] = None
    std_dev_seconds: Optional[float] = None
    offset_variation_seconds: Optional[float] = None
    weighted_mean_offset_seconds: Optional[float] = None
    propagated_uncertainty_seconds: Optional[float] = None
    confidence_level: str = "insufficient"
    has_conflicts: bool = False
    outlier_anchor_ids: List[str] = field(default_factory=list)
    supporting_anchor_ids: List[str] = field(default_factory=list)
    individual_offsets: List[Dict[str, Any]] = field(default_factory=list)
    limitations: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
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
            "individual_offsets": self.individual_offsets,
            "limitations": self.limitations,
        }


def parse_utc_iso(ts_str: str) -> datetime:
    """Parses a normalized ISO-8601 UTC string into a timezone-aware UTC datetime."""
    cleaned = (ts_str or "").strip()
    if not cleaned:
        raise ValueError("Empty UTC timestamp string.")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp '{ts_str}' lacks timezone information.")
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def apply_estimated_offset(observed_utc: str, offset_seconds: float) -> str:
    """Computes a separate Estimated Corrected Timestamp = Observed UTC + Offset."""
    obs_dt = parse_utc_iso(observed_utc)
    corrected_dt = obs_dt + timedelta(seconds=float(offset_seconds))
    return format_utc_iso(corrected_dt)


def calculate_individual_offset(
    system_timestamp_utc: str,
    reference_timestamp_utc: str,
    system_uncertainty_seconds: float = 0.5,
    reference_uncertainty_seconds: float = 1.0,
) -> IndividualOffsetResult:
    """Calculates Clock Offset = Reference Timestamp - System Timestamp with quadrature uncertainty."""
    sys_dt = parse_utc_iso(system_timestamp_utc)
    ref_dt = parse_utc_iso(reference_timestamp_utc)

    offset = round((ref_dt - sys_dt).total_seconds(), 6)
    combined_unc = round(
        math.sqrt(max(0.0, system_uncertainty_seconds) ** 2 + max(0.0, reference_uncertainty_seconds) ** 2),
        4,
    )

    if abs(offset) <= combined_unc:
        direction = "aligned_within_uncertainty"
    elif offset > 0:
        direction = "system_behind_reference"
    else:
        direction = "system_ahead_of_reference"

    estimated_corrected = format_utc_iso(sys_dt + timedelta(seconds=offset))

    return IndividualOffsetResult(
        system_timestamp_utc=format_utc_iso(sys_dt),
        reference_timestamp_utc=format_utc_iso(ref_dt),
        clock_offset_seconds=offset,
        direction=direction,
        uncertainty_seconds=combined_unc,
        estimated_corrected_timestamp_utc=estimated_corrected,
    )


def compute_aggregate_offsets(
    anchors: Sequence[Dict[str, Any]],
    conflict_threshold_seconds: float = 15.0,
) -> AggregateOffsetSummary:
    """Compares multiple time anchors, propagates uncertainty, and flags outliers/conflicts."""
    total_count = len(anchors)
    eligible: List[Dict[str, Any]] = []

    for anchor in anchors:
        offset_val = anchor.get("calculated_offset_seconds")
        status = str(anchor.get("detection_status") or "")
        ref_tz = str(anchor.get("reference_timezone") or "UNKNOWN").upper()
        if (
            offset_val is None
            or status in {"insufficient_reference", "rejected"}
            or ref_tz == "UNKNOWN"
        ):
            continue
        eligible.append(anchor)

    if not eligible:
        return AggregateOffsetSummary(
            anchor_count=total_count,
            valid_anchor_count=0,
            confidence_level="insufficient",
            limitations=(
                "No validated time anchors with independent external reference timestamps and known "
                "timezones are available to calculate an aggregate clock offset."
            ),
        )

    offsets = [float(a["calculated_offset_seconds"]) for a in eligible]
    uncertainties = [max(0.05, float(a.get("uncertainty_seconds") or 1.0)) for a in eligible]
    conf_scores = [max(0.1, float(a.get("confidence_score") or 0.5)) for a in eligible]
    anchor_ids = [str(a["anchor_id"]) for a in eligible]

    mean_val = statistics.fmean(offsets)
    median_val = statistics.median(offsets)
    min_val = min(offsets)
    max_val = max(offsets)
    variation = max_val - min_val
    std_dev = statistics.stdev(offsets) if len(offsets) >= 2 else 0.0

    # Confidence & inverse-variance weighted mean
    weights = [c / (u ** 2) for c, u in zip(conf_scores, uncertainties)]
    weight_sum = sum(weights)
    weighted_mean = (
        sum(o * w for o, w in zip(offsets, weights)) / weight_sum if weight_sum > 0 else mean_val
    )

    # Uncertainty propagation: combine RMS measurement uncertainty with inter-anchor dispersion
    rms_measurement_unc = math.sqrt(sum(u ** 2 for u in uncertainties) / len(uncertainties))
    propagated_unc = math.sqrt(rms_measurement_unc ** 2 + std_dev ** 2)

    # Robust outlier detection (Modified Z-score via MAD for N >= 3; large divergence for N == 2)
    outlier_ids: List[str] = []
    if len(offsets) >= 3:
        abs_devs = [abs(o - median_val) for o in offsets]
        mad = statistics.median(abs_devs)
        for aid, off, unc in zip(anchor_ids, offsets, uncertainties):
            if mad > 1e-9:
                mod_z = 0.6745 * abs(off - median_val) / mad
                if mod_z > 3.5 and abs(off - median_val) > max(conflict_threshold_seconds, 2.0 * unc):
                    outlier_ids.append(aid)
            else:
                if abs(off - median_val) > max(conflict_threshold_seconds, 2.0 * unc):
                    outlier_ids.append(aid)

    has_conflicts = variation > conflict_threshold_seconds or len(outlier_ids) > 0

    # Confidence determination (conservative forensic discipline)
    avg_conf = statistics.fmean(conf_scores)
    if has_conflicts:
        confidence_level = "low"
    elif len(eligible) >= 2 and avg_conf >= 0.75 and propagated_unc <= 5.0:
        confidence_level = "high"
    elif avg_conf >= 0.55 and propagated_unc <= 15.0:
        confidence_level = "medium"
    else:
        confidence_level = "low"

    limitation_parts = [
        "Clock offset estimates constrain system clock behavior only near the observed anchor timestamps "
        "and do not prove the system clock remained constant throughout the entire investigation."
    ]
    if len(eligible) == 1:
        limitation_parts.append(
            "Single-anchor estimate: independent corroboration from additional anchors is recommended."
        )
    if has_conflicts:
        limitation_parts.append(
            f"Inter-anchor variation ({variation:.2f}s) exceeds the {conflict_threshold_seconds:.1f}s "
            "consistency threshold, indicating possible clock adjustments, drift, or unreliable references."
        )
    if outlier_ids:
        limitation_parts.append(f"Statistical outlier anchor(s) flagged: {', '.join(outlier_ids)}.")

    individual_rows = [
        {
            "anchor_id": str(a["anchor_id"]),
            "anchor_type": str(a.get("anchor_type") or ""),
            "reference_source": str(a.get("reference_source") or a.get("source_name") or ""),
            "system_timestamp_utc": str(a.get("system_timestamp_utc") or ""),
            "reference_timestamp_utc": str(a.get("external_timestamp_utc") or ""),
            "calculated_offset_seconds": round(float(a["calculated_offset_seconds"]), 6),
            "uncertainty_seconds": round(float(a.get("uncertainty_seconds") or 0.0), 4),
            "confidence_level": str(a.get("confidence_level") or "low"),
            "confidence_score": round(float(a.get("confidence_score") or 0.0), 3),
            "estimated_corrected_timestamp": a.get("estimated_corrected_timestamp"),
            "is_outlier": str(a["anchor_id"]) in outlier_ids,
        }
        for a in eligible
    ]

    return AggregateOffsetSummary(
        anchor_count=total_count,
        valid_anchor_count=len(eligible),
        mean_offset_seconds=round(mean_val, 4),
        median_offset_seconds=round(median_val, 4),
        min_offset_seconds=round(min_val, 4),
        max_offset_seconds=round(max_val, 4),
        std_dev_seconds=round(std_dev, 4),
        offset_variation_seconds=round(variation, 4),
        weighted_mean_offset_seconds=round(weighted_mean, 4),
        propagated_uncertainty_seconds=round(propagated_unc, 4),
        confidence_level=confidence_level,
        has_conflicts=has_conflicts,
        outlier_anchor_ids=outlier_ids,
        supporting_anchor_ids=anchor_ids,
        individual_offsets=individual_rows,
        limitations=" ".join(limitation_parts),
    )
