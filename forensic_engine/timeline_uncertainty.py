"""Temporal Uncertainty Modeling & Bounds Engine for the Unified Forensic Timeline (Phase 9).

Evaluates temporal uncertainty for every unified timeline record without ever converting
uncertainty into false precision or overwriting observed Phase 4 timestamps:

- Computes earliest/latest possible event bounds from supported Phase 6 clock segments
  (`estimated_corrected_timestamp_utc ± uncertainty_seconds`) or observed anchor uncertainty.
- Preserves algorithmic transition intervals (`earliest_possible_time` .. `latest_possible_time`)
  for Phase 6 temporal boundaries.
- Flags unknown/unverified timezone assumptions, conflicting clock-model segments,
  insufficient external reference evidence, and unsupported extrapolation periods.
- Explicitly represents missing or invalid timestamps (`missing_or_invalid_timestamp`)
  without inventing synthetic timestamps.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Dict, List, Optional, Sequence, Tuple

from forensic_engine.clock_offset import apply_estimated_offset, format_utc_iso, parse_utc_iso


UNKNOWN_TIMEZONE_MARKERS = (
    "unknown",
    "unverified",
    "unspecified",
    "invalid",
    "ambiguous",
    "local_assumed",
)


@dataclass
class ParsedSegmentInterval:
    """Pre-parsed Phase 6 clock model segment for O(log N) / fast chronological lookup."""

    segment_id: str
    segment_type: str
    start_epoch: float
    end_epoch: float
    segment_start_utc: str
    segment_end_utc: str
    base_offset_seconds: Optional[float]
    drift_rate_sec_per_hour: Optional[float]
    reference_epoch_utc: Optional[str]
    uncertainty_seconds: Optional[float]
    confidence_level: str
    is_supported: bool
    extrapolation_warning: str
    supporting_anchor_ids: List[str]
    limitations: str


@dataclass
class TimelineUncertaintyAssessment:
    """Structured uncertainty assessment attached to every Phase 9 timeline record."""

    observed_timestamp_utc: Optional[str]
    estimated_corrected_timestamp_utc: Optional[str]
    estimated_time_earliest_utc: Optional[str]
    estimated_time_latest_utc: Optional[str]
    timestamp_status: str
    clock_offset_seconds: Optional[float]
    uncertainty_seconds: Optional[float]
    clock_model_segment_id: Optional[str]
    clock_model_confidence: str
    is_uncertain: bool
    warnings: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)


def parse_clock_model_segments(
    segments: Sequence[Dict[str, Any]],
) -> List[ParsedSegmentInterval]:
    """Parses Phase 6 `clock_model_segments` rows into ordered chronological intervals."""
    parsed: List[ParsedSegmentInterval] = []
    for seg in segments:
        start_iso = str(seg.get("segment_start_utc") or "").strip()
        end_iso = str(seg.get("segment_end_utc") or "").strip()
        if not start_iso or not end_iso:
            continue
        try:
            s0 = parse_utc_iso(start_iso).timestamp()
            s1 = parse_utc_iso(end_iso).timestamp()
        except ValueError:
            continue
        if s1 < s0:
            s1 = s0

        raw_anchors = seg.get("supporting_anchor_ids")
        if not isinstance(raw_anchors, list):
            raw_anchors = []

        parsed.append(
            ParsedSegmentInterval(
                segment_id=str(seg.get("segment_id") or ""),
                segment_type=str(seg.get("segment_type") or "insufficient_evidence"),
                start_epoch=s0,
                end_epoch=s1,
                segment_start_utc=start_iso,
                segment_end_utc=end_iso,
                base_offset_seconds=(
                    float(seg["base_offset_seconds"])
                    if seg.get("base_offset_seconds") is not None
                    else (
                        float(seg["estimated_offset_seconds"])
                        if seg.get("estimated_offset_seconds") is not None
                        else None
                    )
                ),
                drift_rate_sec_per_hour=(
                    float(seg["drift_rate_sec_per_hour"])
                    if seg.get("drift_rate_sec_per_hour") is not None
                    else None
                ),
                reference_epoch_utc=(
                    str(seg.get("reference_epoch_utc") or "").strip() or None
                ),
                uncertainty_seconds=(
                    float(seg["uncertainty_seconds"])
                    if seg.get("uncertainty_seconds") is not None
                    else None
                ),
                confidence_level=str(seg.get("confidence_level") or "insufficient"),
                is_supported=bool(seg.get("is_supported")),
                extrapolation_warning=str(seg.get("extrapolation_warning") or ""),
                supporting_anchor_ids=[str(a) for a in raw_anchors if a],
                limitations=str(seg.get("limitations") or ""),
            )
        )
    parsed.sort(key=lambda item: (item.start_epoch, item.end_epoch, item.segment_id))
    return parsed


def _is_unknown_timezone(timezone_assumption: str) -> bool:
    norm = (timezone_assumption or "").strip().lower()
    if not norm:
        return True
    return any(marker in norm for marker in UNKNOWN_TIMEZONE_MARKERS)


def _compute_bounds_from_center(
    center_utc: str,
    uncertainty_seconds: Optional[float],
) -> Tuple[Optional[str], Optional[str]]:
    if not center_utc:
        return None, None
    try:
        dt = parse_utc_iso(center_utc)
    except ValueError:
        return None, None
    if uncertainty_seconds is None or uncertainty_seconds < 0:
        return center_utc, center_utc
    delta = timedelta(seconds=float(uncertainty_seconds))
    return format_utc_iso(dt - delta), format_utc_iso(dt + delta)


def _find_matching_segments(
    event_epoch: float,
    parsed_segments: Sequence[ParsedSegmentInterval],
) -> List[ParsedSegmentInterval]:
    if not parsed_segments:
        return []
    matches: List[ParsedSegmentInterval] = []
    last_idx = len(parsed_segments) - 1
    for idx, seg in enumerate(parsed_segments):
        is_last = idx == last_idx
        if event_epoch >= seg.start_epoch and (
            event_epoch <= seg.end_epoch if (is_last or seg.end_epoch == parsed_segments[last_idx].end_epoch) else event_epoch < seg.end_epoch
        ):
            matches.append(seg)
    return matches


def assess_event_temporal_uncertainty(
    observed_timestamp_utc: Optional[str],
    parsed_segments: Sequence[ParsedSegmentInterval],
    *,
    extraction_status: str = "parsed",
    timezone_assumption: str = "UTC",
    has_validated_anchors: bool = False,
    direct_offset_seconds: Optional[float] = None,
    direct_uncertainty_seconds: Optional[float] = None,
    direct_confidence: Optional[str] = None,
    explicit_earliest_utc: Optional[str] = None,
    explicit_latest_utc: Optional[str] = None,
    is_transition_interval: bool = False,
) -> TimelineUncertaintyAssessment:
    """Evaluates temporal correction and uncertainty bounds for a single timeline item.

    Never fabricates timestamps when `observed_timestamp_utc` is missing or invalid, and
    never claims an estimated corrected timestamp when clock-model coverage is missing,
    unsupported, or conflicting.
    """
    warnings: List[str] = []

    if is_transition_interval and explicit_earliest_utc and explicit_latest_utc:
        unc = direct_uncertainty_seconds
        if unc is None:
            try:
                t0 = parse_utc_iso(explicit_earliest_utc).timestamp()
                t1 = parse_utc_iso(explicit_latest_utc).timestamp()
                unc = round(abs(t1 - t0) / 2.0, 4)
            except ValueError:
                unc = None
        warnings.append(
            "Algorithmic temporal transition interval; exact real-world transition instant is bounded, not directly observed."
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=observed_timestamp_utc,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=explicit_earliest_utc,
            estimated_time_latest_utc=explicit_latest_utc,
            timestamp_status="transition_interval_only",
            clock_offset_seconds=direct_offset_seconds,
            uncertainty_seconds=unc,
            clock_model_segment_id=None,
            clock_model_confidence=direct_confidence or "low",
            is_uncertain=True,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "is_transition_interval": True,
                "unknown_timezone": False,
                "outside_supported_clock_period": False,
                "conflicting_clock_period": False,
                "insufficient_reference_evidence": False,
                "warnings": warnings,
            },
        )

    obs_clean = (observed_timestamp_utc or "").strip()
    if str(extraction_status or "").lower() == "timestamp_error" or not obs_clean:
        warnings.append(
            "Timestamp is missing or failed strict UTC normalization; record is preserved explicitly without a fabricated timeline position."
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=None,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=None,
            estimated_time_latest_utc=None,
            timestamp_status="missing_or_invalid_timestamp",
            clock_offset_seconds=None,
            uncertainty_seconds=None,
            clock_model_segment_id=None,
            clock_model_confidence="insufficient",
            is_uncertain=True,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "missing_or_invalid_timestamp": True,
                "unknown_timezone": _is_unknown_timezone(timezone_assumption),
                "warnings": warnings,
            },
        )

    try:
        ev_epoch = parse_utc_iso(obs_clean).timestamp()
    except ValueError:
        warnings.append(
            f"Observed timestamp '{obs_clean}' could not be parsed as strict ISO-8601 UTC; no position invented."
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=None,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=None,
            estimated_time_latest_utc=None,
            timestamp_status="missing_or_invalid_timestamp",
            clock_offset_seconds=None,
            uncertainty_seconds=None,
            clock_model_segment_id=None,
            clock_model_confidence="insufficient",
            is_uncertain=True,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "missing_or_invalid_timestamp": True,
                "raw_invalid_timestamp": obs_clean,
                "warnings": warnings,
            },
        )

    unknown_tz = _is_unknown_timezone(timezone_assumption)
    if unknown_tz:
        warnings.append(
            f"Timezone metadata is unverified or unknown ('{timezone_assumption or 'missing'}'); "
            "clock-offset correction is withheld to avoid compounding timezone error."
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=obs_clean,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=None,
            estimated_time_latest_utc=None,
            timestamp_status="observed_unknown_timezone",
            clock_offset_seconds=None,
            uncertainty_seconds=direct_uncertainty_seconds,
            clock_model_segment_id=None,
            clock_model_confidence="insufficient",
            is_uncertain=True,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "unknown_timezone": True,
                "timezone_assumption": timezone_assumption,
                "warnings": warnings,
            },
        )

    # Check Phase 6 clock-model segments first (highest temporal specificity)
    matched_segments = _find_matching_segments(ev_epoch, parsed_segments)

    # Detect overlapping supported segments with diverging offsets
    supported_overlapping = [
        s for s in matched_segments if s.is_supported and s.base_offset_seconds is not None
    ]
    if len(supported_overlapping) >= 2:
        offsets = [float(s.base_offset_seconds) for s in supported_overlapping if s.base_offset_seconds is not None]
        if max(offsets) - min(offsets) > 15.0:
            msg = (
                "Multiple overlapping clock-model segments disagree on clock offset "
                f"({min(offsets):+.2f}s vs {max(offsets):+.2f}s); estimated corrected timestamp is withheld."
            )
            warnings.append(msg)
            return TimelineUncertaintyAssessment(
                observed_timestamp_utc=obs_clean,
                estimated_corrected_timestamp_utc=None,
                estimated_time_earliest_utc=None,
                estimated_time_latest_utc=None,
                timestamp_status="observed_conflicting_clock",
                clock_offset_seconds=None,
                uncertainty_seconds=round(max(offsets) - min(offsets), 4),
                clock_model_segment_id=supported_overlapping[0].segment_id,
                clock_model_confidence="low",
                is_uncertain=True,
                warnings=warnings,
                details={
                    "has_supported_correction": False,
                    "conflicting_clock_period": True,
                    "conflicting_segment_ids": [s.segment_id for s in supported_overlapping],
                    "warnings": warnings,
                },
            )

    matched_seg = matched_segments[0] if matched_segments else None

    if matched_seg is not None:
        if matched_seg.segment_type == "conflicting_period":
            msg = matched_seg.extrapolation_warning or (
                "Conflicting external reference measurements exist in this clock segment; "
                "estimated corrected timestamp is withheld."
            )
            warnings.append(msg)
            return TimelineUncertaintyAssessment(
                observed_timestamp_utc=obs_clean,
                estimated_corrected_timestamp_utc=None,
                estimated_time_earliest_utc=None,
                estimated_time_latest_utc=None,
                timestamp_status="observed_conflicting_clock",
                clock_offset_seconds=None,
                uncertainty_seconds=matched_seg.uncertainty_seconds,
                clock_model_segment_id=matched_seg.segment_id,
                clock_model_confidence=matched_seg.confidence_level or "low",
                is_uncertain=True,
                warnings=warnings,
                details={
                    "has_supported_correction": False,
                    "conflicting_clock_period": True,
                    "segment_id": matched_seg.segment_id,
                    "segment_type": matched_seg.segment_type,
                    "segment_confidence": matched_seg.confidence_level,
                    "segment_supporting_anchors": matched_seg.supporting_anchor_ids,
                    "warnings": warnings,
                },
            )

        if matched_seg.is_supported and matched_seg.base_offset_seconds is not None:
            if (
                matched_seg.segment_type == "gradual_drift"
                and matched_seg.drift_rate_sec_per_hour is not None
                and matched_seg.reference_epoch_utc
            ):
                ref_ep = parse_utc_iso(matched_seg.reference_epoch_utc).timestamp()
                dt_hours = (ev_epoch - ref_ep) / 3600.0
                applied_offset = round(
                    matched_seg.base_offset_seconds
                    + matched_seg.drift_rate_sec_per_hour * dt_hours,
                    4,
                )
            else:
                applied_offset = round(matched_seg.base_offset_seconds, 4)

            est_corrected = apply_estimated_offset(obs_clean, applied_offset)
            unc = matched_seg.uncertainty_seconds
            earliest_utc, latest_utc = _compute_bounds_from_center(est_corrected, unc)
            is_uncertain = bool(
                (unc is not None and unc > 5.0)
                or matched_seg.confidence_level in {"low", "insufficient"}
            )
            if unc is not None and unc > 15.0:
                warnings.append(
                    f"Estimated corrected timestamp carries wide uncertainty (±{unc:.2f}s)."
                )
            return TimelineUncertaintyAssessment(
                observed_timestamp_utc=obs_clean,
                estimated_corrected_timestamp_utc=est_corrected,
                estimated_time_earliest_utc=earliest_utc,
                estimated_time_latest_utc=latest_utc,
                timestamp_status="observed_with_supported_correction",
                clock_offset_seconds=applied_offset,
                uncertainty_seconds=unc,
                clock_model_segment_id=matched_seg.segment_id,
                clock_model_confidence=matched_seg.confidence_level,
                is_uncertain=is_uncertain,
                warnings=warnings,
                details={
                    "has_supported_correction": True,
                    "segment_id": matched_seg.segment_id,
                    "segment_type": matched_seg.segment_type,
                    "segment_confidence": matched_seg.confidence_level,
                    "segment_start_utc": matched_seg.segment_start_utc,
                    "segment_end_utc": matched_seg.segment_end_utc,
                    "segment_supporting_anchors": matched_seg.supporting_anchor_ids,
                    "applied_offset_seconds": applied_offset,
                    "uncertainty_seconds": unc,
                    "warnings": warnings,
                },
            )

        # Matched an unsupported/insufficient segment
        msg = matched_seg.extrapolation_warning or (
            "Event falls in a clock-model period with insufficient anchor coverage; "
            "estimated corrected timestamp is withheld."
        )
        warnings.append(msg)
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=obs_clean,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=None,
            estimated_time_latest_utc=None,
            timestamp_status="observed_unsupported_correction",
            clock_offset_seconds=None,
            uncertainty_seconds=matched_seg.uncertainty_seconds,
            clock_model_segment_id=matched_seg.segment_id,
            clock_model_confidence=matched_seg.confidence_level or "insufficient",
            is_uncertain=True,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "outside_supported_clock_period": True,
                "segment_id": matched_seg.segment_id,
                "segment_type": matched_seg.segment_type,
                "segment_confidence": matched_seg.confidence_level,
                "warnings": warnings,
            },
        )

    # Direct anchor offset (for validated time_anchor records themselves even before Phase 6 runs)
    if direct_offset_seconds is not None and direct_confidence in {"high", "medium"}:
        est_corrected = apply_estimated_offset(obs_clean, float(direct_offset_seconds))
        earliest_utc, latest_utc = _compute_bounds_from_center(
            est_corrected, direct_uncertainty_seconds
        )
        is_uncertain = bool(
            direct_uncertainty_seconds is not None and direct_uncertainty_seconds > 5.0
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=obs_clean,
            estimated_corrected_timestamp_utc=est_corrected,
            estimated_time_earliest_utc=earliest_utc,
            estimated_time_latest_utc=latest_utc,
            timestamp_status="observed_with_supported_correction",
            clock_offset_seconds=round(float(direct_offset_seconds), 4),
            uncertainty_seconds=direct_uncertainty_seconds,
            clock_model_segment_id=None,
            clock_model_confidence=direct_confidence,
            is_uncertain=is_uncertain,
            warnings=warnings,
            details={
                "has_supported_correction": True,
                "correction_source": "direct_validated_time_anchor",
                "applied_offset_seconds": round(float(direct_offset_seconds), 4),
                "uncertainty_seconds": direct_uncertainty_seconds,
                "warnings": warnings,
            },
        )

    # Segments exist, but event lies outside all covered segment ranges
    if parsed_segments:
        warnings.append(
            "Observed timestamp falls outside all supported Phase 6 clock-model segments; "
            "unsupported extrapolation is withheld."
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=obs_clean,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=None,
            estimated_time_latest_utc=None,
            timestamp_status="observed_unsupported_correction",
            clock_offset_seconds=None,
            uncertainty_seconds=None,
            clock_model_segment_id=None,
            clock_model_confidence="insufficient",
            is_uncertain=True,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "outside_supported_clock_period": True,
                "warnings": warnings,
            },
        )

    # No Phase 6 clock model segments exist yet
    if not has_validated_anchors:
        warnings.append(
            "No validated external reference time anchors or Phase 6 clock model are available; "
            "displaying observed normalized UTC only."
        )
        return TimelineUncertaintyAssessment(
            observed_timestamp_utc=obs_clean,
            estimated_corrected_timestamp_utc=None,
            estimated_time_earliest_utc=None,
            estimated_time_latest_utc=None,
            timestamp_status="observed_insufficient_reference",
            clock_offset_seconds=None,
            uncertainty_seconds=None,
            clock_model_segment_id=None,
            clock_model_confidence="insufficient",
            is_uncertain=False,
            warnings=warnings,
            details={
                "has_supported_correction": False,
                "insufficient_reference_evidence": True,
                "warnings": warnings,
            },
        )

    warnings.append(
        "Validated time anchors exist, but Phase 6 piecewise clock modeling has not yet been executed; "
        "displaying observed normalized UTC only."
    )
    return TimelineUncertaintyAssessment(
        observed_timestamp_utc=obs_clean,
        estimated_corrected_timestamp_utc=None,
        estimated_time_earliest_utc=None,
        estimated_time_latest_utc=None,
        timestamp_status="observed_valid",
        clock_offset_seconds=None,
        uncertainty_seconds=direct_uncertainty_seconds,
        clock_model_segment_id=None,
        clock_model_confidence="insufficient",
        is_uncertain=False,
        warnings=warnings,
        details={
            "has_supported_correction": False,
            "phase6_model_missing": True,
            "warnings": warnings,
        },
    )
