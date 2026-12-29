"""Windowed Clock Offset Analysis Engine (Phase 6).

Computes chronological clock-offset estimates over fixed-duration or sliding
(overlapping) time windows using Phase 5 validated time anchors.

Preserves Vanini et al. (2024) sign convention verbatim:
    Clock Offset = Reference Timestamp (UTC) - System Timestamp (UTC)

Strict forensic discipline:
- Never modifies original evidence or Phase 4 observed normalized timestamps.
- Never generates reliable offset estimates when anchor coverage is below
  `min_anchor_count` or when no validated external references exist.
- Clearly distinguishes measured windows from insufficient-coverage windows.
- Uses MAD-based outlier downweighting and quadrature uncertainty propagation.
"""

from __future__ import annotations

import math
import secrets
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import TemporalWindowRecord, utc_now_iso
from forensic_engine.clock_offset import format_utc_iso, parse_utc_iso


@dataclass(frozen=True)
class NormalizedAnchorPoint:
    """Internal chronologically normalized representation of a Phase 5 anchor."""

    anchor_id: str
    epoch_seconds: float
    timestamp_utc: str
    offset_seconds: Optional[float]
    uncertainty_seconds: float
    confidence_score: float
    confidence_level: str
    detection_status: str
    anchor_type: str
    reference_source: str
    reference_timezone: str
    forensic_event_id: Optional[str]
    is_valid_for_offset: bool
    exclusion_reason: str = ""


@dataclass
class WindowedAnalysisResult:
    """Complete output of windowed clock-offset estimation."""

    windows: List[TemporalWindowRecord]
    valid_anchor_points: List[NormalizedAnchorPoint]
    all_anchor_points: List[NormalizedAnchorPoint]
    timeline_start_utc: Optional[str]
    timeline_end_utc: Optional[str]
    window_mode: str
    window_duration_seconds: float
    overlap_seconds: float
    min_anchor_count: int
    supported_window_count: int
    insufficient_window_count: int
    conflicting_window_count: int
    warnings: List[str] = field(default_factory=list)


def _generate_window_id(index: int) -> str:
    return f"WIN-{index + 1:03d}-{secrets.token_hex(3).upper()}"


def normalize_anchor_points(
    anchors: Sequence[Dict[str, Any]],
) -> Tuple[List[NormalizedAnchorPoint], List[NormalizedAnchorPoint], List[str]]:
    """Filters and chronologically sorts Phase 5 anchors into normalized analysis points.

    Returns (all_points, valid_measurable_points, warnings).
    """
    all_points: List[NormalizedAnchorPoint] = []
    valid_points: List[NormalizedAnchorPoint] = []
    warnings: List[str] = []
    seen_exact: Dict[Tuple[str, float, str], str] = {}
    duplicate_count = 0

    for raw in anchors:
        if not isinstance(raw, dict):
            continue
        anchor_id = str(raw.get("anchor_id") or "").strip()
        if not anchor_id:
            continue

        sys_ts = str(raw.get("system_timestamp_utc") or raw.get("system_timestamp") or "").strip()
        if not sys_ts:
            warnings.append(f"Anchor {anchor_id} omitted from windowed analysis: missing system timestamp.")
            continue
        try:
            dt = parse_utc_iso(sys_ts)
        except ValueError:
            warnings.append(f"Anchor {anchor_id} omitted from windowed analysis: unparseable timestamp '{sys_ts}'.")
            continue

        epoch_s = dt.timestamp()
        norm_ts = format_utc_iso(dt)
        status = str(raw.get("detection_status") or "candidate").strip().lower()
        ref_tz = str(raw.get("reference_timezone") or "UNKNOWN").strip().upper()
        anchor_type = str(raw.get("anchor_type") or "trusted_third_party_record").strip().lower()
        ref_source = str(raw.get("reference_source") or raw.get("source_name") or "unknown").strip()
        ev_id_raw = raw.get("forensic_event_id") or raw.get("event_id")
        ev_id = str(ev_id_raw).strip() if ev_id_raw else None

        raw_offset = raw.get("calculated_offset_seconds")
        offset_val: Optional[float] = None
        if raw_offset is not None:
            try:
                parsed_off = float(raw_offset)
                if math.isfinite(parsed_off):
                    offset_val = parsed_off
            except (TypeError, ValueError):
                offset_val = None

        try:
            unc_val = max(0.05, float(raw.get("uncertainty_seconds") or 1.0))
            if not math.isfinite(unc_val):
                unc_val = 1.0
        except (TypeError, ValueError):
            unc_val = 1.0

        try:
            conf_score = min(1.0, max(0.05, float(raw.get("confidence_score") or 0.5)))
            if not math.isfinite(conf_score):
                conf_score = 0.5
        except (TypeError, ValueError):
            conf_score = 0.5

        conf_level = str(raw.get("confidence_level") or "insufficient").strip().lower()

        is_valid = True
        reason = ""
        if offset_val is None:
            is_valid = False
            reason = "missing_calculated_offset"
        elif status in {"rejected", "insufficient_reference"}:
            is_valid = False
            reason = f"detection_status={status}"
        elif not ref_tz or ref_tz == "UNKNOWN":
            is_valid = False
            reason = "unknown_reference_timezone"

        if is_valid and offset_val is not None:
            dedup_key = (norm_ts, round(offset_val, 4), ref_source.lower())
            if dedup_key in seen_exact:
                duplicate_count += 1
                is_valid = False
                reason = f"duplicate_of={seen_exact[dedup_key]}"
            else:
                seen_exact[dedup_key] = anchor_id

        point = NormalizedAnchorPoint(
            anchor_id=anchor_id,
            epoch_seconds=epoch_s,
            timestamp_utc=norm_ts,
            offset_seconds=offset_val,
            uncertainty_seconds=unc_val,
            confidence_score=conf_score,
            confidence_level=conf_level,
            detection_status=status,
            anchor_type=anchor_type,
            reference_source=ref_source,
            reference_timezone=ref_tz,
            forensic_event_id=ev_id,
            is_valid_for_offset=is_valid,
            exclusion_reason=reason,
        )
        all_points.append(point)
        if is_valid:
            valid_points.append(point)

    if duplicate_count > 0:
        warnings.append(
            f"Excluded {duplicate_count} duplicate anchor measurement(s) with identical timestamp, "
            "offset, and reference source to prevent artificial weight inflation."
        )

    all_points.sort(key=lambda p: (p.epoch_seconds, p.anchor_id))
    valid_points.sort(key=lambda p: (p.epoch_seconds, p.anchor_id))
    return all_points, valid_points, warnings


def _extract_event_epochs(forensic_events: Sequence[Dict[str, Any]]) -> List[float]:
    epochs: List[float] = []
    for ev in forensic_events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("extraction_status") or "").lower() == "timestamp_error":
            continue
        ts = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        if not ts:
            continue
        try:
            epochs.append(parse_utc_iso(ts).timestamp())
        except ValueError:
            continue
    epochs.sort()
    return epochs


def _build_window_bounds(
    start_epoch: float,
    end_epoch: float,
    window_duration_seconds: float,
    overlap_seconds: float,
    anchor_epochs: Sequence[float],
    max_windows: int,
) -> Tuple[List[Tuple[float, float]], List[str]]:
    """Builds chronological (start_epoch, end_epoch) bounds, preventing sparse-span explosion."""
    step = window_duration_seconds - overlap_seconds
    span = max(0.0, end_epoch - start_epoch)
    warnings: List[str] = []

    if span <= window_duration_seconds:
        return [(start_epoch, start_epoch + window_duration_seconds)], warnings

    est_count = int(math.ceil(max(0.0, span - overlap_seconds) / step))
    if est_count <= max_windows:
        bounds: List[Tuple[float, float]] = []
        cursor = start_epoch
        while cursor < end_epoch and len(bounds) < max_windows:
            w_end = cursor + window_duration_seconds
            bounds.append((cursor, w_end))
            if w_end >= end_epoch:
                break
            cursor += step
        return bounds, warnings

    # Sparse-safe adaptive tiling when span / step exceeds max_windows:
    # Create windows around populated anchor clusters plus explicit gap windows.
    warnings.append(
        f"Timeline span ({span / 3600.0:.2f}h) with step {step:.0f}s would exceed {max_windows} "
        "uniform windows; using anchor-clustered windows with explicit gap intervals."
    )
    if not anchor_epochs:
        return [(start_epoch, end_epoch)], warnings

    cluster_bounds: List[Tuple[float, float]] = []
    sorted_ep = sorted(anchor_epochs)
    idx = 0
    while idx < len(sorted_ep) and len(cluster_bounds) < max_windows - 10:
        w_start = sorted_ep[idx]
        w_end = w_start + window_duration_seconds
        cluster_bounds.append((w_start, w_end))
        # Advance to next anchor beyond step or window end
        next_start = w_start + step
        while idx < len(sorted_ep) and sorted_ep[idx] < next_start:
            idx += 1

    # Insert explicit gap windows between disconnected clusters and timeline boundaries
    merged: List[Tuple[float, float]] = []
    prev_end = start_epoch
    for c_start, c_end in cluster_bounds:
        if c_start > prev_end + 1.0:
            merged.append((prev_end, c_start))
        merged.append((c_start, c_end))
        prev_end = max(prev_end, c_end)
    if end_epoch > prev_end + 1.0:
        merged.append((prev_end, end_epoch))

    return merged[:max_windows], warnings


def compute_windowed_offsets(
    investigation_id: str,
    run_id: str,
    anchors: Sequence[Dict[str, Any]],
    forensic_events: Sequence[Dict[str, Any]] = (),
    window_duration_seconds: float = 3600.0,
    overlap_seconds: float = 0.0,
    min_anchor_count: int = 2,
    max_uncertainty_seconds: float = 10.0,
    conflict_threshold_seconds: float = 15.0,
    max_windows: int = 400,
) -> WindowedAnalysisResult:
    """Partitions the timeline into fixed or sliding windows and computes offset metrics per window."""
    if window_duration_seconds < 60.0 or window_duration_seconds > 30.0 * 86400.0:
        raise ValueError("window_duration_seconds must be between 60 and 2592000 seconds.")
    if overlap_seconds < 0.0 or overlap_seconds >= window_duration_seconds:
        raise ValueError("overlap_seconds must satisfy 0 <= overlap_seconds < window_duration_seconds.")
    if min_anchor_count < 1 or min_anchor_count > 50:
        raise ValueError("min_anchor_count must be between 1 and 50.")
    if max_uncertainty_seconds <= 0.0:
        raise ValueError("max_uncertainty_seconds must be positive.")
    if conflict_threshold_seconds <= 0.0:
        raise ValueError("conflict_threshold_seconds must be positive.")

    window_mode = "sliding" if overlap_seconds > 0.0 else "fixed"
    all_points, valid_points, warnings = normalize_anchor_points(anchors)
    event_epochs = _extract_event_epochs(forensic_events)

    all_epochs = [p.epoch_seconds for p in all_points] + event_epochs
    if not all_epochs:
        warnings.append(
            "No timestamped anchors or forensic events exist for this investigation; "
            "windowed clock-offset analysis cannot establish any temporal windows."
        )
        return WindowedAnalysisResult(
            windows=[],
            valid_anchor_points=[],
            all_anchor_points=[],
            timeline_start_utc=None,
            timeline_end_utc=None,
            window_mode=window_mode,
            window_duration_seconds=window_duration_seconds,
            overlap_seconds=overlap_seconds,
            min_anchor_count=min_anchor_count,
            supported_window_count=0,
            insufficient_window_count=0,
            conflicting_window_count=0,
            warnings=warnings,
        )

    start_epoch = min(all_epochs)
    end_epoch = max(all_epochs)
    timeline_start_utc = format_utc_iso(datetime.fromtimestamp(start_epoch, tz=timezone.utc))
    timeline_end_utc = format_utc_iso(datetime.fromtimestamp(end_epoch, tz=timezone.utc))

    bounds, bound_warnings = _build_window_bounds(
        start_epoch=start_epoch,
        end_epoch=end_epoch,
        window_duration_seconds=window_duration_seconds,
        overlap_seconds=overlap_seconds,
        anchor_epochs=[p.epoch_seconds for p in valid_points],
        max_windows=max_windows,
    )
    warnings.extend(bound_warnings)

    now = utc_now_iso()
    windows: List[TemporalWindowRecord] = []
    supported_count = 0
    insufficient_count = 0
    conflicting_count = 0

    for idx, (w_start, w_end) in enumerate(bounds):
        is_last = idx == len(bounds) - 1
        # Include right endpoint on sliding windows or on the final fixed window
        include_right = is_last or overlap_seconds > 0.0
        w_all = [
            p
            for p in all_points
            if p.epoch_seconds >= w_start
            and (p.epoch_seconds <= w_end if include_right else p.epoch_seconds < w_end)
        ]
        w_valid = [p for p in w_all if p.is_valid_for_offset and p.offset_seconds is not None]

        w_start_iso = format_utc_iso(datetime.fromtimestamp(w_start, tz=timezone.utc))
        w_end_iso = format_utc_iso(datetime.fromtimestamp(w_end, tz=timezone.utc))
        actual_duration = round(max(0.0, w_end - w_start), 4)
        w_warnings: List[str] = []

        unusable_count = len(w_all) - len(w_valid)
        if unusable_count > 0:
            w_warnings.append(
                f"{unusable_count} candidate anchor(s) in this window lacked validated external "
                "references or known timezones and were excluded from offset estimation."
            )

        if len(w_valid) == 0:
            insufficient_count += 1
            w_warnings.append(
                "No validated external-reference time anchors fall within this window; "
                "clock offset cannot be measured."
            )
            windows.append(
                TemporalWindowRecord(
                    window_id=_generate_window_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    window_index=idx,
                    window_mode=window_mode,
                    window_start_utc=w_start_iso,
                    window_end_utc=w_end_iso,
                    window_duration_seconds=actual_duration,
                    overlap_seconds=overlap_seconds,
                    anchor_count=len(w_all),
                    valid_anchor_count=0,
                    confidence_level="insufficient",
                    coverage_status="insufficient_coverage",
                    measurement_basis="insufficient",
                    supporting_anchor_ids=[],
                    warnings=w_warnings,
                    created_at=now,
                )
            )
            continue

        if len(w_valid) < min_anchor_count:
            insufficient_count += 1
            w_warnings.append(
                f"Only {len(w_valid)} valid anchor(s) observed in this window (minimum required: "
                f"{min_anchor_count}). Reliable windowed offset estimation is withheld."
            )
            windows.append(
                TemporalWindowRecord(
                    window_id=_generate_window_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    window_index=idx,
                    window_mode=window_mode,
                    window_start_utc=w_start_iso,
                    window_end_utc=w_end_iso,
                    window_duration_seconds=actual_duration,
                    overlap_seconds=overlap_seconds,
                    anchor_count=len(w_all),
                    valid_anchor_count=len(w_valid),
                    offset_min_seconds=round(min(float(p.offset_seconds) for p in w_valid), 4),
                    offset_max_seconds=round(max(float(p.offset_seconds) for p in w_valid), 4),
                    uncertainty_seconds=round(
                        math.sqrt(
                            sum(p.uncertainty_seconds ** 2 for p in w_valid) / len(w_valid)
                        ),
                        4,
                    ),
                    confidence_level="insufficient",
                    coverage_status="insufficient_anchors",
                    measurement_basis="insufficient",
                    supporting_anchor_ids=[p.anchor_id for p in w_valid],
                    warnings=w_warnings,
                    created_at=now,
                )
            )
            continue

        # Measured window with >= min_anchor_count validated anchors
        offsets = [float(p.offset_seconds) for p in w_valid]
        uncs = [p.uncertainty_seconds for p in w_valid]
        confs = [p.confidence_score for p in w_valid]

        mean_off = statistics.fmean(offsets)
        median_off = statistics.median(offsets)
        min_off = min(offsets)
        max_off = max(offsets)
        variation = max_off - min_off
        std_dev = statistics.stdev(offsets) if len(offsets) >= 2 else 0.0
        abs_devs = [abs(x - median_off) for x in offsets]
        mad = statistics.median(abs_devs) if abs_devs else 0.0

        # MAD-resistant confidence + inverse-variance weighting
        weights: List[float] = []
        outlier_ids: List[str] = []
        for p, off, unc, conf in zip(w_valid, offsets, uncs, confs):
            base_w = conf / (unc ** 2)
            is_outlier = False
            if len(offsets) >= 3:
                if mad > 1e-9:
                    mod_z = 0.6745 * abs(off - median_off) / mad
                    if mod_z > 3.5 and abs(off - median_off) > max(conflict_threshold_seconds, 2.0 * unc):
                        is_outlier = True
                elif abs(off - median_off) > max(conflict_threshold_seconds, 2.0 * unc):
                    is_outlier = True
            if is_outlier:
                outlier_ids.append(p.anchor_id)
                weights.append(base_w * 0.1)
            else:
                weights.append(base_w)

        w_sum = sum(weights)
        weighted_off = (
            sum(o * w for o, w in zip(offsets, weights)) / w_sum if w_sum > 0 else median_off
        )

        # Quadrature uncertainty propagation: measurement RMS + dispersion
        rms_unc = math.sqrt(sum(u ** 2 for u in uncs) / len(uncs))
        propagated_unc = math.sqrt(rms_unc ** 2 + std_dev ** 2)
        avg_conf = statistics.fmean(confs)

        has_explicit_conflict_status = any(p.detection_status == "conflicting" for p in w_valid)
        if outlier_ids:
            w_warnings.append(
                f"Outlier anchor(s) downweighted via MAD inside window: {', '.join(outlier_ids)}."
            )

        if (
            variation > conflict_threshold_seconds
            or has_explicit_conflict_status
            or len(outlier_ids) > 0
        ):
            if variation > conflict_threshold_seconds * 1.5 or has_explicit_conflict_status:
                coverage_status = "conflicting"
                conflicting_count += 1
                w_warnings.append(
                    f"Conflicting anchor offsets within window (spread {variation:.2f}s exceeds "
                    f"conflict threshold {conflict_threshold_seconds:.1f}s)."
                )
            else:
                coverage_status = "sufficient_unstable"
                supported_count += 1
                w_warnings.append(
                    f"Unstable offset dispersion within window (spread {variation:.2f}s, "
                    f"std dev {std_dev:.2f}s)."
                )
            confidence_level = "low"
        elif propagated_unc > max_uncertainty_seconds:
            coverage_status = "sufficient_unstable"
            supported_count += 1
            confidence_level = "low"
            w_warnings.append(
                f"Propagated window uncertainty (±{propagated_unc:.2f}s) exceeds threshold "
                f"(±{max_uncertainty_seconds:.1f}s)."
            )
        else:
            coverage_status = "sufficient_stable"
            supported_count += 1
            if (
                len(w_valid) >= 2
                and avg_conf >= 0.75
                and propagated_unc <= max(5.0, max_uncertainty_seconds * 0.5)
            ):
                confidence_level = "high"
            elif avg_conf >= 0.55:
                confidence_level = "medium"
            else:
                confidence_level = "low"

        windows.append(
            TemporalWindowRecord(
                window_id=_generate_window_id(idx),
                run_id=run_id,
                investigation_id=investigation_id,
                window_index=idx,
                window_mode=window_mode,
                window_start_utc=w_start_iso,
                window_end_utc=w_end_iso,
                window_duration_seconds=actual_duration,
                overlap_seconds=overlap_seconds,
                anchor_count=len(w_all),
                valid_anchor_count=len(w_valid),
                mean_offset_seconds=round(mean_off, 4),
                median_offset_seconds=round(median_off, 4),
                weighted_offset_seconds=round(weighted_off, 4),
                standard_deviation_seconds=round(std_dev, 4),
                mad_seconds=round(mad, 4),
                uncertainty_seconds=round(propagated_unc, 4),
                offset_min_seconds=round(min_off, 4),
                offset_max_seconds=round(max_off, 4),
                confidence_level=confidence_level,
                coverage_status=coverage_status,
                measurement_basis="measured",
                supporting_anchor_ids=[p.anchor_id for p in w_valid],
                warnings=w_warnings,
                created_at=now,
            )
        )

    if not valid_points:
        warnings.append(
            "Zero validated external-reference time anchors exist in this investigation. "
            "All temporal windows are marked insufficient_coverage."
        )

    return WindowedAnalysisResult(
        windows=windows,
        valid_anchor_points=valid_points,
        all_anchor_points=all_points,
        timeline_start_utc=timeline_start_utc,
        timeline_end_utc=timeline_end_utc,
        window_mode=window_mode,
        window_duration_seconds=window_duration_seconds,
        overlap_seconds=overlap_seconds,
        min_anchor_count=min_anchor_count,
        supported_window_count=supported_count,
        insufficient_window_count=insufficient_count,
        conflicting_window_count=conflicting_count,
        warnings=warnings,
    )
