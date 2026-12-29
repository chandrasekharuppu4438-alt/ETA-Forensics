"""Piecewise Clock Behavior Model & Non-Destructive Correction Engine (Phase 6).

Partitions the chronological timeline into explicit clock-model segments split at
detected transition boundaries:
- `stable_offset`: constant weighted offset + propagated uncertainty
- `gradual_drift`: linear model offset(t) = base_offset + slope * (t - t0)
- `conflicting_period`: contradictory anchors; refuses reliable correction
- `insufficient_evidence`: unanchored or under-supported period; refuses silent
  extrapolation and emits an explicit `extrapolation_warning`

Strict forensic discipline:
- NEVER modifies or overwrites Phase 4 `forensic_events.normalized_timestamp_utc`.
- Always presents Estimated Corrected Timestamp = Observed UTC + Offset as an
  advisory separate column alongside Observed Normalized UTC.
"""

from __future__ import annotations

import math
import secrets
import statistics
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import (
    ClockModelSegmentRecord,
    TemporalBoundaryRecord,
    TemporalWindowRecord,
    utc_now_iso,
)
from forensic_engine.clock_drift import analyze_clock_drift
from forensic_engine.clock_offset import apply_estimated_offset, format_utc_iso, parse_utc_iso
from forensic_engine.windowed_offset import NormalizedAnchorPoint


def _gen_segment_id(index: int) -> str:
    return f"SEG-{index + 1:03d}-{secrets.token_hex(3).upper()}"


def _epoch_to_iso(epoch_s: float) -> str:
    return format_utc_iso(datetime.fromtimestamp(epoch_s, tz=timezone.utc))


def build_piecewise_clock_model(
    investigation_id: str,
    run_id: str,
    valid_points: Sequence[NormalizedAnchorPoint],
    windows: Sequence[TemporalWindowRecord],
    boundaries: Sequence[TemporalBoundaryRecord],
    timeline_start_utc: Optional[str],
    timeline_end_utc: Optional[str],
    min_anchor_count: int = 2,
    offset_change_threshold_seconds: float = 15.0,
    drift_rate_threshold_sec_per_hour: float = 2.0,
    conflict_threshold_seconds: float = 15.0,
) -> List[ClockModelSegmentRecord]:
    """Constructs contiguous chronological clock-model segments partitioned at transition boundaries."""
    if not timeline_start_utc or not timeline_end_utc:
        return []

    t_start = parse_utc_iso(timeline_start_utc).timestamp()
    t_end = parse_utc_iso(timeline_end_utc).timestamp()
    if t_end < t_start:
        t_end = t_start

    ordered_pts = sorted(
        [p for p in valid_points if p.is_valid_for_offset and p.offset_seconds is not None],
        key=lambda p: (p.epoch_seconds, p.anchor_id),
    )
    now = utc_now_iso()

    if not ordered_pts:
        return [
            ClockModelSegmentRecord(
                segment_id=_gen_segment_id(0),
                run_id=run_id,
                investigation_id=investigation_id,
                segment_index=0,
                segment_start_utc=timeline_start_utc,
                segment_end_utc=timeline_end_utc,
                segment_type="insufficient_evidence",
                confidence_level="insufficient",
                is_supported=False,
                extrapolation_warning=(
                    "No validated external-reference time anchors exist in this investigation. "
                    "Estimated corrected timestamps cannot be generated."
                ),
                limitations="Import or detect validated external time anchors before applying offset corrections.",
                created_at=now,
            )
        ]

    # Collect cut points from transition boundaries (abrupt/uncertain transitions & corroborated clock jumps)
    split_epochs: List[float] = []
    for b in boundaries:
        if b.boundary_type in {"abrupt_offset_transition", "uncertain_transition"}:
            cut_ts = b.estimated_transition_time or b.latest_possible_time
            try:
                cut_ep = parse_utc_iso(cut_ts).timestamp()
                if t_start < cut_ep < t_end:
                    split_epochs.append(cut_ep)
            except ValueError:
                continue
        elif (
            b.boundary_type in {"system_time_change_event", "clock_sync_event"}
            and b.offset_change_seconds is not None
            and abs(b.offset_change_seconds) >= offset_change_threshold_seconds
        ):
            try:
                cut_ep = parse_utc_iso(b.boundary_start_utc).timestamp()
                if t_start < cut_ep < t_end:
                    split_epochs.append(cut_ep)
            except ValueError:
                continue

    # Deduplicate close split points (e.g., an observed 4616 event corroborating an algorithmic step)
    split_epochs.sort()
    dedup_splits: List[float] = []
    for ep in split_epochs:
        if not dedup_splits or abs(ep - dedup_splits[-1]) > 120.0:
            dedup_splits.append(ep)

    # Also separate unanchored leading/trailing margins beyond first/last anchor if significant (> 60s)
    first_anchor_ep = ordered_pts[0].epoch_seconds
    last_anchor_ep = ordered_pts[-1].epoch_seconds
    raw_intervals: List[Tuple[float, float, bool]] = []  # (start, end, is_margin_unanchored)

    if first_anchor_ep - t_start > 60.0:
        raw_intervals.append((t_start, first_anchor_ep, True))
        inner_start = first_anchor_ep
    else:
        inner_start = t_start

    if t_end - last_anchor_ep > 60.0:
        inner_end = last_anchor_ep
        has_trailing_margin = True
    else:
        inner_end = t_end
        has_trailing_margin = False

    inner_cuts = [ep for ep in dedup_splits if inner_start < ep < inner_end]
    cursor = inner_start
    for cut in inner_cuts:
        raw_intervals.append((cursor, cut, False))
        cursor = cut
    raw_intervals.append((cursor, inner_end, False))

    if has_trailing_margin:
        raw_intervals.append((last_anchor_ep, t_end, True))

    segments: List[ClockModelSegmentRecord] = []

    for idx, (s_start, s_end, is_margin) in enumerate(raw_intervals):
        s_start_iso = _epoch_to_iso(s_start)
        s_end_iso = _epoch_to_iso(s_end)

        if is_margin:
            direction = "before the earliest" if s_end <= first_anchor_ep + 1.0 else "after the latest"
            segments.append(
                ClockModelSegmentRecord(
                    segment_id=_gen_segment_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    segment_index=idx,
                    segment_start_utc=s_start_iso,
                    segment_end_utc=s_end_iso,
                    segment_type="insufficient_evidence",
                    confidence_level="insufficient",
                    is_supported=False,
                    extrapolation_warning=(
                        f"Period lies {direction} validated time anchor. Extrapolating a clock "
                        "offset into unanchored time is unsupported and withheld by default."
                    ),
                    limitations="No external time anchors cover this timeline margin.",
                    created_at=now,
                )
            )
            continue

        is_last_inner = (idx == len(raw_intervals) - 1) or (
            has_trailing_margin and idx == len(raw_intervals) - 2
        )
        seg_pts = [
            p
            for p in ordered_pts
            if p.epoch_seconds >= s_start
            and (p.epoch_seconds <= s_end if is_last_inner else p.epoch_seconds < s_end)
        ]
        seg_win_ids = [
            w.window_id
            for w in windows
            if parse_utc_iso(w.window_end_utc).timestamp() >= s_start
            and parse_utc_iso(w.window_start_utc).timestamp() <= s_end
            and w.measurement_basis == "measured"
        ]

        if len(seg_pts) < min_anchor_count:
            segments.append(
                ClockModelSegmentRecord(
                    segment_id=_gen_segment_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    segment_index=idx,
                    segment_start_utc=s_start_iso,
                    segment_end_utc=s_end_iso,
                    segment_type="insufficient_evidence",
                    confidence_level="insufficient",
                    is_supported=False,
                    extrapolation_warning=(
                        f"Segment contains only {len(seg_pts)} validated anchor(s) "
                        f"(minimum required: {min_anchor_count}). Offset correction is withheld."
                    ),
                    supporting_anchor_ids=[p.anchor_id for p in seg_pts],
                    supporting_window_ids=seg_win_ids,
                    limitations="Insufficient anchor density within this segment to support reliable correction.",
                    created_at=now,
                )
            )
            continue

        seg_drift = analyze_clock_drift(
            valid_points=seg_pts,
            total_anchor_count=len(seg_pts),
            offset_change_threshold_seconds=offset_change_threshold_seconds,
            drift_rate_threshold_sec_per_hour=drift_rate_threshold_sec_per_hour,
            conflict_threshold_seconds=conflict_threshold_seconds,
        )

        offsets = [float(p.offset_seconds) for p in seg_pts]
        uncs = [p.uncertainty_seconds for p in seg_pts]
        confs = [p.confidence_score for p in seg_pts]
        weights = [c / (u ** 2) for c, u in zip(confs, uncs)]
        w_sum = sum(weights)
        weighted_off = (
            sum(o * w for o, w in zip(offsets, weights)) / w_sum
            if w_sum > 0
            else statistics.median(offsets)
        )
        std_dev = statistics.stdev(offsets) if len(offsets) >= 2 else 0.0
        rms_u = math.sqrt(sum(u ** 2 for u in uncs) / len(uncs))
        prop_u = round(math.sqrt(rms_u ** 2 + std_dev ** 2), 4)

        if seg_drift.classification == "conflicting_reference_measurements":
            segments.append(
                ClockModelSegmentRecord(
                    segment_id=_gen_segment_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    segment_index=idx,
                    segment_start_utc=s_start_iso,
                    segment_end_utc=s_end_iso,
                    segment_type="conflicting_period",
                    base_offset_seconds=round(statistics.median(offsets), 4),
                    uncertainty_seconds=prop_u,
                    confidence_level="low",
                    is_supported=False,
                    extrapolation_warning=(
                        "Conflicting external reference measurements inside this segment prevent "
                        "reliable offset correction. Resolve reference discrepancies first."
                    ),
                    supporting_anchor_ids=[p.anchor_id for p in seg_pts],
                    supporting_window_ids=seg_win_ids,
                    limitations=seg_drift.explanation,
                    created_at=now,
                )
            )
        elif (
            seg_drift.classification == "gradual_clock_drift"
            and len(seg_pts) >= 3
            and seg_drift.drift_rate_sec_per_hour is not None
            and seg_drift.intercept_offset_seconds is not None
        ):
            drift_unc = round(
                math.sqrt(rms_u ** 2 + (seg_drift.residual_rms_seconds or 0.0) ** 2), 4
            )
            segments.append(
                ClockModelSegmentRecord(
                    segment_id=_gen_segment_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    segment_index=idx,
                    segment_start_utc=s_start_iso,
                    segment_end_utc=s_end_iso,
                    segment_type="gradual_drift",
                    base_offset_seconds=seg_drift.intercept_offset_seconds,
                    drift_rate_sec_per_hour=seg_drift.drift_rate_sec_per_hour,
                    drift_rate_sec_per_day=seg_drift.drift_rate_sec_per_day,
                    reference_epoch_utc=seg_drift.reference_epoch_utc or seg_pts[0].timestamp_utc,
                    uncertainty_seconds=drift_unc,
                    confidence_level=seg_drift.confidence_level,
                    is_supported=True,
                    extrapolation_warning="",
                    supporting_anchor_ids=[p.anchor_id for p in seg_pts],
                    supporting_window_ids=seg_win_ids,
                    limitations=seg_drift.limitations,
                    created_at=now,
                )
            )
        else:
            avg_conf = statistics.fmean(confs)
            if len(seg_pts) >= 2 and avg_conf >= 0.75 and prop_u <= 5.0:
                seg_conf = "high"
            elif avg_conf >= 0.55 and prop_u <= 15.0:
                seg_conf = "medium"
            else:
                seg_conf = "low"
            segments.append(
                ClockModelSegmentRecord(
                    segment_id=_gen_segment_id(idx),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    segment_index=idx,
                    segment_start_utc=s_start_iso,
                    segment_end_utc=s_end_iso,
                    segment_type="stable_offset",
                    base_offset_seconds=round(weighted_off, 4),
                    drift_rate_sec_per_hour=0.0,
                    drift_rate_sec_per_day=0.0,
                    reference_epoch_utc=seg_pts[0].timestamp_utc,
                    uncertainty_seconds=prop_u,
                    confidence_level=seg_conf,
                    is_supported=True,
                    extrapolation_warning="",
                    supporting_anchor_ids=[p.anchor_id for p in seg_pts],
                    supporting_window_ids=seg_win_ids,
                    limitations=(
                        "Applies a constant weighted offset within this supported segment only; "
                        "estimated corrected timestamps are advisory and never overwrite observed UTC."
                    ),
                    created_at=now,
                )
            )

    return segments


def estimate_corrected_events(
    segments: Sequence[ClockModelSegmentRecord],
    forensic_events: Sequence[Dict[str, Any]],
    limit: int = 200,
) -> Dict[str, Any]:
    """Produces non-destructive Observed vs. Estimated Corrected UTC comparisons for Phase 4 events."""
    parsed_segments: List[Tuple[float, float, ClockModelSegmentRecord]] = []
    for seg in segments:
        try:
            s0 = parse_utc_iso(seg.segment_start_utc).timestamp()
            s1 = parse_utc_iso(seg.segment_end_utc).timestamp()
            parsed_segments.append((s0, s1, seg))
        except ValueError:
            continue

    rows: List[Dict[str, Any]] = []
    supported_events = 0
    unsupported_events = 0

    safe_limit = max(1, min(int(limit or 200), 1000))
    for ev in forensic_events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("extraction_status") or "").lower() == "timestamp_error":
            continue
        obs_ts = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        if not obs_ts:
            continue
        try:
            ev_ep = parse_utc_iso(obs_ts).timestamp()
        except ValueError:
            continue

        matched_seg: Optional[ClockModelSegmentRecord] = None
        for idx, (s0, s1, seg) in enumerate(parsed_segments):
            is_last = idx == len(parsed_segments) - 1
            if ev_ep >= s0 and (ev_ep <= s1 if is_last else ev_ep < s1):
                matched_seg = seg
                break

        applied_offset: Optional[float] = None
        est_corrected: Optional[str] = None
        is_extrapolated = True
        warning = ""
        status = "outside_supported_clock_period"

        if matched_seg is not None and matched_seg.is_supported and matched_seg.base_offset_seconds is not None:
            if (
                matched_seg.segment_type == "gradual_drift"
                and matched_seg.drift_rate_sec_per_hour is not None
                and matched_seg.reference_epoch_utc
            ):
                ref_ep = parse_utc_iso(matched_seg.reference_epoch_utc).timestamp()
                dt_hours = (ev_ep - ref_ep) / 3600.0
                applied_offset = round(
                    matched_seg.base_offset_seconds + matched_seg.drift_rate_sec_per_hour * dt_hours,
                    4,
                )
            else:
                applied_offset = round(matched_seg.base_offset_seconds, 4)

            est_corrected = apply_estimated_offset(obs_ts, applied_offset)
            is_extrapolated = False
            status = "estimated_within_supported_segment"
            supported_events += 1
        else:
            unsupported_events += 1
            warning = (
                matched_seg.extrapolation_warning
                if matched_seg is not None and matched_seg.extrapolation_warning
                else "Event timestamp falls outside all supported clock model segments; extrapolation withheld."
            )

        if len(rows) < safe_limit:
            rows.append(
                {
                    "event_id": str(ev.get("event_id") or ""),
                    "source_artifact": str(ev.get("source_artifact") or ""),
                    "event_type": str(ev.get("event_type") or ""),
                    "object_name": str(ev.get("object_name") or ev.get("object_path") or ""),
                    "observed_normalized_utc": obs_ts,
                    "estimated_corrected_utc": est_corrected,
                    "applied_offset_seconds": applied_offset,
                    "uncertainty_seconds": matched_seg.uncertainty_seconds if matched_seg else None,
                    "segment_id": matched_seg.segment_id if matched_seg else None,
                    "segment_type": matched_seg.segment_type if matched_seg else "unsupported",
                    "confidence_level": matched_seg.confidence_level if matched_seg else "insufficient",
                    "status": status,
                    "is_extrapolated": is_extrapolated,
                    "warning": warning,
                }
            )

    return {
        "total_events_evaluated": supported_events + unsupported_events,
        "supported_events_count": supported_events,
        "unsupported_events_count": unsupported_events,
        "event_estimates": rows,
        "note": (
            "Estimated Corrected UTC = Observed Normalized UTC + Segment Clock Offset. "
            "Observed timestamps are never overwritten; unsupported periods withhold extrapolation."
        ),
    }
