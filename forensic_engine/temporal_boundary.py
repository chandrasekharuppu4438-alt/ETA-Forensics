"""Temporal Boundary Detection Engine (Phase 6).

Identifies chronological boundaries separating distinct clock-offset regimes:
- stable_period_start / stable_period_end
- abrupt_offset_transition
- gradual_drift_transition
- clock_sync_event (observed OS/NTP sync events)
- system_time_change_event (observed EVTX 4616 / Kernel-General 1 events)
- uncertain_transition (transition spanning an unsupported coverage gap)

Strict forensic discipline:
- Never fabricates an exact transition timestamp when only an interval is
  supported by evidence; always emits earliest_possible_time,
  latest_possible_time, estimated_transition_time, and
  transition_time_uncertainty.
- Clearly distinguishes observed system clock-change events
  (`is_observed_system_event = True`) from algorithmically estimated
  transitions (`is_observed_system_event = False`).
- Attaches a complete 8-part explainability payload to every boundary.
"""

from __future__ import annotations

import math
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import (
    TemporalBoundaryRecord,
    TemporalWindowRecord,
    utc_now_iso,
)
from forensic_engine.clock_drift import ClockDriftResult
from forensic_engine.clock_offset import format_utc_iso, parse_utc_iso
from forensic_engine.windowed_offset import NormalizedAnchorPoint


def _gen_boundary_id(index: int) -> str:
    return f"BND-{index + 1:03d}-{secrets.token_hex(3).upper()}"


def _epoch_to_iso(epoch_s: float) -> str:
    return format_utc_iso(datetime.fromtimestamp(epoch_s, tz=timezone.utc))


def _build_8_part_explanation(
    *,
    what_was_observed: str,
    supporting_events: Sequence[str],
    supporting_anchors: Sequence[str],
    analysis_method: str,
    thresholds_applied: str,
    estimated_time_range: str,
    remaining_uncertainty: str,
    alternative_explanations: Sequence[str],
    conclusions_and_non_conclusions: str,
) -> Dict[str, Any]:
    return {
        "what_was_observed": what_was_observed,
        "supporting_events_and_anchors": {
            "event_ids": list(supporting_events),
            "anchor_ids": list(supporting_anchors),
        },
        "analysis_method": analysis_method,
        "thresholds_applied": thresholds_applied,
        "estimated_time_range": estimated_time_range,
        "remaining_uncertainty": remaining_uncertainty,
        "alternative_explanations": list(alternative_explanations),
        "conclusions_and_non_conclusions": conclusions_and_non_conclusions,
    }


def _extract_observed_clock_events(
    forensic_events: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Extracts observed OS clock-change (4616/Kernel-General 1) and clock-sync (W32Time/NTP) events."""
    observed: List[Dict[str, Any]] = []
    for ev in forensic_events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("extraction_status") or "").lower() == "timestamp_error":
            continue
        ts = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        if not ts:
            continue
        try:
            ep = parse_utc_iso(ts).timestamp()
        except ValueError:
            continue

        ev_type = str(ev.get("event_type") or "").lower()
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        ev_id_num = str(meta.get("event_id") or "").strip()
        provider = str(meta.get("provider_name") or "").lower()
        time_change_flag = bool(meta.get("time_change_indicator"))

        is_time_change = (
            ev_type == "evtx_system_time_change"
            or ev_id_num == "4616"
            or (ev_id_num == "1" and "kernel-general" in provider)
            or (time_change_flag and "w32time" not in provider and "time-service" not in provider)
        )
        is_clock_sync = (
            ev_type in {"evtx_time_sync", "ntp_sync", "clock_sync"}
            or "w32time" in provider
            or "time-service" in provider
            or ev_id_num in {"35", "37", "131", "134", "139"}
        )

        if is_time_change or is_clock_sync:
            observed.append(
                {
                    "event_id": str(ev.get("event_id") or ""),
                    "epoch": ep,
                    "timestamp_utc": format_utc_iso(datetime.fromtimestamp(ep, tz=timezone.utc)),
                    "kind": "system_time_change_event" if is_time_change else "clock_sync_event",
                    "event_id_num": ev_id_num,
                    "provider": str(meta.get("provider_name") or ev.get("source_artifact") or ""),
                    "previous_time": meta.get("previous_time"),
                    "new_time": meta.get("new_time"),
                    "object_name": str(ev.get("object_name") or ""),
                }
            )
    observed.sort(key=lambda x: (x["epoch"], x["event_id"]))
    return observed


def _nearest_surrounding_anchors(
    epoch_s: float,
    valid_points: Sequence[NormalizedAnchorPoint],
) -> Tuple[Optional[NormalizedAnchorPoint], Optional[NormalizedAnchorPoint]]:
    prev_pt: Optional[NormalizedAnchorPoint] = None
    next_pt: Optional[NormalizedAnchorPoint] = None
    for pt in valid_points:
        if pt.epoch_seconds <= epoch_s:
            prev_pt = pt
        elif pt.epoch_seconds > epoch_s and next_pt is None:
            next_pt = pt
            break
    return prev_pt, next_pt


def detect_temporal_boundaries(
    investigation_id: str,
    run_id: str,
    valid_points: Sequence[NormalizedAnchorPoint],
    windows: Sequence[TemporalWindowRecord],
    forensic_events: Sequence[Dict[str, Any]],
    drift_result: ClockDriftResult,
    offset_change_threshold_seconds: float = 15.0,
    window_duration_seconds: float = 3600.0,
) -> List[TemporalBoundaryRecord]:
    """Detects observed and algorithmically estimated temporal boundaries chronologically."""
    ordered_pts = sorted(
        [p for p in valid_points if p.is_valid_for_offset and p.offset_seconds is not None],
        key=lambda p: (p.epoch_seconds, p.anchor_id),
    )
    observed_events = _extract_observed_clock_events(forensic_events)
    now = utc_now_iso()
    boundaries: List[TemporalBoundaryRecord] = []

    # 1. Observed system clock-change & clock-sync events (always clearly labeled as observed events)
    for obs in observed_events:
        prev_a, next_a = _nearest_surrounding_anchors(obs["epoch"], ordered_pts)
        prev_off = prev_a.offset_seconds if prev_a else None
        next_off = next_a.offset_seconds if next_a else None
        delta_off = (
            round(next_off - prev_off, 4)
            if (prev_off is not None and next_off is not None)
            else None
        )
        unc_s = 1.0
        if prev_a and next_a:
            unc_s = round(math.sqrt(prev_a.uncertainty_seconds ** 2 + next_a.uncertainty_seconds ** 2), 4)
        supp_anchors = [a.anchor_id for a in (prev_a, next_a) if a is not None]

        # If EVTX 4616/Kernel-General metadata itself logged PreviousTime -> NewTime, note it transparently
        prev_meta = obs.get("previous_time")
        new_meta = obs.get("new_time")
        meta_note = ""
        if prev_meta and new_meta:
            meta_note = f" Event payload records PreviousTime={prev_meta} -> NewTime={new_meta}."

        b_type = obs["kind"]
        conf = "high" if (delta_off is not None and abs(delta_off) >= offset_change_threshold_seconds) else "medium"
        summary_text = (
            f"Observed {b_type.replace('_', ' ')} ({obs['provider']} Event {obs['event_id_num'] or 'log'}) "
            f"recorded at {obs['timestamp_utc']}.{meta_note}"
        )
        if delta_off is not None:
            summary_text += f" Surrounding anchors show offset shift {prev_off:+.2f}s -> {next_off:+.2f}s (Δ={delta_off:+.2f}s)."

        details = _build_8_part_explanation(
            what_was_observed=summary_text,
            supporting_events=[obs["event_id"]],
            supporting_anchors=supp_anchors,
            analysis_method="Direct inspection of extracted Phase 4 Windows/system clock-change and time-sync logs",
            thresholds_applied=f"Surrounding anchor corroboration threshold: ±{offset_change_threshold_seconds:.1f}s",
            estimated_time_range=f"Observed event timestamp: {obs['timestamp_utc']} (recorded on local system clock)",
            remaining_uncertainty=(
                f"Event timestamp itself reflects the local system clock (±1.0s log granularity); "
                f"offset change uncertainty ±{unc_s:.2f}s."
            ),
            alternative_explanations=[
                "Routine NTP or domain controller time synchronization (W32Time)",
                "Automated Daylight Saving Time (DST) or timezone policy adjustment",
                "Virtual machine resume/host time synchronization",
                "Administrative maintenance or manual system clock adjustment",
            ],
            conclusions_and_non_conclusions=(
                "Confirms the operating system logged a clock synchronization or time-change event. "
                "Does NOT by itself prove unauthorized or malicious timestamp manipulation."
            ),
        )

        boundaries.append(
            TemporalBoundaryRecord(
                boundary_id=_gen_boundary_id(len(boundaries)),
                run_id=run_id,
                investigation_id=investigation_id,
                boundary_type=b_type,
                boundary_start_utc=obs["timestamp_utc"],
                boundary_end_utc=obs["timestamp_utc"],
                earliest_possible_time=obs["timestamp_utc"],
                latest_possible_time=obs["timestamp_utc"],
                estimated_transition_time=obs["timestamp_utc"],
                transition_time_uncertainty=1.0,
                is_observed_system_event=True,
                previous_offset_seconds=round(prev_off, 4) if prev_off is not None else None,
                next_offset_seconds=round(next_off, 4) if next_off is not None else None,
                offset_change_seconds=delta_off,
                uncertainty_seconds=unc_s,
                confidence_level=conf,
                detection_method="observed_os_clock_event",
                supporting_event_ids=[obs["event_id"]],
                supporting_anchor_ids=supp_anchors,
                explanation=summary_text,
                explanation_details=details,
                limitations=(
                    "Observed OS log timestamps were recorded using the host's own clock at the "
                    "moment of logging and do not independently establish actor intent."
                ),
                created_at=now,
            )
        )

    # 2. Algorithmic abrupt offset transitions between consecutive valid anchors
    # Also detect if intervening insufficient-coverage windows make the transition uncertain.
    for i in range(len(ordered_pts) - 1):
        p_prev = ordered_pts[i]
        p_next = ordered_pts[i + 1]
        off_prev = float(p_prev.offset_seconds)
        off_next = float(p_next.offset_seconds)
        delta = off_next - off_prev
        pair_unc = math.sqrt(p_prev.uncertainty_seconds ** 2 + p_next.uncertainty_seconds ** 2)
        gap_seconds = max(0.0, p_next.epoch_seconds - p_prev.epoch_seconds)

        # Ignore near-simultaneous conflicts here (handled as conflicting_time_anchors, not transitions)
        if gap_seconds <= 300.0 and abs(delta) >= offset_change_threshold_seconds:
            continue

        # Skip if overall timeline is clean gradual drift and this single step is purely consistent with linear drift
        if (
            drift_result.classification == "gradual_clock_drift"
            and drift_result.drift_rate_sec_per_hour is not None
        ):
            expected_drift_step = drift_result.drift_rate_sec_per_hour * (gap_seconds / 3600.0)
            if abs(delta - expected_drift_step) < offset_change_threshold_seconds:
                continue

        if abs(delta) >= offset_change_threshold_seconds and abs(delta) > 2.0 * pair_unc:
            earliest_ep = p_prev.epoch_seconds
            latest_ep = p_next.epoch_seconds
            mid_ep = 0.5 * (earliest_ep + latest_ep)
            half_width = 0.5 * (latest_ep - earliest_ep)
            trans_unc = round(half_width + 0.5 * (p_prev.uncertainty_seconds + p_next.uncertainty_seconds), 4)

            earliest_iso = p_prev.timestamp_utc
            latest_iso = p_next.timestamp_utc
            mid_iso = _epoch_to_iso(mid_ep)

            # Check for observed system events inside [earliest_ep, latest_ep]
            corroborating_obs = [
                o for o in observed_events if earliest_ep - 60.0 <= o["epoch"] <= latest_ep + 60.0
            ]
            corr_event_ids = [o["event_id"] for o in corroborating_obs]

            # Check if intervening unsupported windows exist inside this interval
            gap_unsupported = any(
                w.measurement_basis == "insufficient"
                and parse_utc_iso(w.window_start_utc).timestamp() >= earliest_ep
                and parse_utc_iso(w.window_end_utc).timestamp() <= latest_ep
                for w in windows
            )
            is_wide_uncertain = (gap_unsupported or gap_seconds > window_duration_seconds * 2.5) and not corr_event_ids
            b_type = "uncertain_transition" if is_wide_uncertain else "abrupt_offset_transition"

            if corr_event_ids:
                conf = "high"
                method = "algorithmic_anchor_step_corroborated_by_os_event"
            elif is_wide_uncertain:
                conf = "low"
                method = "algorithmic_anchor_step_across_coverage_gap"
            elif abs(delta) >= 2.0 * offset_change_threshold_seconds and pair_unc <= 5.0:
                conf = "high"
                method = "algorithmic_adjacent_anchor_step"
            else:
                conf = "medium"
                method = "algorithmic_adjacent_anchor_step"

            summary_text = (
                f"Algorithmic offset transition detected: clock offset shifted from "
                f"{off_prev:+.2f}s ({p_prev.anchor_id}) to {off_next:+.2f}s ({p_next.anchor_id}), "
                f"Δ={delta:+.2f}s between {earliest_iso} and {latest_iso}."
            )
            if corr_event_ids:
                summary_text += f" Corroborated by observed OS event(s): {', '.join(corr_event_ids)}."
            elif is_wide_uncertain:
                summary_text += (
                    f" Because no valid anchors exist across the {gap_seconds:.0f}s gap, the exact "
                    "transition moment is bracketed only as an uncertain interval."
                )

            details = _build_8_part_explanation(
                what_was_observed=summary_text,
                supporting_events=corr_event_ids,
                supporting_anchors=[p_prev.anchor_id, p_next.anchor_id],
                analysis_method=(
                    "Chronological adjacent-anchor step comparison with quadrature uncertainty "
                    "validation and OS clock-event interval correlation"
                ),
                thresholds_applied=(
                    f"|Δoffset| >= {offset_change_threshold_seconds:.1f}s and "
                    f"|Δoffset| > 2 × quadrature uncertainty (±{2.0 * pair_unc:.2f}s)"
                ),
                estimated_time_range=(
                    f"Earliest possible: {earliest_iso} | Latest possible: {latest_iso} | "
                    f"Midpoint estimate: {mid_iso} (±{trans_unc:.1f}s)"
                ),
                remaining_uncertainty=(
                    f"Transition time uncertainty is ±{trans_unc:.1f}s (half-interval width plus "
                    f"anchor uncertainties); offset-change uncertainty is ±{pair_unc:.2f}s."
                ),
                alternative_explanations=[
                    "NTP/W32Time step correction after network reconnection",
                    "Virtual machine snapshot restore or host-guest clock resynchronization",
                    "Manual administrative clock adjustment or CMOS/BIOS reset",
                    "Timezone or DST misinterpretation in one of the underlying artifacts",
                ],
                conclusions_and_non_conclusions=(
                    "Indicates that the system clock offset changed significantly somewhere within "
                    f"[{earliest_iso}, {latest_iso}]. Does NOT pinpoint an exact second without an "
                    "observed clock-change log, and does NOT prove deliberate tampering."
                ),
            )

            boundaries.append(
                TemporalBoundaryRecord(
                    boundary_id=_gen_boundary_id(len(boundaries)),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    boundary_type=b_type,
                    boundary_start_utc=earliest_iso,
                    boundary_end_utc=latest_iso,
                    earliest_possible_time=earliest_iso,
                    latest_possible_time=latest_iso,
                    estimated_transition_time=mid_iso,
                    transition_time_uncertainty=trans_unc,
                    is_observed_system_event=False,
                    previous_offset_seconds=round(off_prev, 4),
                    next_offset_seconds=round(off_next, 4),
                    offset_change_seconds=round(delta, 4),
                    uncertainty_seconds=round(pair_unc, 4),
                    confidence_level=conf,
                    detection_method=method,
                    supporting_event_ids=corr_event_ids,
                    supporting_anchor_ids=[p_prev.anchor_id, p_next.anchor_id],
                    explanation=summary_text,
                    explanation_details=details,
                    limitations=(
                        "Transition timing is bounded only by the timestamps of the bracketing "
                        "time anchors; intermediate unanchored clock adjustments cannot be excluded."
                    ),
                    created_at=now,
                )
            )

    # 3. Gradual drift boundary marker when sustained drift is detected across timeline
    if (
        drift_result.classification == "gradual_clock_drift"
        and len(ordered_pts) >= 3
        and drift_result.drift_rate_sec_per_hour is not None
    ):
        first_p = ordered_pts[0]
        last_p = ordered_pts[-1]
        total_delta = round(float(last_p.offset_seconds) - float(first_p.offset_seconds), 4)
        unc_drift = round(
            math.sqrt(first_p.uncertainty_seconds ** 2 + last_p.uncertainty_seconds ** 2), 4
        )
        span_half = round(0.5 * (last_p.epoch_seconds - first_p.epoch_seconds), 4)
        mid_iso = _epoch_to_iso(0.5 * (first_p.epoch_seconds + last_p.epoch_seconds))
        summary_text = (
            f"Gradual clock drift observed across [{first_p.timestamp_utc}, {last_p.timestamp_utc}] "
            f"at {drift_result.drift_rate_sec_per_hour:+.4f} s/hr ({drift_result.drift_rate_sec_per_day:+.2f} s/day, "
            f"R²={drift_result.r_squared})."
        )
        details = _build_8_part_explanation(
            what_was_observed=summary_text,
            supporting_events=[],
            supporting_anchors=drift_result.supporting_anchor_ids,
            analysis_method="Uncertainty-weighted linear least squares (WLS) trend evaluation",
            thresholds_applied=f"R² >= 0.70, N >= 3 anchors, slope significance > 1.5σ",
            estimated_time_range=f"{first_p.timestamp_utc} to {last_p.timestamp_utc}",
            remaining_uncertainty=(
                f"Drift rate uncertainty ±{drift_result.drift_rate_uncertainty_sec_per_hour} s/hr; "
                f"residual RMS {drift_result.residual_rms_seconds}s."
            ),
            alternative_explanations=[
                "Hardware quartz crystal oscillator frequency drift",
                "Continuous NTP slewing gradually correcting a prior offset",
                "Virtual machine CPU scheduling or timer virtualization skew",
            ],
            conclusions_and_non_conclusions=(
                "Supports a gradual offset trend across the measured anchors. Does NOT establish "
                "continuous linearity outside anchor bounds or imply deliberate clock manipulation."
            ),
        )
        boundaries.append(
            TemporalBoundaryRecord(
                boundary_id=_gen_boundary_id(len(boundaries)),
                run_id=run_id,
                investigation_id=investigation_id,
                boundary_type="gradual_drift_transition",
                boundary_start_utc=first_p.timestamp_utc,
                boundary_end_utc=last_p.timestamp_utc,
                earliest_possible_time=first_p.timestamp_utc,
                latest_possible_time=last_p.timestamp_utc,
                estimated_transition_time=mid_iso,
                transition_time_uncertainty=span_half,
                is_observed_system_event=False,
                previous_offset_seconds=round(float(first_p.offset_seconds), 4),
                next_offset_seconds=round(float(last_p.offset_seconds), 4),
                offset_change_seconds=total_delta,
                uncertainty_seconds=unc_drift,
                confidence_level=drift_result.confidence_level,
                detection_method="wls_gradual_drift_detection",
                supporting_event_ids=[],
                supporting_anchor_ids=list(drift_result.supporting_anchor_ids),
                explanation=summary_text,
                explanation_details=details,
                limitations=drift_result.limitations,
                created_at=now,
            )
        )

    # 4. Stable period start / end boundaries from contiguous sufficient_stable windows
    stable_runs: List[List[TemporalWindowRecord]] = []
    current_run: List[TemporalWindowRecord] = []
    for w in windows:
        if w.coverage_status == "sufficient_stable":
            current_run.append(w)
        else:
            if current_run:
                stable_runs.append(current_run)
                current_run = []
    if current_run:
        stable_runs.append(current_run)

    for run_windows in stable_runs:
        first_w = run_windows[0]
        last_w = run_windows[-1]
        run_anchor_ids: List[str] = []
        for rw in run_windows:
            for aid in rw.supporting_anchor_ids:
                if aid not in run_anchor_ids:
                    run_anchor_ids.append(aid)

        start_summary = (
            f"Supported stable clock-offset period begins at {first_w.window_start_utc} "
            f"(weighted offset {first_w.weighted_offset_seconds:+.2f}s ± {first_w.uncertainty_seconds:.2f}s)."
        )
        boundaries.append(
            TemporalBoundaryRecord(
                boundary_id=_gen_boundary_id(len(boundaries)),
                run_id=run_id,
                investigation_id=investigation_id,
                boundary_type="stable_period_start",
                boundary_start_utc=first_w.window_start_utc,
                boundary_end_utc=first_w.window_start_utc,
                earliest_possible_time=first_w.window_start_utc,
                latest_possible_time=first_w.window_end_utc,
                estimated_transition_time=first_w.window_start_utc,
                transition_time_uncertainty=first_w.uncertainty_seconds,
                is_observed_system_event=False,
                previous_offset_seconds=None,
                next_offset_seconds=first_w.weighted_offset_seconds,
                offset_change_seconds=None,
                uncertainty_seconds=first_w.uncertainty_seconds,
                confidence_level=first_w.confidence_level,
                detection_method="window_stability_envelope",
                supporting_event_ids=[],
                supporting_anchor_ids=run_anchor_ids,
                explanation=start_summary,
                explanation_details=_build_8_part_explanation(
                    what_was_observed=start_summary,
                    supporting_events=[],
                    supporting_anchors=run_anchor_ids,
                    analysis_method="Contiguous stable-window envelope identification",
                    thresholds_applied=f"Window coverage_status == sufficient_stable (threshold {offset_change_threshold_seconds:.1f}s)",
                    estimated_time_range=f"{first_w.window_start_utc} to {last_w.window_end_utc}",
                    remaining_uncertainty=f"Window offset uncertainty ±{first_w.uncertainty_seconds:.2f}s",
                    alternative_explanations=[
                        "Clock may already have held this offset prior to the first available anchor"
                    ],
                    conclusions_and_non_conclusions=(
                        "Marks the earliest point supported by stable windowed anchor coverage; "
                        "does NOT imply clock behavior before this window was different or identical."
                    ),
                ),
                limitations="Coverage starts at the first supported window; earlier periods are unanchored.",
                created_at=now,
            )
        )

        end_summary = (
            f"Supported stable clock-offset period ends at {last_w.window_end_utc} "
            f"(weighted offset {last_w.weighted_offset_seconds:+.2f}s ± {last_w.uncertainty_seconds:.2f}s)."
        )
        boundaries.append(
            TemporalBoundaryRecord(
                boundary_id=_gen_boundary_id(len(boundaries)),
                run_id=run_id,
                investigation_id=investigation_id,
                boundary_type="stable_period_end",
                boundary_start_utc=last_w.window_end_utc,
                boundary_end_utc=last_w.window_end_utc,
                earliest_possible_time=last_w.window_start_utc,
                latest_possible_time=last_w.window_end_utc,
                estimated_transition_time=last_w.window_end_utc,
                transition_time_uncertainty=last_w.uncertainty_seconds,
                is_observed_system_event=False,
                previous_offset_seconds=last_w.weighted_offset_seconds,
                next_offset_seconds=None,
                offset_change_seconds=None,
                uncertainty_seconds=last_w.uncertainty_seconds,
                confidence_level=last_w.confidence_level,
                detection_method="window_stability_envelope",
                supporting_event_ids=[],
                supporting_anchor_ids=run_anchor_ids,
                explanation=end_summary,
                explanation_details=_build_8_part_explanation(
                    what_was_observed=end_summary,
                    supporting_events=[],
                    supporting_anchors=run_anchor_ids,
                    analysis_method="Contiguous stable-window envelope identification",
                    thresholds_applied=f"Window coverage_status == sufficient_stable (threshold {offset_change_threshold_seconds:.1f}s)",
                    estimated_time_range=f"{first_w.window_start_utc} to {last_w.window_end_utc}",
                    remaining_uncertainty=f"Window offset uncertainty ±{last_w.uncertainty_seconds:.2f}s",
                    alternative_explanations=[
                        "Clock may have remained stable after this window without further external references"
                    ],
                    conclusions_and_non_conclusions=(
                        "Marks the latest point supported by stable windowed anchor coverage; "
                        "extrapolating beyond this timestamp without anchors is unsupported."
                    ),
                ),
                limitations="Coverage ends at the last supported window; later periods require new anchors.",
                created_at=now,
            )
        )

    boundaries.sort(key=lambda b: (b.earliest_possible_time, b.boundary_type, b.boundary_id))
    return boundaries
