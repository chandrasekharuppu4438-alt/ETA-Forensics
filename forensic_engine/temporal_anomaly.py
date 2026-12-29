"""Rule-Based Explainable Temporal Anomaly Detection Engine (Phase 6).

Evaluates windowed clock offsets, drift results, temporal boundaries, Phase 5
anchors, piecewise clock model segments, and Phase 4 forensic events to detect
and classify all 8 forensic temporal anomaly categories:
1. abrupt_clock_offset_change
2. gradual_clock_drift
3. inconsistent_clock_offset
4. conflicting_time_anchors
5. unexpected_timestamp_sequence
6. timestamp_outside_supported_clock_period
7. temporal_boundary_uncertainty
8. insufficient_temporal_evidence

Strict forensic discipline:
- Deterministic, transparent, threshold-driven rules (no black-box ML in Phase 6).
- Every anomaly includes full 8-part explainability, alternative benign
  explanations, and explicit limitations.
- NEVER equates clock drift, offset changes, or timestamp inconsistencies with
  deliberate tampering or malicious intent.
"""

from __future__ import annotations

import math
import secrets
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import (
    ClockModelSegmentRecord,
    TemporalAnomalyRecord,
    TemporalBoundaryRecord,
    TemporalWindowRecord,
    utc_now_iso,
)
from forensic_engine.clock_drift import ClockDriftResult
from forensic_engine.clock_offset import parse_utc_iso
from forensic_engine.windowed_offset import NormalizedAnchorPoint


def _gen_anomaly_id(index: int) -> str:
    return f"TAN-{index + 1:03d}-{secrets.token_hex(3).upper()}"


def _make_explanation_details(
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


def detect_temporal_anomalies(
    investigation_id: str,
    run_id: str,
    valid_points: Sequence[NormalizedAnchorPoint],
    all_points: Sequence[NormalizedAnchorPoint],
    windows: Sequence[TemporalWindowRecord],
    boundaries: Sequence[TemporalBoundaryRecord],
    segments: Sequence[ClockModelSegmentRecord],
    drift_result: ClockDriftResult,
    forensic_events: Sequence[Dict[str, Any]],
    *,
    min_anchor_count: int = 2,
    offset_change_threshold_seconds: float = 15.0,
    uncertainty_threshold_seconds: float = 10.0,
    drift_rate_threshold_sec_per_hour: float = 2.0,
    conflict_threshold_seconds: float = 15.0,
    window_duration_seconds: float = 3600.0,
) -> List[TemporalAnomalyRecord]:
    """Runs all 8 deterministic Phase 6 temporal anomaly detectors."""
    anomalies: List[TemporalAnomalyRecord] = []
    now = utc_now_iso()

    # 1. Abrupt Clock Offset Change (from transition boundaries)
    for b in boundaries:
        if (
            b.boundary_type in {"abrupt_offset_transition", "uncertain_transition"}
            and b.offset_change_seconds is not None
            and abs(b.offset_change_seconds) >= offset_change_threshold_seconds
        ):
            abs_delta = abs(b.offset_change_seconds)
            if abs_delta >= max(300.0, 5.0 * offset_change_threshold_seconds):
                severity = "high"
            elif abs_delta >= 2.0 * offset_change_threshold_seconds:
                severity = "medium"
            else:
                severity = "low"

            alts = [
                "NTP or Windows Time Service (W32Time) step synchronization after offline period",
                "Virtual machine snapshot restore or host-to-guest time sync",
                "Administrative maintenance or manual system clock adjustment",
                "Daylight Saving Time (DST) or local timezone configuration change",
            ]
            expl_text = (
                f"Clock offset shifted abruptly by {b.offset_change_seconds:+.2f}s "
                f"(from {b.previous_offset_seconds:+.2f}s to {b.next_offset_seconds:+.2f}s) "
                f"within interval [{b.earliest_possible_time}, {b.latest_possible_time}]."
            )
            details = _make_explanation_details(
                what_was_observed=expl_text,
                supporting_events=b.supporting_event_ids,
                supporting_anchors=b.supporting_anchor_ids,
                analysis_method="Chronological boundary step-change comparison across validated anchors",
                thresholds_applied=f"|Δoffset| >= {offset_change_threshold_seconds:.1f}s",
                estimated_time_range=(
                    f"{b.earliest_possible_time} to {b.latest_possible_time} "
                    f"(estimated midpoint {b.estimated_transition_time} ±{b.transition_time_uncertainty}s)"
                ),
                remaining_uncertainty=(
                    f"Offset-change uncertainty ±{b.uncertainty_seconds}s; "
                    f"transition-time uncertainty ±{b.transition_time_uncertainty}s."
                ),
                alternative_explanations=alts,
                conclusions_and_non_conclusions=(
                    "Establishes a measurable change in clock offset between the bracketing anchors. "
                    "Does NOT prove unauthorized or deliberate timestamp tampering."
                ),
            )
            anomalies.append(
                TemporalAnomalyRecord(
                    anomaly_id=_gen_anomaly_id(len(anomalies)),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    anomaly_type="abrupt_clock_offset_change",
                    severity=severity,
                    confidence_level=b.confidence_level,
                    boundary_id=b.boundary_id,
                    observed_start_utc=b.earliest_possible_time,
                    observed_end_utc=b.latest_possible_time,
                    affected_event_ids=list(b.supporting_event_ids),
                    supporting_anchor_ids=list(b.supporting_anchor_ids),
                    observed_value=f"Δoffset = {b.offset_change_seconds:+.2f}s",
                    expected_value=f"|Δoffset| < {offset_change_threshold_seconds:.1f}s",
                    threshold_used=f"offset_change_threshold_seconds = {offset_change_threshold_seconds:.1f}s",
                    uncertainty_seconds=b.uncertainty_seconds,
                    explanation=expl_text,
                    explanation_details=details,
                    alternative_explanations=alts,
                    limitations=b.limitations,
                    review_status="unreviewed",
                    created_at=now,
                )
            )

    # 2. Gradual Clock Drift (overall or per-segment supported linear drift)
    if (
        drift_result.classification == "gradual_clock_drift"
        and drift_result.drift_rate_sec_per_hour is not None
        and abs(drift_result.drift_rate_sec_per_hour) >= drift_rate_threshold_sec_per_hour
    ):
        abs_rate = abs(drift_result.drift_rate_sec_per_hour)
        severity = "medium" if abs_rate >= 5.0 * drift_rate_threshold_sec_per_hour else "low"
        first_ts = valid_points[0].timestamp_utc if valid_points else ""
        last_ts = valid_points[-1].timestamp_utc if valid_points else ""
        alts = [
            "Natural quartz crystal hardware oscillator drift over prolonged uptime",
            "Gradual NTP clock slewing correcting a previous skew",
            "Virtual machine timer virtualization or host CPU contention",
            "Aging CMOS/RTC battery causing clock run-rate deviation",
        ]
        expl_text = (
            f"Sustained gradual clock drift measured at {drift_result.drift_rate_sec_per_hour:+.4f} s/hr "
            f"({drift_result.drift_rate_sec_per_day:+.2f} s/day, R²={drift_result.r_squared}) across "
            f"{drift_result.valid_anchor_count} anchors."
        )
        details = _make_explanation_details(
            what_was_observed=expl_text,
            supporting_events=[],
            supporting_anchors=drift_result.supporting_anchor_ids,
            analysis_method=drift_result.method,
            thresholds_applied=(
                f"|drift_rate| >= {drift_rate_threshold_sec_per_hour:.2f} s/hr, "
                "N >= 3 anchors, R² >= 0.55"
            ),
            estimated_time_range=f"{first_ts} to {last_ts}",
            remaining_uncertainty=(
                f"Slope uncertainty ±{drift_result.drift_rate_uncertainty_sec_per_hour} s/hr; "
                f"residual RMS {drift_result.residual_rms_seconds}s."
            ),
            alternative_explanations=alts,
            conclusions_and_non_conclusions=(
                "Supports a gradual change in clock offset across the observed anchor span. "
                "Gradual drift is typically hardware/environmental and does NOT indicate deliberate tampering."
            ),
        )
        anomalies.append(
            TemporalAnomalyRecord(
                anomaly_id=_gen_anomaly_id(len(anomalies)),
                run_id=run_id,
                investigation_id=investigation_id,
                anomaly_type="gradual_clock_drift",
                severity=severity,
                confidence_level=drift_result.confidence_level,
                observed_start_utc=first_ts,
                observed_end_utc=last_ts,
                supporting_anchor_ids=list(drift_result.supporting_anchor_ids),
                observed_value=(
                    f"{drift_result.drift_rate_sec_per_hour:+.4f} s/hr "
                    f"({drift_result.drift_rate_sec_per_day:+.2f} s/day)"
                ),
                expected_value=f"|drift_rate| < {drift_rate_threshold_sec_per_hour:.2f} s/hr",
                threshold_used=f"drift_rate_threshold_sec_per_hour = {drift_rate_threshold_sec_per_hour:.2f} s/hr",
                uncertainty_seconds=drift_result.residual_rms_seconds,
                explanation=expl_text,
                explanation_details=details,
                alternative_explanations=alts,
                limitations=drift_result.limitations,
                review_status="unreviewed",
                created_at=now,
            )
        )

    # 3. Inconsistent Clock Offset (windows with high internal dispersion / high uncertainty)
    for w in windows:
        if w.coverage_status == "sufficient_unstable":
            spread = (
                round((w.offset_max_seconds or 0.0) - (w.offset_min_seconds or 0.0), 4)
                if (w.offset_max_seconds is not None and w.offset_min_seconds is not None)
                else 0.0
            )
            alts = [
                "Unlogged clock adjustment occurring mid-window",
                "High network latency or coarse timestamp precision in one reference source",
                "Mixed clock-precision artifacts aggregated in the same window",
            ]
            expl_text = (
                f"Window {w.window_id} ({w.window_start_utc} to {w.window_end_utc}) shows elevated "
                f"internal offset dispersion (std dev {w.standard_deviation_seconds}s, "
                f"uncertainty ±{w.uncertainty_seconds}s, spread {spread:.2f}s)."
            )
            details = _make_explanation_details(
                what_was_observed=expl_text,
                supporting_events=[],
                supporting_anchors=w.supporting_anchor_ids,
                analysis_method="Windowed offset dispersion & quadrature uncertainty evaluation",
                thresholds_applied=(
                    f"uncertainty_threshold_seconds = ±{uncertainty_threshold_seconds:.1f}s, "
                    f"conflict_threshold = {conflict_threshold_seconds:.1f}s"
                ),
                estimated_time_range=f"{w.window_start_utc} to {w.window_end_utc}",
                remaining_uncertainty=f"Propagated window uncertainty ±{w.uncertainty_seconds}s",
                alternative_explanations=alts,
                conclusions_and_non_conclusions=(
                    "Indicates elevated uncertainty or non-uniform offset within this window. "
                    "Recommend narrowing window duration or inspecting individual reference sources."
                ),
            )
            anomalies.append(
                TemporalAnomalyRecord(
                    anomaly_id=_gen_anomaly_id(len(anomalies)),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    anomaly_type="inconsistent_clock_offset",
                    severity="low" if (w.uncertainty_seconds or 0.0) <= 2.0 * uncertainty_threshold_seconds else "medium",
                    confidence_level=w.confidence_level,
                    window_id=w.window_id,
                    observed_start_utc=w.window_start_utc,
                    observed_end_utc=w.window_end_utc,
                    supporting_anchor_ids=list(w.supporting_anchor_ids),
                    observed_value=f"uncertainty=±{w.uncertainty_seconds}s, std_dev={w.standard_deviation_seconds}s",
                    expected_value=f"uncertainty <= ±{uncertainty_threshold_seconds:.1f}s",
                    threshold_used=f"uncertainty_threshold_seconds = {uncertainty_threshold_seconds:.1f}s",
                    uncertainty_seconds=w.uncertainty_seconds,
                    explanation=expl_text,
                    explanation_details=details,
                    alternative_explanations=alts,
                    limitations=(
                        "Dispersion inside a fixed window may reflect legitimate mid-window "
                        "synchronization or differing external reference accuracies."
                    ),
                    review_status="unreviewed",
                    created_at=now,
                )
            )

    # 4. Conflicting Time Anchors (conflicting windows or near-simultaneous conflicting anchors)
    flagged_conflict_anchor_sets: List[frozenset[str]] = []
    for w in windows:
        if w.coverage_status == "conflicting":
            a_set = frozenset(w.supporting_anchor_ids)
            if a_set in flagged_conflict_anchor_sets:
                continue
            flagged_conflict_anchor_sets.append(a_set)
            spread = round((w.offset_max_seconds or 0.0) - (w.offset_min_seconds or 0.0), 4)
            alts = [
                "Mismatch in reference source timezone assumptions (e.g., local time vs. UTC)",
                "One external server clock itself was skewed or poorly synchronized",
                "Incorrect correlation pairing between a local artifact and an external log",
                "Unlogged system clock jump inside the window interval",
            ]
            expl_text = (
                f"Conflicting time anchors detected in window {w.window_id} "
                f"({w.window_start_utc} to {w.window_end_utc}): offset values span {spread:.2f}s "
                f"(min {w.offset_min_seconds:+.2f}s, max {w.offset_max_seconds:+.2f}s)."
            )
            details = _make_explanation_details(
                what_was_observed=expl_text,
                supporting_events=[],
                supporting_anchors=w.supporting_anchor_ids,
                analysis_method="Intra-window anchor agreement & MAD outlier consistency check",
                thresholds_applied=f"conflict_threshold_seconds = {conflict_threshold_seconds:.1f}s",
                estimated_time_range=f"{w.window_start_utc} to {w.window_end_utc}",
                remaining_uncertainty=f"Propagated window uncertainty ±{w.uncertainty_seconds}s",
                alternative_explanations=alts,
                conclusions_and_non_conclusions=(
                    "Demonstrates irreconcilable disagreement among anchors in this period. "
                    "Does NOT establish which anchor is truthful or prove deliberate falsification."
                ),
            )
            anomalies.append(
                TemporalAnomalyRecord(
                    anomaly_id=_gen_anomaly_id(len(anomalies)),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    anomaly_type="conflicting_time_anchors",
                    severity="high" if spread >= max(120.0, 4.0 * conflict_threshold_seconds) else "medium",
                    confidence_level="low",
                    window_id=w.window_id,
                    observed_start_utc=w.window_start_utc,
                    observed_end_utc=w.window_end_utc,
                    supporting_anchor_ids=list(w.supporting_anchor_ids),
                    observed_value=f"offset spread = {spread:.2f}s",
                    expected_value=f"offset spread <= {conflict_threshold_seconds:.1f}s",
                    threshold_used=f"conflict_threshold_seconds = {conflict_threshold_seconds:.1f}s",
                    uncertainty_seconds=w.uncertainty_seconds,
                    explanation=expl_text,
                    explanation_details=details,
                    alternative_explanations=alts,
                    limitations=(
                        "Conflicting reference measurements require manual provenance verification "
                        "of each external time source before applying timeline corrections."
                    ),
                    review_status="unreviewed",
                    created_at=now,
                )
            )

    # Also detect near-simultaneous conflicting anchor pairs even if window had < min_anchor_count
    ordered_valid = sorted(valid_points, key=lambda p: (p.epoch_seconds, p.anchor_id))
    for i in range(len(ordered_valid)):
        for j in range(i + 1, len(ordered_valid)):
            p1, p2 = ordered_valid[i], ordered_valid[j]
            if abs(p2.epoch_seconds - p1.epoch_seconds) > 300.0:
                break
            if p1.offset_seconds is None or p2.offset_seconds is None:
                continue
            diff = abs(p2.offset_seconds - p1.offset_seconds)
            pair_u = math.sqrt(p1.uncertainty_seconds ** 2 + p2.uncertainty_seconds ** 2)
            if diff > max(conflict_threshold_seconds, 2.0 * pair_u):
                pair_set = frozenset([p1.anchor_id, p2.anchor_id])
                if any(pair_set.issubset(existing) for existing in flagged_conflict_anchor_sets):
                    continue
                flagged_conflict_anchor_sets.append(pair_set)
                alts = [
                    "Different timezone offsets recorded by the two external sources",
                    "Clock skew on one of the remote reference servers",
                    "Event-to-reference misassociation",
                ]
                expl_text = (
                    f"Near-simultaneous anchors {p1.anchor_id} ({p1.offset_seconds:+.2f}s, {p1.reference_source}) "
                    f"and {p2.anchor_id} ({p2.offset_seconds:+.2f}s, {p2.reference_source}) disagree by {diff:.2f}s."
                )
                anomalies.append(
                    TemporalAnomalyRecord(
                        anomaly_id=_gen_anomaly_id(len(anomalies)),
                        run_id=run_id,
                        investigation_id=investigation_id,
                        anomaly_type="conflicting_time_anchors",
                        severity="high" if diff >= 120.0 else "medium",
                        confidence_level="low",
                        observed_start_utc=p1.timestamp_utc,
                        observed_end_utc=p2.timestamp_utc,
                        supporting_anchor_ids=[p1.anchor_id, p2.anchor_id],
                        observed_value=f"|offset_1 - offset_2| = {diff:.2f}s",
                        expected_value=f"<= {conflict_threshold_seconds:.1f}s",
                        threshold_used=f"conflict_threshold_seconds = {conflict_threshold_seconds:.1f}s (proximity <= 300s)",
                        uncertainty_seconds=round(pair_u, 4),
                        explanation=expl_text,
                        explanation_details=_make_explanation_details(
                            what_was_observed=expl_text,
                            supporting_events=[],
                            supporting_anchors=[p1.anchor_id, p2.anchor_id],
                            analysis_method="Pairwise near-simultaneous anchor agreement check",
                            thresholds_applied=f"Δt <= 300s and |Δoffset| > {conflict_threshold_seconds:.1f}s",
                            estimated_time_range=f"{p1.timestamp_utc} to {p2.timestamp_utc}",
                            remaining_uncertainty=f"Combined anchor uncertainty ±{pair_u:.2f}s",
                            alternative_explanations=alts,
                            conclusions_and_non_conclusions=(
                                "Identifies direct contradiction between two contemporaneous references. "
                                "Does NOT determine which source is accurate without external provenance audit."
                            ),
                        ),
                        alternative_explanations=alts,
                        limitations="Verify external reference provenance and timezone metadata manually.",
                        review_status="unreviewed",
                        created_at=now,
                    )
                )

    # 5. Unexpected Timestamp Sequence (monotonic sequence IDs moving backward in observed UTC)
    by_artifact: Dict[Tuple[str, str], List[Tuple[int, float, str, str]]] = defaultdict(list)
    for ev in forensic_events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("extraction_status") or "").lower() == "timestamp_error":
            continue
        rec_raw = str(ev.get("source_record_id") or "").strip()
        if not rec_raw:
            continue
        # Only strictly integer monotonic record IDs (e.g., EVTX EventRecordID, USN, visit ID)
        # Skip multi-timestamp MFT records where same entry has 4 MACB rows
        src_art = str(ev.get("source_artifact") or "").lower()
        if "mft" in src_art:
            continue
        if not rec_raw.isdigit():
            continue
        ts = str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        if not ts:
            continue
        try:
            ep = parse_utc_iso(ts).timestamp()
        except ValueError:
            continue
        by_artifact[(str(ev.get("evidence_id") or ""), src_art)].append(
            (int(rec_raw), ep, ts, str(ev.get("event_id") or ""))
        )

    for (ev_file_id, src_art), seq_rows in by_artifact.items():
        if len(seq_rows) < 2:
            continue
        seq_rows.sort(key=lambda r: r[0])
        inversions: List[Tuple[Tuple[int, float, str, str], Tuple[int, float, str, str], float]] = []
        for idx in range(len(seq_rows) - 1):
            prev_r = seq_rows[idx]
            curr_r = seq_rows[idx + 1]
            if curr_r[0] > prev_r[0] and curr_r[1] < prev_r[1] - 2.0:
                inversions.append((prev_r, curr_r, prev_r[1] - curr_r[1]))

        if inversions:
            max_back = max(inv[2] for inv in inversions)
            affected_ids: List[str] = []
            for p_r, c_r, _ in inversions[:25]:
                for eid in (p_r[3], c_r[3]):
                    if eid and eid not in affected_ids:
                        affected_ids.append(eid)
            first_prev, first_curr, first_back = inversions[0]
            alts = [
                "System clock adjusted backward (via NTP step, DST fallback, or manual adjustment)",
                "Asynchronous or multi-threaded log flushing writing buffered events out of order",
                "Virtual machine snapshot revert or BIOS clock reset between logged records",
            ]
            expl_text = (
                f"Detected {len(inversions)} timestamp sequence inversion(s) in {src_art} "
                f"(evidence {ev_file_id}): monotonically increasing record IDs move backward in "
                f"observed UTC by up to {max_back:.2f}s (e.g., record {first_prev[0]} at "
                f"{first_prev[2]} -> record {first_curr[0]} at {first_curr[2]})."
            )
            details = _make_explanation_details(
                what_was_observed=expl_text,
                supporting_events=affected_ids,
                supporting_anchors=[],
                analysis_method="Monotonic source_record_id vs. normalized_timestamp_utc ordering check",
                thresholds_applied="Backward step > 2.0s for strictly increasing integer source_record_id",
                estimated_time_range=f"{first_curr[2]} to {first_prev[2]}",
                remaining_uncertainty="Observed timestamps reflect the local clock as recorded in the artifact.",
                alternative_explanations=alts,
                conclusions_and_non_conclusions=(
                    "Shows that observed timestamps decrease across increasing sequence identifiers. "
                    "Backward jumps commonly occur after clock synchronization or DST transitions and "
                    "do NOT alone prove deliberate manipulation."
                ),
            )
            anomalies.append(
                TemporalAnomalyRecord(
                    anomaly_id=_gen_anomaly_id(len(anomalies)),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    anomaly_type="unexpected_timestamp_sequence",
                    severity="high" if max_back >= 300.0 else ("medium" if max_back >= 30.0 else "low"),
                    confidence_level="high" if max_back >= 15.0 else "medium",
                    observed_start_utc=first_curr[2],
                    observed_end_utc=first_prev[2],
                    affected_event_ids=affected_ids,
                    observed_value=f"{len(inversions)} inversion(s), max backward jump -{max_back:.2f}s",
                    expected_value="Monotonically non-decreasing timestamps for sequential record IDs (±2.0s)",
                    threshold_used="sequence_inversion_tolerance = 2.0s",
                    uncertainty_seconds=2.0,
                    explanation=expl_text,
                    explanation_details=details,
                    alternative_explanations=alts,
                    limitations=(
                        "Sequence order checks rely on source_record_id monotonicity; concurrent "
                        "logging buffers can introduce minor non-monotonic ordering legitimately."
                    ),
                    review_status="unreviewed",
                    created_at=now,
                )
            )

    # 6. Timestamp Outside Supported Clock Period (Phase 4 events outside supported model segments)
    supported_ranges: List[Tuple[float, float]] = []
    for seg in segments:
        if seg.is_supported:
            try:
                supported_ranges.append(
                    (
                        parse_utc_iso(seg.segment_start_utc).timestamp(),
                        parse_utc_iso(seg.segment_end_utc).timestamp(),
                    )
                )
            except ValueError:
                continue

    outside_events: List[Tuple[float, str, str]] = []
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
        if not any(r0 <= ep <= r1 for r0, r1 in supported_ranges):
            outside_events.append((ep, ts, str(ev.get("event_id") or "")))

    if outside_events:
        outside_events.sort(key=lambda x: x[0])
        total_valid_events = sum(
            1
            for ev in forensic_events
            if isinstance(ev, dict)
            and str(ev.get("extraction_status") or "").lower() != "timestamp_error"
            and str(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc") or "").strip()
        )
        pct_out = (len(outside_events) / max(1, total_valid_events)) * 100.0
        sample_ids = [x[2] for x in outside_events[:50] if x[2]]
        alts = [
            "Normal system activity occurred before external logging began or after references stopped",
            "Device operated offline without NTP or external server interactions during that interval",
            "Additional external references exist in other logs not yet imported into this case",
        ]
        expl_text = (
            f"{len(outside_events)} of {total_valid_events} extracted forensic event(s) ({pct_out:.1f}%) "
            f"fall outside any supported clock-model segment ({outside_events[0][1]} to {outside_events[-1][1]})."
        )
        details = _make_explanation_details(
            what_was_observed=expl_text,
            supporting_events=sample_ids,
            supporting_anchors=[],
            analysis_method="Piecewise clock-model support-envelope membership check",
            thresholds_applied=f"Segment is_supported == True (min_anchor_count = {min_anchor_count})",
            estimated_time_range=f"{outside_events[0][1]} to {outside_events[-1][1]}",
            remaining_uncertainty="Clock offset is undetermined outside supported anchor segments.",
            alternative_explanations=alts,
            conclusions_and_non_conclusions=(
                "Alerts the investigator that these events cannot be reliably offset-corrected without "
                "extrapolation. Does NOT indicate these events are erroneous or tampered."
            ),
        )
        anomalies.append(
            TemporalAnomalyRecord(
                anomaly_id=_gen_anomaly_id(len(anomalies)),
                run_id=run_id,
                investigation_id=investigation_id,
                anomaly_type="timestamp_outside_supported_clock_period",
                severity="info" if pct_out < 25.0 else "low",
                confidence_level="high",
                observed_start_utc=outside_events[0][1],
                observed_end_utc=outside_events[-1][1],
                affected_event_ids=sample_ids,
                observed_value=f"{len(outside_events)} event(s) ({pct_out:.1f}%) outside supported segments",
                expected_value="Events covered by a supported clock-model segment",
                threshold_used=f"supported_segment_coverage (min_anchor_count = {min_anchor_count})",
                uncertainty_seconds=None,
                explanation=expl_text,
                explanation_details=details,
                alternative_explanations=alts,
                limitations=(
                    "Extrapolating offsets beyond supported anchor bounds is withheld by design to "
                    "prevent unsupported forensic timeline assumptions."
                ),
                review_status="unreviewed",
                created_at=now,
            )
        )

    # 7. Temporal Boundary Uncertainty (algorithmic boundaries with wide transition intervals)
    boundary_unc_limit = max(uncertainty_threshold_seconds, window_duration_seconds * 0.25)
    for b in boundaries:
        if (
            not b.is_observed_system_event
            and b.boundary_type in {"abrupt_offset_transition", "uncertain_transition"}
            and b.transition_time_uncertainty is not None
            and b.transition_time_uncertainty > boundary_unc_limit
        ):
            alts = [
                "Sparse external reference timestamps during the transition period",
                "Host remained idle or disconnected between the two bracketing anchors",
                "Event log retention rollover removed intermediate OS clock-change entries",
            ]
            expl_text = (
                f"Transition boundary {b.boundary_id} ({b.earliest_possible_time} to {b.latest_possible_time}) "
                f"has wide transition-time uncertainty (±{b.transition_time_uncertainty:.1f}s), "
                f"exceeding the ±{boundary_unc_limit:.1f}s precision threshold."
            )
            details = _make_explanation_details(
                what_was_observed=expl_text,
                supporting_events=b.supporting_event_ids,
                supporting_anchors=b.supporting_anchor_ids,
                analysis_method="Transition interval half-width uncertainty assessment",
                thresholds_applied=f"transition_time_uncertainty > ±{boundary_unc_limit:.1f}s",
                estimated_time_range=f"{b.earliest_possible_time} to {b.latest_possible_time}",
                remaining_uncertainty=f"±{b.transition_time_uncertainty:.1f}s",
                alternative_explanations=alts,
                conclusions_and_non_conclusions=(
                    "Indicates that while an offset change occurred between the bracketing anchors, "
                    "the exact time of change cannot be narrowed further with current evidence."
                ),
            )
            anomalies.append(
                TemporalAnomalyRecord(
                    anomaly_id=_gen_anomaly_id(len(anomalies)),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    anomaly_type="temporal_boundary_uncertainty",
                    severity="medium" if b.transition_time_uncertainty > window_duration_seconds else "low",
                    confidence_level="medium",
                    boundary_id=b.boundary_id,
                    observed_start_utc=b.earliest_possible_time,
                    observed_end_utc=b.latest_possible_time,
                    supporting_anchor_ids=list(b.supporting_anchor_ids),
                    observed_value=f"±{b.transition_time_uncertainty:.1f}s transition window uncertainty",
                    expected_value=f"<= ±{boundary_unc_limit:.1f}s",
                    threshold_used=f"boundary_uncertainty_threshold = ±{boundary_unc_limit:.1f}s",
                    uncertainty_seconds=b.transition_time_uncertainty,
                    explanation=expl_text,
                    explanation_details=details,
                    alternative_explanations=alts,
                    limitations="Additional intermediate time anchors or OS clock-change logs are needed to narrow this interval.",
                    review_status="unreviewed",
                    created_at=now,
                )
            )

    # 8. Insufficient Temporal Evidence (sparse/missing anchors across case or windows)
    insuff_windows = [w for w in windows if w.measurement_basis == "insufficient"]
    total_w = len(windows)
    insufficient_ratio = (len(insuff_windows) / total_w) if total_w > 0 else 1.0
    if len(valid_points) < min_anchor_count or (total_w > 0 and insufficient_ratio > 0.5):
        alts = [
            "External reference logs (NTP, proxy, email headers, server logs) have not yet been imported",
            "Device operated largely offline during the analyzed investigation period",
            "Configured window duration is narrower than the natural spacing of available anchors",
        ]
        expl_text = (
            f"Insufficient temporal anchor coverage: {len(valid_points)} validated anchor(s) across "
            f"{total_w} window(s), with {len(insuff_windows)} window(s) ({insufficient_ratio * 100:.1f}%) "
            f"below the minimum requirement of {min_anchor_count} anchor(s) per window."
        )
        obs_start = windows[0].window_start_utc if windows else ""
        obs_end = windows[-1].window_end_utc if windows else ""
        details = _make_explanation_details(
            what_was_observed=expl_text,
            supporting_events=[],
            supporting_anchors=[p.anchor_id for p in valid_points],
            analysis_method="Windowed anchor-coverage completeness check",
            thresholds_applied=f"min_anchor_count = {min_anchor_count}; insufficient window ratio > 50%",
            estimated_time_range=f"{obs_start} to {obs_end}" if obs_start else "No timestamped range",
            remaining_uncertainty="Clock offset and drift remain undetermined during unanchored windows.",
            alternative_explanations=alts,
            conclusions_and_non_conclusions=(
                "Documents an evidence-coverage limitation rather than a suspicious artifact. "
                "Consider widening the analysis window or importing additional independent external references."
            ),
        )
        anomalies.append(
            TemporalAnomalyRecord(
                anomaly_id=_gen_anomaly_id(len(anomalies)),
                run_id=run_id,
                investigation_id=investigation_id,
                anomaly_type="insufficient_temporal_evidence",
                severity="info" if len(valid_points) >= 1 else "low",
                confidence_level="high",
                observed_start_utc=obs_start,
                observed_end_utc=obs_end,
                supporting_anchor_ids=[p.anchor_id for p in valid_points],
                observed_value=(
                    f"{len(valid_points)} valid anchor(s); {len(insuff_windows)}/{total_w} "
                    "window(s) insufficient"
                ),
                expected_value=f">= {min_anchor_count} valid anchors per window (>= 50% coverage)",
                threshold_used=f"min_anchor_count = {min_anchor_count}",
                uncertainty_seconds=None,
                explanation=expl_text,
                explanation_details=details,
                alternative_explanations=alts,
                limitations=(
                    "ETA-Forensics withholds clock-offset estimates whenever external anchor "
                    "evidence is insufficient rather than fabricating interpolated values."
                ),
                review_status="unreviewed",
                created_at=now,
            )
        )

    severity_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    anomalies.sort(
        key=lambda a: (severity_rank.get(a.severity, 9), a.observed_start_utc, a.anomaly_type)
    )
    return anomalies
