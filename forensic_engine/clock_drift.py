"""Clock Drift Analysis Engine (Phase 6).

Analyzes chronological variation of validated Phase 5 clock offsets over time
using uncertainty-weighted linear least squares (WLS) and piecewise step-change
comparison.

Classifies clock behavior into five transparent forensic states:
1. stable_clock_offset
2. gradual_clock_drift
3. abrupt_clock_offset_change
4. conflicting_reference_measurements
5. insufficient_evidence

Strict forensic discipline:
- Never infers reliable gradual drift from fewer than 3 consistent anchors.
- Never treats two unreliable or unrelated anchors as a linear drift trend.
- Explicitly discloses residual scatter, slope uncertainty, R-squared, and
  non-malicious explanations (oscillator drift, NTP slew, VM pause, CMOS wear).
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import DRIFT_CLASSIFICATION_LABELS
from forensic_engine.windowed_offset import NormalizedAnchorPoint


@dataclass
class ClockDriftResult:
    """Structured output of chronological clock-drift analysis."""

    classification: str
    anchor_count: int
    valid_anchor_count: int
    span_hours: float
    reference_epoch_utc: Optional[str] = None
    intercept_offset_seconds: Optional[float] = None
    drift_rate_sec_per_hour: Optional[float] = None
    drift_rate_sec_per_day: Optional[float] = None
    drift_rate_uncertainty_sec_per_hour: Optional[float] = None
    r_squared: Optional[float] = None
    residual_rms_seconds: Optional[float] = None
    best_step_change_seconds: Optional[float] = None
    best_step_residual_rms_seconds: Optional[float] = None
    confidence_level: str = "insufficient"
    supporting_anchor_ids: List[str] = field(default_factory=list)
    outlier_anchor_ids: List[str] = field(default_factory=list)
    explanation: str = ""
    limitations: str = ""
    method: str = "Uncertainty-weighted linear least squares (WLS) vs. single-step piecewise comparison"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "classification": self.classification,
            "classification_label": DRIFT_CLASSIFICATION_LABELS.get(
                self.classification, self.classification
            ),
            "anchor_count": self.anchor_count,
            "valid_anchor_count": self.valid_anchor_count,
            "span_hours": round(self.span_hours, 4),
            "reference_epoch_utc": self.reference_epoch_utc,
            "intercept_offset_seconds": self.intercept_offset_seconds,
            "drift_rate_sec_per_hour": self.drift_rate_sec_per_hour,
            "drift_rate_sec_per_day": self.drift_rate_sec_per_day,
            "drift_rate_uncertainty_sec_per_hour": self.drift_rate_uncertainty_sec_per_hour,
            "r_squared": self.r_squared,
            "residual_rms_seconds": self.residual_rms_seconds,
            "best_step_change_seconds": self.best_step_change_seconds,
            "best_step_residual_rms_seconds": self.best_step_residual_rms_seconds,
            "confidence_level": self.confidence_level,
            "supporting_anchor_ids": self.supporting_anchor_ids,
            "outlier_anchor_ids": self.outlier_anchor_ids,
            "explanation": self.explanation,
            "limitations": self.limitations,
            "method": self.method,
        }


def _weighted_linear_regression(
    xs: Sequence[float],
    ys: Sequence[float],
    weights: Sequence[float],
) -> Optional[Tuple[float, float, float, float, float]]:
    """Fits y = intercept + slope * x using inverse-variance weights.

    Returns (intercept, slope, slope_se, r_squared, residual_rms) or None if singular.
    """
    n = len(xs)
    if n < 2:
        return None
    s_w = sum(weights)
    s_x = sum(w * x for w, x in zip(weights, xs))
    s_y = sum(w * y for w, y in zip(weights, ys))
    s_xx = sum(w * x * x for w, x in zip(weights, xs))
    s_xy = sum(w * x * y for w, x, y in zip(weights, xs, ys))
    denom = s_w * s_xx - s_x * s_x
    if abs(denom) < 1e-12 or s_w <= 0:
        return None

    slope = (s_w * s_xy - s_x * s_y) / denom
    intercept = (s_y - slope * s_x) / s_w

    y_bar = s_y / s_w
    residuals = [y - (intercept + slope * x) for x, y in zip(xs, ys)]
    ss_res_w = sum(w * r * r for w, r in zip(weights, residuals))
    ss_tot_w = sum(w * ((y - y_bar) ** 2) for w, y in zip(weights, ys))
    res_rms = math.sqrt(sum(r * r for r in residuals) / n)

    if ss_tot_w <= 1e-12:
        r_squared = 1.0 if ss_res_w <= 1e-12 else 0.0
    else:
        r_squared = max(0.0, min(1.0, 1.0 - (ss_res_w / ss_tot_w)))

    dof = max(1, n - 2)
    chi2_red = ss_res_w / dof
    slope_var = (s_w / denom) * max(1.0, chi2_red)
    slope_se = math.sqrt(max(0.0, slope_var))
    return intercept, slope, slope_se, r_squared, res_rms


def _evaluate_best_step_model(
    offsets: Sequence[float],
) -> Tuple[float, float, int]:
    """Finds the best single-step piecewise-constant split across ordered offsets.

    Returns (best_step_jump, best_step_rms, split_index).
    """
    n = len(offsets)
    if n < 2:
        return 0.0, 0.0, 0

    best_rms = float("inf")
    best_jump = 0.0
    best_k = 1
    for k in range(1, n):
        left = offsets[:k]
        right = offsets[k:]
        med_l = statistics.median(left)
        med_r = statistics.median(right)
        sse = sum((v - med_l) ** 2 for v in left) + sum((v - med_r) ** 2 for v in right)
        rms = math.sqrt(sse / n)
        jump = abs(med_r - med_l)
        if rms < best_rms:
            best_rms = rms
            best_jump = jump
            best_k = k
    return best_jump, best_rms, best_k


def _detect_simultaneous_conflicts(
    points: Sequence[NormalizedAnchorPoint],
    conflict_threshold_seconds: float,
    proximity_seconds: float = 300.0,
) -> bool:
    """Returns True if anchors within `proximity_seconds` disagree beyond `conflict_threshold_seconds`."""
    for i in range(len(points)):
        for j in range(i + 1, len(points)):
            if abs(points[j].epoch_seconds - points[i].epoch_seconds) > proximity_seconds:
                break
            o1 = points[i].offset_seconds
            o2 = points[j].offset_seconds
            if o1 is None or o2 is None:
                continue
            combined_u = math.sqrt(
                points[i].uncertainty_seconds ** 2 + points[j].uncertainty_seconds ** 2
            )
            if abs(o2 - o1) > max(conflict_threshold_seconds, 2.0 * combined_u):
                return True
    return False


def analyze_clock_drift(
    valid_points: Sequence[NormalizedAnchorPoint],
    total_anchor_count: Optional[int] = None,
    offset_change_threshold_seconds: float = 15.0,
    drift_rate_threshold_sec_per_hour: float = 2.0,
    conflict_threshold_seconds: float = 15.0,
) -> ClockDriftResult:
    """Analyzes chronological offset behavior and classifies stability, drift, jump, or conflict."""
    ordered = sorted(
        [p for p in valid_points if p.is_valid_for_offset and p.offset_seconds is not None],
        key=lambda p: (p.epoch_seconds, p.anchor_id),
    )
    total_count = total_anchor_count if total_anchor_count is not None else len(ordered)
    n = len(ordered)

    if n < 2:
        return ClockDriftResult(
            classification="insufficient_evidence",
            anchor_count=total_count,
            valid_anchor_count=n,
            span_hours=0.0,
            supporting_anchor_ids=[p.anchor_id for p in ordered],
            confidence_level="insufficient",
            explanation=(
                f"Only {n} validated external-reference time anchor(s) available. "
                "At least 3 chronologically distributed anchors are required to measure gradual "
                "clock drift reliably."
            ),
            limitations=(
                "Cannot distinguish clock stability, drift, or abrupt offset changes without "
                "multiple independent external time anchors across time."
            ),
        )

    t0 = ordered[0].epoch_seconds
    t_end = ordered[-1].epoch_seconds
    span_hours = (t_end - t0) / 3600.0
    offsets = [float(p.offset_seconds) for p in ordered]
    uncs = [p.uncertainty_seconds for p in ordered]
    confs = [p.confidence_score for p in ordered]
    ids = [p.anchor_id for p in ordered]
    mean_u = statistics.fmean(uncs)
    offset_range = max(offsets) - min(offsets)

    # Simultaneous anchor conflict check (e.g., two references at nearly the same timestamp disagreeing)
    has_simul_conflict = _detect_simultaneous_conflicts(ordered, conflict_threshold_seconds)

    if span_hours < 1e-4:
        if offset_range > conflict_threshold_seconds or has_simul_conflict:
            return ClockDriftResult(
                classification="conflicting_reference_measurements",
                anchor_count=total_count,
                valid_anchor_count=n,
                span_hours=0.0,
                reference_epoch_utc=ordered[0].timestamp_utc,
                confidence_level="low",
                supporting_anchor_ids=ids,
                explanation=(
                    f"{n} anchors fall at nearly identical system timestamps but disagree by "
                    f"{offset_range:.2f}s (threshold: {conflict_threshold_seconds:.1f}s)."
                ),
                limitations=(
                    "Near-simultaneous conflicting references prevent both drift estimation and "
                    "reliable single-point clock offset determination."
                ),
            )
        return ClockDriftResult(
            classification="insufficient_evidence",
            anchor_count=total_count,
            valid_anchor_count=n,
            span_hours=0.0,
            reference_epoch_utc=ordered[0].timestamp_utc,
            intercept_offset_seconds=round(statistics.median(offsets), 4),
            confidence_level="insufficient",
            supporting_anchor_ids=ids,
            explanation=(
                "All validated anchors occur at essentially the same timestamp (span ~0 hours); "
                "temporal drift over time cannot be evaluated."
            ),
            limitations="Chronologically separated anchors are required to measure drift rate.",
        )

    # Strict 2-anchor guardrail: NEVER claim gradual drift from only 2 anchors
    if n == 2:
        delta = offsets[1] - offsets[0]
        combined_u = math.sqrt(uncs[0] ** 2 + uncs[1] ** 2)
        unreliable_pair = any(
            p.confidence_level in {"low", "insufficient"} or p.confidence_score < 0.55
            for p in ordered
        )
        if has_simul_conflict:
            return ClockDriftResult(
                classification="conflicting_reference_measurements",
                anchor_count=total_count,
                valid_anchor_count=2,
                span_hours=span_hours,
                reference_epoch_utc=ordered[0].timestamp_utc,
                confidence_level="low",
                supporting_anchor_ids=ids,
                explanation=(
                    f"Two near-simultaneous anchors disagree by {abs(delta):.2f}s "
                    f"(exceeding {conflict_threshold_seconds:.1f}s)."
                ),
                limitations="Only two anchors exist and they conflict; drift cannot be estimated.",
            )
        if unreliable_pair:
            return ClockDriftResult(
                classification="insufficient_evidence",
                anchor_count=total_count,
                valid_anchor_count=2,
                span_hours=span_hours,
                reference_epoch_utc=ordered[0].timestamp_utc,
                confidence_level="insufficient",
                supporting_anchor_ids=ids,
                explanation=(
                    "Only two anchors exist and at least one has low/insufficient confidence. "
                    "ETA-Forensics refuses to infer a drift trend from two unreliable anchors."
                ),
                limitations=(
                    "At least 3 validated, reliable anchors are required to distinguish gradual "
                    "drift from a step change or measurement noise."
                ),
            )
        if abs(delta) >= offset_change_threshold_seconds and abs(delta) > 2.0 * combined_u:
            return ClockDriftResult(
                classification="abrupt_clock_offset_change",
                anchor_count=total_count,
                valid_anchor_count=2,
                span_hours=span_hours,
                reference_epoch_utc=ordered[0].timestamp_utc,
                intercept_offset_seconds=round(offsets[0], 4),
                best_step_change_seconds=round(abs(delta), 4),
                confidence_level="low",
                supporting_anchor_ids=ids,
                explanation=(
                    f"Offset changed by {delta:+.2f}s between {ordered[0].timestamp_utc} and "
                    f"{ordered[1].timestamp_utc} (threshold: {offset_change_threshold_seconds:.1f}s). "
                    "With only 2 anchors, a step transition vs. gradual drift cannot be separated."
                ),
                limitations=(
                    "Only 2 anchors exist; gradual drift rate is intentionally withheld because "
                    "any two points trivially form a line without degrees of freedom."
                ),
            )
        return ClockDriftResult(
            classification="stable_clock_offset",
            anchor_count=total_count,
            valid_anchor_count=2,
            span_hours=span_hours,
            reference_epoch_utc=ordered[0].timestamp_utc,
            intercept_offset_seconds=round(statistics.fmean(offsets), 4),
            drift_rate_sec_per_hour=0.0,
            drift_rate_sec_per_day=0.0,
            confidence_level="low",
            supporting_anchor_ids=ids,
            explanation=(
                f"Both anchors agree within {abs(delta):.2f}s (below the "
                f"{offset_change_threshold_seconds:.1f}s change threshold)."
            ),
            limitations=(
                "Only 2 anchors were observed; clock behavior between these points is unverified "
                "and additional anchors are needed for high-confidence drift assessment."
            ),
        )

    # N >= 3 anchors: fit WLS and compare against single-step model + conflict checks
    xs = [(p.epoch_seconds - t0) / 3600.0 for p in ordered]
    weights = [c / (u ** 2) for c, u in zip(confs, uncs)]

    reg = _weighted_linear_regression(xs, offsets, weights)
    if reg is None:
        return ClockDriftResult(
            classification="insufficient_evidence",
            anchor_count=total_count,
            valid_anchor_count=n,
            span_hours=span_hours,
            reference_epoch_utc=ordered[0].timestamp_utc,
            confidence_level="insufficient",
            supporting_anchor_ids=ids,
            explanation="Regression matrix was singular due to identical anchor timestamps.",
            limitations="Chronologically distinct anchors are required for drift modeling.",
        )

    intercept, slope_hr, slope_se_hr, r_sq, linear_rms = reg
    slope_day = slope_hr * 24.0
    best_step_jump, best_step_rms, _ = _evaluate_best_step_model(offsets)

    # Adjacent jumps check
    max_adj_jump = max(abs(offsets[i + 1] - offsets[i]) for i in range(n - 1))

    # Flag isolated outliers relative to linear fit
    residuals = [y - (intercept + slope_hr * x) for x, y in zip(xs, offsets)]
    res_med = statistics.median(residuals)
    res_mad = statistics.median([abs(r - res_med) for r in residuals])
    outlier_ids: List[str] = []
    for p, r in zip(ordered, residuals):
        if res_mad > 1e-9:
            mod_z = 0.6745 * abs(r - res_med) / res_mad
            if mod_z > 3.5 and abs(r) > max(conflict_threshold_seconds, 2.0 * p.uncertainty_seconds):
                outlier_ids.append(p.anchor_id)
        elif abs(r) > max(conflict_threshold_seconds, 2.0 * p.uncertainty_seconds):
            outlier_ids.append(p.anchor_id)

    avg_conf = statistics.fmean(confs)
    total_fitted_change = abs(slope_hr * span_hours)

    # Classification hierarchy (forensic & statistically disciplined):
    # 1. Near-simultaneous contradictory references -> conflicting_reference_measurements
    if has_simul_conflict:
        classification = "conflicting_reference_measurements"
        confidence_level = "low"
        explanation = (
            f"Near-simultaneous time anchors disagree by more than {conflict_threshold_seconds:.1f}s "
            f"(overall spread {offset_range:.2f}s, WLS residual RMS {linear_rms:.2f}s). "
            "Conflicting references prevent a single reliable drift model."
        )
    # 2. Abrupt step transition fits dramatically better than linear drift
    elif (
        best_step_jump >= offset_change_threshold_seconds
        and best_step_rms < max(0.65 * linear_rms, mean_u * 1.5)
        and (
            (max_adj_jump >= offset_change_threshold_seconds and max_adj_jump > 0.5 * offset_range)
            or best_step_rms < 0.5 * linear_rms
        )
    ):
        classification = "abrupt_clock_offset_change"
        confidence_level = "high" if (n >= 4 and best_step_rms <= max(5.0, 2.0 * mean_u)) else "medium"
        explanation = (
            f"An abrupt offset shift of ~{best_step_jump:.2f}s was detected across the timeline "
            f"(step-model residual RMS {best_step_rms:.2f}s vs. linear drift RMS {linear_rms:.2f}s). "
            "A piecewise clock model split at the transition boundary is more appropriate than a "
            "single global drift line."
        )
    # 3. High scatter that fits neither constant nor linear trend -> conflicting_reference_measurements
    elif linear_rms > max(conflict_threshold_seconds, 2.5 * mean_u) and r_sq < 0.65:
        classification = "conflicting_reference_measurements"
        confidence_level = "low"
        explanation = (
            f"Observed offsets exhibit high non-linear dispersion (residual RMS {linear_rms:.2f}s, "
            f"R²={r_sq:.3f}) exceeding conflict threshold ({conflict_threshold_seconds:.1f}s). "
            "This suggests conflicting reference sources, mixed timezones, or multiple unlogged adjustments."
        )
    # 4. Sustained linear drift supported by >= 3 anchors
    elif (
        abs(slope_hr) >= drift_rate_threshold_sec_per_hour
        and r_sq >= 0.70
        and abs(slope_hr) > 1.5 * slope_se_hr
        and total_fitted_change >= max(2.0, 1.5 * mean_u)
    ):
        classification = "gradual_clock_drift"
        if n >= 4 and r_sq >= 0.90 and avg_conf >= 0.70:
            confidence_level = "high"
        elif r_sq >= 0.75 and avg_conf >= 0.55:
            confidence_level = "medium"
        else:
            confidence_level = "low"
        explanation = (
            f"Gradual clock drift detected across {n} anchors over {span_hours:.2f}h: "
            f"{slope_hr:+.4f} ± {slope_se_hr:.4f} s/hr ({slope_day:+.2f} s/day, R²={r_sq:.3f}, "
            f"residual RMS {linear_rms:.2f}s)."
        )
    # 5. Stable offset within thresholds
    elif offset_range <= max(offset_change_threshold_seconds, 2.5 * mean_u) and abs(slope_hr) < drift_rate_threshold_sec_per_hour:
        classification = "stable_clock_offset"
        if n >= 3 and avg_conf >= 0.75 and linear_rms <= max(5.0, 1.5 * mean_u):
            confidence_level = "high"
        elif avg_conf >= 0.55:
            confidence_level = "medium"
        else:
            confidence_level = "low"
        explanation = (
            f"Clock offset remained stable across {n} anchors over {span_hours:.2f}h "
            f"(median {statistics.median(offsets):+.2f}s, total range {offset_range:.2f}s, "
            f"fitted slope {slope_hr:+.4f} s/hr below drift threshold {drift_rate_threshold_sec_per_hour:.2f} s/hr)."
        )
    # 6. Moderate drift below strict R² or residual cutoff
    elif abs(slope_hr) >= drift_rate_threshold_sec_per_hour and r_sq >= 0.55:
        classification = "gradual_clock_drift"
        confidence_level = "low"
        explanation = (
            f"Possible gradual clock drift ({slope_hr:+.4f} ± {slope_se_hr:.4f} s/hr, R²={r_sq:.3f}), "
            "but residual scatter reduces certainty."
        )
    elif best_step_jump >= offset_change_threshold_seconds:
        classification = "abrupt_clock_offset_change"
        confidence_level = "low"
        explanation = (
            f"Offset variation ({offset_range:.2f}s) suggests an abrupt transition (~{best_step_jump:.2f}s), "
            "though sparse anchor placement limits precision."
        )
    else:
        classification = "conflicting_reference_measurements"
        confidence_level = "low"
        explanation = (
            f"Observed offsets vary by {offset_range:.2f}s without conforming cleanly to a stable "
            f"offset or linear drift (R²={r_sq:.3f}, RMS {linear_rms:.2f}s)."
        )

    limitations = (
        "Clock drift analysis reflects only the measured anchor timestamps and cannot prove "
        "continuous linearity between sparse anchors. Gradual drift or step transitions may arise "
        "from benign causes including hardware oscillator drift, NTP slewing/re-sync, VM snapshot "
        "pause/resume, CMOS battery degradation, or administrative clock adjustments."
    )
    if outlier_ids:
        limitations += f" Outlier anchor(s) relative to the linear fit: {', '.join(outlier_ids)}."

    return ClockDriftResult(
        classification=classification,
        anchor_count=total_count,
        valid_anchor_count=n,
        span_hours=span_hours,
        reference_epoch_utc=ordered[0].timestamp_utc,
        intercept_offset_seconds=round(intercept, 4),
        drift_rate_sec_per_hour=round(slope_hr, 6),
        drift_rate_sec_per_day=round(slope_day, 4),
        drift_rate_uncertainty_sec_per_hour=round(slope_se_hr, 6),
        r_squared=round(r_sq, 4),
        residual_rms_seconds=round(linear_rms, 4),
        best_step_change_seconds=round(best_step_jump, 4),
        best_step_residual_rms_seconds=round(best_step_rms, 4),
        confidence_level=confidence_level,
        supporting_anchor_ids=ids,
        outlier_anchor_ids=outlier_ids,
        explanation=explanation,
        limitations=limitations,
    )
