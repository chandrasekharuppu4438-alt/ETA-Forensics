"""Defensible Explainability Engine for Isolation Forest Temporal Anomalies (Phase 8).

Isolation Forest does not natively provide exact causal per-record feature
importance. This module computes transparent, reproducible analytical proxies:
  1. Robust Baseline Deviation (distance from training median normalized by IQR/MAD)
  2. Empirical Percentile Rank relative to the training baseline distribution
  3. Local Median-Replacement Perturbation Sensitivity:
       delta_s_j = score(x) - score(x with feature j replaced by training median)
     Directly measures how strongly feature j shortened isolation paths inside
     the fitted tree ensemble, while explicitly warning that perturbation deltas
     are local model sensitivity proxies—NOT causal proof.
  4. Cross-phase forensic context (Phase 4 events, Phase 5 time anchors,
     Phase 6 clock-offset/boundary context, Phase 7 NTFS rule indicators).

Every explanation provides all 8 required forensic narrative sections:
  1_why_unusual_score
  2_unusual_features
  3_baseline_comparison
  4_supporting_forensic_events
  5_phase7_ntfs_rule_context
  6_phase6_clock_behavior_context
  7_additional_evidence_required
  8_what_cannot_be_concluded
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from forensic_engine.anomaly_scoring import ScoredAnomalyPrediction
from forensic_engine.isolation_forest import TemporalIsolationForestModel
from forensic_engine.temporal_features import (
    FEATURE_CATALOG_BY_NAME,
    ExtractedFeatureRecord,
)


@dataclass
class MLAnomalyExplanationOutput:
    prediction_id: str
    unusual_features: List[Dict[str, Any]]
    baseline_comparison: List[Dict[str, Any]]
    perturbation_sensitivity: List[Dict[str, Any]]
    explanation: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prediction_id": self.prediction_id,
            "unusual_features": self.unusual_features,
            "baseline_comparison": self.baseline_comparison,
            "perturbation_sensitivity": self.perturbation_sensitivity,
            "explanation": self.explanation,
        }


def _estimate_percentile(val: float, quantiles: Optional[Sequence[float]]) -> Optional[float]:
    """Estimates empirical percentile in [0, 100] using stored 5%-step baseline quantiles."""
    if not quantiles or len(quantiles) < 2:
        return None
    if val <= quantiles[0]:
        return 0.0
    if val >= quantiles[-1]:
        return 100.0
    step = 100.0 / float(len(quantiles) - 1)
    for idx in range(len(quantiles) - 1):
        lo = quantiles[idx]
        hi = quantiles[idx + 1]
        if lo <= val <= hi:
            if hi <= lo + 1e-12:
                return round(idx * step, 1)
            frac = (val - lo) / (hi - lo)
            return round((idx + frac) * step, 1)
    return 50.0


def explain_prediction(
    model: TemporalIsolationForestModel,
    record: ExtractedFeatureRecord,
    prediction: ScoredAnomalyPrediction,
    ntfs_findings_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    anchors_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    boundaries_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    top_k: int = 6,
) -> MLAnomalyExplanationOutput:
    """Computes baseline comparisons, local perturbation sensitivity, and 8-part forensic explanation."""
    ntfs_map = ntfs_findings_by_id or {}
    anchor_map = anchors_by_id or {}
    boundary_map = boundaries_by_id or {}

    baseline_stats = model.preprocessor.baseline_stats
    baseline_comparison: List[Dict[str, Any]] = []
    perturbation_sensitivity: List[Dict[str, Any]] = []

    base_score = prediction.anomaly_score

    # 1. Baseline deviation, empirical percentile, and local perturbation sensitivity
    for fname in model.selected_features:
        fdef = FEATURE_CATALOG_BY_NAME[fname]
        val = record.raw_features.get(fname)
        bstat = baseline_stats.get(fname, {})
        b_med = bstat.get("median")
        b_iqr = bstat.get("iqr")
        b_mad = bstat.get("mad")
        b_std = bstat.get("std")
        b_min = bstat.get("min")
        b_max = bstat.get("max")

        is_missing = val is None
        robust_z: Optional[float] = None
        pct_rank: Optional[float] = None
        direction = "missing"

        if not is_missing and b_med is not None:
            denom = (
                float(b_iqr)
                if (b_iqr is not None and float(b_iqr) > 1e-9)
                else (
                    1.4826 * float(b_mad)
                    if (b_mad is not None and float(b_mad) > 1e-9)
                    else (float(b_std) if (b_std is not None and float(b_std) > 1e-9) else 1.0)
                )
            )
            diff = float(val) - float(b_med)
            robust_z = round(diff / denom, 4)
            pct_rank = _estimate_percentile(float(val), bstat.get("quantiles"))
            if abs(robust_z) < 0.5:
                direction = "near_baseline"
            elif robust_z > 0:
                direction = "above_baseline"
            else:
                direction = "below_baseline"

        # Local perturbation sensitivity: replace feature j with training baseline median
        perturbation_delta: Optional[float] = None
        if base_score is not None:
            perturbed_raw = dict(record.raw_features)
            perturbed_raw[fname] = float(b_med) if b_med is not None else None
            p_vec = model.preprocessor.transform_single(perturbed_raw)
            p_score = float(model.score_row(p_vec)["anomaly_score"])
            perturbation_delta = round(base_score - p_score, 6)

        entry = {
            "feature": fname,
            "group": fdef.group,
            "unit": fdef.unit,
            "observed_value": round(float(val), 4) if val is not None else None,
            "is_missing": is_missing,
            "baseline_median": b_med,
            "baseline_p25": bstat.get("p25"),
            "baseline_p75": bstat.get("p75"),
            "baseline_min": b_min,
            "baseline_max": b_max,
            "robust_z_deviation": robust_z,
            "empirical_percentile": pct_rank,
            "direction": direction,
            "perturbation_score_delta": perturbation_delta,
        }
        baseline_comparison.append(entry)
        if perturbation_delta is not None:
            perturbation_sensitivity.append(
                {
                    "feature": fname,
                    "group": fdef.group,
                    "observed_value": entry["observed_value"],
                    "baseline_median": b_med,
                    "perturbation_score_delta": perturbation_delta,
                    "robust_z_deviation": robust_z,
                    "empirical_percentile": pct_rank,
                    "is_missing": is_missing,
                    "proxy_method": "local_median_replacement_sensitivity",
                }
            )

    # Rank unusual features combining positive perturbation sensitivity and baseline deviation
    def _unusual_rank_key(item: Dict[str, Any]) -> float:
        p_delta = max(0.0, float(item.get("perturbation_score_delta") or 0.0))
        rz = min(15.0, abs(float(item.get("robust_z_deviation") or 0.0)))
        miss_boost = 0.02 if item.get("is_missing") else 0.0
        return (p_delta * 20.0) + (rz * 0.25) + miss_boost

    ranked_features = sorted(baseline_comparison, key=_unusual_rank_key, reverse=True)
    unusual_features = [
        f
        for f in ranked_features
        if (
            (f["perturbation_score_delta"] is not None and f["perturbation_score_delta"] > 0.005)
            or (f["robust_z_deviation"] is not None and abs(f["robust_z_deviation"]) >= 1.5)
        )
    ][:top_k]
    if not unusual_features:
        unusual_features = ranked_features[: min(3, len(ranked_features))]

    perturbation_sensitivity.sort(
        key=lambda x: abs(float(x.get("perturbation_score_delta") or 0.0)),
        reverse=True,
    )

    # Attach top proxy contributions directly to the prediction object
    prediction.feature_contributions_or_proxies = [
        {
            "feature": f["feature"],
            "observed_value": f["observed_value"],
            "baseline_median": f["baseline_median"],
            "robust_z_deviation": f["robust_z_deviation"],
            "empirical_percentile": f["empirical_percentile"],
            "perturbation_score_delta": f["perturbation_score_delta"],
            "proxy_note": "Analytical proxy (baseline deviation + local median perturbation); not exact causal attribution.",
        }
        for f in unusual_features[:5]
    ]

    # Gather cross-phase context
    linked_ntfs = [ntfs_map[fid] for fid in prediction.related_ntfs_finding_ids if fid in ntfs_map]
    linked_anchors = [anchor_map[aid] for aid in prediction.related_anchor_ids if aid in anchor_map]
    linked_boundaries = [boundary_map[bid] for bid in prediction.related_boundary_ids if bid in boundary_map]

    # Build the 8 required forensic explanation sections
    if prediction.anomaly_classification == "insufficient_feature_coverage":
        sec1 = (
            f"Record '{record.object_name or record.primary_event_id}' was classified as "
            f"'insufficient_feature_coverage' because only {round(record.feature_coverage_ratio * 100.0, 1)}% "
            f"of selected features were populated ({record.missing_feature_count} missing). "
            f"Scoring was withheld rather than substituting normal defaults for missing evidence."
        )
    elif prediction.anomaly_classification == "prediction_error":
        sec1 = (
            f"Scoring failed cleanly for record '{record.object_name or record.primary_event_id}': "
            f"{prediction.error_message or 'numerical scoring error'}."
        )
    else:
        sec1 = (
            f"Isolation Forest model '{model.model_version}' ({model.backend}) assigned an isolation "
            f"anomaly score of {prediction.anomaly_score:.4f} (decision score {prediction.raw_decision_score:+.4f}, "
            f"rank #{prediction.anomaly_rank}) classifying this record as '{prediction.anomaly_classification}'. "
            f"Shorter average isolation path lengths indicate feature combinations that deviate from the "
            f"investigation's training baseline; this score is an unsupervised isolation index, not a probability."
        )

    sec2 = [
        (
            f"{f['feature']} = {f['observed_value']} {f['unit']} "
            f"(baseline median: {f['baseline_median']}, robust deviation: {f['robust_z_deviation']}, "
            f"percentile: {f['empirical_percentile']}%, local perturbation delta: {f['perturbation_score_delta']})"
        )
        for f in unusual_features
    ]

    sec3 = (
        f"Compared against {model.training_sample_count} training baseline record(s) across "
        f"{len(model.selected_features)} selected features ({round(record.feature_coverage_ratio * 100.0, 1)}% "
        f"feature coverage on this record). Perturbation deltas measure how much replacing a single feature "
        f"with the baseline median reduces the Isolation Forest isolation index."
    )

    sec4 = {
        "primary_event_id": record.primary_event_id,
        "observed_timestamp_utc": record.observed_timestamp_utc,
        "original_timestamp": record.original_timestamp,
        "source_artifact": record.source_artifact,
        "object_name": record.object_name,
        "related_event_ids": prediction.related_event_ids,
        "related_evidence_ids": prediction.related_evidence_ids,
    }

    if linked_ntfs:
        ntfs_summaries = [
            f"{f.get('rule_id')} ({f.get('classification')}): {f.get('summary')}"
            for f in linked_ntfs[:4]
        ]
        sec5 = (
            f"{len(linked_ntfs)} related Phase 7 NTFS rule finding(s) linked to this record/file: "
            + "; ".join(ntfs_summaries)
            + ". ML and rule-based findings remain independently classified."
        )
    else:
        sec5 = (
            "No Phase 7 NTFS rule finding was directly linked to this record. An ML anomaly without "
            "NTFS rule corroboration may reflect a benign workflow outlier, non-NTFS artifact behavior, "
            "or a novel pattern warranting manual verification."
        )

    if linked_boundaries or linked_anchors:
        parts = []
        if linked_boundaries:
            b_desc = ", ".join(
                f"{b.get('boundary_id')} ({b.get('boundary_type')})" for b in linked_boundaries[:3]
            )
            parts.append(f"Nearby Phase 6 temporal boundary/boundaries: {b_desc}.")
        if linked_anchors:
            a_desc = ", ".join(
                f"{a.get('anchor_id')} (offset={a.get('calculated_offset_seconds')}s)"
                for a in linked_anchors[:3]
            )
            parts.append(f"Nearby Phase 5 time anchor(s): {a_desc}.")
        sec6 = (
            " ".join(parts)
            + " Clock drift, NTP resynchronization, or abrupt system-clock adjustments can legitimately "
            "produce unusual temporal features without deliberate file-level timestomping."
        )
    else:
        sec6 = (
            "No Phase 6 temporal boundary or Phase 5 time anchor fell within +/- 1 hour of this event. "
            "Clock skew or unrecorded timezone shifts cannot be ruled out without external time anchors."
        )

    missing_names = [k for k, m in record.missing_flags.items() if m]
    needed: List[str] = []
    if any(k in missing_names for k in ("si_fn_timestamp_diff_sec", "basic_info_change_count", "logfile_tx_indicator_count")):
        needed.append("Complete parsed NTFS $MFT, $UsnJrnl, and $LogFile CSV exports covering the file's timeframe.")
    if any(k in missing_names for k in ("clock_offset_magnitude_sec", "window_clock_offset_sec", "anchor_coverage_ratio")):
        needed.append("Validated external time anchors (Phase 5) and windowed clock-offset modeling (Phase 6).")
    if not needed:
        needed.append("Independent corroborating system logs (EVTX, Prefetch, Registry, or network logs) and examiner verification.")
    sec7 = " ".join(needed)

    sec8 = (
        "An Isolation Forest anomaly score CANNOT prove intentional timestamp manipulation, anti-forensic "
        "tool execution, or malicious intent. Perturbation and baseline deviation values are analytical "
        "explanation proxies—not exact causal attributions. Legitimate software installations, backups, "
        "archive extractions, file copies, NTFS tunneling, or system clock adjustments can also yield "
        "unusual isolation scores."
    )

    explanation_payload = {
        "1_why_unusual_score": sec1,
        "2_unusual_features": sec2,
        "3_baseline_comparison": sec3,
        "4_supporting_forensic_events": sec4,
        "5_phase7_ntfs_rule_context": sec5,
        "6_phase6_clock_behavior_context": sec6,
        "7_additional_evidence_required": sec7,
        "8_what_cannot_be_concluded": sec8,
        "alternative_explanations": [
            "Legitimate batch file copy, archive extraction, backup restoration, or software installer activity.",
            "Normal system clock adjustment, NTP resynchronization, or timezone/DST transition.",
            "Sparse or asymmetric artifact coverage shifting missing-value indicators relative to the training baseline.",
        ],
        "model_limitations": (
            f"Unsupervised Isolation Forest ({model.backend}, schema {model.feature_schema_version}) trained on "
            f"{model.training_sample_count} records. Scores reflect statistical rarity within the training "
            "distribution only and are sensitive to contamination and training-set composition."
        ),
    }

    return MLAnomalyExplanationOutput(
        prediction_id=prediction.prediction_id,
        unusual_features=unusual_features,
        baseline_comparison=baseline_comparison,
        perturbation_sensitivity=perturbation_sensitivity[:10],
        explanation=explanation_payload,
    )
