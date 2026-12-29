"""Phase 11 Isolation Forest ML Result Interpretation Engine.

Interprets Phase 8 Isolation Forest temporal anomaly outputs using ONLY actual
stored records from:
  - `ml_models` (version, backend, selected_features, baseline_stats, sample count)
  - `temporal_anomaly_predictions` (anomaly_score, raw_decision_score, rank, classification)
  - `ml_anomaly_explanations` (unusual_features, baseline_comparison, perturbation_sensitivity)
  - `ml_forensic_correlations` (alignment/divergence with deterministic NTFS & anchor evidence)

Strict forensic discipline:
  - Never describes an Isolation Forest score as a probability or legal proof.
  - Explicitly states that ML anomalies are advisory statistical indicators.
  - Reports actual stored perturbation sensitivity and baseline comparisons without inventing numbers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from forensic_engine.ai_investigation.context_builder import InvestigationContextBundle


@dataclass
class MLRecordInterpretation:
    """Explainable forensic interpretation for a single ML prediction."""

    prediction_id: str
    model_id: str
    model_version: str
    object_name: str
    source_artifact: str
    observed_timestamp_utc: str
    anomaly_score: Optional[float]
    raw_decision_score: Optional[float]
    anomaly_rank: Optional[int]
    anomaly_classification: str
    feature_coverage_ratio: float
    missing_feature_count: int
    score_meaning: str
    top_unusual_features: List[Dict[str, Any]] = field(default_factory=list)
    baseline_comparisons: List[Dict[str, Any]] = field(default_factory=list)
    perturbation_highlights: List[Dict[str, Any]] = field(default_factory=list)
    related_event_ids: List[str] = field(default_factory=list)
    related_ntfs_finding_ids: List[str] = field(default_factory=list)
    related_anchor_ids: List[str] = field(default_factory=list)
    correlation_status: str = "uncorrelated"
    correlation_summary: str = ""
    alternative_explanations: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    review_status: str = "pending_review"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prediction_id": self.prediction_id,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "object_name": self.object_name,
            "source_artifact": self.source_artifact,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "anomaly_score": self.anomaly_score,
            "raw_decision_score": self.raw_decision_score,
            "anomaly_rank": self.anomaly_rank,
            "anomaly_classification": self.anomaly_classification,
            "feature_coverage_ratio": self.feature_coverage_ratio,
            "missing_feature_count": self.missing_feature_count,
            "score_meaning": self.score_meaning,
            "top_unusual_features": self.top_unusual_features,
            "baseline_comparisons": self.baseline_comparisons,
            "perturbation_highlights": self.perturbation_highlights,
            "related_event_ids": self.related_event_ids,
            "related_ntfs_finding_ids": self.related_ntfs_finding_ids,
            "related_anchor_ids": self.related_anchor_ids,
            "correlation_status": self.correlation_status,
            "correlation_summary": self.correlation_summary,
            "alternative_explanations": self.alternative_explanations,
            "limitations": self.limitations,
            "review_status": self.review_status,
        }


@dataclass
class MLInterpretationSummary:
    """Case-level explainable interpretation of Phase 8 Isolation Forest results."""

    investigation_id: str
    has_ml_results: bool
    active_model: Optional[Dict[str, Any]] = None
    total_predictions_loaded: int = 0
    high_anomaly_count: int = 0
    unusual_pattern_count: int = 0
    normal_pattern_count: int = 0
    insufficient_coverage_count: int = 0
    methodology_explanation: str = ""
    interpreted_predictions: List[MLRecordInterpretation] = field(default_factory=list)
    model_limitations: List[str] = field(default_factory=list)
    alternative_explanations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "has_ml_results": self.has_ml_results,
            "active_model": self.active_model,
            "total_predictions_loaded": self.total_predictions_loaded,
            "high_anomaly_count": self.high_anomaly_count,
            "unusual_pattern_count": self.unusual_pattern_count,
            "normal_pattern_count": self.normal_pattern_count,
            "insufficient_coverage_count": self.insufficient_coverage_count,
            "methodology_explanation": self.methodology_explanation,
            "interpreted_predictions": [p.to_dict() for p in self.interpreted_predictions],
            "model_limitations": self.model_limitations,
            "alternative_explanations": self.alternative_explanations,
        }


def _describe_score(
    score: Optional[float],
    rank: Optional[int],
    total: int,
    classification: str,
) -> str:
    if score is None:
        return (
            f"Classification '{classification}' has no numeric Isolation Forest score "
            "(likely due to insufficient feature coverage)."
        )
    rank_txt = f"rank #{rank} of {total} scored records" if rank is not None else "unranked"
    return (
        f"Isolation Forest anomaly score {score:.4f} ({rank_txt}, classification '{classification}'). "
        "This score reflects average random-tree isolation path length s(x,n) = 2^(-E(h(x))/c(n)) "
        "relative to the case baseline—closer to 1.0 indicates faster isolation (more unusual feature vector). "
        "It is NOT a probability of tampering and NOT standalone forensic proof."
    )


def interpret_ml_results(
    bundle: InvestigationContextBundle,
    focus_prediction_ids: Optional[List[str]] = None,
    max_items: int = 10,
) -> MLInterpretationSummary:
    """Interprets stored Phase 8 Isolation Forest predictions and explanations."""
    active_model = next((m for m in bundle.ml_models if m.get("is_active")), None)
    if active_model is None and bundle.ml_models:
        active_model = bundle.ml_models[0]

    methodology = (
        "Phase 8 applies an unsupervised Isolation Forest model to temporal and cross-artifact "
        "features extracted from this investigation. Isolation Forest isolates unusual observations "
        "in fewer random splits, producing a continuous anomaly score in [0, 1] via s(x,n) = 2^(-E(h(x))/c(n)). "
        "Scores measure statistical rarity relative to the investigation dataset, NOT probabilities of malicious activity."
    )

    if not bundle.ml_predictions:
        return MLInterpretationSummary(
            investigation_id=bundle.investigation_id,
            has_ml_results=False,
            active_model=active_model,
            methodology_explanation=methodology,
            model_limitations=[
                "Phase 8 Isolation Forest anomaly scoring has not been executed for this investigation.",
                "No ML predictions or feature perturbation explanations exist in the database yet.",
            ],
            alternative_explanations=[],
        )

    expl_by_pred = {e["prediction_id"]: e for e in bundle.ml_explanations}
    corr_by_pred = {
        c["prediction_id"]: c for c in bundle.ml_correlations if c.get("prediction_id")
    }
    total_preds = len(bundle.ml_predictions)
    high_cnt = sum(1 for p in bundle.ml_predictions if p["anomaly_classification"] == "high_anomaly_score")
    unusual_cnt = sum(1 for p in bundle.ml_predictions if p["anomaly_classification"] == "unusual_pattern")
    normal_cnt = sum(1 for p in bundle.ml_predictions if p["anomaly_classification"] == "normal_pattern")
    insuff_cnt = sum(
        1
        for p in bundle.ml_predictions
        if p["anomaly_classification"] in ("insufficient_feature_coverage", "prediction_error")
    )

    focus_set = {pid.strip() for pid in (focus_prediction_ids or []) if pid and pid.strip()}
    ordered = sorted(
        bundle.ml_predictions,
        key=lambda p: (
            0 if p["prediction_id"] in focus_set else 1,
            0 if p["anomaly_classification"] == "high_anomaly_score" else (
                1 if p["anomaly_classification"] == "unusual_pattern" else 2
            ),
            p["anomaly_rank"] if p["anomaly_rank"] is not None else 999999,
        ),
    )

    interpreted: List[MLRecordInterpretation] = []
    for p in ordered[:max_items]:
        pid = p["prediction_id"]
        expl = expl_by_pred.get(pid, {})
        corr = corr_by_pred.get(pid)

        unusual_feats = list(expl.get("unusual_features") or p.get("feature_contributions") or [])[:5]
        baseline_comp = list(expl.get("baseline_comparison") or [])[:5]
        perturb = list(expl.get("perturbation_sensitivity") or [])[:5]

        corr_status = corr["correlation_type"] if corr else (
            "linked_to_ntfs_finding" if p.get("related_ntfs_finding_ids") else "ml_indicator_only"
        )
        corr_summary = (
            corr["summary"]
            if corr
            else (
                f"Linked to NTFS finding(s) {', '.join(p['related_ntfs_finding_ids'])}."
                if p.get("related_ntfs_finding_ids")
                else "No deterministic NTFS or time-anchor rule finding is directly linked; treat as an advisory ML outlier."
            )
        )

        rec_alts = [
            "Rare but legitimate administrative activity (e.g., OS updates, antivirus scans, backup restores) can produce atypical temporal clusters.",
            "Small training sample sizes or sparse artifact coverage increase Isolation Forest score variance.",
        ]
        if p.get("missing_feature_count", 0) > 0:
            rec_alts.append(
                f"{p['missing_feature_count']} missing feature(s) required imputation/exclusion, which can elevate isolation sensitivity."
            )

        rec_limits = [
            "Unsupervised anomaly detection measures deviation from the case dataset, not malicious intent.",
            f"Feature coverage for this record is {p['feature_coverage_ratio'] * 100:.1f}% ({p['missing_feature_count']} missing feature(s)).",
        ]
        if corr and corr.get("limitations"):
            rec_limits.append(corr["limitations"])

        interpreted.append(
            MLRecordInterpretation(
                prediction_id=pid,
                model_id=p["model_id"],
                model_version=p["model_version"],
                object_name=p["object_name"] or p["record_key"],
                source_artifact=p["source_artifact"],
                observed_timestamp_utc=p["observed_timestamp_utc"],
                anomaly_score=p["anomaly_score"],
                raw_decision_score=p["raw_decision_score"],
                anomaly_rank=p["anomaly_rank"],
                anomaly_classification=p["anomaly_classification"],
                feature_coverage_ratio=p["feature_coverage_ratio"],
                missing_feature_count=p["missing_feature_count"],
                score_meaning=_describe_score(
                    p["anomaly_score"], p["anomaly_rank"], total_preds, p["anomaly_classification"]
                ),
                top_unusual_features=unusual_feats,
                baseline_comparisons=baseline_comp,
                perturbation_highlights=perturb,
                related_event_ids=list(p.get("related_event_ids") or []),
                related_ntfs_finding_ids=list(p.get("related_ntfs_finding_ids") or []),
                related_anchor_ids=list(p.get("related_anchor_ids") or []),
                correlation_status=corr_status,
                correlation_summary=corr_summary,
                alternative_explanations=rec_alts,
                limitations=rec_limits,
                review_status=p["review_status"],
            )
        )

    model_limits = [
        "Isolation Forest is an unsupervised anomaly detector; anomaly scores are NOT calibrated probabilities of tampering.",
        "Training on a single investigation's events reflects local baseline norms; pervasive tampering could shift the baseline.",
    ]
    if active_model and int(active_model.get("training_sample_count") or 0) < 30:
        model_limits.append(
            f"Active model {active_model['model_id']} was trained on only {active_model['training_sample_count']} samples, "
            "which reduces statistical stability."
        )
    if insuff_cnt > 0:
        model_limits.append(
            f"{insuff_cnt} record(s) had insufficient feature coverage and could not be reliably scored."
        )

    return MLInterpretationSummary(
        investigation_id=bundle.investigation_id,
        has_ml_results=True,
        active_model=active_model,
        total_predictions_loaded=total_preds,
        high_anomaly_count=high_cnt,
        unusual_pattern_count=unusual_cnt,
        normal_pattern_count=normal_cnt,
        insufficient_coverage_count=insuff_cnt,
        methodology_explanation=methodology,
        interpreted_predictions=interpreted,
        model_limitations=model_limits,
        alternative_explanations=[
            "Benign operational bursts (software deployment, indexing, scheduled tasks, archive extraction).",
            "Time-zone or clock-synchronization shifts causing abrupt inter-event intervals.",
            "Incomplete artifact ingestion (e.g., missing USN Journal or EVTX logs) reducing feature completeness.",
        ],
    )
