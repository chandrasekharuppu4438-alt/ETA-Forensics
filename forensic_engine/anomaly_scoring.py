"""Transparent Anomaly Scoring & Classification Engine (Phase 8).

Translates Isolation Forest path-length outputs into ranked, threshold-driven
forensic classifications while enforcing honest statistical boundaries:

Score Semantics & Direction:
  - `raw_decision_score` (`decision_function(x)`):
      `score_samples(x) - offset_`. Higher (positive) values indicate more
      typical observations; negative values fall below the model's contamination
      boundary.
  - `anomaly_score` (`-score_samples(x)` = Liu et al. 2008 `s(x, n)`):
      `2^(-E(h(x)) / c(n))` in `[0.0, 1.0]`. HIGHER values indicate shorter
      average isolation path lengths (stronger isolation / more unusual).
      CRITICAL: This is an unsupervised isolation index, NOT a probability of
      malicious activity, and NOT a calibrated confidence percentage.

Classifications:
  - `normal_pattern`: Adequate feature coverage and score below thresholds.
  - `unusual_pattern`: Moderate isolation above `unusual_threshold` or negative
    `raw_decision_score`.
  - `high_anomaly_score`: Strong isolation at or above `high_anomaly_threshold`.
  - `insufficient_feature_coverage`: Feature coverage ratio below
    `min_feature_coverage`; scoring is withheld so sparse records are not
    misleadingly classified as normal or anomalous.
  - `prediction_error`: Recorded when a record fails numerical scoring cleanly.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from forensic_engine.isolation_forest import TemporalIsolationForestModel
from forensic_engine.temporal_features import (
    FEATURE_SCHEMA_VERSION,
    ExtractedFeatureRecord,
)

SCORE_METHODOLOGY_DOC = (
    "Isolation Forest computes average isolation path length E(h(x)) across random "
    "partitioning trees. `anomaly_score = 2^(-E(h(x))/c(n))` lies in [0, 1] where "
    "higher values mean shorter isolation paths (more unusual relative to the training "
    "baseline). `raw_decision_score = -anomaly_score - offset_` matches scikit-learn's "
    "decision_function (negative = below contamination boundary). Neither score is a "
    "probability or proof of malicious timestamp manipulation."
)


@dataclass
class ScoringConfig:
    high_anomaly_threshold: float = 0.62
    unusual_threshold: float = 0.54
    min_feature_coverage: float = 0.35
    use_model_offset: bool = True

    def validate(self) -> None:
        if not (0.1 <= float(self.unusual_threshold) <= 0.99):
            raise ValueError("unusual_threshold must be between 0.1 and 0.99.")
        if not (0.1 <= float(self.high_anomaly_threshold) <= 0.99):
            raise ValueError("high_anomaly_threshold must be between 0.1 and 0.99.")
        if float(self.high_anomaly_threshold) < float(self.unusual_threshold):
            raise ValueError("high_anomaly_threshold must be >= unusual_threshold.")
        if not (0.0 <= float(self.min_feature_coverage) <= 1.0):
            raise ValueError("min_feature_coverage must be between 0.0 and 1.0.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "high_anomaly_threshold": float(self.high_anomaly_threshold),
            "unusual_threshold": float(self.unusual_threshold),
            "min_feature_coverage": float(self.min_feature_coverage),
            "use_model_offset": bool(self.use_model_offset),
            "score_methodology": SCORE_METHODOLOGY_DOC,
        }


@dataclass
class ScoredAnomalyPrediction:
    prediction_id: str
    analysis_run_id: str
    model_id: str
    model_version: str
    record_key: str
    primary_event_id: str
    observed_timestamp_utc: str
    source_artifact: str
    object_name: str
    anomaly_score: Optional[float]
    raw_decision_score: Optional[float]
    anomaly_rank: Optional[int]
    anomaly_classification: str
    feature_coverage_ratio: float
    missing_feature_count: int
    feature_contributions_or_proxies: List[Dict[str, Any]] = field(default_factory=list)
    related_event_ids: List[str] = field(default_factory=list)
    related_evidence_ids: List[str] = field(default_factory=list)
    related_anchor_ids: List[str] = field(default_factory=list)
    related_boundary_ids: List[str] = field(default_factory=list)
    related_ntfs_finding_ids: List[str] = field(default_factory=list)
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prediction_id": self.prediction_id,
            "analysis_run_id": self.analysis_run_id,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "record_key": self.record_key,
            "primary_event_id": self.primary_event_id,
            "observed_timestamp_utc": self.observed_timestamp_utc,
            "source_artifact": self.source_artifact,
            "object_name": self.object_name,
            "anomaly_score": self.anomaly_score,
            "raw_decision_score": self.raw_decision_score,
            "anomaly_rank": self.anomaly_rank,
            "anomaly_classification": self.anomaly_classification,
            "feature_coverage_ratio": round(self.feature_coverage_ratio, 4),
            "missing_feature_count": self.missing_feature_count,
            "feature_contributions_or_proxies": self.feature_contributions_or_proxies,
            "related_event_ids": self.related_event_ids,
            "related_evidence_ids": self.related_evidence_ids,
            "related_anchor_ids": self.related_anchor_ids,
            "related_boundary_ids": self.related_boundary_ids,
            "related_ntfs_finding_ids": self.related_ntfs_finding_ids,
            "error_message": self.error_message,
        }


def _generate_prediction_id() -> str:
    return f"MLPR-{secrets.token_hex(4).upper()}"


def score_and_classify_records(
    model: TemporalIsolationForestModel,
    records: Sequence[ExtractedFeatureRecord],
    analysis_run_id: str,
    scoring_config: Optional[ScoringConfig] = None,
    feature_schema_version: str = FEATURE_SCHEMA_VERSION,
    available_feature_names: Optional[Sequence[str]] = None,
) -> List[ScoredAnomalyPrediction]:
    """Scores extracted records using the trained Isolation Forest and assigns transparent classifications."""
    cfg = scoring_config or ScoringConfig()
    cfg.validate()

    if available_feature_names is not None:
        model.assert_compatible(feature_schema_version, available_feature_names)

    results: List[ScoredAnomalyPrediction] = []
    for rec in records:
        pred_id = _generate_prediction_id()
        if rec.feature_coverage_ratio < cfg.min_feature_coverage:
            results.append(
                ScoredAnomalyPrediction(
                    prediction_id=pred_id,
                    analysis_run_id=analysis_run_id,
                    model_id=model.model_id,
                    model_version=model.model_version,
                    record_key=rec.record_key,
                    primary_event_id=rec.primary_event_id,
                    observed_timestamp_utc=rec.observed_timestamp_utc,
                    source_artifact=rec.source_artifact,
                    object_name=rec.object_name,
                    anomaly_score=None,
                    raw_decision_score=None,
                    anomaly_rank=None,
                    anomaly_classification="insufficient_feature_coverage",
                    feature_coverage_ratio=rec.feature_coverage_ratio,
                    missing_feature_count=rec.missing_feature_count,
                    related_event_ids=list(rec.related_event_ids),
                    related_evidence_ids=list(rec.related_evidence_ids),
                    related_anchor_ids=list(rec.related_anchor_ids),
                    related_boundary_ids=list(rec.related_boundary_ids),
                    related_ntfs_finding_ids=list(rec.related_ntfs_finding_ids),
                )
            )
            continue

        try:
            transformed = model.preprocessor.transform_single(rec.raw_features)
            scored = model.score_row(transformed)
            anom_score = float(scored["anomaly_score"])
            raw_dec = float(scored["raw_decision_score"])

            if cfg.use_model_offset:
                model_unusual_cutoff = max(0.50, -float(model.offset_))
                model_high_cutoff = max(cfg.high_anomaly_threshold, model_unusual_cutoff + 0.04)
                if anom_score >= model_high_cutoff or raw_dec <= -0.06:
                    classification = "high_anomaly_score"
                elif raw_dec < 0.0 or anom_score >= model_unusual_cutoff:
                    classification = "unusual_pattern"
                else:
                    classification = "normal_pattern"
            else:
                if anom_score >= cfg.high_anomaly_threshold:
                    classification = "high_anomaly_score"
                elif anom_score >= cfg.unusual_threshold:
                    classification = "unusual_pattern"
                else:
                    classification = "normal_pattern"

            results.append(
                ScoredAnomalyPrediction(
                    prediction_id=pred_id,
                    analysis_run_id=analysis_run_id,
                    model_id=model.model_id,
                    model_version=model.model_version,
                    record_key=rec.record_key,
                    primary_event_id=rec.primary_event_id,
                    observed_timestamp_utc=rec.observed_timestamp_utc,
                    source_artifact=rec.source_artifact,
                    object_name=rec.object_name,
                    anomaly_score=anom_score,
                    raw_decision_score=raw_dec,
                    anomaly_rank=None,
                    anomaly_classification=classification,
                    feature_coverage_ratio=rec.feature_coverage_ratio,
                    missing_feature_count=rec.missing_feature_count,
                    related_event_ids=list(rec.related_event_ids),
                    related_evidence_ids=list(rec.related_evidence_ids),
                    related_anchor_ids=list(rec.related_anchor_ids),
                    related_boundary_ids=list(rec.related_boundary_ids),
                    related_ntfs_finding_ids=list(rec.related_ntfs_finding_ids),
                )
            )
        except Exception as exc:
            results.append(
                ScoredAnomalyPrediction(
                    prediction_id=pred_id,
                    analysis_run_id=analysis_run_id,
                    model_id=model.model_id,
                    model_version=model.model_version,
                    record_key=rec.record_key,
                    primary_event_id=rec.primary_event_id,
                    observed_timestamp_utc=rec.observed_timestamp_utc,
                    source_artifact=rec.source_artifact,
                    object_name=rec.object_name,
                    anomaly_score=None,
                    raw_decision_score=None,
                    anomaly_rank=None,
                    anomaly_classification="prediction_error",
                    feature_coverage_ratio=rec.feature_coverage_ratio,
                    missing_feature_count=rec.missing_feature_count,
                    related_event_ids=list(rec.related_event_ids),
                    related_evidence_ids=list(rec.related_evidence_ids),
                    related_anchor_ids=list(rec.related_anchor_ids),
                    related_boundary_ids=list(rec.related_boundary_ids),
                    related_ntfs_finding_ids=list(rec.related_ntfs_finding_ids),
                    error_message=str(exc),
                )
            )

    # Assign deterministic anomaly ranks (1 = highest anomaly_score among scored records)
    scorable = [p for p in results if p.anomaly_score is not None]
    scorable.sort(key=lambda p: (-float(p.anomaly_score or 0.0), p.record_key))
    for rank_idx, pred in enumerate(scorable, start=1):
        pred.anomaly_rank = rank_idx

    return results
