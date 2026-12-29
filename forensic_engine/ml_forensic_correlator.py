"""Cross-Module ML & Forensic Correlation Engine (Phase 8).

Correlates Phase 8 Isolation Forest outputs with:
  - Phase 4 normalized events
  - Phase 5 validated time anchors
  - Phase 6 temporal windows and temporal boundaries
  - Phase 7 NTFS rule findings

Correlation Categories (exact 6 required):
  1. `ml_supported_by_ntfs`
  2. `ml_supported_by_clock_behavior`
  3. `ml_without_rule_support`
  4. `rule_not_detected_by_ml`
  5. `conflicting_evidence`
  6. `insufficient_coverage`

Forensic Discipline:
  - Duplicate records are deduplicated and NEVER counted as independent evidence.
  - Severity is NEVER auto-escalated merely because multiple systems flagged the
    same underlying record.
  - ML classifications and Phase 7 rule-based classifications are kept strictly
    separate.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

from forensic_engine.anomaly_scoring import ScoredAnomalyPrediction
from forensic_engine.temporal_features import ExtractedFeatureRecord

ANOMALOUS_ML_CLASSES = frozenset({"unusual_pattern", "high_anomaly_score"})
SUSPICIOUS_NTFS_CLASSES = frozenset(
    {
        "suspicious_timestamp_pattern",
        "strong_cross_artifact_indicator",
        "moderate_manipulation_indicator",
        "strong_manipulation_indicator",
    }
)
BENIGN_NTFS_CLASSES = frozenset({"no_anomaly_detected", "benign_or_normal_ntfs_behavior"})


@dataclass
class CrossModuleCorrelationItem:
    correlation_id: str
    run_id: str
    prediction_id: Optional[str]
    correlation_type: str
    ml_classification: str
    rule_classification: str
    related_event_ids: List[str] = field(default_factory=list)
    related_anchor_ids: List[str] = field(default_factory=list)
    related_boundary_ids: List[str] = field(default_factory=list)
    related_ntfs_finding_ids: List[str] = field(default_factory=list)
    independent_evidence_count: int = 0
    summary: str = ""
    limitations: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "run_id": self.run_id,
            "prediction_id": self.prediction_id,
            "correlation_type": self.correlation_type,
            "ml_classification": self.ml_classification,
            "rule_classification": self.rule_classification,
            "related_event_ids": self.related_event_ids,
            "related_anchor_ids": self.related_anchor_ids,
            "related_boundary_ids": self.related_boundary_ids,
            "related_ntfs_finding_ids": self.related_ntfs_finding_ids,
            "independent_evidence_count": self.independent_evidence_count,
            "summary": self.summary,
            "limitations": self.limitations,
        }


def _gen_corr_id() -> str:
    return f"MLCR-{secrets.token_hex(4).upper()}"


def _parse_id_list(val: Any) -> List[str]:
    if isinstance(val, list):
        return [str(x) for x in val if x]
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            return [str(x) for x in parsed if x] if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            return []
    return []


def correlate_ml_with_forensics(
    run_id: str,
    predictions: Sequence[ScoredAnomalyPrediction],
    feature_records: Sequence[ExtractedFeatureRecord],
    ntfs_findings: Optional[Sequence[Dict[str, Any]]] = None,
    time_anchors: Optional[Sequence[Dict[str, Any]]] = None,
    temporal_boundaries: Optional[Sequence[Dict[str, Any]]] = None,
) -> List[CrossModuleCorrelationItem]:
    """Correlates ML anomaly predictions with Phase 5–7 forensic outputs without auto-escalating severity."""
    findings = list(ntfs_findings or [])
    anchors = list(time_anchors or [])
    boundaries = list(temporal_boundaries or [])

    record_by_key = {r.record_key: r for r in feature_records}
    finding_by_id = {str(f.get("finding_id") or ""): f for f in findings if f.get("finding_id")}
    anchor_by_id = {str(a.get("anchor_id") or ""): a for a in anchors if a.get("anchor_id")}
    boundary_by_id = {str(b.get("boundary_id") or ""): b for b in boundaries if b.get("boundary_id")}

    correlations: List[CrossModuleCorrelationItem] = []
    covered_finding_ids: Set[str] = set()
    seen_dedup_keys: Set[str] = set()

    for pred in predictions:
        rec = record_by_key.get(pred.record_key)
        # Deduplicate per unique primary_event_id + classification so duplicate rows aren't double-counted
        dedup_key = f"{pred.primary_event_id}::{pred.anomaly_classification}"
        if dedup_key in seen_dedup_keys:
            continue
        seen_dedup_keys.add(dedup_key)

        linked_fids = sorted(set(pred.related_ntfs_finding_ids))
        linked_findings = [finding_by_id[fid] for fid in linked_fids if fid in finding_by_id]
        suspicious_findings = [
            f for f in linked_findings if str(f.get("classification") or "") in SUSPICIOUS_NTFS_CLASSES
        ]
        benign_findings = [
            f for f in linked_findings if str(f.get("classification") or "") in BENIGN_NTFS_CLASSES
        ]

        linked_aids = sorted(set(pred.related_anchor_ids))
        linked_bids = sorted(set(pred.related_boundary_ids))
        linked_anchors = [anchor_by_id[aid] for aid in linked_aids if aid in anchor_by_id]
        linked_boundaries = [boundary_by_id[bid] for bid in linked_bids if bid in boundary_by_id]

        has_clock_context = bool(linked_boundaries) or any(
            abs(float(a.get("calculated_offset_seconds") or a.get("clock_skew_seconds") or 0.0)) >= 30.0
            for a in linked_anchors
        )
        has_anchor_conflict = False
        if rec is not None and (rec.raw_features.get("conflicting_reference_count") or 0.0) >= 1.0:
            has_anchor_conflict = True

        # Independent evidence sources (deduplicated evidence_ids + distinct artifact modules)
        independent_ev_ids = sorted(set(pred.related_evidence_ids))
        independent_count = len(independent_ev_ids) if independent_ev_ids else (1 if pred.primary_event_id else 0)

        # Case 1: Insufficient coverage
        if pred.anomaly_classification == "insufficient_feature_coverage":
            correlations.append(
                CrossModuleCorrelationItem(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    prediction_id=pred.prediction_id,
                    correlation_type="insufficient_coverage",
                    ml_classification=pred.anomaly_classification,
                    rule_classification=(
                        str(suspicious_findings[0].get("classification"))
                        if suspicious_findings
                        else "none"
                    ),
                    related_event_ids=sorted(set(pred.related_event_ids)),
                    related_anchor_ids=linked_aids,
                    related_boundary_ids=linked_bids,
                    related_ntfs_finding_ids=linked_fids,
                    independent_evidence_count=independent_count,
                    summary=(
                        f"Record '{pred.object_name or pred.primary_event_id}' had insufficient feature "
                        f"coverage ({round(pred.feature_coverage_ratio * 100.0, 1)}%); ML correlation withheld."
                    ),
                    limitations="Additional parsed artifacts or time anchors are required before cross-module correlation.",
                )
            )
            continue

        is_ml_anom = pred.anomaly_classification in ANOMALOUS_ML_CLASSES
        if not is_ml_anom:
            # Record normal ML prediction only if it conflicts with a suspicious Phase 7 finding
            if suspicious_findings:
                for sf in suspicious_findings:
                    covered_finding_ids.add(str(sf.get("finding_id")))
                correlations.append(
                    CrossModuleCorrelationItem(
                        correlation_id=_gen_corr_id(),
                        run_id=run_id,
                        prediction_id=pred.prediction_id,
                        correlation_type="rule_not_detected_by_ml",
                        ml_classification=pred.anomaly_classification,
                        rule_classification=str(suspicious_findings[0].get("classification")),
                        related_event_ids=sorted(set(pred.related_event_ids)),
                        related_anchor_ids=linked_aids,
                        related_boundary_ids=linked_bids,
                        related_ntfs_finding_ids=[str(f.get("finding_id")) for f in suspicious_findings],
                        independent_evidence_count=independent_count,
                        summary=(
                            f"Phase 7 rule(s) flagged '{pred.object_name or pred.primary_event_id}' as "
                            f"'{suspicious_findings[0].get('classification')}', whereas Isolation Forest scored "
                            f"it as '{pred.anomaly_classification}' (score={pred.anomaly_score})."
                        ),
                        limitations=(
                            "Unsupervised models depend on training-set rarity; deterministic rule indicators "
                            "must still be reviewed even when ML assigns a normal score."
                        ),
                    )
                )
            continue

        # ML flagged this record as anomalous (`unusual_pattern` or `high_anomaly_score`)
        for sf in suspicious_findings:
            covered_finding_ids.add(str(sf.get("finding_id")))

        if has_anchor_conflict or (benign_findings and not suspicious_findings):
            correlations.append(
                CrossModuleCorrelationItem(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    prediction_id=pred.prediction_id,
                    correlation_type="conflicting_evidence",
                    ml_classification=pred.anomaly_classification,
                    rule_classification=(
                        str(benign_findings[0].get("classification"))
                        if benign_findings
                        else "conflicting_time_anchors"
                    ),
                    related_event_ids=sorted(set(pred.related_event_ids)),
                    related_anchor_ids=linked_aids,
                    related_boundary_ids=linked_bids,
                    related_ntfs_finding_ids=linked_fids,
                    independent_evidence_count=independent_count,
                    summary=(
                        f"Conflicting cross-module signals for '{pred.object_name or pred.primary_event_id}': "
                        f"ML classified '{pred.anomaly_classification}' (score={pred.anomaly_score}) while "
                        f"{'conflicting external time anchors were detected' if has_anchor_conflict else 'Phase 7 NTFS rules classified the pattern as benign/normal'}."
                    ),
                    limitations="Conflicting indicators require manual examiner reconciliation and cannot be resolved automatically.",
                )
            )
        elif suspicious_findings:
            correlations.append(
                CrossModuleCorrelationItem(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    prediction_id=pred.prediction_id,
                    correlation_type="ml_supported_by_ntfs",
                    ml_classification=pred.anomaly_classification,
                    rule_classification=str(suspicious_findings[0].get("classification")),
                    related_event_ids=sorted(set(pred.related_event_ids)),
                    related_anchor_ids=linked_aids,
                    related_boundary_ids=linked_bids,
                    related_ntfs_finding_ids=[str(f.get("finding_id")) for f in suspicious_findings],
                    independent_evidence_count=independent_count,
                    summary=(
                        f"ML anomaly '{pred.anomaly_classification}' (score={pred.anomaly_score}) aligns with "
                        f"{len(suspicious_findings)} Phase 7 NTFS rule finding(s) for '{pred.object_name or pred.primary_event_id}'. "
                        f"Classifications are kept separate without automatic severity escalation."
                    ),
                    limitations=(
                        "Alignment between ML and rule-based findings is corroborative only; both may draw "
                        "from the same underlying parsed CSV evidence and do not independently prove intent."
                    ),
                )
            )
        elif has_clock_context:
            correlations.append(
                CrossModuleCorrelationItem(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    prediction_id=pred.prediction_id,
                    correlation_type="ml_supported_by_clock_behavior",
                    ml_classification=pred.anomaly_classification,
                    rule_classification="clock_offset_or_boundary_context",
                    related_event_ids=sorted(set(pred.related_event_ids)),
                    related_anchor_ids=linked_aids,
                    related_boundary_ids=linked_bids,
                    related_ntfs_finding_ids=linked_fids,
                    independent_evidence_count=independent_count,
                    summary=(
                        f"ML anomaly '{pred.anomaly_classification}' (score={pred.anomaly_score}) coincides with "
                        f"Phase 5/6 clock-offset or temporal-boundary activity ({len(linked_boundaries)} boundary/boundaries, "
                        f"{len(linked_anchors)} anchor(s))."
                    ),
                    limitations="System clock drift or administrative time changes may explain the unusual temporal features.",
                )
            )
        else:
            correlations.append(
                CrossModuleCorrelationItem(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    prediction_id=pred.prediction_id,
                    correlation_type="ml_without_rule_support",
                    ml_classification=pred.anomaly_classification,
                    rule_classification="none",
                    related_event_ids=sorted(set(pred.related_event_ids)),
                    related_anchor_ids=linked_aids,
                    related_boundary_ids=linked_bids,
                    related_ntfs_finding_ids=[],
                    independent_evidence_count=independent_count,
                    summary=(
                        f"ML flagged '{pred.object_name or pred.primary_event_id}' as '{pred.anomaly_classification}' "
                        f"(score={pred.anomaly_score}) without corroborating Phase 7 NTFS rules or Phase 6 boundaries."
                    ),
                    limitations="Unsupported ML outliers frequently represent rare legitimate user/system behavior; inspect raw artifacts.",
                )
            )

    # Also surface any suspicious Phase 7 NTFS findings not yet linked to any scored prediction
    for fnd in findings:
        fid = str(fnd.get("finding_id") or "")
        cls_val = str(fnd.get("classification") or "")
        if not fid or fid in covered_finding_ids or cls_val not in SUSPICIOUS_NTFS_CLASSES:
            continue
        ev_ids = _parse_id_list(fnd.get("supporting_event_ids") or fnd.get("supporting_event_ids_json"))
        correlations.append(
            CrossModuleCorrelationItem(
                correlation_id=_gen_corr_id(),
                run_id=run_id,
                prediction_id=None,
                correlation_type="rule_not_detected_by_ml",
                ml_classification="not_detected",
                rule_classification=cls_val,
                related_event_ids=sorted(set(ev_ids)),
                related_anchor_ids=[],
                related_boundary_ids=[],
                related_ntfs_finding_ids=[fid],
                independent_evidence_count=1 if fnd.get("evidence_id") else 0,
                summary=(
                    f"Phase 7 rule {fnd.get('rule_id')} flagged '{fnd.get('file_name') or fid}' as "
                    f"'{cls_val}' without a corresponding ML anomaly flag."
                ),
                limitations="Rule-based forensic indicators remain valid for investigator review even when not isolated by ML.",
            )
        )

    return correlations
