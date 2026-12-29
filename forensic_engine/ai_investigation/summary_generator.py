"""Phase 11 Evidence-Grounded Investigation Summary Generator.

Synthesizes a structured, auditable, strictly evidence-grounded summary of an
investigation across Phases 2–10:
  - Case overview & status
  - Evidence inventory & SHA-256 verification status
  - Phase 4 extraction summary
  - Phase 5 time-anchor & clock-offset findings
  - Phase 6 windowed clock behavior & boundaries
  - Phase 7 NTFS detection findings & correlations
  - Phase 8 Isolation Forest ML anomalies (clearly labeled advisory)
  - Phase 9 unified forensic timeline status
  - Important cross-artifact correlations & contradictory evidence
  - Evidence gaps & outstanding investigator reviews

Explicitly separates completed vs. pending modules and NEVER marks an
investigation as automatically resolved or legally conclusive.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from forensic_engine.ai_investigation.context_builder import InvestigationContextBundle
from forensic_engine.ai_investigation.evidence_correlator import EvidenceCorrelationReport
from forensic_engine.ai_investigation.evidence_gap_analyzer import EvidenceGapReport
from forensic_engine.ai_investigation.ml_interpreter import MLInterpretationSummary


@dataclass
class InvestigationSummaryPayload:
    """Complete evidence-grounded investigation summary artifact."""

    investigation_id: str
    overview: Dict[str, Any] = field(default_factory=dict)
    completed_modules: List[str] = field(default_factory=list)
    pending_modules: List[str] = field(default_factory=list)
    summary_sections: Dict[str, Any] = field(default_factory=dict)
    source_record_ids: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    model_used: str = "local_deterministic_aggregator"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "overview": self.overview,
            "completed_modules": self.completed_modules,
            "pending_modules": self.pending_modules,
            "summary_sections": self.summary_sections,
            "source_record_ids": self.source_record_ids,
            "limitations": self.limitations,
            "model_used": self.model_used,
        }


def generate_investigation_summary(
    bundle: InvestigationContextBundle,
    correlation: EvidenceCorrelationReport,
    ml_summary: MLInterpretationSummary,
    gap_report: EvidenceGapReport,
) -> InvestigationSummaryPayload:
    """Generates a comprehensive, strictly database-grounded investigation summary."""
    completed: List[str] = []
    pending: List[str] = []
    for mod_key, info in bundle.module_completion.items():
        label = str(info.get("label") or mod_key)
        if info.get("completed"):
            completed.append(label)
        else:
            pending.append(label)

    total_events = sum(bundle.event_counts_by_artifact.values())
    verified_ev = sum(1 for e in bundle.evidence_inventory if e["verification_status"] == "verified")
    failed_ev = sum(1 for e in bundle.evidence_inventory if e["verification_status"] in ("failed", "missing"))
    dup_ev = sum(1 for e in bundle.evidence_inventory if e.get("is_duplicate"))

    pending_ntfs_reviews = [
        f["finding_id"] for f in bundle.ntfs_findings if f["review_status"] == "pending_review"
    ]
    accepted_ntfs = [
        f["finding_id"] for f in bundle.ntfs_findings if f["review_status"] == "accepted_indicator"
    ]
    rejected_ntfs = [
        f["finding_id"] for f in bundle.ntfs_findings if f["review_status"] == "rejected_indicator"
    ]
    pending_ml_reviews = [
        p["prediction_id"]
        for p in bundle.ml_predictions
        if p["anomaly_classification"] in ("high_anomaly_score", "unusual_pattern")
        and p["review_status"] == "pending_review"
    ]

    latest_est = bundle.clock_offset_estimates[0] if bundle.clock_offset_estimates else None
    latest_temp = bundle.temporal_runs[0] if bundle.temporal_runs else None

    overview = {
        "investigation_id": bundle.investigation_id,
        "case_title": bundle.investigation["case_title"],
        "investigator_name": bundle.investigation["investigator_name"],
        "case_type": bundle.investigation["case_type"],
        "investigation_status": bundle.investigation["investigation_status"],
        "created_at": bundle.investigation["created_at"],
        "updated_at": bundle.investigation["updated_at"],
        "auto_resolution_status": "requires_human_investigator_determination",
        "metrics": {
            "evidence_files": len(bundle.evidence_inventory),
            "verified_evidence_files": verified_ev,
            "integrity_failures": failed_ev,
            "extracted_events": total_events,
            "time_anchors": len(bundle.time_anchors),
            "temporal_boundaries": len(bundle.temporal_boundaries),
            "temporal_anomalies": len(bundle.temporal_anomalies),
            "ntfs_findings": len(bundle.ntfs_findings),
            "ml_flagged_predictions": ml_summary.high_anomaly_count + ml_summary.unusual_pattern_count,
            "timeline_events": bundle.timeline_snapshot["event_count"] if bundle.timeline_snapshot else 0,
            "supporting_correlations": len(correlation.supporting_relationships),
            "contradictions": len(correlation.contradictions),
            "evidence_gaps": len(gap_report.gaps),
            "pending_reviews": len(pending_ntfs_reviews) + len(pending_ml_reviews),
        },
    }

    summary_sections = {
        "evidence_inventory_and_integrity": {
            "title": "Evidence Inventory & SHA-256 Custody Status",
            "total_files": len(bundle.evidence_inventory),
            "verified_files": verified_ev,
            "failed_or_missing_files": failed_ev,
            "duplicate_files": dup_ev,
            "verification_records": len(bundle.verifications),
            "files": [
                {
                    "evidence_id": e["evidence_id"],
                    "original_filename": e["original_filename"],
                    "evidence_category": e["evidence_category"],
                    "sha256_prefix": e["sha256_hash"][:16],
                    "verification_status": e["verification_status"],
                    "is_read_only": e["is_read_only"],
                    "is_duplicate": e["is_duplicate"],
                }
                for e in bundle.evidence_inventory[:20]
            ],
        },
        "extraction_summary": {
            "title": "Phase 4 Artifact Extraction Summary",
            "total_events": total_events,
            "counts_by_artifact": bundle.event_counts_by_artifact,
            "missing_timestamp_events": bundle.missing_timestamp_event_count,
            "extraction_runs_count": len(bundle.extraction_runs),
        },
        "time_anchor_and_clock_behavior": {
            "title": "Phase 5 & Phase 6 Time-Anchor & Clock Behavior",
            "anchor_count": len(bundle.time_anchors),
            "external_anchor_count": sum(
                1
                for a in bundle.time_anchors
                if a.get("anchor_scope") in ("remote", "manual_reference", "external")
            ),
            "latest_offset_estimate": latest_est,
            "latest_temporal_run": latest_temp,
            "boundary_count": len(bundle.temporal_boundaries),
            "segment_count": len(bundle.clock_model_segments),
            "temporal_anomaly_count": len(bundle.temporal_anomalies),
        },
        "ntfs_detection_summary": {
            "title": "Phase 7 NTFS Manipulation Detection Summary",
            "executed": len(bundle.ntfs_runs) > 0,
            "total_findings": len(bundle.ntfs_findings),
            "correlations_count": len(bundle.ntfs_correlations),
            "accepted_count": len(accepted_ntfs),
            "rejected_count": len(rejected_ntfs),
            "pending_review_count": len(pending_ntfs_reviews),
            "top_findings": [
                {
                    "finding_id": f["finding_id"],
                    "rule_id": f["rule_id"],
                    "classification": f["classification"],
                    "severity": f["severity"],
                    "file_name": f["file_name"],
                    "review_status": f["review_status"],
                    "summary": f["summary"],
                }
                for f in bundle.ntfs_findings[:10]
            ],
        },
        "ml_anomaly_summary": {
            "title": "Phase 8 Isolation Forest ML Screening (Advisory)",
            "executed": ml_summary.has_ml_results,
            "active_model_id": ml_summary.active_model["model_id"] if ml_summary.active_model else None,
            "total_predictions": ml_summary.total_predictions_loaded,
            "high_anomaly_count": ml_summary.high_anomaly_count,
            "unusual_pattern_count": ml_summary.unusual_pattern_count,
            "normal_pattern_count": ml_summary.normal_pattern_count,
            "note": "Isolation Forest anomaly scores measure statistical rarity, not probability of tampering.",
        },
        "timeline_summary": {
            "title": "Phase 9 Unified Forensic Timeline",
            "built": bundle.timeline_snapshot is not None,
            "snapshot": bundle.timeline_snapshot,
        },
        "correlations_and_contradictions": {
            "title": "Cross-Artifact Correlations & Contradictory Evidence",
            "supporting_count": len(correlation.supporting_relationships),
            "contradiction_count": len(correlation.contradictions),
            "duplicate_suppressed_count": len(correlation.duplicate_suppressions),
            "top_supporting": [r.summary for r in correlation.supporting_relationships[:8]],
            "top_contradictions": [c.summary for c in correlation.contradictions[:8]],
            "independent_clusters": correlation.independent_source_clusters[:6],
        },
        "evidence_gaps_and_missing_artifacts": {
            "title": "Evidence Gaps & Missing Artifacts",
            "artifact_coverage": gap_report.artifact_coverage,
            "high_priority_count": gap_report.high_priority_count,
            "medium_priority_count": gap_report.medium_priority_count,
            "low_priority_count": gap_report.low_priority_count,
            "gaps": [g.to_dict() for g in gap_report.gaps[:10]],
        },
        "outstanding_investigator_reviews": {
            "title": "Outstanding Human Investigator Reviews",
            "pending_ntfs_finding_ids": pending_ntfs_reviews[:15],
            "pending_ml_prediction_ids": pending_ml_reviews[:15],
            "total_pending": len(pending_ntfs_reviews) + len(pending_ml_reviews),
            "policy_notice": (
                "ETA-Forensics never marks an investigation as automatically resolved. "
                "Human forensic examiner review is required for all automated findings and AI summaries."
            ),
        },
    }

    source_ids = sorted(
        rid for rid in bundle.valid_source_record_ids if rid and rid != bundle.investigation_id
    )[:120]

    limitations = [
        "This summary aggregates only records currently persisted in SQLite for this investigation.",
        "Pending modules have not been executed and their absence does not imply absence of forensic activity.",
        "Automated indicators, ML anomaly scores, and AI summaries are advisory and do not constitute legal proof.",
    ]
    if failed_ev > 0:
        limitations.append(
            f"CRITICAL: {failed_ev} evidence file(s) failed SHA-256 verification; review integrity before relying on derived findings."
        )

    return InvestigationSummaryPayload(
        investigation_id=bundle.investigation_id,
        overview=overview,
        completed_modules=completed,
        pending_modules=pending,
        summary_sections=summary_sections,
        source_record_ids=source_ids,
        limitations=limitations,
    )
