"""Phase 11 Structured 10-Part Forensic Explanation & Temporal Interpretation Engine.

Builds transparent, evidence-grounded 10-section structured forensic reasoning:
  A. Directly Observed Evidence
  B. Supporting Correlated Evidence
  C. Contradictory Evidence or Inconsistencies
  D. Temporal Context (anchors, clock offset, drift, boundaries, observed vs. estimated UTC)
  E. NTFS Context ($SI vs. $FN, USN Journal, $LogFile)
  F. ML Context (Isolation Forest score, rank, unusual features, perturbation sensitivity)
  G. Alternative Explanations
  H. Evidence Gaps & Missing Artifacts
  I. Confidence & Uncertainty Assessment
  J. Evidence-Grounded Preliminary Conclusion

Also provides `build_temporal_interpretation(bundle)` for the dedicated Temporal
Interpretation panel in React and Streamlit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from forensic_engine.ai_investigation.context_builder import InvestigationContextBundle
from forensic_engine.ai_investigation.evidence_correlator import EvidenceCorrelationReport
from forensic_engine.ai_investigation.evidence_gap_analyzer import EvidenceGapReport
from forensic_engine.ai_investigation.ml_interpreter import MLInterpretationSummary
from forensic_engine.ai_investigation.query_classifier import QuestionClassification


@dataclass
class StructuredForensicExplanation:
    """10-part deterministic, provenance-backed forensic explanation."""

    investigation_id: str
    question: str
    question_category: str
    insufficient_evidence: bool
    insufficient_reason: str
    sections: Dict[str, Any] = field(default_factory=dict)
    referenced_record_ids: List[str] = field(default_factory=list)
    evidence_refs: List[Dict[str, Any]] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "question": self.question,
            "question_category": self.question_category,
            "insufficient_evidence": self.insufficient_evidence,
            "insufficient_reason": self.insufficient_reason,
            "sections": self.sections,
            "referenced_record_ids": self.referenced_record_ids,
            "evidence_refs": self.evidence_refs,
            "limitations": self.limitations,
        }


def build_temporal_interpretation(bundle: InvestigationContextBundle) -> Dict[str, Any]:
    """Produces a dedicated temporal interpretation comparing observed vs. estimated UTC."""
    latest_est = bundle.clock_offset_estimates[0] if bundle.clock_offset_estimates else None
    latest_run = bundle.temporal_runs[0] if bundle.temporal_runs else None

    observed_vs_estimated: List[Dict[str, Any]] = []
    for tl in bundle.timeline_events[:25]:
        if tl.get("observed_timestamp_utc") or tl.get("estimated_corrected_timestamp_utc"):
            observed_vs_estimated.append(
                {
                    "timeline_event_id": tl["timeline_event_id"],
                    "forensic_event_id": tl["forensic_event_id"],
                    "source_artifact": tl["source_artifact"],
                    "object_name": tl["object_name"],
                    "observed_timestamp_utc": tl["observed_timestamp_utc"],
                    "estimated_corrected_timestamp_utc": tl["estimated_corrected_timestamp_utc"],
                    "estimated_time_earliest_utc": tl["estimated_time_earliest_utc"],
                    "estimated_time_latest_utc": tl["estimated_time_latest_utc"],
                    "clock_offset_seconds": tl["clock_offset_seconds"],
                    "uncertainty_seconds": tl["uncertainty_seconds"],
                    "timestamp_status": tl["timestamp_status"],
                    "boundary_period_id": tl["boundary_period_id"],
                }
            )

    if not observed_vs_estimated:
        for ev in bundle.forensic_events[:15]:
            observed_vs_estimated.append(
                {
                    "timeline_event_id": None,
                    "forensic_event_id": ev["event_id"],
                    "source_artifact": ev["source_artifact"],
                    "object_name": ev["object_name"],
                    "observed_timestamp_utc": ev["normalized_timestamp_utc"],
                    "estimated_corrected_timestamp_utc": ev["estimated_utc"],
                    "estimated_time_earliest_utc": None,
                    "estimated_time_latest_utc": None,
                    "clock_offset_seconds": None,
                    "uncertainty_seconds": None,
                    "timestamp_status": "observed_only",
                    "boundary_period_id": None,
                }
            )

    summary_points: List[str] = []
    if not bundle.time_anchors:
        summary_points.append(
            "No time anchors are stored for this investigation. Observed artifact timestamps remain "
            "uncalibrated relative to true UTC."
        )
    else:
        ext_cnt = sum(
            1
            for a in bundle.time_anchors
            if a.get("anchor_scope") in ("remote", "manual_reference", "external")
        )
        summary_points.append(
            f"{len(bundle.time_anchors)} time anchor(s) recorded ({ext_cnt} external-scope, "
            f"{len(bundle.time_anchors) - ext_cnt} local-scope)."
        )
        if latest_est:
            summary_points.append(
                f"Latest clock-offset estimate ({latest_est['estimate_id']}): weighted mean "
                f"{latest_est['weighted_mean_offset_seconds']}s ± {latest_est['propagated_uncertainty_seconds']}s "
                f"(confidence={latest_est['confidence_level']}, conflicts={latest_est['has_conflicts']})."
            )

    if latest_run:
        summary_points.append(
            f"Phase 6 temporal analysis ({latest_run['run_id']}): {latest_run['supported_window_count']}/"
            f"{latest_run['window_count']} supported window(s), {latest_run['boundary_count']} boundary period(s), "
            f"{latest_run['segment_count']} piecewise clock segment(s), drift classification='{latest_run['drift_classification']}'."
        )
    else:
        summary_points.append(
            "Phase 6 windowed clock-offset and boundary analysis has not been executed yet."
        )

    caveats = [
        "Observed timestamps are immutable raw artifact records and are NEVER overwritten by estimated UTC values.",
        "Estimated corrected timestamps depend on anchor reliability, offset uncertainty bounds, and piecewise segment coverage.",
    ]
    if latest_est and latest_est.get("has_conflicts"):
        caveats.append(
            "Conflicting anchors were detected; global offset correction is unsafe—consult piecewise segments and boundary intervals."
        )
    if any(not s.get("is_supported") for s in bundle.clock_model_segments):
        caveats.append(
            "One or more clock-model segments lack anchor support; timestamps inside unsupported intervals carry elevated uncertainty."
        )

    return {
        "investigation_id": bundle.investigation_id,
        "has_anchors": len(bundle.time_anchors) > 0,
        "has_temporal_analysis": latest_run is not None,
        "anchor_count": len(bundle.time_anchors),
        "latest_offset_estimate": latest_est,
        "latest_temporal_run": latest_run,
        "temporal_boundaries": bundle.temporal_boundaries,
        "clock_model_segments": bundle.clock_model_segments,
        "temporal_anomalies": bundle.temporal_anomalies,
        "observed_vs_estimated_samples": observed_vs_estimated,
        "summary_points": summary_points,
        "caveats": caveats,
    }


def _check_insufficient_evidence(
    classification: QuestionClassification,
    bundle: InvestigationContextBundle,
) -> tuple[bool, str]:
    cat = classification.primary_category
    if cat == "general_forensic_knowledge":
        if not bundle.rag_passages:
            return (
                True,
                "No relevant passages were retrieved from the verified Phase 10 forensic knowledge base.",
            )
        return False, ""

    # Check if user asked for explicit record IDs that do not exist in this investigation
    missing_explicit = [
        rid
        for rid in classification.extracted_record_ids
        if rid not in bundle.valid_source_record_ids and not rid.upper().startswith("NTFS-")
    ]
    if missing_explicit and len(missing_explicit) == len(classification.extracted_record_ids):
        return (
            True,
            f"Requested record ID(s) ({', '.join(missing_explicit)}) were not found in investigation '{bundle.investigation_id}'.",
        )

    total_events = sum(bundle.event_counts_by_artifact.values())
    if cat == "evidence_integrity" and not bundle.evidence_inventory:
        return True, "No evidence files have been uploaded to this investigation yet."
    if cat in ("ntfs_timestamp_analysis", "usn_journal_interpretation", "logfile_interpretation"):
        has_ntfs_events = any(
            k in bundle.event_counts_by_artifact for k in ("mft", "usn_journal", "logfile")
        )
        if not bundle.ntfs_findings and not has_ntfs_events:
            return (
                True,
                "No NTFS artifacts ($MFT, $UsnJrnl, or $LogFile) or Phase 7 NTFS findings exist in this investigation.",
            )
    if cat == "ml_anomaly_explanation" and not bundle.ml_predictions:
        return True, "Phase 8 Isolation Forest anomaly detection has not produced predictions for this investigation."
    if cat in ("time_anchor_explanation", "clock_offset_explanation") and not bundle.time_anchors:
        return True, "No time anchors or clock-offset estimates are recorded for this investigation."
    if cat == "temporal_anomaly_explanation" and not bundle.temporal_anomalies and not bundle.temporal_boundaries:
        return True, "No Phase 6 temporal boundaries or temporal anomalies exist in this investigation."
    if cat == "timeline_reconstruction" and not bundle.timeline_events and total_events == 0:
        return True, "No forensic events or Phase 9 timeline records exist for this investigation."
    if cat in ("timestamp_interpretation", "event_correlation") and total_events == 0 and not bundle.ntfs_findings and not bundle.time_anchors:
        return True, "No extracted forensic events, anchors, or analytical findings exist in this investigation yet."

    return False, ""


def build_investigation_explanation(
    query: str,
    classification: QuestionClassification,
    bundle: InvestigationContextBundle,
    correlation: EvidenceCorrelationReport,
    ml_summary: MLInterpretationSummary,
    gap_report: EvidenceGapReport,
) -> StructuredForensicExplanation:
    """Constructs the full 10-part (A–J) evidence-grounded forensic explanation."""
    insufficient, insuff_reason = _check_insufficient_evidence(classification, bundle)

    focus_ids = set(classification.extracted_record_ids)
    focus_names = {n.lower() for n in classification.extracted_filenames}

    # Collect compact evidence reference objects for provenance tracking
    evidence_refs: List[Dict[str, Any]] = []
    ref_ids: List[str] = []
    for item in bundle.context_items:
        if item.source_module == "phase10_rag_knowledge":
            continue
        evidence_refs.append(
            {
                "ref_code": item.ref_code,
                "source_module": item.source_module,
                "source_record_id": item.source_record_id,
                "evidence_id": item.evidence_id,
                "timestamp": item.timestamp,
                "evidence_distinction": item.evidence_distinction,
                "source_provenance": item.source_provenance,
                "summary": item.summary,
            }
        )
        if item.source_record_id not in ref_ids:
            ref_ids.append(item.source_record_id)

    # ------------------------------------------------------------------
    # Section A: Directly Observed Evidence
    # ------------------------------------------------------------------
    observed_items: List[str] = []
    if bundle.evidence_inventory:
        verified_n = sum(1 for e in bundle.evidence_inventory if e["verification_status"] == "verified")
        failed_n = sum(1 for e in bundle.evidence_inventory if e["verification_status"] in ("failed", "missing"))
        observed_items.append(
            f"Evidence inventory: {len(bundle.evidence_inventory)} file(s) registered "
            f"(verified={verified_n}, failed/missing={failed_n}); IDs: "
            f"{', '.join(e['evidence_id'] for e in bundle.evidence_inventory[:8])}."
        )
    total_events = sum(bundle.event_counts_by_artifact.values())
    if total_events > 0:
        breakdown = ", ".join(f"{k}={v}" for k, v in sorted(bundle.event_counts_by_artifact.items()))
        observed_items.append(
            f"Extracted forensic events: {total_events} total ({breakdown}); "
            f"missing/invalid timestamps={bundle.missing_timestamp_event_count}."
        )
    for ev in bundle.forensic_events[:8]:
        if focus_ids and ev["event_id"] not in focus_ids and focus_names and ev["object_name"].lower() not in focus_names:
            continue
        observed_items.append(
            f"[{ev['event_id']}] {ev['source_artifact']}/{ev['event_type']} at observed UTC "
            f"{ev['normalized_timestamp_utc'] or 'UNAVAILABLE'} (object: '{ev['object_name'] or ev['source_record_id']}')."
        )
    if not observed_items:
        observed_items.append("No directly observed evidence records are available for this question in the current case.")

    # ------------------------------------------------------------------
    # Section B: Supporting Correlated Evidence
    # ------------------------------------------------------------------
    supporting_items = [r.summary for r in correlation.supporting_relationships[:10]]
    if not supporting_items:
        supporting_items.append(
            "No multi-artifact corroborating links were identified across currently loaded modules."
        )

    # ------------------------------------------------------------------
    # Section C: Contradictory Evidence or Inconsistencies
    # ------------------------------------------------------------------
    contradictory_items = [c.summary for c in correlation.contradictions[:10]]
    if not contradictory_items:
        contradictory_items.append(
            "No direct contradictions (conflicting anchors, hash failures, or ML/rule conflicts) were detected in loaded records."
        )

    # ------------------------------------------------------------------
    # Section D: Temporal Context
    # ------------------------------------------------------------------
    temporal_interp = build_temporal_interpretation(bundle)
    temporal_items = list(temporal_interp["summary_points"])
    for b in bundle.temporal_boundaries[:5]:
        temporal_items.append(
            f"Boundary {b['boundary_id']} ({b['boundary_type']}): transition window "
            f"[{b['earliest_possible_time']} .. {b['latest_possible_time']}], "
            f"offset change={b['offset_change_seconds']}s, observed_os_event={b['is_observed_system_event']}."
        )

    # ------------------------------------------------------------------
    # Section E: NTFS Context
    # ------------------------------------------------------------------
    ntfs_items: List[str] = []
    if bundle.ntfs_findings:
        for f in bundle.ntfs_findings[:10]:
            ntfs_items.append(
                f"[{f['finding_id']}] Rule {f['rule_id']} ({f['rule_name']}) — "
                f"classification={f['classification']}, severity={f['severity']}, "
                f"confidence={f['confidence_level']}, review={f['review_status']}, "
                f"file='{f['file_name'] or f['file_reference']}': {f['summary']}"
            )
    else:
        ntfs_items.append(
            "No Phase 7 NTFS timestamp manipulation findings are stored for this investigation."
        )

    # ------------------------------------------------------------------
    # Section F: ML Context
    # ------------------------------------------------------------------
    ml_items: List[str] = []
    if ml_summary.has_ml_results:
        ml_items.append(
            f"Phase 8 Isolation Forest evaluated {ml_summary.total_predictions_loaded} record(s): "
            f"{ml_summary.high_anomaly_count} high_anomaly_score, {ml_summary.unusual_pattern_count} unusual_pattern, "
            f"{ml_summary.normal_pattern_count} normal_pattern, {ml_summary.insufficient_coverage_count} insufficient_coverage."
        )
        for mp in ml_summary.interpreted_predictions[:5]:
            feat_names = [str(x.get("feature") or x.get("name") or "") for x in mp.top_unusual_features[:3]]
            feat_txt = f"; top unusual features: {', '.join(fn for fn in feat_names if fn)}" if feat_names else ""
            ml_items.append(
                f"[{mp.prediction_id}] {mp.anomaly_classification} (score={mp.anomaly_score}, rank=#{mp.anomaly_rank}) "
                f"for '{mp.object_name}' ({mp.source_artifact}, obs={mp.observed_timestamp_utc}){feat_txt}. "
                f"Correlation: {mp.correlation_status}."
            )
    else:
        ml_items.append(
            "Phase 8 Isolation Forest anomaly detection has not produced predictions for this investigation."
        )

    # ------------------------------------------------------------------
    # Section G: Alternative Explanations
    # ------------------------------------------------------------------
    alt_explanations = list(correlation.alternative_explanations)
    for ma in ml_summary.alternative_explanations:
        if ma not in alt_explanations:
            alt_explanations.append(ma)

    # ------------------------------------------------------------------
    # Section H: Evidence Gaps & Missing Artifacts
    # ------------------------------------------------------------------
    gap_items = [
        f"[{g.priority.upper()}] {g.title}: {g.rationale} Suggested action: {g.suggested_action}"
        for g in gap_report.gaps[:8]
    ]
    if not gap_items:
        gap_items.append("No major artifact or pipeline coverage gaps were identified.")

    # ------------------------------------------------------------------
    # Section I: Confidence & Uncertainty Assessment
    # ------------------------------------------------------------------
    uncertainty_notes: List[str] = []
    if insufficient:
        confidence_band = "insufficient"
        uncertainty_notes.append(insuff_reason)
    else:
        has_integrity_fail = any(v["status"] in ("FAIL", "MISSING") for v in bundle.verifications)
        has_conflicts = len(correlation.contradictions) > 0
        has_multi_corroboration = len(correlation.supporting_relationships) > 0
        if has_integrity_fail:
            confidence_band = "low"
            uncertainty_notes.append("Evidence SHA-256 verification failure undermines reliability.")
        elif has_multi_corroboration and not has_conflicts and gap_report.high_priority_count == 0:
            confidence_band = "high"
            uncertainty_notes.append(
                "Multiple independent artifacts corroborate key observations with no unresolved conflicts."
            )
        elif has_multi_corroboration or (bundle.time_anchors and total_events > 0):
            confidence_band = "moderate"
            uncertainty_notes.append(
                "Preliminary interpretation is supported by stored forensic records, subject to documented gaps and pending investigator review."
            )
        else:
            confidence_band = "low"
            uncertainty_notes.append(
                "Limited artifact diversity or unexecuted analytical modules restrict interpretive confidence."
            )

    uncertainty_notes.extend(correlation.unsupported_conclusions)
    uncertainty_notes.append(
        "AI-assisted interpretations are advisory investigative aids and do NOT represent legally definitive proof."
    )

    # ------------------------------------------------------------------
    # Section J: Preliminary Conclusion
    # ------------------------------------------------------------------
    if insufficient:
        conclusion = (
            f"Insufficient investigation evidence to answer this question definitively: {insuff_reason} "
            "No findings or timestamps have been fabricated; review the Evidence Gaps section for next steps."
        )
    else:
        conclusion = (
            f"Based strictly on stored records in investigation {bundle.investigation_id} "
            f"({len(bundle.evidence_inventory)} evidence file(s), {total_events} extracted event(s), "
            f"{len(bundle.time_anchors)} time anchor(s), {len(bundle.ntfs_findings)} NTFS finding(s), "
            f"{len(bundle.ml_predictions)} ML prediction(s)), the preliminary evidence-grounded interpretation "
            f"carries '{confidence_band}' analytical confidence. "
            f"{len(correlation.supporting_relationships)} cross-artifact supporting link(s) and "
            f"{len(correlation.contradictions)} contradiction/conflict item(s) were identified. "
            "All automated indicators and AI explanations require formal human investigator review."
        )

    sections = {
        "A_observed_evidence": {
            "title": "A. Directly Observed Evidence",
            "distinction": "observed_evidence",
            "items": observed_items,
        },
        "B_supporting_evidence": {
            "title": "B. Supporting Correlated Evidence",
            "distinction": "correlated_evidence",
            "items": supporting_items,
            "duplicate_suppressions": [d.summary for d in correlation.duplicate_suppressions],
        },
        "C_contradictory_evidence": {
            "title": "C. Contradictory Evidence or Inconsistencies",
            "distinction": "statistical_anomaly",
            "items": contradictory_items,
        },
        "D_temporal_context": {
            "title": "D. Temporal & Clock-Offset Context",
            "distinction": "deterministic_finding",
            "items": temporal_items,
        },
        "E_ntfs_context": {
            "title": "E. NTFS Timestamp & Cross-Artifact Context",
            "distinction": "deterministic_finding",
            "items": ntfs_items,
        },
        "F_ml_context": {
            "title": "F. Isolation Forest ML Anomaly Context (Advisory)",
            "distinction": "ml_anomaly",
            "items": ml_items,
        },
        "G_alternative_explanations": {
            "title": "G. Alternative & Benign Explanations",
            "items": alt_explanations,
        },
        "H_evidence_gaps": {
            "title": "H. Evidence Gaps & Missing Artifacts",
            "items": gap_items,
        },
        "I_confidence_and_uncertainty": {
            "title": "I. Confidence & Uncertainty Assessment",
            "confidence_band": confidence_band,
            "items": uncertainty_notes,
        },
        "J_conclusion": {
            "title": "J. Evidence-Grounded Preliminary Conclusion",
            "summary": conclusion,
        },
    }

    limitations = list(
        dict.fromkeys(
            [
                *correlation.limitations,
                *ml_summary.model_limitations[:3],
                gap_report.forensic_caution,
            ]
        )
    )

    return StructuredForensicExplanation(
        investigation_id=bundle.investigation_id,
        question=query,
        question_category=classification.primary_category,
        insufficient_evidence=insufficient,
        insufficient_reason=insuff_reason,
        sections=sections,
        referenced_record_ids=ref_ids,
        evidence_refs=evidence_refs,
        limitations=limitations,
    )
