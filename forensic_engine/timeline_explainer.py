"""10-Part Forensic Timeline Explainability Engine (Phase 9).

Produces structured, evidence-grounded, non-accusatory explanations for any selected
timeline event answering all 10 required forensic reconstruction questions while
explicitly maintaining evidentiary boundaries between:
- Observed event
- Estimated event time
- Suspicious indicator
- ML anomaly
- Correlated event
- Confirmed evidence
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from database.models import (
    ML_CLASSIFICATION_LABELS,
    NTFS_CLASSIFICATION_LABELS,
    TIMELINE_EVENT_CATEGORY_LABELS,
    TIMELINE_TIMESTAMP_STATUS_LABELS,
)


def build_timeline_event_explanation(
    event: Dict[str, Any],
    *,
    clock_segment: Optional[Dict[str, Any]] = None,
    supporting_anchors: Sequence[Dict[str, Any]] = (),
    related_ntfs_findings: Sequence[Dict[str, Any]] = (),
    related_ml_predictions: Sequence[Dict[str, Any]] = (),
    related_events_count: int = 0,
) -> Dict[str, Any]:
    """Generates a complete 10-part analytical forensic explanation for a timeline event."""
    source_type = str(event.get("source_type") or "forensic_event")
    source_artifact = str(event.get("source_artifact") or "unknown")
    event_type = str(event.get("event_type") or "unknown")
    category = str(event.get("event_category") or "system_event")
    category_label = TIMELINE_EVENT_CATEGORY_LABELS.get(category, category)
    obj_name = str(event.get("object_name") or "").strip()
    obj_path = str(event.get("object_path") or "").strip()
    evidence_id = event.get("source_evidence_id")
    record_id = str(event.get("source_record_id") or "")
    observed_ts = event.get("observed_timestamp_utc")
    estimated_ts = event.get("estimated_corrected_timestamp_utc")
    earliest_ts = event.get("estimated_time_earliest_utc")
    latest_ts = event.get("estimated_time_latest_utc")
    ts_status = str(event.get("timestamp_status") or "observed_valid")
    ts_status_label = TIMELINE_TIMESTAMP_STATUS_LABELS.get(ts_status, ts_status)
    offset_sec = event.get("clock_offset_seconds")
    unc_sec = event.get("uncertainty_seconds")
    prov = event.get("source_provenance") if isinstance(event.get("source_provenance"), dict) else {}
    unc_details = (
        event.get("uncertainty_details") if isinstance(event.get("uncertainty_details"), dict) else {}
    )
    warnings = unc_details.get("warnings") if isinstance(unc_details.get("warnings"), list) else []

    target_desc = obj_path or obj_name or record_id or "recorded artifact entry"
    summary_hint = str(event.get("explanation_summary") or "").strip()

    # 1. What happened according to the available record?
    q1 = (
        f"Record '{record_id or event.get('timeline_event_id')}' ({category_label} · {event_type}) "
        f"documents activity associated with '{target_desc}'."
    )
    if summary_hint:
        q1 = f"{q1} {summary_hint}"

    # 2. Which evidence source contains the event?
    orig_file = str(prov.get("original_filename") or "").strip()
    sha256_prefix = str(prov.get("evidence_sha256") or "")[:16]
    if evidence_id:
        q2 = (
            f"Derived from source artifact '{source_artifact}' inside registered evidence "
            f"{evidence_id}"
            + (f" ({orig_file})" if orig_file else "")
            + (f", SHA-256 prefix {sha256_prefix}…" if sha256_prefix else "")
            + f", source record identifier '{record_id or 'not provided'}'."
        )
    else:
        q2 = (
            f"Derived from analysis layer '{source_artifact}' (source type: {source_type}, "
            f"record ID '{record_id or event.get('timeline_event_id')}')."
        )
    if prov.get("raw_binary_ntfs_parsed") is False:
        q2 += " Note: Parsed NTFS CSV export (external tool output; raw binary NTFS journal was not parsed directly)."

    # 3. What is the observed timestamp?
    if observed_ts:
        tz_assump = str(prov.get("timezone_assumption") or "UTC")
        orig_raw = str(prov.get("original_timestamp") or "").strip()
        q3 = f"Observed normalized UTC timestamp: {observed_ts} (status: {ts_status_label}; timezone basis: {tz_assump})."
        if orig_raw and orig_raw != observed_ts:
            q3 += f" Raw preserved artifact timestamp: '{orig_raw}'."
    else:
        q3 = (
            "No valid observed UTC timestamp is available for this record "
            f"(status: {ts_status_label}). ETA-Forensics intentionally refuses to fabricate a missing timestamp."
        )

    # 4. Is a corrected timestamp available?
    if estimated_ts:
        offset_str = f"{float(offset_sec):+.3f}s" if offset_sec is not None else "n/a"
        q4 = (
            f"Yes — advisory estimated corrected UTC timestamp: {estimated_ts} "
            f"(applying clock offset {offset_str}: Estimated = Observed + Offset). "
            "This is an analytical estimate and never replaces the observed artifact timestamp."
        )
    else:
        reason = warnings[0] if warnings else "No supported Phase 6 clock-model segment covers this timestamp."
        q4 = f"No — estimated corrected timestamp is withheld. {reason}"

    # 5. Which clock model supports the correction?
    if clock_segment:
        seg_type = str(clock_segment.get("segment_type") or "unknown")
        seg_id = str(clock_segment.get("segment_id") or "")
        seg_conf = str(clock_segment.get("confidence_level") or "insufficient")
        seg_start = str(clock_segment.get("segment_start_utc") or "")
        seg_end = str(clock_segment.get("segment_end_utc") or "")
        if clock_segment.get("is_supported"):
            q5 = (
                f"Supported by Phase 6 clock-model segment {seg_id} ({seg_type}, confidence: {seg_conf}) "
                f"covering {seg_start} to {seg_end}."
            )
            if clock_segment.get("drift_rate_sec_per_hour"):
                q5 += f" Linear drift rate: {float(clock_segment['drift_rate_sec_per_hour']):+.4f} s/hr."
        else:
            q5 = (
                f"Matched Phase 6 segment {seg_id} ({seg_type}, confidence: {seg_conf}, unsupported for correction). "
                f"{clock_segment.get('extrapolation_warning') or clock_segment.get('limitations') or ''}"
            ).strip()
    elif unc_details.get("correction_source") == "direct_validated_time_anchor":
        q5 = "Supported directly by this validated Phase 5 time anchor's external reference measurement."
    else:
        q5 = "No Phase 6 piecewise clock-model segment supports correction for this event."

    # 6. What uncertainty exists?
    unc_parts: List[str] = []
    if earliest_ts and latest_ts and earliest_ts != latest_ts:
        unc_parts.append(f"Bounded event time interval: {earliest_ts} to {latest_ts}.")
    if unc_sec is not None:
        unc_parts.append(f"Propagated temporal uncertainty: ±{float(unc_sec):.3f} seconds.")
    if warnings:
        unc_parts.extend(str(w) for w in warnings)
    if not unc_parts:
        unc_parts.append(
            "No quantified external-reference uncertainty interval is available; observed timestamp reflects recorded local artifact precision only."
        )
    q6 = " ".join(unc_parts)

    # 7. Which anchors support the temporal interpretation?
    if supporting_anchors:
        anchor_summaries = []
        for anc in supporting_anchors[:6]:
            aid = str(anc.get("anchor_id") or "")
            atype = str(anc.get("anchor_type") or "")
            conf = str(anc.get("confidence_level") or "")
            off = anc.get("calculated_offset_seconds")
            off_txt = f", offset {float(off):+.2f}s" if off is not None else ""
            anchor_summaries.append(f"{aid} ({atype}, {conf}{off_txt})")
        q7 = f"{len(supporting_anchors)} linked time anchor(s): " + "; ".join(anchor_summaries) + "."
    else:
        q7 = "No validated Phase 5 time anchors are directly linked to this event or its clock segment."

    # 8. Which NTFS findings are related?
    if related_ntfs_findings:
        ntfs_items = []
        for f in related_ntfs_findings[:6]:
            fid = str(f.get("finding_id") or "")
            rid = str(f.get("rule_id") or "")
            cls = str(f.get("classification") or "")
            cls_label = NTFS_CLASSIFICATION_LABELS.get(cls, cls)
            sev = str(f.get("severity") or "")
            ntfs_items.append(f"{fid} [{rid}: {cls_label}, severity {sev}]")
        q8 = f"{len(related_ntfs_findings)} related Phase 7 NTFS indicator(s): " + "; ".join(ntfs_items) + "."
    else:
        q8 = "No Phase 7 deterministic NTFS timestamp manipulation findings are linked to this event."

    # 9. Which ML predictions are related?
    if related_ml_predictions:
        ml_items = []
        for p in related_ml_predictions[:6]:
            pid = str(p.get("prediction_id") or "")
            mcls = str(p.get("anomaly_classification") or "")
            mcls_label = ML_CLASSIFICATION_LABELS.get(mcls, mcls)
            score = p.get("anomaly_score")
            score_txt = f", score {float(score):.4f}" if score is not None else ""
            ml_items.append(f"{pid} [{mcls_label}{score_txt}]")
        q9 = (
            f"{len(related_ml_predictions)} related Phase 8 Isolation Forest prediction(s): "
            + "; ".join(ml_items)
            + ". Note: ML anomaly scores measure statistical isolation rarity, not probabilities."
        )
    else:
        q9 = "No Phase 8 Isolation Forest temporal anomaly predictions are linked to this event."

    # 10. What cannot be concluded?
    q10_parts = [
        "Timeline placement, clock-offset estimation, NTFS rule indicators, or ML isolation scores do NOT by themselves prove malicious intent, intentional timestomping, or who performed an action.",
    ]
    if estimated_ts:
        q10_parts.append(
            "The estimated corrected timestamp is an analytical approximation conditioned on clock-model assumptions and must not be cited as a directly observed artifact timestamp."
        )
    if not supporting_anchors:
        q10_parts.append(
            "Without corroborated external time anchors covering this period, true real-world UTC alignment cannot be independently verified."
        )
    if related_ntfs_findings or related_ml_predictions:
        q10_parts.append(
            "Benign operational causes (OS updates, file copies, archive extraction, backup restores, timezone/NTP adjustments, or NTFS tunneling) must be evaluated by a human investigator."
        )
    q10 = " ".join(q10_parts)

    # Explicit evidentiary separation
    has_ntfs_susp = any(
        str(f.get("classification") or "")
        in {"suspicious_timestamp_pattern", "strong_cross_artifact_indicator"}
        for f in related_ntfs_findings
    )
    has_ml_anom = any(
        str(p.get("anomaly_classification") or "") in {"unusual_pattern", "high_anomaly_score"}
        for p in related_ml_predictions
    )
    review_status = str(event.get("review_status") or "not_applicable")
    is_investigator_accepted = review_status in {"accepted_indicator", "confirmed"}

    evidentiary_distinctions = {
        "observed_event": (
            f"Observed artifact record ({observed_ts})"
            if observed_ts
            else "Observed record without valid UTC timestamp"
        ),
        "estimated_event_time": (
            f"Estimated corrected UTC {estimated_ts} (advisory model output)"
            if estimated_ts
            else "None (withheld / unsupported)"
        ),
        "suspicious_indicator": (
            "Present (deterministic rule indicator — advisory, requires corroboration)"
            if (has_ntfs_susp or source_type in {"ntfs_finding", "temporal_anomaly"})
            else "None linked"
        ),
        "ml_anomaly": (
            f"Present ({event.get('ml_classification')}) — statistical rarity only"
            if (has_ml_anom or source_type == "ml_prediction")
            else "None linked"
        ),
        "correlated_event": (
            f"{related_events_count} related timeline record(s) linked via explicit identifiers or context"
            if related_events_count > 0
            else "Standalone record (no correlated timeline events found)"
        ),
        "confirmed_evidence": (
            f"Investigator-reviewed status: {review_status}"
            if is_investigator_accepted
            else "Not independently confirmed; requires human forensic investigator sign-off"
        ),
    }

    return {
        "1_what_happened": q1,
        "2_evidence_source": q2,
        "3_observed_timestamp": q3,
        "4_corrected_timestamp_availability": q4,
        "5_supporting_clock_model": q5,
        "6_temporal_uncertainty": q6,
        "7_supporting_anchors": q7,
        "8_related_ntfs_findings": q8,
        "9_related_ml_predictions": q9,
        "10_what_cannot_be_concluded": q10,
        "evidentiary_distinctions": evidentiary_distinctions,
    }
