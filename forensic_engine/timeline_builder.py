"""Unified Digital Forensic Timeline Builder (Phase 9).

Assembles a single chronological timeline from all completed Phases 1–8 outputs for an
investigation strictly read-only:

- Phase 4: `forensic_events` (observed normalized UTC preserved verbatim; missing/invalid
  timestamps preserved explicitly without fabrication)
- Phase 5: `time_anchors` and `anchor_correlations`
- Phase 6: `temporal_boundaries`, `temporal_anomalies`, and `clock_model_segments`
- Phase 7: `ntfs_detection_findings` and `ntfs_record_correlations`
- Phase 8: `temporal_anomaly_predictions` and `ml_forensic_correlations`

Forensic guarantees:
- Never modifies original evidence files or Phase 4 normalized timestamps.
- Never replaces `observed_timestamp_utc` with `estimated_corrected_timestamp_utc`.
- Never invents timestamps for missing or unparseable events.
- Never exposes internal storage paths in `source_provenance`.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from database.models import (
    ML_CLASSIFICATION_LABELS,
    NTFS_CLASSIFICATION_LABELS,
    TIMELINE_SEVERITY_RANKS,
    TimelineEventRecord,
    utc_now_iso,
)
from forensic_engine.timeline_correlator import assign_event_groups
from forensic_engine.timeline_uncertainty import (
    ParsedSegmentInterval,
    assess_event_temporal_uncertainty,
    parse_clock_model_segments,
)


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return default
    return default


def _deterministic_event_id(investigation_id: str, source_type: str, source_key: str) -> str:
    digest = hashlib.sha256(
        f"{investigation_id}|{source_type}|{source_key}".encode("utf-8")
    ).hexdigest()[:12].upper()
    return f"TL-{digest}"


def _normalize_severity(raw: Optional[str]) -> str:
    val = (raw or "informational").strip().lower()
    if val == "info":
        return "informational"
    if val in TIMELINE_SEVERITY_RANKS:
        return val
    return "informational"


def _max_severity(a: str, b: str) -> str:
    na = _normalize_severity(a)
    nb = _normalize_severity(b)
    return na if TIMELINE_SEVERITY_RANKS[na] >= TIMELINE_SEVERITY_RANKS[nb] else nb


def _classify_phase4_category(source_artifact: str, event_type: str) -> str:
    sa = (source_artifact or "").strip().lower()
    et = (event_type or "").strip().lower()
    if sa.startswith("chrome_") or "browser" in sa:
        return "browser_activity"
    if sa == "ntfs_mft_csv":
        return "file_system"
    if sa in {"ntfs_usn_csv", "ntfs_logfile_csv"}:
        return "ntfs_journal"
    if sa == "windows_evtx":
        if any(tok in et for tok in ("time_change", "clock", "w32time", "ntp")):
            return "clock_boundary"
        return "system_event"
    return "system_event"


def _extract_file_reference(metadata: Dict[str, Any]) -> str:
    for key in ("file_reference", "mft_entry_number", "entry_number", "EntryNumber", "FileReferenceNumber"):
        val = metadata.get(key)
        if val is not None and str(val).strip():
            entry = str(val).strip()
            seq = metadata.get("sequence_number") or metadata.get("SequenceNumber")
            if seq is not None and str(seq).strip() and "-" not in entry:
                return f"{entry}-{str(seq).strip()}"
            return entry
    return ""


def _find_nearest_boundary_id(
    observed_ts: Optional[str],
    boundaries: Sequence[Dict[str, Any]],
) -> Optional[str]:
    if not observed_ts or not boundaries:
        return None
    for b in boundaries:
        b_start = str(b.get("earliest_possible_time") or b.get("boundary_start_utc") or "")
        b_end = str(b.get("latest_possible_time") or b.get("boundary_end_utc") or "")
        if b_start and b_end and b_start <= observed_ts <= b_end:
            return str(b.get("boundary_id") or "")
    return None


def build_unified_timeline(
    investigation_id: str,
    *,
    evidence_files: Sequence[Dict[str, Any]] = (),
    forensic_events: Sequence[Dict[str, Any]] = (),
    time_anchors: Sequence[Dict[str, Any]] = (),
    anchor_correlations: Sequence[Dict[str, Any]] = (),
    temporal_boundaries: Sequence[Dict[str, Any]] = (),
    temporal_anomalies: Sequence[Dict[str, Any]] = (),
    clock_model_segments: Sequence[Dict[str, Any]] = (),
    ntfs_findings: Sequence[Dict[str, Any]] = (),
    ntfs_correlations: Sequence[Dict[str, Any]] = (),
    ml_predictions: Sequence[Dict[str, Any]] = (),
    ml_correlations: Sequence[Dict[str, Any]] = (),
) -> Tuple[List[TimelineEventRecord], Dict[str, Any]]:
    """Constructs the unified Phase 9 timeline records and coverage summary from Phases 3–8."""
    now = utc_now_iso()

    # Evidence lookup (strictly safe metadata only — NEVER copy stored_path / storage_path!)
    evidence_lookup: Dict[str, Dict[str, Any]] = {}
    for ev_file in evidence_files:
        eid = str(ev_file.get("evidence_id") or "")
        if eid:
            evidence_lookup[eid] = {
                "evidence_id": eid,
                "original_filename": str(ev_file.get("original_filename") or ev_file.get("filename") or ""),
                "evidence_category": str(ev_file.get("evidence_category") or ev_file.get("artifact_type") or ""),
                "evidence_sha256": str(ev_file.get("sha256_hash") or ""),
                "verification_status": str(ev_file.get("verification_status") or "pending"),
            }

    parsed_segments: List[ParsedSegmentInterval] = parse_clock_model_segments(clock_model_segments)
    has_validated_anchors = any(
        str(a.get("detection_status") or "").lower() == "validated"
        or (a.get("calculated_offset_seconds") is not None and str(a.get("confidence_level") or "") in {"high", "medium"})
        for a in time_anchors
    )

    # Build fast cross-reference indices linking Phase 5/6/7/8 outputs back onto Phase 4 events
    anchors_by_feid: Dict[str, Set[str]] = {}
    for anc in time_anchors:
        aid = str(anc.get("anchor_id") or "")
        feid = str(anc.get("forensic_event_id") or anc.get("event_id") or "").strip()
        if aid and feid:
            anchors_by_feid.setdefault(feid, set()).add(aid)

    for ac in anchor_correlations:
        aid = str(ac.get("anchor_id") or "")
        feid = str(ac.get("forensic_event_id") or "").strip()
        if aid and feid:
            anchors_by_feid.setdefault(feid, set()).add(aid)

    boundaries_by_feid: Dict[str, Set[str]] = {}
    for b in temporal_boundaries:
        bid = str(b.get("boundary_id") or "")
        for feid in _safe_json(b.get("supporting_event_ids_json") or b.get("supporting_event_ids"), []):
            if bid and feid:
                boundaries_by_feid.setdefault(str(feid), set()).add(bid)

    ntfs_by_feid: Dict[str, List[Dict[str, Any]]] = {}
    ntfs_by_fref: Dict[str, List[Dict[str, Any]]] = {}
    for f in ntfs_findings:
        for feid in _safe_json(f.get("supporting_event_ids_json") or f.get("supporting_event_ids"), []):
            if feid:
                ntfs_by_feid.setdefault(str(feid), []).append(f)
        fref = str(f.get("file_reference") or "").strip().lower()
        if fref:
            ntfs_by_fref.setdefault(fref, []).append(f)

    ml_by_feid: Dict[str, List[Dict[str, Any]]] = {}
    for p in ml_predictions:
        primary_feid = str(p.get("primary_event_id") or "").strip()
        if primary_feid:
            ml_by_feid.setdefault(primary_feid, []).append(p)
        for feid in _safe_json(p.get("related_event_ids_json") or p.get("related_event_ids"), []):
            if feid and str(feid) != primary_feid:
                ml_by_feid.setdefault(str(feid), []).append(p)

    # Also build quick lookup of Phase 4 event timestamps so findings/predictions inherit valid timestamps only if observed
    fe_ts_lookup: Dict[str, Optional[str]] = {}
    fe_evid_lookup: Dict[str, Optional[str]] = {}
    for fe in forensic_events:
        feid = str(fe.get("event_id") or "")
        if feid:
            status = str(fe.get("extraction_status") or fe.get("parser_status") or "parsed").lower()
            ts = str(fe.get("normalized_timestamp_utc") or fe.get("normalized_utc") or "").strip()
            fe_ts_lookup[feid] = None if status == "timestamp_error" or not ts else ts
            fe_evid_lookup[feid] = str(fe.get("evidence_id") or "") or None

    records: List[TimelineEventRecord] = []

    # 1. Phase 4 forensic_events
    for fe in forensic_events:
        feid = str(fe.get("event_id") or "")
        if not feid:
            continue
        evid = str(fe.get("evidence_id") or "") or None
        source_artifact = str(fe.get("source_artifact") or "unknown")
        event_type = str(fe.get("event_type") or "event")
        ext_status = str(fe.get("extraction_status") or fe.get("parser_status") or "parsed")
        tz_assump = str(fe.get("timezone_assumption") or fe.get("timezone_info") or "UTC")
        obs_ts = str(fe.get("normalized_timestamp_utc") or fe.get("normalized_utc") or "").strip() or None
        metadata = _safe_json(fe.get("metadata_json") or fe.get("raw_payload_json"), {})
        if not isinstance(metadata, dict):
            metadata = {}

        file_ref = _extract_file_reference(metadata)
        fref_key = file_ref.lower() if file_ref else ""

        assessment = assess_event_temporal_uncertainty(
            obs_ts,
            parsed_segments,
            extraction_status=ext_status,
            timezone_assumption=tz_assump,
            has_validated_anchors=has_validated_anchors,
        )

        # Gather linked Phase 5/6/7/8 IDs without conflating ML vs deterministic classifications
        linked_anchors = set(anchors_by_feid.get(feid, set()))
        if assessment.details.get("segment_supporting_anchors"):
            linked_anchors.update(str(a) for a in assessment.details["segment_supporting_anchors"])

        linked_bounds = set(boundaries_by_feid.get(feid, set()))
        containing_bound = _find_nearest_boundary_id(assessment.observed_timestamp_utc, temporal_boundaries)
        if containing_bound:
            linked_bounds.add(containing_bound)

        linked_ntfs_objs = list(ntfs_by_feid.get(feid, []))
        if fref_key and fref_key in ntfs_by_fref:
            seen_fids = {str(x.get("finding_id") or "") for x in linked_ntfs_objs}
            for item in ntfs_by_fref[fref_key]:
                fid = str(item.get("finding_id") or "")
                if fid and fid not in seen_fids:
                    linked_ntfs_objs.append(item)
                    seen_fids.add(fid)

        linked_ntfs_ids = sorted({str(x.get("finding_id") or "") for x in linked_ntfs_objs if x.get("finding_id")})
        linked_ntfs_rules = sorted({str(x.get("rule_id") or "") for x in linked_ntfs_objs if x.get("rule_id")})

        linked_ml_objs = ml_by_feid.get(feid, [])
        linked_ml_ids = sorted({str(x.get("prediction_id") or "") for x in linked_ml_objs if x.get("prediction_id")})

        severity = "informational"
        anomaly_cls = "none"
        ml_cls = "not_evaluated"
        review_status = "not_applicable"
        is_anomaly = False

        for nf in linked_ntfs_objs:
            ncls = str(nf.get("classification") or "")
            nsev = _normalize_severity(nf.get("severity"))
            if ncls in {"suspicious_timestamp_pattern", "strong_cross_artifact_indicator"}:
                is_anomaly = True
                severity = _max_severity(severity, nsev)
                anomaly_cls = ncls
                if nf.get("review_status"):
                    review_status = str(nf["review_status"])

        for mp in linked_ml_objs:
            mcls = str(mp.get("anomaly_classification") or "not_evaluated")
            if mcls == "high_anomaly_score":
                ml_cls = mcls
                is_anomaly = True
                severity = _max_severity(severity, "high")
                if anomaly_cls == "none":
                    anomaly_cls = mcls
                if review_status == "not_applicable" and mp.get("review_status"):
                    review_status = str(mp["review_status"])
            elif mcls == "unusual_pattern":
                if ml_cls != "high_anomaly_score":
                    ml_cls = mcls
                is_anomaly = True
                severity = _max_severity(severity, "medium")
                if anomaly_cls == "none":
                    anomaly_cls = mcls
                if review_status == "not_applicable" and mp.get("review_status"):
                    review_status = str(mp["review_status"])
            elif ml_cls == "not_evaluated":
                ml_cls = mcls

        ev_meta = evidence_lookup.get(evid or "", {})
        prov: Dict[str, Any] = {
            "source_table": "forensic_events",
            "evidence_id": evid,
            "original_filename": ev_meta.get("original_filename", ""),
            "evidence_sha256": ev_meta.get("evidence_sha256", ""),
            "verification_status": ev_meta.get("verification_status", ""),
            "extraction_method": str(fe.get("extraction_method") or ""),
            "timestamp_type": str(fe.get("timestamp_type") or ""),
            "original_timestamp": str(fe.get("original_timestamp") or ""),
            "timezone_assumption": tz_assump,
            "extraction_status": ext_status,
            "evidence_reference": str(fe.get("evidence_reference") or ""),
        }
        if "raw_binary_mft_parsed" in metadata:
            prov["raw_binary_ntfs_parsed"] = bool(metadata["raw_binary_mft_parsed"])
        elif "raw_binary_logfile_parsed" in metadata:
            prov["raw_binary_ntfs_parsed"] = bool(metadata["raw_binary_logfile_parsed"])
        elif source_artifact in {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv"}:
            prov["raw_binary_ntfs_parsed"] = False

        summary_parts = [f"Extracted from {source_artifact} ({event_type})."]
        if assessment.estimated_corrected_timestamp_utc:
            summary_parts.append(
                f"Clock-model offset {assessment.clock_offset_seconds:+.2f}s applied separately."
            )
        elif assessment.warnings:
            summary_parts.append(assessment.warnings[0])
        if linked_ntfs_rules:
            summary_parts.append(f"Linked NTFS rule(s): {', '.join(linked_ntfs_rules)}.")
        if ml_cls in {"unusual_pattern", "high_anomaly_score"}:
            summary_parts.append(f"ML advisory score classification: {ML_CLASSIFICATION_LABELS.get(ml_cls, ml_cls)}.")

        records.append(
            TimelineEventRecord(
                timeline_event_id=_deterministic_event_id(investigation_id, "forensic_event", feid),
                investigation_id=investigation_id,
                source_type="forensic_event",
                source_artifact=source_artifact,
                source_evidence_id=evid,
                source_record_id=str(fe.get("source_record_id") or feid),
                forensic_event_id=feid,
                event_type=event_type,
                event_category=_classify_phase4_category(source_artifact, event_type),
                object_name=str(fe.get("object_name") or ""),
                object_path=str(fe.get("object_path") or ""),
                file_reference=file_ref,
                observed_timestamp_utc=assessment.observed_timestamp_utc,
                estimated_corrected_timestamp_utc=assessment.estimated_corrected_timestamp_utc,
                estimated_time_earliest_utc=assessment.estimated_time_earliest_utc,
                estimated_time_latest_utc=assessment.estimated_time_latest_utc,
                timestamp_status=assessment.timestamp_status,
                clock_offset_seconds=assessment.clock_offset_seconds,
                uncertainty_seconds=assessment.uncertainty_seconds,
                clock_model_segment_id=assessment.clock_model_segment_id,
                clock_model_confidence=assessment.clock_model_confidence,
                boundary_period_id=containing_bound,
                anomaly_classification=anomaly_cls,
                ml_classification=ml_cls,
                ntfs_rule_ids=linked_ntfs_rules,
                severity=severity,
                severity_rank=TIMELINE_SEVERITY_RANKS[severity],
                review_status=review_status,
                is_anomaly=is_anomaly,
                is_uncertain=assessment.is_uncertain,
                supporting_anchor_ids=sorted(linked_anchors),
                supporting_ntfs_finding_ids=linked_ntfs_ids,
                supporting_ml_prediction_ids=linked_ml_ids,
                supporting_boundary_ids=sorted(linked_bounds),
                explanation_summary=" ".join(summary_parts),
                uncertainty_details=assessment.details,
                source_provenance=prov,
                created_at=now,
            )
        )

    # 2. Phase 5 time_anchors
    for anc in time_anchors:
        aid = str(anc.get("anchor_id") or "")
        if not aid:
            continue
        sys_ts = str(anc.get("system_timestamp_utc") or anc.get("system_timestamp") or "").strip() or None
        ref_ts = str(anc.get("external_timestamp_utc") or anc.get("reference_timestamp") or "").strip() or None
        raw_offset = anc.get("calculated_offset_seconds")
        if raw_offset is None and anc.get("clock_skew_seconds") is not None:
            raw_offset = anc.get("clock_skew_seconds")
        offset_val = float(raw_offset) if raw_offset is not None else None
        unc_val = float(anc["uncertainty_seconds"]) if anc.get("uncertainty_seconds") is not None else None
        conf = str(anc.get("confidence_level") or "insufficient")
        evid = str(anc.get("evidence_id") or "") or None
        feid = str(anc.get("forensic_event_id") or anc.get("event_id") or "").strip() or None

        assessment = assess_event_temporal_uncertainty(
            sys_ts,
            parsed_segments,
            timezone_assumption=str(anc.get("reference_timezone") or "UTC"),
            has_validated_anchors=True,
            direct_offset_seconds=offset_val,
            direct_uncertainty_seconds=unc_val,
            direct_confidence=conf,
        )

        # If anchor carries a validated reference timestamp directly and segment didn't fill it, keep reference distinct
        est_ts = assessment.estimated_corrected_timestamp_utc or (
            str(anc.get("estimated_corrected_timestamp") or "").strip() or None
        )
        ev_meta = evidence_lookup.get(evid or "", {})
        records.append(
            TimelineEventRecord(
                timeline_event_id=_deterministic_event_id(investigation_id, "time_anchor", aid),
                investigation_id=investigation_id,
                source_type="time_anchor",
                source_artifact="time_anchor",
                source_evidence_id=evid,
                source_record_id=aid,
                forensic_event_id=feid,
                event_type=str(anc.get("anchor_type") or "time_anchor"),
                event_category="time_anchor",
                object_name=str(anc.get("source_name") or anc.get("reference_source") or aid),
                object_path=str(anc.get("source_description") or ""),
                observed_timestamp_utc=assessment.observed_timestamp_utc,
                estimated_corrected_timestamp_utc=est_ts,
                estimated_time_earliest_utc=assessment.estimated_time_earliest_utc,
                estimated_time_latest_utc=assessment.estimated_time_latest_utc,
                timestamp_status=assessment.timestamp_status,
                clock_offset_seconds=offset_val,
                uncertainty_seconds=unc_val,
                clock_model_segment_id=assessment.clock_model_segment_id,
                clock_model_confidence=conf,
                anomaly_classification="none",
                ml_classification="not_evaluated",
                severity="informational",
                severity_rank=0,
                review_status="not_applicable",
                is_anomaly=False,
                is_uncertain=assessment.is_uncertain or conf in {"low", "insufficient"},
                supporting_anchor_ids=[aid],
                explanation_summary=(
                    f"Phase 5 time anchor ({anc.get('anchor_type')}, status: {anc.get('detection_status')}, "
                    f"confidence: {conf})"
                    + (f", offset {offset_val:+.2f}s" if offset_val is not None else "")
                    + (f", ref UTC {ref_ts}." if ref_ts else ".")
                ),
                uncertainty_details={
                    **assessment.details,
                    "reference_timestamp_utc": ref_ts,
                    "anchor_scope": str(anc.get("anchor_scope") or ""),
                    "detection_status": str(anc.get("detection_status") or ""),
                },
                source_provenance={
                    "source_table": "time_anchors",
                    "evidence_id": evid,
                    "original_filename": ev_meta.get("original_filename", ""),
                    "evidence_sha256": ev_meta.get("evidence_sha256", ""),
                    "reference_source": str(anc.get("reference_source") or anc.get("source_name") or ""),
                    "reference_timezone": str(anc.get("reference_timezone") or "UTC"),
                    "matching_method": str(anc.get("matching_method") or ""),
                    "limitations": str(anc.get("limitations") or ""),
                },
                created_at=now,
            )
        )

    # 3. Phase 6 temporal_boundaries
    for b in temporal_boundaries:
        bid = str(b.get("boundary_id") or "")
        if not bid:
            continue
        is_obs_sys = bool(b.get("is_observed_system_event"))
        b_start = str(b.get("boundary_start_utc") or "").strip() or None
        earliest = str(b.get("earliest_possible_time") or b_start or "").strip() or None
        latest = str(b.get("latest_possible_time") or b.get("boundary_end_utc") or "").strip() or None
        est_trans = str(b.get("estimated_transition_time") or "").strip() or None
        trans_unc = (
            float(b["transition_time_uncertainty"])
            if b.get("transition_time_uncertainty") is not None
            else (float(b["uncertainty_seconds"]) if b.get("uncertainty_seconds") is not None else None)
        )
        off_change = float(b["offset_change_seconds"]) if b.get("offset_change_seconds") is not None else None

        assessment = assess_event_temporal_uncertainty(
            b_start if is_obs_sys else None,
            parsed_segments,
            has_validated_anchors=has_validated_anchors,
            direct_offset_seconds=off_change,
            direct_uncertainty_seconds=trans_unc,
            direct_confidence=str(b.get("confidence_level") or "low"),
            explicit_earliest_utc=earliest,
            explicit_latest_utc=latest,
            is_transition_interval=not is_obs_sys,
        )

        b_type = str(b.get("boundary_type") or "uncertain_transition")
        is_b_anom = b_type in {"abrupt_offset_transition", "uncertain_transition", "system_time_change_event"}
        sev = "high" if b_type == "abrupt_offset_transition" else ("medium" if is_b_anom else "informational")
        supp_ev_ids = [str(x) for x in _safe_json(b.get("supporting_event_ids_json") or b.get("supporting_event_ids"), []) if x]
        supp_anc_ids = [str(x) for x in _safe_json(b.get("supporting_anchor_ids_json") or b.get("supporting_anchor_ids"), []) if x]

        records.append(
            TimelineEventRecord(
                timeline_event_id=_deterministic_event_id(investigation_id, "temporal_boundary", bid),
                investigation_id=investigation_id,
                source_type="temporal_boundary",
                source_artifact="temporal_analysis",
                source_evidence_id=fe_evid_lookup.get(supp_ev_ids[0]) if supp_ev_ids else None,
                source_record_id=bid,
                forensic_event_id=supp_ev_ids[0] if supp_ev_ids else None,
                event_type=b_type,
                event_category="clock_boundary",
                object_name=f"Temporal Boundary · {b_type}",
                object_path=f"{earliest or '?'} → {latest or '?'}",
                observed_timestamp_utc=assessment.observed_timestamp_utc,
                estimated_corrected_timestamp_utc=est_trans if not is_obs_sys else assessment.estimated_corrected_timestamp_utc,
                estimated_time_earliest_utc=earliest,
                estimated_time_latest_utc=latest,
                timestamp_status=assessment.timestamp_status,
                clock_offset_seconds=off_change,
                uncertainty_seconds=assessment.uncertainty_seconds,
                clock_model_confidence=str(b.get("confidence_level") or "low"),
                boundary_period_id=bid,
                anomaly_classification=b_type if is_b_anom else "none",
                severity=sev,
                severity_rank=TIMELINE_SEVERITY_RANKS[sev],
                is_anomaly=is_b_anom,
                is_uncertain=not is_obs_sys or assessment.is_uncertain,
                supporting_anchor_ids=supp_anc_ids,
                supporting_boundary_ids=[bid],
                explanation_summary=str(b.get("explanation") or f"Phase 6 temporal boundary ({b_type})."),
                uncertainty_details={
                    **assessment.details,
                    "is_observed_system_event": is_obs_sys,
                    "previous_offset_seconds": b.get("previous_offset_seconds"),
                    "next_offset_seconds": b.get("next_offset_seconds"),
                    "offset_change_seconds": off_change,
                },
                source_provenance={
                    "source_table": "temporal_boundaries",
                    "run_id": str(b.get("run_id") or ""),
                    "detection_method": str(b.get("detection_method") or ""),
                    "limitations": str(b.get("limitations") or ""),
                },
                created_at=now,
            )
        )

    # 4. Phase 6 temporal_anomalies
    for anom in temporal_anomalies:
        an_id = str(anom.get("anomaly_id") or "")
        if not an_id:
            continue
        obs_start = str(anom.get("observed_start_utc") or "").strip() or None
        obs_end = str(anom.get("observed_end_utc") or "").strip() or None
        unc_val = float(anom["uncertainty_seconds"]) if anom.get("uncertainty_seconds") is not None else None
        assessment = assess_event_temporal_uncertainty(
            obs_start,
            parsed_segments,
            has_validated_anchors=has_validated_anchors,
            direct_uncertainty_seconds=unc_val,
            direct_confidence=str(anom.get("confidence_level") or "low"),
        )
        sev = _normalize_severity(anom.get("severity"))
        aff_ev_ids = [str(x) for x in _safe_json(anom.get("affected_event_ids_json") or anom.get("affected_event_ids"), []) if x]
        supp_anc_ids = [str(x) for x in _safe_json(anom.get("supporting_anchor_ids_json") or anom.get("supporting_anchor_ids"), []) if x]
        bid = str(anom.get("boundary_id") or "").strip() or None

        records.append(
            TimelineEventRecord(
                timeline_event_id=_deterministic_event_id(investigation_id, "temporal_anomaly", an_id),
                investigation_id=investigation_id,
                source_type="temporal_anomaly",
                source_artifact="temporal_analysis",
                source_evidence_id=fe_evid_lookup.get(aff_ev_ids[0]) if aff_ev_ids else None,
                source_record_id=an_id,
                forensic_event_id=aff_ev_ids[0] if aff_ev_ids else None,
                event_type=str(anom.get("anomaly_type") or "temporal_anomaly"),
                event_category="clock_anomaly",
                object_name=f"Clock Anomaly · {anom.get('anomaly_type')}",
                object_path=f"{obs_start or 'unplaced'}" + (f" → {obs_end}" if obs_end and obs_end != obs_start else ""),
                observed_timestamp_utc=assessment.observed_timestamp_utc,
                estimated_corrected_timestamp_utc=assessment.estimated_corrected_timestamp_utc,
                estimated_time_earliest_utc=obs_start if obs_start and obs_end else assessment.estimated_time_earliest_utc,
                estimated_time_latest_utc=obs_end if obs_start and obs_end else assessment.estimated_time_latest_utc,
                timestamp_status=assessment.timestamp_status,
                clock_offset_seconds=assessment.clock_offset_seconds,
                uncertainty_seconds=unc_val if unc_val is not None else assessment.uncertainty_seconds,
                clock_model_segment_id=assessment.clock_model_segment_id,
                clock_model_confidence=str(anom.get("confidence_level") or assessment.clock_model_confidence),
                boundary_period_id=bid,
                anomaly_classification=str(anom.get("anomaly_type") or "temporal_anomaly"),
                severity=sev,
                severity_rank=TIMELINE_SEVERITY_RANKS[sev],
                review_status=str(anom.get("review_status") or "unreviewed"),
                is_anomaly=True,
                is_uncertain=assessment.is_uncertain or bool(obs_end and obs_end != obs_start),
                supporting_anchor_ids=supp_anc_ids,
                supporting_boundary_ids=[bid] if bid else [],
                explanation_summary=str(anom.get("explanation") or f"Phase 6 temporal anomaly ({anom.get('anomaly_type')})."),
                uncertainty_details=assessment.details,
                source_provenance={
                    "source_table": "temporal_anomalies",
                    "run_id": str(anom.get("run_id") or ""),
                    "observed_value": str(anom.get("observed_value") or ""),
                    "expected_value": str(anom.get("expected_value") or ""),
                    "threshold_used": str(anom.get("threshold_used") or ""),
                    "limitations": str(anom.get("limitations") or ""),
                },
                created_at=now,
            )
        )

    # 5. Phase 7 ntfs_detection_findings
    for f in ntfs_findings:
        fid = str(f.get("finding_id") or "")
        if not fid:
            continue
        cls = str(f.get("classification") or "informational_indicator")
        sev = _normalize_severity(f.get("severity"))
        rule_id = str(f.get("rule_id") or "")
        supp_ev_ids = [str(x) for x in _safe_json(f.get("supporting_event_ids_json") or f.get("supporting_event_ids"), []) if x]
        supp_anc_ids = [str(x) for x in _safe_json(f.get("supporting_anchor_ids_json") or f.get("supporting_anchor_ids"), []) if x]
        supp_b_ids = [str(x) for x in _safe_json(f.get("supporting_boundary_ids_json") or f.get("supporting_boundary_ids"), []) if x]
        ts_compared = _safe_json(f.get("timestamps_compared_json") or f.get("timestamps_compared"), {})

        # Resolve observed timestamp strictly from actual linked event or compared timestamps — NEVER invent!
        obs_ts: Optional[str] = None
        for feid in supp_ev_ids:
            if fe_ts_lookup.get(feid):
                obs_ts = fe_ts_lookup[feid]
                break
        if not obs_ts and isinstance(ts_compared, dict):
            for key in ("si_created", "si_modified", "fn_created", "usn_timestamp", "logfile_timestamp", "observed_timestamp_utc"):
                val = str(ts_compared.get(key) or "").strip()
                if val and "T" in val:
                    obs_ts = val
                    break

        assessment = assess_event_temporal_uncertainty(
            obs_ts,
            parsed_segments,
            has_validated_anchors=has_validated_anchors,
        )
        evid = str(f.get("evidence_id") or "") or (fe_evid_lookup.get(supp_ev_ids[0]) if supp_ev_ids else None)
        ev_meta = evidence_lookup.get(evid or "", {})
        is_f_anom = cls in {"suspicious_timestamp_pattern", "strong_cross_artifact_indicator"}

        records.append(
            TimelineEventRecord(
                timeline_event_id=_deterministic_event_id(investigation_id, "ntfs_finding", fid),
                investigation_id=investigation_id,
                source_type="ntfs_finding",
                source_artifact="ntfs_analysis",
                source_evidence_id=evid,
                source_record_id=fid,
                forensic_event_id=supp_ev_ids[0] if supp_ev_ids else None,
                event_type=f"{rule_id}: {f.get('rule_name') or 'NTFS Rule'}",
                event_category="ntfs_manipulation_indicator",
                object_name=str(f.get("file_name") or fid),
                object_path=str(f.get("file_path") or ""),
                file_reference=str(f.get("file_reference") or ""),
                observed_timestamp_utc=assessment.observed_timestamp_utc,
                estimated_corrected_timestamp_utc=assessment.estimated_corrected_timestamp_utc,
                estimated_time_earliest_utc=assessment.estimated_time_earliest_utc,
                estimated_time_latest_utc=assessment.estimated_time_latest_utc,
                timestamp_status=assessment.timestamp_status,
                clock_offset_seconds=assessment.clock_offset_seconds,
                uncertainty_seconds=assessment.uncertainty_seconds,
                clock_model_segment_id=assessment.clock_model_segment_id,
                clock_model_confidence=assessment.clock_model_confidence,
                boundary_period_id=supp_b_ids[0] if supp_b_ids else None,
                anomaly_classification=cls,
                ntfs_rule_ids=[rule_id] if rule_id else [],
                severity=sev,
                severity_rank=TIMELINE_SEVERITY_RANKS[sev],
                review_status=str(f.get("review_status") or "pending_review"),
                is_anomaly=is_f_anom,
                is_uncertain=assessment.is_uncertain,
                supporting_anchor_ids=supp_anc_ids,
                supporting_ntfs_finding_ids=[fid],
                supporting_boundary_ids=supp_b_ids,
                explanation_summary=str(
                    f.get("summary")
                    or f"Phase 7 deterministic NTFS indicator {rule_id} ({NTFS_CLASSIFICATION_LABELS.get(cls, cls)})."
                ),
                uncertainty_details=assessment.details,
                source_provenance={
                    "source_table": "ntfs_detection_findings",
                    "run_id": str(f.get("run_id") or ""),
                    "evidence_id": evid,
                    "original_filename": ev_meta.get("original_filename", ""),
                    "evidence_sha256": ev_meta.get("evidence_sha256", ""),
                    "rule_id": rule_id,
                    "confidence_level": str(f.get("confidence_level") or ""),
                    "calculated_difference_seconds": f.get("calculated_difference_seconds"),
                    "raw_binary_ntfs_parsed": False,
                    "limitations": str(f.get("limitations") or ""),
                },
                created_at=now,
            )
        )

    # 6. Phase 8 temporal_anomaly_predictions (emit standalone timeline markers for flagged/withheld ML predictions)
    for mp in ml_predictions:
        pid = str(mp.get("prediction_id") or "")
        if not pid:
            continue
        mcls = str(mp.get("anomaly_classification") or "normal_pattern")
        # Include flagged anomalies & explicit insufficient-coverage/error records as ML timeline items
        # (Normal predictions remain linked on Phase 4 records via ml_by_feid to keep timeline crisp)
        if mcls == "normal_pattern":
            continue

        obs_ts = str(mp.get("observed_timestamp_utc") or "").strip() or None
        primary_feid = str(mp.get("primary_event_id") or "").strip() or None
        if not obs_ts and primary_feid:
            obs_ts = fe_ts_lookup.get(primary_feid)

        assessment = assess_event_temporal_uncertainty(
            obs_ts,
            parsed_segments,
            has_validated_anchors=has_validated_anchors,
        )
        rel_evids = [str(x) for x in _safe_json(mp.get("related_evidence_ids_json") or mp.get("related_evidence_ids"), []) if x]
        rel_ancs = [str(x) for x in _safe_json(mp.get("related_anchor_ids_json") or mp.get("related_anchor_ids"), []) if x]
        rel_ntfs = [str(x) for x in _safe_json(mp.get("related_ntfs_finding_ids_json") or mp.get("related_ntfs_finding_ids"), []) if x]
        evid = rel_evids[0] if rel_evids else (fe_evid_lookup.get(primary_feid) if primary_feid else None)
        ev_meta = evidence_lookup.get(evid or "", {})

        if mcls == "high_anomaly_score":
            sev = "high"
            is_ml_anom = True
        elif mcls == "unusual_pattern":
            sev = "medium"
            is_ml_anom = True
        else:
            sev = "low"
            is_ml_anom = False

        score = mp.get("anomaly_score")
        score_txt = f"score={float(score):.4f}" if score is not None else "score=withheld"

        records.append(
            TimelineEventRecord(
                timeline_event_id=_deterministic_event_id(investigation_id, "ml_prediction", pid),
                investigation_id=investigation_id,
                source_type="ml_prediction",
                source_artifact="ml_analysis",
                source_evidence_id=evid,
                source_record_id=pid,
                forensic_event_id=primary_feid,
                event_type=f"isolation_forest:{mcls}",
                event_category="ml_anomaly",
                object_name=str(mp.get("object_name") or mp.get("record_key") or pid),
                object_path=str(mp.get("source_artifact") or ""),
                observed_timestamp_utc=assessment.observed_timestamp_utc,
                estimated_corrected_timestamp_utc=assessment.estimated_corrected_timestamp_utc,
                estimated_time_earliest_utc=assessment.estimated_time_earliest_utc,
                estimated_time_latest_utc=assessment.estimated_time_latest_utc,
                timestamp_status=assessment.timestamp_status,
                clock_offset_seconds=assessment.clock_offset_seconds,
                uncertainty_seconds=assessment.uncertainty_seconds,
                clock_model_segment_id=assessment.clock_model_segment_id,
                clock_model_confidence=assessment.clock_model_confidence,
                anomaly_classification=mcls,
                ml_classification=mcls,
                severity=sev,
                severity_rank=TIMELINE_SEVERITY_RANKS[sev],
                review_status=str(mp.get("review_status") or "pending_review"),
                is_anomaly=is_ml_anom,
                is_uncertain=assessment.is_uncertain or mcls == "insufficient_feature_coverage",
                supporting_anchor_ids=rel_ancs,
                supporting_ntfs_finding_ids=rel_ntfs,
                supporting_ml_prediction_ids=[pid],
                explanation_summary=(
                    f"Phase 8 Isolation Forest advisory prediction ({ML_CLASSIFICATION_LABELS.get(mcls, mcls)}, "
                    f"{score_txt}, coverage={round(float(mp.get('feature_coverage_ratio') or 0.0) * 100)}%). "
                    "Statistical isolation rarity only — does not prove malicious activity."
                ),
                uncertainty_details={
                    **assessment.details,
                    "feature_coverage_ratio": float(mp.get("feature_coverage_ratio") or 0.0),
                    "missing_feature_count": int(mp.get("missing_feature_count") or 0),
                },
                source_provenance={
                    "source_table": "temporal_anomaly_predictions",
                    "run_id": str(mp.get("run_id") or ""),
                    "model_id": str(mp.get("model_id") or ""),
                    "model_version": str(mp.get("model_version") or ""),
                    "evidence_id": evid,
                    "original_filename": ev_meta.get("original_filename", ""),
                    "anomaly_score": score,
                    "anomaly_rank": mp.get("anomaly_rank"),
                },
                created_at=now,
            )
        )

    # Sort deterministically by observed_timestamp_utc (missing timestamps placed last)
    records.sort(
        key=lambda r: (
            1 if not r.observed_timestamp_utc else 0,
            r.observed_timestamp_utc or "",
            r.timeline_event_id,
        )
    )

    group_stats = assign_event_groups(
        records,
        ntfs_correlations=ntfs_correlations,
        ml_correlations=ml_correlations,
    )

    # Coverage summary across Phases 3–8
    supported_corrections = sum(1 for r in records if r.estimated_corrected_timestamp_utc is not None)
    missing_ts_count = sum(1 for r in records if r.timestamp_status == "missing_or_invalid_timestamp")
    uncertain_count = sum(1 for r in records if r.is_uncertain)
    anomaly_count = sum(1 for r in records if r.is_anomaly)

    coverage = {
        "evidence_files_count": len(evidence_files),
        "phase4_events_count": len(forensic_events),
        "phase5_anchors_count": len(time_anchors),
        "phase5_correlations_count": len(anchor_correlations),
        "phase6_boundaries_count": len(temporal_boundaries),
        "phase6_anomalies_count": len(temporal_anomalies),
        "phase6_clock_segments_count": len(clock_model_segments),
        "phase6_supported_segments_count": sum(1 for s in parsed_segments if s.is_supported),
        "phase7_ntfs_findings_count": len(ntfs_findings),
        "phase7_ntfs_correlations_count": len(ntfs_correlations),
        "phase8_ml_predictions_count": len(ml_predictions),
        "phase8_ml_correlations_count": len(ml_correlations),
        "unified_timeline_events": len(records),
        "events_with_supported_correction": supported_corrections,
        "events_missing_or_invalid_timestamp": missing_ts_count,
        "events_with_temporal_uncertainty": uncertain_count,
        "anomaly_events_count": anomaly_count,
        "correlation_groups_count": group_stats["total_groups"],
        "events_per_group_type": group_stats["events_per_group_type"],
        "has_clock_model": any(s.is_supported for s in parsed_segments),
    }

    return records, coverage
