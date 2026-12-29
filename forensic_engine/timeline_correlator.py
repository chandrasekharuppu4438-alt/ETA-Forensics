"""Forensic Timeline Event Grouping & Identifier-First Correlation Engine (Phase 9).

Groups unified timeline records into meaningful forensic activity sequences and
discovers explainable event relationships prioritizing concrete forensic identifiers:

1. Exact `forensic_event_id` link (Phase 4 event <-> Anchor / NTFS finding / ML prediction)
2. Shared NTFS `file_reference` (MFT entry / sequence number across MFT, USN, LogFile, NTFS findings)
3. Matching `source_record_id`
4. Phase 5 Time-Anchor relationships (`supporting_anchor_ids`)
5. Phase 6 Clock-Boundary relationships (`supporting_boundary_ids` / `boundary_period_id`)
6. Phase 7 NTFS cross-artifact findings & record correlations
7. Phase 8 ML cross-module correlations & predictions
8. Same evidence file + shared object/path or narrow temporal proximity (never correlating
   unrelated artifacts solely because their timestamps happen to be close).

Every correlation link carries an explicit human-readable `reason` and `shared_identifiers`.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from database.models import TIMELINE_GROUP_TYPE_LABELS, TimelineEventRecord
from forensic_engine.clock_offset import parse_utc_iso


def _deterministic_group_id(investigation_id: str, group_type: str, key: str) -> str:
    digest = hashlib.sha256(
        f"{investigation_id}|{group_type}|{key}".encode("utf-8")
    ).hexdigest()[:10].upper()
    return f"TLG-{digest}"


def _parse_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return parse_utc_iso(ts).timestamp()
    except ValueError:
        return None


def _norm_object_key(ev: TimelineEventRecord) -> str:
    if ev.file_reference:
        return f"fref:{ev.file_reference.strip().lower()}"
    if ev.object_path:
        return f"path:{ev.object_path.strip().lower()}"
    if ev.object_name:
        return f"name:{ev.object_name.strip().lower()}"
    return ""


def assign_event_groups(
    events: Sequence[TimelineEventRecord],
    *,
    ntfs_correlations: Sequence[Dict[str, Any]] = (),
    ml_correlations: Sequence[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    """Assigns deterministic `group_id` and `group_type` to unified timeline events.

    Returns a summary dictionary of group counts by `group_type`.
    """
    # Track multi-artifact linkage keys from Phase 7 & Phase 8 correlations
    correlated_file_refs: Set[str] = set()
    correlated_event_ids: Set[str] = set()
    for nc in ntfs_correlations:
        fref = str(nc.get("file_reference") or "").strip().lower()
        if fref:
            correlated_file_refs.add(fref)
    for mc in ml_correlations:
        for eid in mc.get("related_event_ids") or []:
            if eid:
                correlated_event_ids.add(str(eid))

    # Count distinct source artifacts per file_reference to identify multi-artifact sequences
    fref_artifacts: Dict[str, Set[str]] = {}
    fref_has_anomaly: Dict[str, bool] = {}
    feid_artifacts: Dict[str, Set[str]] = {}
    for ev in events:
        if ev.file_reference:
            key = ev.file_reference.strip().lower()
            fref_artifacts.setdefault(key, set()).add(ev.source_artifact)
            if ev.is_anomaly:
                fref_has_anomaly[key] = True
        if ev.forensic_event_id:
            feid_artifacts.setdefault(ev.forensic_event_id, set()).add(ev.source_artifact)

    group_ids_seen: Set[str] = set()
    group_type_counts: Dict[str, int] = {k: 0 for k in TIMELINE_GROUP_TYPE_LABELS}

    for ev in events:
        fref_key = ev.file_reference.strip().lower() if ev.file_reference else ""
        feid = ev.forensic_event_id or ""

        # Priority 1: Multi-artifact correlated sequence (confirmed across >=2 distinct artifacts/modules)
        if (
            (fref_key and (len(fref_artifacts.get(fref_key, set())) >= 2 or fref_key in correlated_file_refs))
            or (feid and (len(feid_artifacts.get(feid, set())) >= 2 or feid in correlated_event_ids))
            or (ev.supporting_ntfs_finding_ids and ev.supporting_ml_prediction_ids)
        ):
            gtype = "correlated_multi_artifact_sequence"
            gkey = fref_key or feid or ev.object_path.lower() or ev.timeline_event_id

        # Priority 2: System clock change & anchor sequence
        elif (
            ev.event_category in {"time_anchor", "clock_boundary", "clock_anomaly"}
            or ev.source_type in {"time_anchor", "temporal_boundary", "temporal_anomaly"}
            or "time_change" in ev.event_type.lower()
            or "clock" in ev.event_type.lower()
            or "w32time" in ev.event_type.lower()
            or "ntp" in ev.event_type.lower()
        ):
            gtype = "system_clock_change_sequence"
            gkey = (
                ev.boundary_period_id
                or ev.clock_model_segment_id
                or (ev.supporting_boundary_ids[0] if ev.supporting_boundary_ids else "")
                or (ev.supporting_anchor_ids[0] if ev.supporting_anchor_ids else "")
                or (ev.observed_timestamp_utc[:13] if ev.observed_timestamp_utc else "unplaced")
            )

        # Priority 3: NTFS metadata modification sequence
        elif (
            ev.event_category in {"ntfs_journal", "ntfs_manipulation_indicator"}
            or ev.source_artifact in {"ntfs_usn_csv", "ntfs_logfile_csv"}
            or "basic_info_change" in ev.event_type.lower()
            or bool(ev.ntfs_rule_ids)
        ):
            gtype = "ntfs_metadata_modification_sequence"
            gkey = fref_key or ev.object_path.lower() or ev.object_name.lower() or ev.timeline_event_id

        # Priority 4: Suspicious temporal activity sequence (ML / anomaly indicator)
        elif ev.is_anomaly or ev.event_category == "ml_anomaly":
            gtype = "suspicious_temporal_activity_sequence"
            gkey = (
                (ev.supporting_ml_prediction_ids[0] if ev.supporting_ml_prediction_ids else "")
                or (ev.supporting_ntfs_finding_ids[0] if ev.supporting_ntfs_finding_ids else "")
                or (ev.observed_timestamp_utc[:13] if ev.observed_timestamp_utc else ev.timeline_event_id)
            )

        # Priority 5: Browser activity sequence
        elif ev.event_category == "browser_activity" or ev.source_artifact.startswith("chrome_"):
            gtype = "browser_activity_sequence"
            hour_bucket = ev.observed_timestamp_utc[:13] if ev.observed_timestamp_utc else "unplaced"
            gkey = f"{ev.source_evidence_id or ev.source_artifact}|{hour_bucket}"

        # Priority 6: File / host activity sequence
        else:
            gtype = "file_activity_sequence"
            obj_key = _norm_object_key(ev)
            hour_bucket = ev.observed_timestamp_utc[:13] if ev.observed_timestamp_utc else "unplaced"
            gkey = obj_key or f"{ev.source_evidence_id or ev.source_artifact}|{hour_bucket}"

        gid = _deterministic_group_id(ev.investigation_id, gtype, gkey)
        ev.group_id = gid
        ev.group_type = gtype
        group_ids_seen.add(gid)
        group_type_counts[gtype] = group_type_counts.get(gtype, 0) + 1

    return {
        "total_groups": len(group_ids_seen),
        "events_per_group_type": group_type_counts,
    }


def find_related_events(
    target: Dict[str, Any],
    candidates: Sequence[Dict[str, Any]],
    *,
    proximity_window_seconds: float = 300.0,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Finds and explains identifier-grounded relationships between `target` and `candidates`.

    Strictly avoids correlating unrelated artifacts solely because timestamps are close:
    temporal proximity is only accepted when accompanied by a shared evidence file,
    shared object/file reference, or shared clock-boundary/anchor/investigation sequence.
    """
    target_id = str(target.get("timeline_event_id") or "")
    target_inv = str(target.get("investigation_id") or "")
    target_feid = str(target.get("forensic_event_id") or "").strip()
    target_fref = str(target.get("file_reference") or "").strip().lower()
    target_rec = str(target.get("source_record_id") or "").strip()
    target_evid = str(target.get("source_evidence_id") or "").strip()
    target_path = str(target.get("object_path") or "").strip().lower()
    target_name = str(target.get("object_name") or "").strip().lower()
    target_group = str(target.get("group_id") or "").strip()
    target_epoch = _parse_epoch(target.get("observed_timestamp_utc"))

    target_anchors = {str(x) for x in (target.get("supporting_anchor_ids") or []) if x}
    target_ntfs = {str(x) for x in (target.get("supporting_ntfs_finding_ids") or []) if x}
    target_ml = {str(x) for x in (target.get("supporting_ml_prediction_ids") or []) if x}
    target_bounds = {str(x) for x in (target.get("supporting_boundary_ids") or []) if x}
    if target.get("boundary_period_id"):
        target_bounds.add(str(target["boundary_period_id"]))
    if target.get("source_type") == "time_anchor" and target_rec:
        target_anchors.add(target_rec)
    if target.get("source_type") == "temporal_boundary" and target_rec:
        target_bounds.add(target_rec)
    if target.get("source_type") == "ntfs_finding" and target_rec:
        target_ntfs.add(target_rec)
    if target.get("source_type") == "ml_prediction" and target_rec:
        target_ml.add(target_rec)

    scored_links: List[Tuple[int, float, Dict[str, Any]]] = []

    for cand in candidates:
        cand_id = str(cand.get("timeline_event_id") or "")
        if not cand_id or cand_id == target_id:
            continue
        if str(cand.get("investigation_id") or "") != target_inv:
            continue

        cand_feid = str(cand.get("forensic_event_id") or "").strip()
        cand_fref = str(cand.get("file_reference") or "").strip().lower()
        cand_rec = str(cand.get("source_record_id") or "").strip()
        cand_evid = str(cand.get("source_evidence_id") or "").strip()
        cand_path = str(cand.get("object_path") or "").strip().lower()
        cand_name = str(cand.get("object_name") or "").strip().lower()
        cand_group = str(cand.get("group_id") or "").strip()
        cand_epoch = _parse_epoch(cand.get("observed_timestamp_utc"))

        cand_anchors = {str(x) for x in (cand.get("supporting_anchor_ids") or []) if x}
        cand_ntfs = {str(x) for x in (cand.get("supporting_ntfs_finding_ids") or []) if x}
        cand_ml = {str(x) for x in (cand.get("supporting_ml_prediction_ids") or []) if x}
        cand_bounds = {str(x) for x in (cand.get("supporting_boundary_ids") or []) if x}
        if cand.get("boundary_period_id"):
            cand_bounds.add(str(cand["boundary_period_id"]))
        if cand.get("source_type") == "time_anchor" and cand_rec:
            cand_anchors.add(cand_rec)
        if cand.get("source_type") == "temporal_boundary" and cand_rec:
            cand_bounds.add(cand_rec)
        if cand.get("source_type") == "ntfs_finding" and cand_rec:
            cand_ntfs.add(cand_rec)
        if cand.get("source_type") == "ml_prediction" and cand_rec:
            cand_ml.add(cand_rec)

        time_delta: Optional[float] = None
        if target_epoch is not None and cand_epoch is not None:
            time_delta = round(cand_epoch - target_epoch, 4)

        reasons: List[str] = []
        rel_types: List[str] = []
        shared_ids: Dict[str, Any] = {}
        priority = 0

        # 1. Exact Phase 4 forensic_event_id match
        if target_feid and cand_feid and target_feid == cand_feid:
            rel_types.append("matching_forensic_event")
            shared_ids["forensic_event_id"] = target_feid
            reasons.append(f"Directly references the same Phase 4 forensic event ({target_feid}).")
            priority = max(priority, 100)

        # 2. Shared NTFS file_reference (MFT entry / sequence)
        if target_fref and cand_fref and target_fref == cand_fref:
            rel_types.append("same_file_reference")
            shared_ids["file_reference"] = target.get("file_reference")
            reasons.append(
                f"Shares NTFS file reference '{target.get('file_reference')}' across artifact records."
            )
            priority = max(priority, 95)

        # 3. Phase 7 NTFS finding relationship
        shared_ntfs = sorted(target_ntfs & cand_ntfs)
        if shared_ntfs:
            rel_types.append("phase7_ntfs_correlation")
            shared_ids["ntfs_finding_ids"] = shared_ntfs
            reasons.append(
                f"Linked through Phase 7 NTFS finding(s): {', '.join(shared_ntfs[:3])}."
            )
            priority = max(priority, 92)

        # 4. Phase 8 ML prediction / correlation relationship
        shared_ml = sorted(target_ml & cand_ml)
        if shared_ml:
            rel_types.append("phase8_ml_correlation")
            shared_ids["ml_prediction_ids"] = shared_ml
            reasons.append(
                f"Linked through Phase 8 ML anomaly prediction(s): {', '.join(shared_ml[:3])}."
            )
            priority = max(priority, 88)

        # 5. Phase 5 Time-Anchor relationship
        shared_anchors = sorted(target_anchors & cand_anchors)
        if shared_anchors:
            rel_types.append("phase5_anchor_relationship")
            shared_ids["anchor_ids"] = shared_anchors
            reasons.append(
                f"Supported by shared Phase 5 time anchor(s): {', '.join(shared_anchors[:3])}."
            )
            priority = max(priority, 82)

        # 6. Phase 6 Clock-Boundary relationship
        shared_bounds = sorted(target_bounds & cand_bounds)
        if shared_bounds:
            rel_types.append("phase6_clock_boundary_relationship")
            shared_ids["boundary_ids"] = shared_bounds
            reasons.append(
                f"Associated with the same Phase 6 temporal boundary/period ({', '.join(shared_bounds[:2])})."
            )
            priority = max(priority, 78)

        # 7. Matching source_record_id
        if target_rec and cand_rec and target_rec == cand_rec:
            rel_types.append("matching_source_record")
            shared_ids["source_record_id"] = target_rec
            reasons.append(f"Shares exact source record identifier '{target_rec}'.")
            priority = max(priority, 85)

        # 8. Same object path + same investigation (when no file_reference was present)
        if target_path and cand_path and target_path == cand_path and "same_file_reference" not in rel_types:
            rel_types.append("same_object_path")
            shared_ids["object_path"] = target.get("object_path")
            reasons.append(f"References identical object path '{target.get('object_path')}'.")
            priority = max(priority, 72)

        # 9. Same evidence file + temporal proximity (or same filename) — never pure proximity alone
        same_evidence = bool(target_evid and cand_evid and target_evid == cand_evid)
        is_proximate = time_delta is not None and abs(time_delta) <= proximity_window_seconds
        if same_evidence and (is_proximate or (target_name and cand_name and target_name == cand_name)):
            rel_types.append("same_evidence_relationship")
            shared_ids["evidence_id"] = target_evid
            if is_proximate and time_delta is not None:
                rel_types.append("temporal_proximity")
                reasons.append(
                    f"Occurs inside the same evidence file ({target_evid}) within {abs(time_delta):.1f}s "
                    f"(window ≤ {proximity_window_seconds:.0f}s)."
                )
            else:
                reasons.append(
                    f"Occurs inside the same evidence file ({target_evid}) referencing '{target.get('object_name')}'."
                )
            priority = max(priority, 60)

        # 10. Same sequence group within the same investigation (secondary contextual link)
        if not rel_types and target_group and cand_group and target_group == cand_group:
            # Still require either proximity or shared non-trivial context
            if is_proximate or (target_name and cand_name and target_name == cand_name):
                rel_types.append("same_investigation_sequence")
                shared_ids["group_id"] = target_group
                reasons.append(
                    f"Grouped into the same investigation sequence ({target.get('group_type_label') or target.get('group_type')})."
                )
                priority = max(priority, 50)

        if not rel_types:
            continue

        if priority >= 90:
            confidence = "high"
        elif priority >= 70:
            confidence = "medium"
        else:
            confidence = "low"

        scored_links.append(
            (
                priority,
                abs(time_delta) if time_delta is not None else float("inf"),
                {
                    "timeline_event_id": cand_id,
                    "source_type": cand.get("source_type"),
                    "source_artifact": cand.get("source_artifact"),
                    "source_evidence_id": cand.get("source_evidence_id"),
                    "source_record_id": cand.get("source_record_id"),
                    "event_category": cand.get("event_category"),
                    "event_type": cand.get("event_type"),
                    "object_name": cand.get("object_name"),
                    "object_path": cand.get("object_path"),
                    "observed_timestamp_utc": cand.get("observed_timestamp_utc"),
                    "estimated_corrected_timestamp_utc": cand.get("estimated_corrected_timestamp_utc"),
                    "severity": cand.get("severity"),
                    "anomaly_classification": cand.get("anomaly_classification"),
                    "relationship_type": rel_types[0],
                    "relationship_types": rel_types,
                    "confidence": confidence,
                    "time_delta_seconds": time_delta,
                    "shared_identifiers": shared_ids,
                    "reason": " ".join(reasons),
                },
            )
        )

    scored_links.sort(key=lambda item: (-item[0], item[1], item[2]["timeline_event_id"]))
    safe_limit = max(1, min(int(limit or 50), 200))
    return [entry for _, _, entry in scored_links[:safe_limit]]
