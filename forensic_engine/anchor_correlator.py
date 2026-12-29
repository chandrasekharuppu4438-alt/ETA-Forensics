"""Anchor Correlation & Event Classification Engine (Phase 5).

Correlates candidate time anchors with extracted Phase 4 forensic events using
transparent, configurable tolerances and classifies relationships into:
- matching_event
- potential_anchoring_event
- non_anchoring_event
- insufficient_reference_evidence
- conflicting_references
- timezone_uncertainty
- unreliable_anchor

Strictly preserves every observed timestamp and never claims that an anchor
proves the entire system clock was correct throughout an investigation.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import AnchorCorrelationRecord, utc_now_iso
from forensic_engine.clock_offset import apply_estimated_offset, parse_utc_iso

SCOPE_LIMITATION_NOTE = (
    "A correlated time anchor constrains clock offset only within its local observation tolerance window "
    "and does not prove the system clock was accurate throughout the entire investigation."
)


def _generate_correlation_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"COR-{date_part}-{secrets.token_hex(3).upper()}"


def _safe_epoch(ts_str: Optional[str]) -> Optional[float]:
    if not ts_str or not ts_str.strip():
        return None
    try:
        return parse_utc_iso(ts_str).timestamp()
    except ValueError:
        return None


def correlate_anchors_with_events(
    investigation_id: str,
    anchors: Sequence[Dict[str, Any]],
    forensic_events: Sequence[Dict[str, Any]],
    matching_tolerance_seconds: float = 300.0,
    conflict_threshold_seconds: float = 15.0,
    max_reliable_uncertainty_seconds: float = 30.0,
) -> Tuple[List[AnchorCorrelationRecord], Dict[str, str]]:
    """Correlates time anchors with Phase 4 forensic events and flags anchor status updates.

    Returns:
        (correlations, anchor_status_updates) where anchor_status_updates maps
        anchor_id -> updated detection_status (e.g., 'conflicting' or 'unreliable').
    """
    correlations: List[AnchorCorrelationRecord] = []
    anchor_status_updates: Dict[str, str] = {}
    now = utc_now_iso()

    # 1. Inspect anchor-level quality, timezone uncertainty, and inter-anchor conflicts
    valid_offset_anchors: List[Tuple[Dict[str, Any], float, float]] = []
    conflicting_anchor_ids: set[str] = set()

    for anchor in anchors:
        aid = str(anchor["anchor_id"])
        ev_id = anchor.get("forensic_event_id") or anchor.get("event_id")
        ref_tz = str(anchor.get("reference_timezone") or "UNKNOWN").upper()
        obs_ts = str(anchor.get("system_timestamp_utc") or "")
        ref_ts = str(anchor.get("external_timestamp_utc") or "") or None
        offset_val = anchor.get("calculated_offset_seconds")
        unc_val = float(anchor.get("uncertainty_seconds") or 0.0)
        rel = str(anchor.get("source_reliability") or "unverified").lower()
        status = str(anchor.get("detection_status") or "candidate")
        supp_ids = [str(ev_id)] if ev_id else []

        if ref_tz == "UNKNOWN" and ref_ts is None and str(anchor.get("reference_timestamp") or "").strip():
            anchor_status_updates[aid] = "unreliable"
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=aid,
                    forensic_event_id=str(ev_id) if ev_id else None,
                    classification="timezone_uncertainty",
                    reason=(
                        f"Anchor {aid} carries an external timestamp with an unknown or missing timezone; "
                        "UTC was not assumed and offset could not be reliably computed."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=None,
                    observed_timestamp_utc=obs_ts,
                    reference_timestamp_utc=None,
                    applied_offset_seconds=None,
                    estimated_corrected_timestamp_utc=None,
                    confidence_level="insufficient",
                    uncertainty_seconds=None,
                    supporting_event_ids=supp_ids,
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        if offset_val is None or status == "insufficient_reference" or not ref_ts:
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=aid,
                    forensic_event_id=str(ev_id) if ev_id else None,
                    classification="insufficient_reference_evidence",
                    reason=(
                        f"Anchor {aid} ({anchor.get('anchor_type')}) was detected as a local temporal "
                        "indicator or unpaired reference, but lacks a paired independent external timestamp "
                        "needed to calculate clock offset."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=None,
                    observed_timestamp_utc=obs_ts,
                    reference_timestamp_utc=ref_ts,
                    applied_offset_seconds=None,
                    estimated_corrected_timestamp_utc=None,
                    confidence_level="insufficient",
                    uncertainty_seconds=unc_val if unc_val > 0 else None,
                    supporting_event_ids=supp_ids,
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        if rel == "unverified" or unc_val > max_reliable_uncertainty_seconds:
            anchor_status_updates[aid] = "unreliable"
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=aid,
                    forensic_event_id=str(ev_id) if ev_id else None,
                    classification="unreliable_anchor",
                    reason=(
                        f"Anchor {aid} exceeds reliable uncertainty threshold (±{unc_val:.2f}s > "
                        f"±{max_reliable_uncertainty_seconds:.1f}s) or has unverified source reliability."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=0.0,
                    observed_timestamp_utc=obs_ts,
                    reference_timestamp_utc=ref_ts,
                    applied_offset_seconds=float(offset_val),
                    estimated_corrected_timestamp_utc=anchor.get("estimated_corrected_timestamp"),
                    confidence_level="low",
                    uncertainty_seconds=unc_val,
                    supporting_event_ids=supp_ids,
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        sys_ep = _safe_epoch(obs_ts)
        if sys_ep is not None:
            valid_offset_anchors.append((anchor, sys_ep, float(offset_val)))

    # 2. Pairwise conflict detection between anchors within the same matching window
    for i in range(len(valid_offset_anchors)):
        for j in range(i + 1, len(valid_offset_anchors)):
            anc_a, ep_a, off_a = valid_offset_anchors[i]
            anc_b, ep_b, off_b = valid_offset_anchors[j]
            time_gap = abs(ep_a - ep_b)
            offset_diff = abs(off_a - off_b)
            if time_gap <= matching_tolerance_seconds and offset_diff > conflict_threshold_seconds:
                aid_a = str(anc_a["anchor_id"])
                aid_b = str(anc_b["anchor_id"])
                conflicting_anchor_ids.add(aid_a)
                conflicting_anchor_ids.add(aid_b)
                anchor_status_updates[aid_a] = "conflicting"
                anchor_status_updates[aid_b] = "conflicting"

                supp = [
                    str(x)
                    for x in (
                        anc_a.get("forensic_event_id") or anc_a.get("event_id"),
                        anc_b.get("forensic_event_id") or anc_b.get("event_id"),
                    )
                    if x
                ]
                correlations.append(
                    AnchorCorrelationRecord(
                        correlation_id=_generate_correlation_id(),
                        investigation_id=investigation_id,
                        anchor_id=aid_a,
                        forensic_event_id=supp[0] if supp else None,
                        classification="conflicting_references",
                        reason=(
                            f"Anchors {aid_a} ({anc_a.get('reference_source')}, offset {off_a:+.2f}s) and "
                            f"{aid_b} ({anc_b.get('reference_source')}, offset {off_b:+.2f}s) fall within "
                            f"{time_gap:.1f}s of each other but disagree by {offset_diff:.2f}s "
                            f"(threshold {conflict_threshold_seconds:.1f}s)."
                        ),
                        matching_tolerance_seconds=matching_tolerance_seconds,
                        time_delta_seconds=round(time_gap, 3),
                        observed_timestamp_utc=str(anc_a.get("system_timestamp_utc") or ""),
                        reference_timestamp_utc=str(anc_a.get("external_timestamp_utc") or ""),
                        applied_offset_seconds=round(off_a, 4),
                        estimated_corrected_timestamp_utc=None,
                        confidence_level="low",
                        uncertainty_seconds=round(offset_diff, 4),
                        supporting_event_ids=supp,
                        limitations=(
                            "Conflicting references prevent assigning a single trusted corrected timestamp "
                            "without further investigator verification. " + SCOPE_LIMITATION_NOTE
                        ),
                        created_at=now,
                    )
                )

    # Track events already classified at the anchor level & map unreliable/conflicting anchor epochs
    classified_event_ids: set[str] = {
        str(c.forensic_event_id) for c in correlations if c.forensic_event_id
    }
    unreliable_anchors: List[Tuple[Dict[str, Any], float]] = []
    conflicting_anchors: List[Tuple[Dict[str, Any], float]] = []
    for anc in anchors:
        aid = str(anc["anchor_id"])
        sys_ep = _safe_epoch(str(anc.get("system_timestamp_utc") or ""))
        if sys_ep is None:
            continue
        if aid in conflicting_anchor_ids or anchor_status_updates.get(aid) == "conflicting":
            conflicting_anchors.append((anc, sys_ep))
        elif anchor_status_updates.get(aid) == "unreliable":
            unreliable_anchors.append((anc, sys_ep))

    # Map direct anchoring event IDs
    direct_anchor_by_event: Dict[str, Dict[str, Any]] = {}
    for anc, _, _ in valid_offset_anchors:
        ev_id = anc.get("forensic_event_id") or anc.get("event_id")
        if ev_id:
            direct_anchor_by_event[str(ev_id)] = anc

    # 3. Correlate each Phase 4 forensic event with the nearest valid non-conflicting anchor
    reliable_anchors = [
        (anc, ep, off)
        for anc, ep, off in valid_offset_anchors
        if str(anc["anchor_id"]) not in conflicting_anchor_ids
    ]

    for event in forensic_events:
        ev_id = str(event.get("event_id") or "")
        if ev_id in classified_event_ids:
            continue
        obs_utc = str(event.get("normalized_timestamp_utc") or event.get("normalized_utc") or "")
        ext_status = str(event.get("extraction_status") or "parsed")
        tz_assumption = str(event.get("timezone_assumption") or "")

        if ext_status == "timestamp_error" or not obs_utc:
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=None,
                    forensic_event_id=ev_id,
                    classification="insufficient_reference_evidence",
                    reason=(
                        f"Event {ev_id} has an unparseable timestamp ('{event.get('original_timestamp')}') "
                        "and cannot be correlated to a time anchor."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=None,
                    observed_timestamp_utc=obs_utc,
                    reference_timestamp_utc=None,
                    applied_offset_seconds=None,
                    estimated_corrected_timestamp_utc=None,
                    confidence_level="insufficient",
                    uncertainty_seconds=None,
                    supporting_event_ids=[ev_id],
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        if ext_status == "warning_naive_timezone" or "unknown" in tz_assumption.lower():
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=None,
                    forensic_event_id=ev_id,
                    classification="timezone_uncertainty",
                    reason=(
                        f"Event {ev_id} had a naive timestamp with ambiguous timezone ({tz_assumption}); "
                        "offset correlation carries unresolved timezone uncertainty."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=None,
                    observed_timestamp_utc=obs_utc,
                    reference_timestamp_utc=None,
                    applied_offset_seconds=None,
                    estimated_corrected_timestamp_utc=None,
                    confidence_level="low",
                    uncertainty_seconds=None,
                    supporting_event_ids=[ev_id],
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        # Direct anchoring event?
        if ev_id in direct_anchor_by_event:
            anc = direct_anchor_by_event[ev_id]
            aid = str(anc["anchor_id"])
            if aid in conflicting_anchor_ids:
                continue  # Already recorded under conflicting_references
            off_val = float(anc["calculated_offset_seconds"])
            unc_val = float(anc.get("uncertainty_seconds") or 1.0)
            est_corr = apply_estimated_offset(obs_utc, off_val)
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=aid,
                    forensic_event_id=ev_id,
                    classification="potential_anchoring_event",
                    reason=(
                        f"Event {ev_id} directly anchors to external reference {aid} "
                        f"({anc.get('reference_source')}), yielding offset {off_val:+.2f}s (±{unc_val:.2f}s)."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=0.0,
                    observed_timestamp_utc=obs_utc,
                    reference_timestamp_utc=str(anc.get("external_timestamp_utc") or ""),
                    applied_offset_seconds=round(off_val, 4),
                    estimated_corrected_timestamp_utc=est_corr,
                    confidence_level=str(anc.get("confidence_level") or "medium"),
                    uncertainty_seconds=round(unc_val, 4),
                    supporting_event_ids=[ev_id],
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        ev_epoch = _safe_epoch(obs_utc)
        if ev_epoch is not None:
            # Check if event falls inside a conflicting anchor window
            near_conf = [
                (anc, abs(ep - ev_epoch))
                for anc, ep in conflicting_anchors
                if abs(ep - ev_epoch) <= matching_tolerance_seconds
            ]
            if near_conf:
                c_anc, c_delta = min(near_conf, key=lambda x: x[1])
                correlations.append(
                    AnchorCorrelationRecord(
                        correlation_id=_generate_correlation_id(),
                        investigation_id=investigation_id,
                        anchor_id=str(c_anc["anchor_id"]),
                        forensic_event_id=ev_id,
                        classification="conflicting_references",
                        reason=(
                            f"Event {ev_id} falls within {c_delta:.1f}s of conflicting anchor "
                            f"{c_anc['anchor_id']}; no corrected timestamp was applied."
                        ),
                        matching_tolerance_seconds=matching_tolerance_seconds,
                        time_delta_seconds=round(c_delta, 3),
                        observed_timestamp_utc=obs_utc,
                        reference_timestamp_utc=str(c_anc.get("external_timestamp_utc") or "") or None,
                        applied_offset_seconds=None,
                        estimated_corrected_timestamp_utc=None,
                        confidence_level="low",
                        uncertainty_seconds=None,
                        supporting_event_ids=[ev_id],
                        limitations=SCOPE_LIMITATION_NOTE,
                        created_at=now,
                    )
                )
                continue

            # Check if event falls near an unreliable anchor when no reliable anchor is closer
            near_unrel = [
                (anc, abs(ep - ev_epoch))
                for anc, ep in unreliable_anchors
                if abs(ep - ev_epoch) <= matching_tolerance_seconds
            ]
            nearest_rel_delta = (
                min(abs(ep - ev_epoch) for _, ep, _ in reliable_anchors)
                if reliable_anchors
                else float("inf")
            )
            if near_unrel and nearest_rel_delta > matching_tolerance_seconds:
                u_anc, u_delta = min(near_unrel, key=lambda x: x[1])
                correlations.append(
                    AnchorCorrelationRecord(
                        correlation_id=_generate_correlation_id(),
                        investigation_id=investigation_id,
                        anchor_id=str(u_anc["anchor_id"]),
                        forensic_event_id=ev_id,
                        classification="unreliable_anchor",
                        reason=(
                            f"Nearest anchor {u_anc['anchor_id']} ({u_delta:.1f}s away) exceeds reliable "
                            "uncertainty bounds or lacks verified source reliability."
                        ),
                        matching_tolerance_seconds=matching_tolerance_seconds,
                        time_delta_seconds=round(u_delta, 3),
                        observed_timestamp_utc=obs_utc,
                        reference_timestamp_utc=str(u_anc.get("external_timestamp_utc") or "") or None,
                        applied_offset_seconds=None,
                        estimated_corrected_timestamp_utc=None,
                        confidence_level="low",
                        uncertainty_seconds=float(u_anc.get("uncertainty_seconds") or 0.0) or None,
                        supporting_event_ids=[ev_id],
                        limitations=SCOPE_LIMITATION_NOTE,
                        created_at=now,
                    )
                )
                continue

        if ev_epoch is None or not reliable_anchors:
            classification = (
                "insufficient_reference_evidence"
                if not valid_offset_anchors
                else "non_anchoring_event"
            )
            reason = (
                f"Event {ev_id} ({event.get('source_artifact')}) is an ordinary non-anchoring event; "
                "no corroborated external time anchors exist in this investigation."
                if not valid_offset_anchors
                else f"Event {ev_id} ({event.get('source_artifact')}) is a non-anchoring event with no "
                "non-conflicting reference anchor available."
            )
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=None,
                    forensic_event_id=ev_id,
                    classification=classification,
                    reason=reason,
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=None,
                    observed_timestamp_utc=obs_utc,
                    reference_timestamp_utc=None,
                    applied_offset_seconds=None,
                    estimated_corrected_timestamp_utc=None,
                    confidence_level="insufficient",
                    uncertainty_seconds=None,
                    supporting_event_ids=[ev_id],
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
            continue

        # Find closest reliable anchor by observed system timestamp proximity
        nearest_anc, nearest_ep, nearest_off = min(
            reliable_anchors, key=lambda item: abs(item[1] - ev_epoch)
        )
        delta_s = abs(nearest_ep - ev_epoch)
        if delta_s <= matching_tolerance_seconds:
            aid = str(nearest_anc["anchor_id"])
            unc_val = float(nearest_anc.get("uncertainty_seconds") or 1.0)
            est_corr = apply_estimated_offset(obs_utc, nearest_off)
            supporting = [ev_id]
            if nearest_anc.get("forensic_event_id"):
                supporting.append(str(nearest_anc["forensic_event_id"]))
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=aid,
                    forensic_event_id=ev_id,
                    classification="matching_event",
                    reason=(
                        f"Observed event {ev_id} occurred {delta_s:.1f}s from anchor {aid} "
                        f"(within ±{matching_tolerance_seconds:.0f}s tolerance); local estimated offset "
                        f"{nearest_off:+.2f}s applied to compute a separate Estimated Corrected Timestamp."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=round(delta_s, 3),
                    observed_timestamp_utc=obs_utc,
                    reference_timestamp_utc=str(nearest_anc.get("external_timestamp_utc") or ""),
                    applied_offset_seconds=round(nearest_off, 4),
                    estimated_corrected_timestamp_utc=est_corr,
                    confidence_level=str(nearest_anc.get("confidence_level") or "medium"),
                    uncertainty_seconds=round(unc_val, 4),
                    supporting_event_ids=supporting,
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )
        else:
            correlations.append(
                AnchorCorrelationRecord(
                    correlation_id=_generate_correlation_id(),
                    investigation_id=investigation_id,
                    anchor_id=None,
                    forensic_event_id=ev_id,
                    classification="non_anchoring_event",
                    reason=(
                        f"Event {ev_id} ({event.get('source_artifact')}) is a non-anchoring event located "
                        f"{delta_s:.1f}s away from the nearest anchor (exceeds ±{matching_tolerance_seconds:.0f}s "
                        "correlation window); no offset was extrapolated."
                    ),
                    matching_tolerance_seconds=matching_tolerance_seconds,
                    time_delta_seconds=round(delta_s, 3),
                    observed_timestamp_utc=obs_utc,
                    reference_timestamp_utc=None,
                    applied_offset_seconds=None,
                    estimated_corrected_timestamp_utc=None,
                    confidence_level="insufficient",
                    uncertainty_seconds=None,
                    supporting_event_ids=[ev_id],
                    limitations=SCOPE_LIMITATION_NOTE,
                    created_at=now,
                )
            )

    return correlations, anchor_status_updates
