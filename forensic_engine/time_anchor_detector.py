"""Automated Time-Anchor Identification & Classification Engine (Phase 5).

Detects and classifies candidate time anchors across 7 forensic categories
grounded in Vanini et al. (2024):
1. system_clock_sync — System clock synchronization / adjustment events (EVTX 4616, Kernel-General 1)
2. ntp_sync_record — NTP synchronization records (W32Time NTP peers/stratum or imported NTP logs)
3. windows_time_service — Windows Time-Service (W32Time) operational events
4. external_server_timestamp — External server timestamps (HTTP Date, server headers, mail/cloud timestamps)
5. authenticated_service_log — Authenticated application or service logs with server-side timestamps
6. network_derived_timestamp — Network-derived timestamps (TLS/DNS/proxy/capture external timestamps)
7. trusted_third_party_record — Investigator-supplied trusted third-party reference records

Strict forensic discipline:
- Ordinary local file timestamps ($MFT, $UsnJrnl, $LogFile, ordinary Chrome visits/downloads
  without an independent external server timestamp) are NEVER classified as external references.
- Every candidate anchor carries a structured 7-part explanation detailing why it was classified,
  supporting evidence, reference timestamp used, offset math, assumptions, uncertainty, and
  unreliability factors.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import ANCHOR_TYPE_LABELS, TimeAnchorRecord, utc_now_iso
from forensic_engine.clock_offset import calculate_individual_offset
from forensic_engine.reference_validator import (
    ValidatedReferenceRecord,
    compute_reference_fingerprint,
    parse_timestamp_strict_tz,
)

# Metadata keys that may carry authentic external server/network timestamps when present in evidence
_EXTERNAL_TS_KEYS: Tuple[str, ...] = (
    "external_timestamp",
    "server_timestamp",
    "http_date",
    "server_date",
    "ntp_reference_time",
    "ntp_server_time",
    "network_timestamp",
    "auth_server_timestamp",
    "remote_timestamp",
)

_NTP_EVENT_IDS = frozenset({35, 37, 134, 144})
_W32TIME_EVENT_IDS = frozenset({129, 142})
_CLOCK_CHANGE_EVENT_IDS = frozenset({4616, 1})

_ORDINARY_LOCAL_ARTIFACTS = frozenset(
    {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv"}
)


def _generate_anchor_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"ANC-{date_part}-{secrets.token_hex(3).upper()}"


def _build_explanation(
    why_candidate: str,
    supporting_evidence: List[str],
    reference_timestamp_used: str,
    offset_calculation: str,
    assumptions: List[str],
    remaining_uncertainty: str,
    unreliability_factors: List[str],
) -> Dict[str, Any]:
    return {
        "why_candidate": why_candidate,
        "supporting_evidence": supporting_evidence,
        "reference_timestamp_used": reference_timestamp_used,
        "offset_calculation": offset_calculation,
        "assumptions": assumptions,
        "remaining_uncertainty": remaining_uncertainty,
        "unreliability_factors": unreliability_factors,
    }


def _extract_embedded_external_ts(meta: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Inspects event metadata/EventData for an authentic external timestamp field."""
    sources = [meta]
    ev_data = meta.get("event_data")
    if isinstance(ev_data, dict):
        sources.append(ev_data)

    for container in sources:
        for key in _EXTERNAL_TS_KEYS:
            val = container.get(key)
            if val is not None and str(val).strip():
                tz_val = (
                    container.get("reference_timezone")
                    or container.get("external_timezone")
                    or container.get("server_timezone")
                    or ""
                )
                return key, str(val).strip(), str(tz_val).strip()
    return None, None, None


def _detect_from_evtx_event(
    investigation_id: str,
    event: Dict[str, Any],
) -> Optional[TimeAnchorRecord]:
    """Evaluates a normalized Windows EVTX event for clock-sync, NTP, or W32Time anchors."""
    meta = event.get("metadata") or {}
    if not isinstance(meta, dict):
        meta = {}

    win_event_id = meta.get("windows_event_id")
    provider = str(meta.get("provider_name") or "").strip()
    provider_lower = provider.lower()
    event_data = meta.get("event_data") if isinstance(meta.get("event_data"), dict) else {}
    obs_utc = str(event.get("normalized_timestamp_utc") or event.get("normalized_utc") or "").strip()
    obs_orig = str(event.get("original_timestamp") or obs_utc).strip()
    if not obs_utc:
        return None

    ev_id = str(event.get("event_id") or "")
    evidence_id = str(event.get("evidence_id") or "") or None
    ev_ref = str(event.get("evidence_reference") or ev_id)

    # Category 1: System Clock Synchronization / Change (Security 4616, Kernel-General 1)
    is_clock_change = (
        (win_event_id == 4616 and ("security" in provider_lower or "auditing" in provider_lower))
        or (win_event_id == 1 and "kernel-general" in provider_lower)
    )
    if is_clock_change:
        prev_raw = str(event_data.get("PreviousTime") or event_data.get("OldTime") or "").strip()
        new_raw = str(event_data.get("NewTime") or "").strip()
        proc_name = str(event_data.get("ProcessName") or "").strip()
        supporting = [ev_id, ev_ref]

        # Check whether an external reference timestamp was explicitly logged alongside
        ext_key, ext_val, ext_tz = _extract_embedded_external_ts(meta)
        ref_utc = ""
        ref_raw = ""
        ref_tz = "UNKNOWN"
        calc_offset: Optional[float] = None
        est_corrected: Optional[str] = None
        uncertainty = 2.0
        confidence_score = 0.45
        confidence_level = "low"
        detection_status = "insufficient_reference"
        offset_note = (
            "No independent external reference timestamp present; local PreviousTime/NewTime delta "
            "indicates a system clock discontinuity rather than an externally verified clock offset."
        )

        if ext_val:
            parsed_ref, resolved_tz, prec_unc, err = parse_timestamp_strict_tz(ext_val, ext_tz or None)
            if parsed_ref and not err:
                ref_utc = parsed_ref
                ref_raw = ext_val
                ref_tz = resolved_tz
                off_res = calculate_individual_offset(obs_utc, ref_utc, 0.5, max(1.0, prec_unc))
                calc_offset = off_res.clock_offset_seconds
                uncertainty = off_res.uncertainty_seconds
                est_corrected = off_res.estimated_corrected_timestamp_utc
                confidence_score = 0.72
                confidence_level = "medium"
                detection_status = "candidate"
                offset_note = (
                    f"Clock Offset = {ref_utc} - {obs_utc} = {calc_offset:+.4f}s (±{uncertainty:.2f}s)."
                )
        elif prev_raw and new_raw:
            prev_utc, _, _, p_err = parse_timestamp_strict_tz(prev_raw, None)
            new_utc, _, _, n_err = parse_timestamp_strict_tz(new_raw, None)
            if prev_utc and new_utc and not p_err and not n_err:
                delta_res = calculate_individual_offset(prev_utc, new_utc, 0.5, 0.5)
                offset_note = (
                    f"Local clock adjustment recorded from PreviousTime ({prev_utc}) to NewTime ({new_utc}), "
                    f"delta {delta_res.clock_offset_seconds:+.2f}s. Independent external reference is still "
                    "required to establish absolute clock skew."
                )

        limitations = (
            "Local Windows clock-change event (Event ID "
            f"{win_event_id}) proves the system clock changed at this point, which is a suspicious "
            "temporal discontinuity boundary, not standalone proof of malicious intent or global clock accuracy."
        )
        explanation = _build_explanation(
            why_candidate=(
                f"Windows Event ID {win_event_id} from '{provider}' explicitly records a system clock "
                "adjustment or synchronization boundary."
            ),
            supporting_evidence=supporting,
            reference_timestamp_used=ref_raw or "None (local clock-change boundary only)",
            offset_calculation=offset_note,
            assumptions=[
                "Event log timestamps reflect the system clock at the time the event was logged.",
                "Local clock changes partition the timeline into separate pre-change and post-change periods.",
            ],
            remaining_uncertainty=f"±{uncertainty:.2f}s (absolute skew undetermined without external reference)"
            if calc_offset is None
            else f"±{uncertainty:.2f}s combined measurement uncertainty",
            unreliability_factors=[
                "Local OS clock-change events can be triggered by legitimate NTP sync, VM host sync, or manual changes.",
                "Does not independently verify external real-world time unless paired with a trusted external reference.",
            ],
        )

        fp = compute_reference_fingerprint(
            "system_clock_sync", provider or "Windows-EVTX", ref_utc, obs_utc, ev_id
        )
        return TimeAnchorRecord(
            anchor_id=_generate_anchor_id(),
            investigation_id=investigation_id,
            evidence_id=evidence_id,
            event_id=ev_id,
            anchor_scope="local" if not ref_utc else "remote",
            anchoring_classification="anchoring_event",
            system_timestamp_utc=obs_utc,
            external_timestamp_utc=ref_utc,
            clock_skew_seconds=calc_offset if calc_offset is not None else 0.0,
            source_name=provider or "Windows Security / Kernel-General",
            source_reliability="medium" if ref_utc else "low",
            anchor_reliability="medium" if ref_utc else "low",
            confidence_score=confidence_score,
            provenance=f"EVTX Event ID {win_event_id} ({provider})" + (f" via {proc_name}" if proc_name else ""),
            evidence_reference=ev_ref,
            anchor_type="system_clock_sync",
            source_description=f"Windows system clock change event (Event ID {win_event_id}, Provider: {provider})",
            system_timestamp=obs_orig,
            reference_timestamp=ref_raw,
            reference_timezone=ref_tz,
            reference_source=provider or "Windows-System-Clock",
            matching_method="evtx_clock_change_event_id_match",
            confidence_level=confidence_level,
            uncertainty_seconds=uncertainty,
            calculated_offset_seconds=calc_offset,
            estimated_corrected_timestamp=est_corrected,
            supporting_evidence=supporting,
            limitations=limitations,
            explanation=explanation,
            detection_status=detection_status,
            reference_fingerprint=fp,
        )

    # Category 2 & 3: NTP Sync Record / Windows Time-Service (W32Time)
    is_w32time = "time-service" in provider_lower or "w32time" in provider_lower
    if is_w32time and (win_event_id in _NTP_EVENT_IDS or win_event_id in _W32TIME_EVENT_IDS):
        ntp_peer = str(
            event_data.get("TimeSource")
            or event_data.get("NtpServer")
            or event_data.get("Peer")
            or ""
        ).strip()
        anchor_type = "ntp_sync_record" if (win_event_id in _NTP_EVENT_IDS or ntp_peer) else "windows_time_service"
        ext_key, ext_val, ext_tz = _extract_embedded_external_ts(meta)

        ref_utc = ""
        ref_raw = ""
        ref_tz = "UNKNOWN"
        calc_offset = None
        est_corrected = None
        uncertainty = 2.0
        confidence_score = 0.55 if anchor_type == "ntp_sync_record" else 0.50
        confidence_level = "low"
        detection_status = "insufficient_reference"
        offset_note = (
            "Windows Time-Service logged synchronization activity, but no explicit external NTP server "
            "timestamp was embedded in the EVTX EventData payload."
        )

        if ext_val:
            parsed_ref, resolved_tz, prec_unc, err = parse_timestamp_strict_tz(ext_val, ext_tz or None)
            if parsed_ref and not err:
                ref_utc = parsed_ref
                ref_raw = ext_val
                ref_tz = resolved_tz
                off_res = calculate_individual_offset(obs_utc, ref_utc, 0.5, max(0.5, prec_unc))
                calc_offset = off_res.clock_offset_seconds
                uncertainty = off_res.uncertainty_seconds
                est_corrected = off_res.estimated_corrected_timestamp_utc
                confidence_score = 0.85 if anchor_type == "ntp_sync_record" else 0.72
                confidence_level = "high" if confidence_score >= 0.78 else "medium"
                detection_status = "verified_candidate" if confidence_level == "high" else "candidate"
                offset_note = (
                    f"Clock Offset = {ref_utc} - {obs_utc} = {calc_offset:+.4f}s (±{uncertainty:.2f}s)."
                )
        elif "ComputedOffsetSeconds" in event_data or "TimeOffset" in event_data:
            raw_off = str(event_data.get("ComputedOffsetSeconds") or event_data.get("TimeOffset") or "").strip()
            try:
                calc_offset = round(float(raw_off), 6)
                from forensic_engine.clock_offset import apply_estimated_offset

                ref_utc = apply_estimated_offset(obs_utc, calc_offset)
                ref_raw = f"Derived from W32Time offset ({calc_offset:+.4f}s)"
                ref_tz = "UTC"
                est_corrected = ref_utc
                uncertainty = 1.5
                confidence_score = 0.76
                confidence_level = "medium"
                detection_status = "candidate"
                offset_note = (
                    f"W32Time reported offset {calc_offset:+.4f}s relative to NTP peer '{ntp_peer or 'unspecified'}'."
                )
            except ValueError:
                pass

        source_label = ntp_peer or provider or "Microsoft-Windows-Time-Service"
        supporting = [ev_id, ev_ref]
        explanation = _build_explanation(
            why_candidate=(
                f"Windows Time-Service Event ID {win_event_id} ({provider}) records "
                + (f"NTP synchronization with '{ntp_peer}'." if ntp_peer else "time-service operation.")
            ),
            supporting_evidence=supporting,
            reference_timestamp_used=ref_raw or "Not embedded in EVTX record",
            offset_calculation=offset_note,
            assumptions=[
                "NTP peer identity in W32Time logs reflects the configured time hierarchy.",
                "Network propagation latency and polling intervals contribute to residual uncertainty.",
            ],
            remaining_uncertainty=f"±{uncertainty:.2f}s",
            unreliability_factors=[
                "Unauthenticated NTP traffic or internal domain controllers may themselves exhibit clock drift.",
                "An anchor at synchronization time does not guarantee the clock was accurate before or after sync.",
            ],
        )
        fp = compute_reference_fingerprint(anchor_type, source_label, ref_utc, obs_utc, ev_id)
        return TimeAnchorRecord(
            anchor_id=_generate_anchor_id(),
            investigation_id=investigation_id,
            evidence_id=evidence_id,
            event_id=ev_id,
            anchor_scope="remote" if ref_utc else "local",
            anchoring_classification="anchoring_event",
            system_timestamp_utc=obs_utc,
            external_timestamp_utc=ref_utc,
            clock_skew_seconds=calc_offset if calc_offset is not None else 0.0,
            source_name=source_label,
            source_reliability="high" if (anchor_type == "ntp_sync_record" and ref_utc) else "medium",
            anchor_reliability="high" if confidence_level == "high" else "medium" if ref_utc else "low",
            confidence_score=confidence_score,
            provenance=f"EVTX Event ID {win_event_id} ({provider})",
            evidence_reference=ev_ref,
            anchor_type=anchor_type,
            source_description=f"{ANCHOR_TYPE_LABELS[anchor_type]} — EVTX Event ID {win_event_id}",
            system_timestamp=obs_orig,
            reference_timestamp=ref_raw,
            reference_timezone=ref_tz,
            reference_source=source_label,
            matching_method="evtx_w32time_ntp_rule",
            confidence_level=confidence_level,
            uncertainty_seconds=uncertainty,
            calculated_offset_seconds=calc_offset,
            estimated_corrected_timestamp=est_corrected,
            supporting_evidence=supporting,
            limitations=(
                "W32Time/NTP logs only constrain clock accuracy near the logged sync event and require "
                "external timestamp data to quantify exact clock offset."
            ),
            explanation=explanation,
            detection_status=detection_status,
            reference_fingerprint=fp,
        )

    return None


def _detect_from_embedded_external_metadata(
    investigation_id: str,
    event: Dict[str, Any],
) -> Optional[TimeAnchorRecord]:
    """Detects Categories 4, 5, 6 ONLY when explicit external/server/network timestamps exist in metadata."""
    source_artifact = str(event.get("source_artifact") or "").lower()
    # Strict guardrail: ordinary local NTFS file timestamps are NEVER treated as external anchors alone
    if source_artifact in _ORDINARY_LOCAL_ARTIFACTS:
        return None

    meta = event.get("metadata") or {}
    if not isinstance(meta, dict):
        return None

    ext_key, ext_val, ext_tz = _extract_embedded_external_ts(meta)
    if not ext_key or not ext_val:
        return None

    obs_utc = str(event.get("normalized_timestamp_utc") or event.get("normalized_utc") or "").strip()
    obs_orig = str(event.get("original_timestamp") or obs_utc).strip()
    if not obs_utc:
        return None

    ref_utc, resolved_tz, prec_unc, err = parse_timestamp_strict_tz(ext_val, ext_tz or None)
    ev_id = str(event.get("event_id") or "")
    evidence_id = str(event.get("evidence_id") or "") or None
    ev_ref = str(event.get("evidence_reference") or ev_id)

    if ext_key in {"auth_server_timestamp"}:
        anchor_type = "authenticated_service_log"
        base_rel = "high"
        base_conf = 0.80
    elif ext_key in {"network_timestamp", "remote_timestamp"}:
        anchor_type = "network_derived_timestamp"
        base_rel = "medium"
        base_conf = 0.72
    else:
        anchor_type = "external_server_timestamp"
        base_rel = "medium"
        base_conf = 0.75

    ref_source = str(
        meta.get("reference_source")
        or meta.get("server_host")
        or meta.get("host_key")
        or meta.get("url")
        or source_artifact
    ).strip()[:160]

    if err or not ref_utc:
        # Preserve timezone uncertainty transparently instead of silently assuming UTC
        fp = compute_reference_fingerprint(anchor_type, ref_source, ext_val, obs_utc, ev_id)
        return TimeAnchorRecord(
            anchor_id=_generate_anchor_id(),
            investigation_id=investigation_id,
            evidence_id=evidence_id,
            event_id=ev_id,
            anchor_scope="remote",
            anchoring_classification="anchoring_event",
            system_timestamp_utc=obs_utc,
            external_timestamp_utc="",
            clock_skew_seconds=0.0,
            source_name=ref_source,
            source_reliability="unverified",
            anchor_reliability="low",
            confidence_score=0.25,
            provenance=f"Metadata field '{ext_key}' on {ev_ref}",
            evidence_reference=ev_ref,
            anchor_type=anchor_type,
            source_description=f"Embedded external timestamp field '{ext_key}' with unresolved timezone/format",
            system_timestamp=obs_orig,
            reference_timestamp=ext_val,
            reference_timezone="UNKNOWN",
            reference_source=ref_source,
            matching_method=f"metadata_external_field:{ext_key}",
            confidence_level="insufficient",
            uncertainty_seconds=0.0,
            calculated_offset_seconds=None,
            estimated_corrected_timestamp=None,
            supporting_evidence=[ev_id, ev_ref],
            limitations=f"External timestamp could not be strictly converted to UTC: {err}",
            explanation=_build_explanation(
                why_candidate=f"Metadata field '{ext_key}' contained a potential external server/network timestamp.",
                supporting_evidence=[ev_id, ev_ref],
                reference_timestamp_used=ext_val,
                offset_calculation="Not calculated because reference timestamp lacked a valid explicit timezone.",
                assumptions=["No UTC assumption was silently applied."],
                remaining_uncertainty="Undetermined due to timezone or format ambiguity.",
                unreliability_factors=[err or "Invalid external reference timestamp."],
            ),
            detection_status="unreliable",
            reference_fingerprint=fp,
        )

    off_res = calculate_individual_offset(obs_utc, ref_utc, 0.5, max(1.0, prec_unc))
    conf_level = "high" if base_conf >= 0.78 else "medium"
    fp = compute_reference_fingerprint(anchor_type, ref_source, ref_utc, obs_utc, ev_id)
    return TimeAnchorRecord(
        anchor_id=_generate_anchor_id(),
        investigation_id=investigation_id,
        evidence_id=evidence_id,
        event_id=ev_id,
        anchor_scope="remote",
        anchoring_classification="anchoring_event",
        system_timestamp_utc=obs_utc,
        external_timestamp_utc=ref_utc,
        clock_skew_seconds=off_res.clock_offset_seconds,
        source_name=ref_source,
        source_reliability=base_rel,
        anchor_reliability=conf_level,
        confidence_score=base_conf,
        provenance=f"Embedded external timestamp field '{ext_key}' from {ev_ref}",
        evidence_reference=ev_ref,
        anchor_type=anchor_type,
        source_description=f"{ANCHOR_TYPE_LABELS[anchor_type]} extracted from '{ext_key}'",
        system_timestamp=obs_orig,
        reference_timestamp=ext_val,
        reference_timezone=resolved_tz,
        reference_source=ref_source,
        matching_method=f"metadata_external_field:{ext_key}",
        confidence_level=conf_level,
        uncertainty_seconds=off_res.uncertainty_seconds,
        calculated_offset_seconds=off_res.clock_offset_seconds,
        estimated_corrected_timestamp=off_res.estimated_corrected_timestamp_utc,
        supporting_evidence=[ev_id, ev_ref],
        limitations=(
            "External server or network timestamps reflect the remote server's clock and network transit "
            "delay; they constrain local clock skew only near this specific interaction."
        ),
        explanation=_build_explanation(
            why_candidate=f"Event metadata contained explicit external field '{ext_key}' from '{ref_source}'.",
            supporting_evidence=[ev_id, ev_ref],
            reference_timestamp_used=f"{ext_val} (UTC: {ref_utc})",
            offset_calculation=(
                f"Clock Offset = {ref_utc} - {obs_utc} = {off_res.clock_offset_seconds:+.4f}s "
                f"(±{off_res.uncertainty_seconds:.2f}s)."
            ),
            assumptions=[
                f"Remote reference timezone explicitly verified as '{resolved_tz}'.",
                "Remote server clock is assumed reasonably synchronized to UTC.",
            ],
            remaining_uncertainty=f"±{off_res.uncertainty_seconds:.2f}s",
            unreliability_factors=[
                "Remote server clock misconfiguration or cached HTTP headers could skew the reference.",
            ],
        ),
        detection_status="verified_candidate" if conf_level == "high" else "candidate",
        reference_fingerprint=fp,
    )


def detect_anchors_from_events(
    investigation_id: str,
    forensic_events: Sequence[Dict[str, Any]],
) -> List[TimeAnchorRecord]:
    """Scans normalized Phase 4 forensic events to detect genuine candidate time anchors."""
    candidates: List[TimeAnchorRecord] = []
    seen_fps: set[str] = set()

    for event in forensic_events:
        if str(event.get("extraction_status") or "") == "timestamp_error":
            continue

        anchor: Optional[TimeAnchorRecord] = None
        if str(event.get("source_artifact") or "") == "windows_evtx":
            anchor = _detect_from_evtx_event(investigation_id, event)
        if anchor is None:
            anchor = _detect_from_embedded_external_metadata(investigation_id, event)

        if anchor is not None and anchor.reference_fingerprint not in seen_fps:
            seen_fps.add(anchor.reference_fingerprint)
            candidates.append(anchor)

    return candidates


def build_anchor_from_validated_reference(
    investigation_id: str,
    validated_ref: ValidatedReferenceRecord,
    matched_event: Optional[Dict[str, Any]] = None,
) -> TimeAnchorRecord:
    """Constructs a TimeAnchorRecord from an investigator-supplied validated CSV/JSON reference."""
    obs_utc = ""
    obs_orig = ""
    ev_id = validated_ref.forensic_event_id
    evidence_id = validated_ref.evidence_id
    matching_method = "investigator_supplied_reference"
    supporting = list(validated_ref.supporting_evidence)

    if validated_ref.system_timestamp_utc:
        obs_utc = validated_ref.system_timestamp_utc
        obs_orig = validated_ref.system_timestamp_raw
        if matched_event is not None:
            ev_id = str(matched_event.get("event_id") or ev_id or "") or None
            evidence_id = str(matched_event.get("evidence_id") or evidence_id or "") or None
            matching_method = "explicit_system_timestamp_with_event_link"
            if ev_id and ev_id not in supporting:
                supporting.append(ev_id)
        else:
            matching_method = "explicit_investigator_timestamp_pair"
    elif matched_event is not None:
        obs_utc = str(matched_event.get("normalized_timestamp_utc") or matched_event.get("normalized_utc") or "")
        obs_orig = str(matched_event.get("original_timestamp") or obs_utc)
        ev_id = str(matched_event.get("event_id") or "") or None
        evidence_id = str(matched_event.get("evidence_id") or "") or None
        matching_method = "event_id_or_window_correlation"
        if ev_id and ev_id not in supporting:
            supporting.append(ev_id)

    calc_offset: Optional[float] = None
    est_corrected: Optional[str] = None
    uncertainty = validated_ref.uncertainty_seconds
    detection_status = "candidate"
    confidence_level = validated_ref.confidence_level
    confidence_score = validated_ref.confidence_score
    offset_text = "No paired observed system timestamp available to calculate clock offset."

    if obs_utc:
        off_res = calculate_individual_offset(
            system_timestamp_utc=obs_utc,
            reference_timestamp_utc=validated_ref.reference_timestamp_utc,
            system_uncertainty_seconds=0.5,
            reference_uncertainty_seconds=validated_ref.uncertainty_seconds,
        )
        calc_offset = off_res.clock_offset_seconds
        uncertainty = off_res.uncertainty_seconds
        est_corrected = off_res.estimated_corrected_timestamp_utc
        detection_status = "verified_candidate" if confidence_level == "high" else "candidate"
        offset_text = (
            f"Clock Offset = Reference ({validated_ref.reference_timestamp_utc}) - "
            f"System ({obs_utc}) = {calc_offset:+.4f}s (±{uncertainty:.2f}s; {off_res.direction})."
        )
    else:
        detection_status = "insufficient_reference"
        confidence_level = "insufficient"
        confidence_score = min(confidence_score, 0.35)

    limitations = (
        "Investigator-supplied external reference anchor constrains clock behavior near the matched "
        "observation only; it does not prove the system clock was accurate across the entire case timeline."
    )
    if validated_ref.warnings:
        limitations += " Warnings: " + " ".join(validated_ref.warnings)

    explanation = _build_explanation(
        why_candidate=(
            f"Validated independent reference from '{validated_ref.reference_source}' "
            f"({ANCHOR_TYPE_LABELS.get(validated_ref.anchor_type, validated_ref.anchor_type)})."
        ),
        supporting_evidence=supporting,
        reference_timestamp_used=(
            f"{validated_ref.reference_timestamp_raw} (Timezone: {validated_ref.reference_timezone}, "
            f"UTC: {validated_ref.reference_timestamp_utc})"
        ),
        offset_calculation=offset_text,
        assumptions=[
            validated_ref.authenticity_notes,
            "Observed system timestamp is preserved unchanged; Estimated Corrected Timestamp is computed separately.",
        ],
        remaining_uncertainty=f"±{uncertainty:.2f}s combined quadrature uncertainty",
        unreliability_factors=[
            "Reliability depends on independent provenance and clock accuracy of the external reference provider.",
            "Clock jumps or manual time changes outside this observation window are not ruled out by this anchor.",
        ],
    )

    anchor_scope = (
        "manual_reference"
        if validated_ref.anchor_type == "trusted_third_party_record"
        else "remote"
    )
    fp = compute_reference_fingerprint(
        validated_ref.anchor_type,
        validated_ref.reference_source,
        validated_ref.reference_timestamp_utc,
        obs_utc,
        ev_id,
    )

    return TimeAnchorRecord(
        anchor_id=_generate_anchor_id(),
        investigation_id=investigation_id,
        evidence_id=evidence_id,
        event_id=ev_id,
        anchor_scope=anchor_scope,
        anchoring_classification="anchoring_event",
        system_timestamp_utc=obs_utc,
        external_timestamp_utc=validated_ref.reference_timestamp_utc,
        clock_skew_seconds=calc_offset if calc_offset is not None else 0.0,
        source_name=validated_ref.reference_source,
        source_reliability=validated_ref.source_reliability,
        anchor_reliability=confidence_level,
        confidence_score=confidence_score,
        provenance=validated_ref.source_description,
        retrieved_at_utc=utc_now_iso(),
        evidence_reference=", ".join(supporting[:3]),
        anchor_type=validated_ref.anchor_type,
        source_description=validated_ref.source_description,
        system_timestamp=obs_orig,
        reference_timestamp=validated_ref.reference_timestamp_raw,
        reference_timezone=validated_ref.reference_timezone,
        reference_source=validated_ref.reference_source,
        matching_method=matching_method,
        confidence_level=confidence_level,
        uncertainty_seconds=uncertainty,
        calculated_offset_seconds=calc_offset,
        estimated_corrected_timestamp=est_corrected,
        supporting_evidence=supporting,
        limitations=limitations,
        explanation=explanation,
        detection_status=detection_status,
        reference_fingerprint=fp,
    )
