"""Cross-Artifact NTFS Forensic Correlation Engine (Phase 7).

Correlates evidence across all 6 forensic layers:
1. $MFT ($STANDARD_INFORMATION & $FILE_NAME parsed CSV entries)
2. $UsnJrnl (parsed CSV reason flags & update timestamps)
3. $LogFile (parsed CSV metadata transactions & LSNs)
4. Phase 4 non-NTFS events (EVTX clock changes, Chrome downloads referencing filename)
5. Phase 5 validated external time anchors
6. Phase 6 temporal boundaries & piecewise clock-model segments

Correlation Discipline:
- Prioritizes reliable NTFS identifiers before falling back to filename matching:
  1. `file_reference_and_sequence`
  2. `file_reference_only`
  3. `full_path_match`
  4. `filename_fallback`
- NEVER correlates two records solely because their timestamps are close.
- Deduplicates identical evidence representations so duplicate rows are never
  counted as independent corroboration.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import NTFSRecordCorrelationRecord, utc_now_iso
from forensic_engine.clock_offset import parse_utc_iso
from forensic_engine.ntfs_logfile_analyzer import LogFileAnalysisResult, LogFileAnalyzedRecord
from forensic_engine.ntfs_timestamp_comparator import MFTComparisonBatchResult, MFTComparisonRecord
from forensic_engine.ntfs_usn_analyzer import USNAnalysisResult, USNAnalyzedRecord


def _gen_corr_id() -> str:
    return f"NCOR-{secrets.token_hex(4).upper()}"


def _try_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return parse_utc_iso(str(ts).strip()).timestamp()
    except ValueError:
        return None


def _norm_path(path_str: str) -> str:
    return (path_str or "").strip().replace("/", "\\").lower().lstrip(".\\")


def _norm_ref(ref: str) -> str:
    cleaned = (ref or "").strip()
    if "-" in cleaned:
        # Handle "12345-2" style file reference strings
        return cleaned.split("-", 1)[0].strip()
    return cleaned


def _extract_ref_seq(ref: str, seq: str) -> Tuple[str, str]:
    cleaned_ref = (ref or "").strip()
    cleaned_seq = (seq or "").strip()
    if "-" in cleaned_ref and not cleaned_seq:
        parts = cleaned_ref.split("-", 1)
        return parts[0].strip(), parts[1].strip()
    return _norm_ref(cleaned_ref), cleaned_seq


def _match_identifier(
    mft_rec: MFTComparisonRecord,
    other_ref: str,
    other_seq: str,
    other_path: str,
    other_name: str,
) -> Optional[Tuple[str, str, str, Dict[str, Any]]]:
    """Matches by strict identifier hierarchy. Returns (method, confidence, explanation, fields) or None."""
    m_ref = _norm_ref(mft_rec.entry_number)
    m_seq = (mft_rec.sequence_number or "").strip()
    o_ref, o_seq = _extract_ref_seq(other_ref, other_seq)

    if m_ref and o_ref and m_ref == o_ref:
        if m_seq and o_seq:
            if m_seq == o_seq:
                return (
                    "file_reference_and_sequence",
                    "high",
                    f"Exact MFT entry number ({m_ref}) and sequence number ({m_seq}) match.",
                    {"entry_number": m_ref, "sequence_number": m_seq},
                )
            # Entry number matched but sequence number differs -> reused MFT slot, do NOT match!
            return None
        return (
            "file_reference_only",
            "medium",
            (
                f"Matched on MFT entry number ({m_ref}); sequence number was unavailable on one record, "
                "so MFT entry reuse cannot be completely excluded."
            ),
            {"entry_number": m_ref, "sequence_number_mft": m_seq, "sequence_number_other": o_seq},
        )

    # Only fall back to path/filename when file references are NOT both present & conflicting
    if m_ref and o_ref and m_ref != o_ref:
        return None

    m_path = _norm_path(mft_rec.file_path)
    o_path = _norm_path(other_path)
    if m_path and o_path and "\\" in m_path and m_path == o_path:
        return (
            "full_path_match",
            "medium",
            f"Matched on normalized full file path ('{mft_rec.file_path}') because file reference was absent on one side.",
            {"normalized_path": m_path},
        )

    m_name = (mft_rec.file_name or "").strip().lower()
    o_name = (other_name or "").strip().lower()
    if m_name and o_name and m_name == o_name and len(m_name) >= 3:
        return (
            "filename_fallback",
            "low",
            (
                f"Fallback match on filename ('{mft_rec.file_name}') only because file reference and full path "
                "were unavailable; identically named files in different directories cannot be ruled out."
            ),
            {"file_name": mft_rec.file_name},
        )

    return None


@dataclass
class CorrelatedFileBundle:
    """All correlated artifacts, temporal anchors, and clock boundaries for a single MFT file."""

    mft_record: MFTComparisonRecord
    usn_records: List[USNAnalyzedRecord] = field(default_factory=list)
    logfile_records: List[LogFileAnalyzedRecord] = field(default_factory=list)
    related_phase4_events: List[Dict[str, Any]] = field(default_factory=list)
    relevant_anchors: List[Dict[str, Any]] = field(default_factory=list)
    conflicting_anchors: List[Dict[str, Any]] = field(default_factory=list)
    explaining_boundaries: List[Dict[str, Any]] = field(default_factory=list)
    nearby_boundaries: List[Dict[str, Any]] = field(default_factory=list)
    correlations: List[NTFSRecordCorrelationRecord] = field(default_factory=list)
    independent_artifact_types: List[str] = field(default_factory=list)
    has_reliable_identifier_link: bool = False


@dataclass
class CrossCorrelationResult:
    bundles: Dict[str, CorrelatedFileBundle] = field(default_factory=dict)
    correlations: List[NTFSRecordCorrelationRecord] = field(default_factory=list)
    unmatched_usn_count: int = 0
    unmatched_logfile_count: int = 0
    limitations: List[str] = field(default_factory=list)


def correlate_ntfs_artifacts(
    *,
    investigation_id: str,
    run_id: str,
    mft_batch: MFTComparisonBatchResult,
    usn_result: USNAnalysisResult,
    logfile_result: LogFileAnalysisResult,
    forensic_events: Sequence[Dict[str, Any]],
    time_anchors: Sequence[Dict[str, Any]],
    temporal_boundaries: Sequence[Dict[str, Any]],
    clock_segments: Sequence[Dict[str, Any]],
    correlation_tolerance_seconds: float = 300.0,
) -> CrossCorrelationResult:
    """Performs deterministic, identifier-first cross-artifact correlation across Phases 4–7."""
    res = CrossCorrelationResult()
    now = utc_now_iso()

    # Pre-filter Phase 4 non-NTFS events (e.g., Chrome downloads referencing filenames, EVTX clock changes)
    non_ntfs_events = [
        ev
        for ev in forensic_events
        if isinstance(ev, dict)
        and str(ev.get("source_artifact") or "").lower()
        not in {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv"}
    ]

    # Pre-filter validated Phase 5 anchors (excluding rejected or unknown timezone)
    valid_anchors: List[Dict[str, Any]] = []
    for anc in time_anchors:
        if not isinstance(anc, dict):
            continue
        det_status = str(anc.get("detection_status") or "").lower()
        tz_str = str(anc.get("reference_timezone") or "UNKNOWN").upper()
        if det_status == "rejected" or tz_str == "UNKNOWN":
            continue
        if anc.get("calculated_offset_seconds") is not None:
            valid_anchors.append(anc)

    # Identify conflicting external anchors (two anchors within 3600s disagreeing by > 30s)
    global_conflicting_anchor_ids: set[str] = set()
    for idx_a, anc_a in enumerate(valid_anchors):
        ep_a = _try_epoch(anc_a.get("system_timestamp_utc") or anc_a.get("system_timestamp"))
        off_a = anc_a.get("calculated_offset_seconds")
        if ep_a is None or off_a is None:
            continue
        for anc_b in valid_anchors[idx_a + 1 :]:
            ep_b = _try_epoch(anc_b.get("system_timestamp_utc") or anc_b.get("system_timestamp"))
            off_b = anc_b.get("calculated_offset_seconds")
            if ep_b is None or off_b is None:
                continue
            unc_a = float(anc_a.get("uncertainty_seconds") or 0.0)
            unc_b = float(anc_b.get("uncertainty_seconds") or 0.0)
            if abs(ep_a - ep_b) <= 3600.0 and abs(float(off_a) - float(off_b)) > max(30.0, unc_a + unc_b + 5.0):
                global_conflicting_anchor_ids.add(str(anc_a.get("anchor_id") or ""))
                global_conflicting_anchor_ids.add(str(anc_b.get("anchor_id") or ""))

    matched_usn_ids: set[str] = set()
    matched_lf_ids: set[str] = set()
    seen_corr_keys: set[Tuple[str, str, str, str]] = set()

    for mft_rec in mft_batch.comparisons:
        bundle = CorrelatedFileBundle(
            mft_record=mft_rec,
            independent_artifact_types=["ntfs_mft_csv"],
        )
        mft_anchor_ep = (
            _try_epoch(mft_rec.fn_timestamps.get("created"))
            or _try_epoch(mft_rec.si_timestamps.get("created"))
            or _try_epoch(mft_rec.si_timestamps.get("modified"))
        )
        mft_primary_ref_id = (
            mft_rec.source_record_ids[0]
            if mft_rec.source_record_ids
            else f"mft:{mft_rec.entry_number or mft_rec.file_name}"
        )

        # 1. Correlate $MFT <-> $UsnJrnl
        for usn_rec in usn_result.records:
            match = _match_identifier(
                mft_rec,
                usn_rec.file_reference,
                usn_rec.sequence_number,
                usn_rec.file_path,
                usn_rec.file_name,
            )
            if match is None:
                continue
            method, conf_level, conf_exp, supp_fields = match
            bundle.usn_records.append(usn_rec)
            matched_usn_ids.add(usn_rec.event_id or usn_rec.source_record_id)
            if "ntfs_usn_csv" not in bundle.independent_artifact_types:
                bundle.independent_artifact_types.append("ntfs_usn_csv")
            if method in {"file_reference_and_sequence", "file_reference_only"}:
                bundle.has_reliable_identifier_link = True

            time_delta = None
            if mft_anchor_ep is not None and usn_rec.epoch_seconds is not None:
                time_delta = round(usn_rec.epoch_seconds - mft_anchor_ep, 4)

            ckey = ("ntfs_mft_csv", mft_primary_ref_id, "ntfs_usn_csv", usn_rec.source_record_id)
            if ckey not in seen_corr_keys:
                seen_corr_keys.add(ckey)
                corr = NTFSRecordCorrelationRecord(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    file_name=mft_rec.file_name,
                    file_reference=mft_rec.entry_number,
                    sequence_number=mft_rec.sequence_number,
                    source_artifact_a="ntfs_mft_csv",
                    source_record_a=mft_primary_ref_id,
                    source_artifact_b="ntfs_usn_csv",
                    source_record_b=usn_rec.source_record_id,
                    correlation_method=method,
                    time_tolerance_seconds=correlation_tolerance_seconds,
                    time_delta_seconds=time_delta,
                    supporting_fields={
                        **supp_fields,
                        "usn_reason_flags": usn_rec.reason_flags,
                        "usn_timestamp_utc": usn_rec.timestamp_utc,
                    },
                    source_artifact_ids=[
                        aid for aid in (mft_rec.evidence_id, usn_rec.evidence_id) if aid
                    ],
                    confidence_level=conf_level,
                    confidence_explanation=conf_exp,
                    limitations=(
                        "Correlated from parsed CSV exports; does not verify raw NTFS binary record clusters."
                    ),
                    independent_sources_count=2,
                    created_at=now,
                )
                bundle.correlations.append(corr)
                res.correlations.append(corr)

        # 2. Correlate $MFT <-> $LogFile
        for lf_rec in logfile_result.records:
            match = _match_identifier(
                mft_rec,
                lf_rec.file_reference,
                "",
                lf_rec.file_path,
                lf_rec.file_name,
            )
            if match is None:
                continue
            method, conf_level, conf_exp, supp_fields = match
            bundle.logfile_records.append(lf_rec)
            matched_lf_ids.add(lf_rec.event_id or lf_rec.source_record_id)
            if "ntfs_logfile_csv" not in bundle.independent_artifact_types:
                bundle.independent_artifact_types.append("ntfs_logfile_csv")
            if method in {"file_reference_and_sequence", "file_reference_only"}:
                bundle.has_reliable_identifier_link = True

            time_delta = None
            if mft_anchor_ep is not None and lf_rec.epoch_seconds is not None:
                time_delta = round(lf_rec.epoch_seconds - mft_anchor_ep, 4)

            ckey = ("ntfs_mft_csv", mft_primary_ref_id, "ntfs_logfile_csv", lf_rec.source_record_id)
            if ckey not in seen_corr_keys:
                seen_corr_keys.add(ckey)
                corr = NTFSRecordCorrelationRecord(
                    correlation_id=_gen_corr_id(),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    file_name=mft_rec.file_name,
                    file_reference=mft_rec.entry_number,
                    sequence_number=mft_rec.sequence_number,
                    source_artifact_a="ntfs_mft_csv",
                    source_record_a=mft_primary_ref_id,
                    source_artifact_b="ntfs_logfile_csv",
                    source_record_b=lf_rec.source_record_id,
                    correlation_method=method,
                    time_tolerance_seconds=correlation_tolerance_seconds,
                    time_delta_seconds=time_delta,
                    supporting_fields={
                        **supp_fields,
                        "lsn": lf_rec.lsn,
                        "transaction_id": lf_rec.transaction_id,
                        "redo_operation": lf_rec.redo_operation,
                        "attribute_type": lf_rec.attribute_type,
                        "raw_binary_logfile_parsed": False,
                    },
                    source_artifact_ids=[
                        aid for aid in (mft_rec.evidence_id, lf_rec.evidence_id) if aid
                    ],
                    confidence_level=conf_level,
                    confidence_explanation=conf_exp,
                    limitations=(
                        "Correlated with investigator-supplied parsed $LogFile CSV export (raw_binary_logfile_parsed=False)."
                    ),
                    independent_sources_count=2,
                    created_at=now,
                )
                bundle.correlations.append(corr)
                res.correlations.append(corr)

        # 3. Correlate $MFT <-> Phase 4 Non-NTFS Events (strictly by filename/path reference — NEVER time-only)
        m_name_low = (mft_rec.file_name or "").strip().lower()
        if m_name_low and len(m_name_low) >= 4:
            for ev in non_ntfs_events:
                obj_name = str(ev.get("object_name") or "").strip().lower()
                obj_path = str(ev.get("object_path") or "").strip().lower()
                if m_name_low == obj_name or (m_name_low in obj_path and ("/" in obj_path or "\\" in obj_path)):
                    bundle.related_phase4_events.append(ev)
                    src_art = str(ev.get("source_artifact") or "phase4_event")
                    if src_art not in bundle.independent_artifact_types:
                        bundle.independent_artifact_types.append(src_art)
                    ev_id = str(ev.get("event_id") or ev.get("source_record_id") or "")
                    ckey = ("ntfs_mft_csv", mft_primary_ref_id, src_art, ev_id)
                    if ckey not in seen_corr_keys:
                        seen_corr_keys.add(ckey)
                        ev_ep = _try_epoch(ev.get("normalized_timestamp_utc") or ev.get("normalized_utc"))
                        td = (
                            round(ev_ep - mft_anchor_ep, 4)
                            if (ev_ep is not None and mft_anchor_ep is not None)
                            else None
                        )
                        corr = NTFSRecordCorrelationRecord(
                            correlation_id=_gen_corr_id(),
                            run_id=run_id,
                            investigation_id=investigation_id,
                            file_name=mft_rec.file_name,
                            file_reference=mft_rec.entry_number,
                            sequence_number=mft_rec.sequence_number,
                            source_artifact_a="ntfs_mft_csv",
                            source_record_a=mft_primary_ref_id,
                            source_artifact_b=src_art,
                            source_record_b=ev_id,
                            correlation_method="filename_artifact_reference",
                            time_tolerance_seconds=correlation_tolerance_seconds,
                            time_delta_seconds=td,
                            supporting_fields={
                                "matched_filename": mft_rec.file_name,
                                "other_event_type": ev.get("event_type"),
                                "other_timestamp_utc": ev.get("normalized_timestamp_utc") or ev.get("normalized_utc"),
                            },
                            source_artifact_ids=[
                                aid
                                for aid in (mft_rec.evidence_id, str(ev.get("evidence_id") or ""))
                                if aid
                            ],
                            confidence_level="low",
                            confidence_explanation=(
                                f"Matched '{mft_rec.file_name}' against {src_art} object path/name; "
                                "filename-only cross-artifact link requires investigator verification."
                            ),
                            limitations="Non-NTFS artifacts lack NTFS MFT entry numbers; correlation relies on filename matching.",
                            independent_sources_count=2,
                            created_at=now,
                        )
                        bundle.correlations.append(corr)
                        res.correlations.append(corr)

        # 4. Evaluate Phase 5 Time Anchors relevant to this file's observed timestamps
        file_epochs = [
            ep
            for ep in (
                _try_epoch(mft_rec.si_timestamps.get("created")),
                _try_epoch(mft_rec.si_timestamps.get("modified")),
                _try_epoch(mft_rec.fn_timestamps.get("created")),
                _try_epoch(mft_rec.fn_timestamps.get("modified")),
            )
            if ep is not None
        ]
        if file_epochs and valid_anchors:
            min_f, max_f = min(file_epochs), max(file_epochs)
            for anc in valid_anchors:
                anc_ep = _try_epoch(anc.get("system_timestamp_utc") or anc.get("system_timestamp"))
                if anc_ep is None:
                    continue
                # Associate anchors covering the investigation span around the file (within 24h)
                if (min_f - 86400.0) <= anc_ep <= (max_f + 86400.0):
                    bundle.relevant_anchors.append(anc)
                    if str(anc.get("anchor_id") or "") in global_conflicting_anchor_ids:
                        bundle.conflicting_anchors.append(anc)

        # 5. Evaluate Phase 6 Temporal Boundaries to test whether an SI/FN or MFT/USN jump
        # can be explained by a supported clock-offset transition!
        si_fn_diffs = [
            d for d in mft_rec.si_fn_differences_seconds.values() if d is not None and abs(d) >= 30.0
        ]
        for bnd in temporal_boundaries:
            if not isinstance(bnd, dict):
                continue
            b_type = str(bnd.get("boundary_type") or "")
            if b_type not in {
                "abrupt_offset_transition",
                "system_time_change_event",
                "clock_sync_event",
                "uncertain_transition",
            }:
                continue
            b_start = _try_epoch(bnd.get("earliest_possible_time") or bnd.get("boundary_start_utc"))
            b_end = _try_epoch(bnd.get("latest_possible_time") or bnd.get("boundary_end_utc"))
            if b_start is None or b_end is None:
                continue

            # Check whether boundary falls near or between file's observed timestamps
            is_near = False
            if file_epochs:
                f_min, f_max = min(file_epochs), max(file_epochs)
                if (f_min - 7200.0) <= b_end and b_start <= (f_max + 7200.0):
                    is_near = True
            if is_near:
                bundle.nearby_boundaries.append(bnd)

            off_change = bnd.get("offset_change_seconds")
            if off_change is not None and si_fn_diffs:
                step_mag = abs(float(off_change))
                bnd_unc = float(bnd.get("uncertainty_seconds") or 0.0)
                tolerance = max(60.0, bnd_unc * 3.0, step_mag * 0.15)
                # Does any observed SI-FN discrepancy magnitude match the Phase 6 clock step?
                for d_val in si_fn_diffs:
                    if step_mag >= 30.0 and abs(abs(d_val) - step_mag) <= tolerance:
                        # Confirm boundary is temporally plausibly associated (within 48h or between SI and FN)
                        if is_near or (
                            file_epochs
                            and min(file_epochs) - 172800.0 <= b_end
                            and b_start <= max(file_epochs) + 172800.0
                        ):
                            bundle.explaining_boundaries.append(bnd)
                            break

        res.bundles[mft_rec.entry_key] = bundle

    res.unmatched_usn_count = sum(
        1 for r in usn_result.records if (r.event_id or r.source_record_id) not in matched_usn_ids
    )
    res.unmatched_logfile_count = sum(
        1 for r in logfile_result.records if (r.event_id or r.source_record_id) not in matched_lf_ids
    )

    if res.unmatched_usn_count > 0:
        res.limitations.append(
            f"{res.unmatched_usn_count} parsed $UsnJrnl record(s) could not be linked to an $MFT entry "
            "(deleted files, partial CSV exports, or missing file reference numbers)."
        )
    if res.unmatched_logfile_count > 0:
        res.limitations.append(
            f"{res.unmatched_logfile_count} parsed $LogFile record(s) could not be linked to an $MFT entry."
        )
    return res
