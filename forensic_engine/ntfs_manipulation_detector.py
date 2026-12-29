"""Advanced Rule-Based NTFS Timestamp Manipulation Detection Engine (Phase 7).

Orchestrates all 10 independent forensic rule families (`NTFS-001` through `NTFS-010`)
combining:
- `$MFT` `$SI` vs `$FN` timestamp comparison (`ntfs_timestamp_comparator.py`)
- `$UsnJrnl` parsed CSV analysis (`ntfs_usn_analyzer.py`)
- `$LogFile` parsed CSV transaction analysis (`ntfs_logfile_analyzer.py`)
- Identifier-prioritized cross-artifact correlation (`ntfs_cross_correlator.py`)
- Phase 5 validated external time anchors
- Phase 6 temporal windows, boundaries, and piecewise clock models
- 12-part structured forensic explanations (`ntfs_explanation_engine.py`)

Forensic Discipline:
- Never claims raw binary NTFS parsing when operating on parsed CSV exports.
- Never treats single indicators (e.g., SI/FN delta or BASIC_INFO_CHANGE alone) as proof of tampering.
- Never describes even `strong_cross_artifact_indicator` as "confirmed manipulation".
- Deduplicates findings deterministically via SHA-256 `finding_fingerprint`.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from database.models import (
    NTFS_RULE_CATALOG,
    NTFSDetectionFindingRecord,
    NTFSRecordCorrelationRecord,
    NTFSRuleResultRecord,
    utc_now_iso,
)
from forensic_engine.clock_offset import parse_utc_iso
from forensic_engine.ntfs_cross_correlator import (
    CorrelatedFileBundle,
    CrossCorrelationResult,
    correlate_ntfs_artifacts,
)
from forensic_engine.ntfs_explanation_engine import (
    build_concise_summary,
    build_ntfs_explanation,
    derive_confidence,
)
from forensic_engine.ntfs_logfile_analyzer import LogFileAnalysisResult, analyze_logfile_transactions
from forensic_engine.ntfs_timestamp_comparator import (
    MFTComparisonBatchResult,
    compare_mft_si_fn_timestamps,
)
from forensic_engine.ntfs_usn_analyzer import USNAnalysisResult, analyze_usn_journal


def _gen_finding_id() -> str:
    return f"NFND-{secrets.token_hex(4).upper()}"


def _gen_rule_res_id(rule_id: str) -> str:
    return f"NRUL-{rule_id.replace('-', '')}-{secrets.token_hex(3).upper()}"


def _fingerprint(investigation_id: str, rule_id: str, target_key: str, detail_key: str) -> str:
    raw = f"{investigation_id}|{rule_id}|{target_key}|{detail_key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def _try_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return parse_utc_iso(str(ts).strip()).timestamp()
    except ValueError:
        return None


def _phase5_note(bundle: Optional[CorrelatedFileBundle], total_valid_anchors: int) -> str:
    if total_valid_anchors == 0:
        return (
            "No validated Phase 5 external time anchors are available for this investigation; "
            "external temporal corroboration cannot be assessed."
        )
    if bundle is None:
        return f"{total_valid_anchors} validated Phase 5 anchor(s) exist at the investigation level."
    if bundle.conflicting_anchors:
        ids = [str(a.get("anchor_id")) for a in bundle.conflicting_anchors[:5]]
        return (
            f"Conflicting Phase 5 external time anchors ({', '.join(ids)}) exist near this file's "
            "observed timeline; external reference consistency is unresolved."
        )
    if bundle.relevant_anchors:
        ids = [str(a.get("anchor_id")) for a in bundle.relevant_anchors[:5]]
        offsets = [
            f"{float(a['calculated_offset_seconds']):+.2f}s"
            for a in bundle.relevant_anchors[:5]
            if a.get("calculated_offset_seconds") is not None
        ]
        return (
            f"{len(bundle.relevant_anchors)} validated Phase 5 anchor(s) ({', '.join(ids)}) cover "
            f"this period with measured clock offset(s) {', '.join(offsets)}."
        )
    return (
        f"{total_valid_anchors} Phase 5 anchor(s) exist in the investigation, but none fall within "
        "24 hours of this file's observed timestamps."
    )


def _phase6_note(bundle: Optional[CorrelatedFileBundle], total_boundaries: int, total_segments: int) -> str:
    if total_boundaries == 0 and total_segments == 0:
        return (
            "No Phase 6 temporal analysis run (boundaries or piecewise clock segments) is available "
            "for this investigation."
        )
    if bundle is None:
        return (
            f"Phase 6 temporal analysis contains {total_boundaries} boundary(ies) and "
            f"{total_segments} clock-model segment(s)."
        )
    if bundle.explaining_boundaries:
        b = bundle.explaining_boundaries[0]
        step = b.get("offset_change_seconds")
        step_txt = f"{float(step):+.2f}s" if step is not None else "unknown magnitude"
        return (
            f"Phase 6 boundary '{b.get('boundary_id')}' ({b.get('boundary_type')}, offset change {step_txt}) "
            "closely matches the magnitude of this file's observed timestamp discrepancy, providing a "
            "plausible non-tampering clock-shift explanation."
        )
    if bundle.nearby_boundaries:
        b_ids = [str(b.get("boundary_id")) for b in bundle.nearby_boundaries[:4]]
        return (
            f"Phase 6 boundary(ies) {', '.join(b_ids)} occurred near this file's timeline, but their "
            "measured offset shift does not account for the observed discrepancy magnitude."
        )
    if bundle.mft_record.outside_supported_clock_period:
        return (
            "One or more timestamps on this file lie outside supported Phase 6 clock-model segments; "
            "clock-offset extrapolation is withheld."
        )
    return (
        "Evaluated against Phase 6 piecewise clock model: no supported clock-offset transition "
        "explains the observed discrepancy."
    )


@dataclass
class NTFSDetectionPipelineResult:
    investigation_id: str
    run_id: str
    mft_batch: MFTComparisonBatchResult
    usn_result: USNAnalysisResult
    logfile_result: LogFileAnalysisResult
    correlation_result: CrossCorrelationResult
    findings: List[NTFSDetectionFindingRecord] = field(default_factory=list)
    rule_results: List[NTFSRuleResultRecord] = field(default_factory=list)
    correlations: List[NTFSRecordCorrelationRecord] = field(default_factory=list)
    artifact_coverage: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    limitations: List[str] = field(default_factory=list)


def run_ntfs_manipulation_detection(
    *,
    investigation_id: str,
    run_id: str,
    forensic_events: Sequence[Dict[str, Any]],
    time_anchors: Sequence[Dict[str, Any]] = (),
    temporal_windows: Sequence[Dict[str, Any]] = (),
    temporal_boundaries: Sequence[Dict[str, Any]] = (),
    clock_segments: Sequence[Dict[str, Any]] = (),
    discrepancy_threshold_seconds: float = 300.0,
    large_discrepancy_threshold_seconds: float = 86400.0,
    tunneling_window_seconds: float = 15.0,
    repeated_metadata_threshold: int = 3,
    correlation_tolerance_seconds: float = 300.0,
    reference_now_utc: Optional[str] = None,
) -> NTFSDetectionPipelineResult:
    """Executes all 10 Phase 7 NTFS detection rules and returns structured explainable results."""
    now = utc_now_iso()

    # Step 1–4: Run sub-analyzers
    mft_batch = compare_mft_si_fn_timestamps(
        forensic_events=forensic_events,
        clock_segments=clock_segments,
        discrepancy_threshold_seconds=discrepancy_threshold_seconds,
        large_discrepancy_threshold_seconds=large_discrepancy_threshold_seconds,
        tunneling_window_seconds=tunneling_window_seconds,
        reference_now_utc=reference_now_utc,
    )
    usn_result = analyze_usn_journal(
        forensic_events=forensic_events,
        repeated_metadata_threshold=repeated_metadata_threshold,
    )
    logfile_result = analyze_logfile_transactions(forensic_events=forensic_events)
    corr_result = correlate_ntfs_artifacts(
        investigation_id=investigation_id,
        run_id=run_id,
        mft_batch=mft_batch,
        usn_result=usn_result,
        logfile_result=logfile_result,
        forensic_events=forensic_events,
        time_anchors=time_anchors,
        temporal_boundaries=temporal_boundaries,
        clock_segments=clock_segments,
        correlation_tolerance_seconds=correlation_tolerance_seconds,
    )

    valid_anchors = [
        a
        for a in time_anchors
        if isinstance(a, dict)
        and a.get("calculated_offset_seconds") is not None
        and str(a.get("detection_status") or "").lower() != "rejected"
        and str(a.get("reference_timezone") or "UNKNOWN").upper() != "UNKNOWN"
    ]
    supported_segments = [s for s in clock_segments if isinstance(s, dict) and s.get("is_supported")]

    available_artifacts: List[str] = []
    if mft_batch.unique_mft_entries > 0:
        available_artifacts.append("ntfs_mft_csv")
    if usn_result.unique_records > 0:
        available_artifacts.append("ntfs_usn_csv")
    if logfile_result.unique_records > 0:
        available_artifacts.append("ntfs_logfile_csv")
    if valid_anchors:
        available_artifacts.append("time_anchors")
    if temporal_boundaries or temporal_windows or supported_segments:
        available_artifacts.append("temporal_boundaries")

    artifact_coverage: Dict[str, Any] = {
        "has_mft_csv": mft_batch.unique_mft_entries > 0,
        "has_usn_csv": usn_result.unique_records > 0,
        "has_logfile_csv": logfile_result.unique_records > 0,
        "has_phase5_anchors": len(valid_anchors) > 0,
        "has_phase6_temporal_model": len(supported_segments) > 0 or len(temporal_boundaries) > 0,
        "mft_unique_entries": mft_batch.unique_mft_entries,
        "mft_entries_with_both_si_fn": mft_batch.entries_with_both_si_and_fn,
        "mft_entries_missing_fn": mft_batch.entries_missing_fn,
        "usn_unique_records": usn_result.unique_records,
        "usn_basic_info_change_count": usn_result.basic_info_change_total,
        "logfile_unique_records": logfile_result.unique_records,
        "logfile_timestamp_indicators": logfile_result.timestamp_update_indicators_count,
        "phase5_valid_anchors": len(valid_anchors),
        "phase6_boundaries": len(temporal_boundaries),
        "phase6_supported_segments": len(supported_segments),
        "raw_binary_ntfs_parsed": False,
        "provenance_disclosure": (
            "All NTFS analyses operate on investigator-supplied parsed CSV exports (MFTECmd / parsed "
            "$UsnJrnl / parsed $LogFile CSV). Raw binary NTFS cluster/journal parsing is not performed."
        ),
    }

    findings: List[NTFSDetectionFindingRecord] = []
    seen_fingerprints: set[str] = set()
    rule_findings_map: Dict[str, List[NTFSDetectionFindingRecord]] = {rid: [] for rid in NTFS_RULE_CATALOG}
    per_file_suspicious_sources: Dict[str, Dict[str, Any]] = {}

    def _register_finding(f: NTFSDetectionFindingRecord) -> None:
        if f.finding_fingerprint in seen_fingerprints:
            return
        seen_fingerprints.add(f.finding_fingerprint)
        findings.append(f)
        rule_findings_map.setdefault(f.rule_id, []).append(f)

    def _track_file_signal(
        entry_key: str,
        rule_id: str,
        artifact_source: str,
        finding: NTFSDetectionFindingRecord,
    ) -> None:
        slot = per_file_suspicious_sources.setdefault(
            entry_key,
            {"rules": set(), "artifacts": set(), "findings": []},
        )
        slot["rules"].add(rule_id)
        slot["artifacts"].add(artifact_source)
        slot["findings"].append(finding)

    # ------------------------------------------------------------------
    # RULE NTFS-001 & NTFS-008: SI/FN Discrepancy & Boundary-Aware Check
    # ------------------------------------------------------------------
    for entry_key, bundle in corr_result.bundles.items():
        mft = bundle.mft_record
        if not (mft.has_si and mft.has_fn):
            continue

        has_suspicious_si_fn = bool(mft.suspicious_discrepancy_flags)
        p5_text = _phase5_note(bundle, len(valid_anchors))
        p6_text = _phase6_note(bundle, len(temporal_boundaries), len(clock_segments))

        # Rule NTFS-008: If a Phase 6 clock-offset boundary explains the SI/FN discrepancy,
        # emit a boundary-aware informational finding and suppress false-positive tampering suspicion!
        if has_suspicious_si_fn and bundle.explaining_boundaries:
            bnd = bundle.explaining_boundaries[0]
            diff_c = mft.si_fn_differences_seconds.get("created")
            diff_m = mft.si_fn_differences_seconds.get("modified")
            primary_diff = diff_c if diff_c is not None else diff_m
            step_val = bnd.get("offset_change_seconds")
            conf_lvl, conf_rat = derive_confidence(
                independent_artifact_count=2,
                has_both_si_fn=True,
                has_supported_temporal_context=True,
                has_conflicting_anchors=bool(bundle.conflicting_anchors),
            )
            fp = _fingerprint(investigation_id, "NTFS-008", entry_key, str(bnd.get("boundary_id") or ""))
            summary = build_concise_summary(
                rule_id="NTFS-008",
                rule_name=NTFS_RULE_CATALOG["NTFS-008"]["rule_name"],
                file_name=mft.file_name,
                classification="informational_indicator",
                key_observation=(
                    f"Observed SI/FN discrepancy aligns with Phase 6 clock boundary '{bnd.get('boundary_id')}' "
                    f"(offset shift {float(step_val or 0.0):+.2f}s)."
                ),
                calculated_difference_seconds=primary_diff,
            )
            explanation = build_ntfs_explanation(
                what_was_detected=(
                    f"An apparent $SI/$FN timestamp discrepancy on '{mft.file_name}' "
                    f"(delta {primary_diff:+.2f}s) matches the magnitude of supported Phase 6 clock "
                    f"boundary '{bnd.get('boundary_id')}' ({bnd.get('boundary_type')}, shift {float(step_val or 0.0):+.2f}s)."
                ),
                supporting_ntfs_artifacts=["ntfs_mft_csv", "temporal_boundaries"],
                exact_source_records=mft.source_record_ids[:8] + [str(bnd.get("boundary_id") or "")],
                timestamps_compared={
                    "si_timestamps": mft.si_timestamps,
                    "fn_timestamps": mft.fn_timestamps,
                    "boundary_interval": {
                        "earliest_possible_time": bnd.get("earliest_possible_time"),
                        "latest_possible_time": bnd.get("latest_possible_time"),
                        "offset_change_seconds": step_val,
                    },
                },
                calculated_difference=(
                    f"SI - FN delta = {primary_diff:+.2f}s vs. Phase 6 clock offset change = {float(step_val or 0.0):+.2f}s"
                    if primary_diff is not None
                    else "SI/FN discrepancy compared against Phase 6 boundary step"
                ),
                detection_rule_applied="NTFS-008 — Clock-Boundary-Aware Discrepancy",
                why_pattern_is_suspicious=(
                    "Although an SI/FN delta initially exceeds the discrepancy threshold, Phase 6 clock-boundary "
                    "correlation indicates a system clock adjustment provides a plausible explanation, so this "
                    "record is downgraded to an informational indicator rather than flagged as manipulation."
                ),
                alternative_explanations=[
                    "System clock synchronization (NTP/W32Time), manual clock change (Event ID 4616), or timezone reconfiguration between attribute updates.",
                    *mft.alternative_explanations,
                ],
                phase5_anchor_assessment=p5_text,
                phase6_boundary_assessment=p6_text,
                additional_evidence_needed=[
                    "Corroborating Windows Security Event ID 4616 / System Kernel-General Event ID 1 logs and $UsnJrnl records around the boundary interval."
                ],
                what_cannot_be_concluded=(
                    "Neither deliberate timestomping nor benign clock drift is conclusively proven without "
                    "reviewing the cause of the system clock change."
                ),
            )
            f008 = NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                evidence_id=mft.evidence_id or None,
                rule_id="NTFS-008",
                rule_name=NTFS_RULE_CATALOG["NTFS-008"]["rule_name"],
                classification="informational_indicator",
                severity="informational",
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name=mft.file_name,
                file_path=mft.file_path,
                file_reference=mft.entry_number,
                sequence_number=mft.sequence_number,
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=["ntfs_mft_csv", "temporal_boundaries"],
                supporting_record_ids=mft.source_record_ids[:8],
                supporting_event_ids=mft.source_event_ids[:8],
                supporting_anchor_ids=[str(a.get("anchor_id")) for a in bundle.relevant_anchors[:5]],
                supporting_boundary_ids=[str(bnd.get("boundary_id") or "")],
                timestamps_compared={
                    "si": mft.si_timestamps,
                    "fn": mft.fn_timestamps,
                    "differences_seconds": mft.si_fn_differences_seconds,
                },
                calculated_difference_seconds=primary_diff,
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations=" ".join(mft.limitations),
                created_at=now,
                updated_at=now,
            )
            _register_finding(f008)
            continue

        # Rule NTFS-001: SI/FN Timestamp Discrepancy (when not explained by copy, normal edit, tunneling, or Phase 6 clock shift)
        if has_suspicious_si_fn:
            diff_c = mft.si_fn_differences_seconds.get("created")
            diff_m = mft.si_fn_differences_seconds.get("modified")
            primary_diff = (
                diff_c
                if (diff_c is not None and abs(diff_c) >= discrepancy_threshold_seconds)
                else (diff_m if diff_m is not None else mft.max_abs_difference_seconds)
            )
            has_large = any(
                fl in mft.suspicious_discrepancy_flags
                for fl in ("large_si_fn_created_discrepancy", "large_si_fn_modified_discrepancy")
            )
            has_backdated_si_created = "si_created_precedes_fn_created" in mft.suspicious_discrepancy_flags
            has_zero_subsec = "si_zeroed_subseconds_vs_fn" in mft.suspicious_discrepancy_flags

            # If rename/move could explain it and no journal corroboration exists, classify conservatively as informational
            if mft.is_likely_rename_or_move and not has_zero_subsec and not bundle.usn_records and not bundle.logfile_records:
                cls = "informational_indicator"
                sev = "low"
            else:
                cls = "suspicious_timestamp_pattern"
                sev = "high" if (has_large or (has_backdated_si_created and has_zero_subsec)) else "medium"

            conf_lvl, conf_rat = derive_confidence(
                independent_artifact_count=1,
                has_both_si_fn=True,
                has_supported_temporal_context=bool(bundle.relevant_anchors) and not mft.outside_supported_clock_period,
                has_conflicting_anchors=bool(bundle.conflicting_anchors),
            )
            fp = _fingerprint(investigation_id, "NTFS-001", entry_key, ",".join(sorted(mft.suspicious_discrepancy_flags)))
            summary = build_concise_summary(
                rule_id="NTFS-001",
                rule_name=NTFS_RULE_CATALOG["NTFS-001"]["rule_name"],
                file_name=mft.file_name,
                classification=cls,
                key_observation=(
                    f"Detected {', '.join(mft.suspicious_discrepancy_flags)} between $SI (0x10) and $FN (0x30)."
                ),
                calculated_difference_seconds=primary_diff,
            )
            explanation = build_ntfs_explanation(
                what_was_detected=(
                    f"Discrepancy between $STANDARD_INFORMATION (0x10) and $FILE_NAME (0x30) timestamps "
                    f"on '{mft.file_name}' (MFT Entry {mft.entry_number or 'n/a'}, Seq {mft.sequence_number or 'n/a'}): "
                    f"flags={', '.join(mft.suspicious_discrepancy_flags)}."
                ),
                supporting_ntfs_artifacts=["ntfs_mft_csv"],
                exact_source_records=mft.source_record_ids[:8],
                timestamps_compared={
                    "si_timestamps": mft.si_timestamps,
                    "fn_timestamps": mft.fn_timestamps,
                    "si_fn_differences_seconds": mft.si_fn_differences_seconds,
                    "zero_subsecond_si_fields": mft.zero_subsecond_si_fields,
                },
                calculated_difference=(
                    f"SI - FN primary delta = {primary_diff:+.2f}s (max |SI - FN| = {mft.max_abs_difference_seconds:.2f}s)"
                    if primary_diff is not None and mft.max_abs_difference_seconds is not None
                    else "SI/FN attribute discrepancy detected"
                ),
                detection_rule_applied="NTFS-001 — SI/FN Timestamp Discrepancy",
                why_pattern_is_suspicious=(
                    "Standard Windows user-mode APIs (such as SetFileTime) modify $STANDARD_INFORMATION (0x10) "
                    "timestamps without altering kernel-managed $FILE_NAME (0x30) timestamps. A $SI Created "
                    "timestamp predating $FN Created beyond the filesystem tunneling window, or zeroed $SI subseconds "
                    "paired with high-resolution $FN subseconds, is a documented indicator requiring forensic review."
                ),
                alternative_explanations=mft.alternative_explanations,
                phase5_anchor_assessment=p5_text,
                phase6_boundary_assessment=p6_text,
                additional_evidence_needed=[
                    "Correlated $UsnJrnl (BASIC_INFO_CHANGE), $LogFile metadata transactions, Volume Shadow Copies, and archive/copy provenance logs."
                ],
                what_cannot_be_concluded=(
                    "An SI/FN timestamp discrepancy alone does NOT confirm malicious timestamp manipulation or establish user intent."
                ),
            )
            f001 = NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                evidence_id=mft.evidence_id or None,
                rule_id="NTFS-001",
                rule_name=NTFS_RULE_CATALOG["NTFS-001"]["rule_name"],
                classification=cls,
                severity=sev,
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name=mft.file_name,
                file_path=mft.file_path,
                file_reference=mft.entry_number,
                sequence_number=mft.sequence_number,
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=["ntfs_mft_csv"],
                supporting_record_ids=mft.source_record_ids[:8],
                supporting_event_ids=mft.source_event_ids[:8],
                supporting_anchor_ids=[str(a.get("anchor_id")) for a in bundle.relevant_anchors[:5]],
                supporting_boundary_ids=[str(b.get("boundary_id")) for b in bundle.nearby_boundaries[:4]],
                timestamps_compared={
                    "si": mft.si_timestamps,
                    "fn": mft.fn_timestamps,
                    "differences_seconds": mft.si_fn_differences_seconds,
                },
                calculated_difference_seconds=primary_diff,
                explanation=explanation,
                alternative_explanations=mft.alternative_explanations,
                limitations=" ".join(mft.limitations),
                created_at=now,
                updated_at=now,
            )
            _register_finding(f001)
            if cls == "suspicious_timestamp_pattern":
                _track_file_signal(entry_key, "NTFS-001", "ntfs_mft_csv", f001)

    # ------------------------------------------------------------------
    # RULE NTFS-002: Chronological Inconsistency (MFT MACE + USN/LogFile monotonic checks)
    # ------------------------------------------------------------------
    for entry_key, bundle in corr_result.bundles.items():
        mft = bundle.mft_record
        if not mft.chronological_inconsistencies:
            continue
        p5_text = _phase5_note(bundle, len(valid_anchors))
        p6_text = _phase6_note(bundle, len(temporal_boundaries), len(clock_segments))
        conf_lvl, conf_rat = derive_confidence(
            independent_artifact_count=1,
            has_both_si_fn=mft.has_si and mft.has_fn,
            has_supported_temporal_context=bool(bundle.relevant_anchors),
            has_conflicting_anchors=bool(bundle.conflicting_anchors),
        )
        fp = _fingerprint(investigation_id, "NTFS-002", entry_key, "|".join(mft.chronological_inconsistencies))
        summary = build_concise_summary(
            rule_id="NTFS-002",
            rule_name=NTFS_RULE_CATALOG["NTFS-002"]["rule_name"],
            file_name=mft.file_name,
            classification="suspicious_timestamp_pattern",
            key_observation=mft.chronological_inconsistencies[0],
        )
        explanation = build_ntfs_explanation(
            what_was_detected="; ".join(mft.chronological_inconsistencies),
            supporting_ntfs_artifacts=["ntfs_mft_csv"],
            exact_source_records=mft.source_record_ids[:8],
            timestamps_compared={"si_timestamps": mft.si_timestamps, "fn_timestamps": mft.fn_timestamps},
            calculated_difference=mft.chronological_inconsistencies[0],
            detection_rule_applied="NTFS-002 — Chronological Inconsistency",
            why_pattern_is_suspicious=(
                "Internal NTFS MACE timestamps violate expected chronological ordering (such as MFT record "
                "change predating creation, $FN Modified predating $FN Created, or future/pre-1980 dates) "
                "without matching a standard Windows file copy signature."
            ),
            alternative_explanations=[
                "System clock rollback or uncorrected BIOS/RTC date error during file operations.",
                "Non-standard filesystem utilities, cross-OS filesystem drivers, or corrupted CSV export fields.",
                *mft.alternative_explanations,
            ],
            phase5_anchor_assessment=p5_text,
            phase6_boundary_assessment=p6_text,
            additional_evidence_needed=[
                "System clock change logs (EVTX 4616 / Kernel-General 1), raw $MFT verification, and $UsnJrnl history."
            ],
            what_cannot_be_concluded=(
                "Chronological inconsistency alone cannot distinguish deliberate timestamp modification from "
                "system clock errors or third-party driver artifacts without corroborating evidence."
            ),
        )
        f002 = NTFSDetectionFindingRecord(
            finding_id=_gen_finding_id(),
            run_id=run_id,
            investigation_id=investigation_id,
            evidence_id=mft.evidence_id or None,
            rule_id="NTFS-002",
            rule_name=NTFS_RULE_CATALOG["NTFS-002"]["rule_name"],
            classification="suspicious_timestamp_pattern",
            severity="medium",
            confidence_level=conf_lvl,
            confidence_rationale=conf_rat,
            file_name=mft.file_name,
            file_path=mft.file_path,
            file_reference=mft.entry_number,
            sequence_number=mft.sequence_number,
            summary=summary,
            finding_fingerprint=fp,
            supporting_artifacts=["ntfs_mft_csv"],
            supporting_record_ids=mft.source_record_ids[:8],
            supporting_event_ids=mft.source_event_ids[:8],
            supporting_anchor_ids=[str(a.get("anchor_id")) for a in bundle.relevant_anchors[:5]],
            timestamps_compared={"si": mft.si_timestamps, "fn": mft.fn_timestamps},
            explanation=explanation,
            alternative_explanations=explanation["8_alternative_explanations"],
            limitations=" ".join(mft.limitations),
            created_at=now,
            updated_at=now,
        )
        _register_finding(f002)
        _track_file_signal(entry_key, "NTFS-002", "ntfs_mft_csv", f002)

    for ord_anom in usn_result.global_ordering_anomalies:
        fp = _fingerprint(
            investigation_id,
            "NTFS-002",
            f"usn:{ord_anom['current_usn']}",
            str(ord_anom["backward_jump_seconds"]),
        )
        explanation = build_ntfs_explanation(
            what_was_detected=ord_anom["explanation"],
            supporting_ntfs_artifacts=["ntfs_usn_csv"],
            exact_source_records=[f"usn:{ord_anom['previous_usn']}", f"usn:{ord_anom['current_usn']}"],
            timestamps_compared={
                "previous_usn_utc": ord_anom["previous_timestamp_utc"],
                "current_usn_utc": ord_anom["current_timestamp_utc"],
            },
            calculated_difference=f"-{ord_anom['backward_jump_seconds']:.2f}s backward jump across monotonic USN IDs",
            detection_rule_applied="NTFS-002 — Chronological Inconsistency",
            why_pattern_is_suspicious=(
                "USN record numbers increase monotonically as journal records are appended; a significantly "
                "earlier timestamp on a higher USN indicates a system clock rollback or journal timestamp anomaly."
            ),
            alternative_explanations=[
                "Legitimate NTP synchronization correcting a fast clock, DST/manual clock adjustment, or VM snapshot restore."
            ],
            phase5_anchor_assessment=_phase5_note(None, len(valid_anchors)),
            phase6_boundary_assessment=_phase6_note(None, len(temporal_boundaries), len(clock_segments)),
            additional_evidence_needed=["Windows EVTX 4616 / W32Time logs around the USN rollback interval."],
            what_cannot_be_concluded="A backward USN timestamp jump does not establish whether the clock rollback was benign or intentional.",
        )
        _register_finding(
            NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                rule_id="NTFS-002",
                rule_name=NTFS_RULE_CATALOG["NTFS-002"]["rule_name"],
                classification="suspicious_timestamp_pattern",
                severity="medium",
                confidence_level="medium",
                confidence_rationale="Derived from monotonic USN sequence number inversion in parsed $UsnJrnl CSV.",
                file_name=str(ord_anom.get("file_name") or ""),
                file_reference=str(ord_anom.get("file_reference") or ""),
                summary=build_concise_summary(
                    rule_id="NTFS-002",
                    rule_name=NTFS_RULE_CATALOG["NTFS-002"]["rule_name"],
                    file_name=str(ord_anom.get("file_name") or "USN Journal"),
                    classification="suspicious_timestamp_pattern",
                    key_observation=ord_anom["explanation"],
                    calculated_difference_seconds=-float(ord_anom["backward_jump_seconds"]),
                ),
                finding_fingerprint=fp,
                supporting_artifacts=["ntfs_usn_csv"],
                supporting_record_ids=[f"usn:{ord_anom['previous_usn']}", f"usn:{ord_anom['current_usn']}"],
                supporting_event_ids=list(ord_anom.get("event_ids") or []),
                timestamps_compared={
                    "previous_usn_utc": ord_anom["previous_timestamp_utc"],
                    "current_usn_utc": ord_anom["current_timestamp_utc"],
                },
                calculated_difference_seconds=-float(ord_anom["backward_jump_seconds"]),
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations=" ".join(usn_result.limitations),
                created_at=now,
                updated_at=now,
            )
        )

    # ------------------------------------------------------------------
    # RULE NTFS-003 & NTFS-004: USN BASIC_INFO_CHANGE & Repeated Metadata Bursts
    # ------------------------------------------------------------------
    # Map USN file keys to correlated MFT bundles if available
    usn_to_bundle: Dict[str, CorrelatedFileBundle] = {}
    for bundle in corr_result.bundles.values():
        for ur in bundle.usn_records:
            fkey = f"ref:{ur.file_reference}:{ur.sequence_number or '0'}" if ur.file_reference else f"name:{ur.file_name.lower()}"
            usn_to_bundle[fkey] = bundle

    for fkey, u_sum in usn_result.file_summaries.items():
        linked_bundle = usn_to_bundle.get(fkey)
        p5_text = _phase5_note(linked_bundle, len(valid_anchors))
        p6_text = _phase6_note(linked_bundle, len(temporal_boundaries), len(clock_segments))

        # Rule NTFS-003: Isolated BASIC_INFO_CHANGE (never claims proof of timestomping!)
        isolated_recs = [r for r in u_sum.records if r.is_metadata_only_change]
        if isolated_recs:
            has_mft_discrepancy = bool(
                linked_bundle
                and linked_bundle.mft_record.suspicious_discrepancy_flags
                and not linked_bundle.explaining_boundaries
            )
            # Isolated BASIC_INFO_CHANGE without MFT discrepancy is strictly informational_indicator!
            cls = "suspicious_timestamp_pattern" if has_mft_discrepancy else "informational_indicator"
            sev = "medium" if has_mft_discrepancy else "low"
            conf_lvl, conf_rat = derive_confidence(
                independent_artifact_count=2 if has_mft_discrepancy else 1,
                has_file_ref_match=bool(linked_bundle and linked_bundle.has_reliable_identifier_link),
                has_both_si_fn=bool(linked_bundle and linked_bundle.mft_record.has_si and linked_bundle.mft_record.has_fn),
                has_supported_temporal_context=bool(linked_bundle and linked_bundle.relevant_anchors),
            )
            fp = _fingerprint(investigation_id, "NTFS-003", fkey, f"isolated:{len(isolated_recs)}")
            summary = build_concise_summary(
                rule_id="NTFS-003",
                rule_name=NTFS_RULE_CATALOG["NTFS-003"]["rule_name"],
                file_name=u_sum.file_name,
                classification=cls,
                key_observation=(
                    f"{len(isolated_recs)} isolated BASIC_INFO_CHANGE USN record(s) without concurrent "
                    "FILE_CREATE/DATA/RENAME flags"
                    + (" paired with MFT SI/FN discrepancy." if has_mft_discrepancy else " (not proof of timestomping alone).")
                ),
            )
            explanation = build_ntfs_explanation(
                what_was_detected=(
                    f"Detected {len(isolated_recs)} isolated $UsnJrnl BASIC_INFO_CHANGE record(s) for "
                    f"'{u_sum.file_name}' (FileRef={u_sum.file_reference or 'n/a'}) without concurrent "
                    "FILE_CREATE, DATA_*, RENAME_*, or SECURITY_CHANGE flags."
                ),
                supporting_ntfs_artifacts=(
                    ["ntfs_usn_csv", "ntfs_mft_csv"] if has_mft_discrepancy else ["ntfs_usn_csv"]
                ),
                exact_source_records=[r.source_record_id for r in isolated_recs[:8]],
                timestamps_compared={
                    "usn_basic_info_timestamps": [r.timestamp_utc for r in isolated_recs[:8]],
                    "reason_flags": [r.reason_flags for r in isolated_recs[:8]],
                    "mft_si_timestamps": linked_bundle.mft_record.si_timestamps if linked_bundle else {},
                },
                calculated_difference=(
                    f"{len(isolated_recs)} metadata-only BASIC_INFO_CHANGE record(s) out of {u_sum.total_records} USN entries"
                ),
                detection_rule_applied="NTFS-003 — USN Basic Information Change",
                why_pattern_is_suspicious=(
                    "Modifying $STANDARD_INFORMATION timestamps via SetFileTime generates a BASIC_INFO_CHANGE "
                    "USN record. When it occurs without file creation, content writes, or renames—especially "
                    "alongside an MFT SI/FN discrepancy—it warrants investigator inspection."
                ),
                alternative_explanations=[
                    "Legitimate file attribute edits (Read-Only, Hidden, System, Archive bit changes) trigger BASIC_INFO_CHANGE without changing timestamps.",
                    "Antivirus scanners, Windows Search indexing, cloud sync agents, and backup tools routinely update basic file metadata.",
                ],
                phase5_anchor_assessment=p5_text,
                phase6_boundary_assessment=p6_text,
                additional_evidence_needed=[
                    "Correlated $MFT ($SI and $FN), $LogFile resident attribute update details, and process execution artifacts (Prefetch/Sysmon)."
                ],
                what_cannot_be_concluded=(
                    "BASIC_INFO_CHANGE alone NEVER proves timestamp manipulation or malicious intent because "
                    "it fires on routine file attribute updates as well as timestamp changes."
                ),
            )
            f003 = NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                evidence_id=isolated_recs[0].evidence_id or None,
                rule_id="NTFS-003",
                rule_name=NTFS_RULE_CATALOG["NTFS-003"]["rule_name"],
                classification=cls,
                severity=sev,
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name=u_sum.file_name,
                file_path=u_sum.file_path,
                file_reference=u_sum.file_reference,
                sequence_number=u_sum.sequence_number,
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=(
                    ["ntfs_usn_csv", "ntfs_mft_csv"] if has_mft_discrepancy else ["ntfs_usn_csv"]
                ),
                supporting_record_ids=[r.source_record_id for r in isolated_recs[:8]],
                supporting_event_ids=[r.event_id for r in isolated_recs[:8] if r.event_id],
                timestamps_compared={
                    "usn_timestamps": [r.timestamp_utc for r in isolated_recs[:8]],
                },
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations=" ".join(usn_result.limitations),
                created_at=now,
                updated_at=now,
            )
            _register_finding(f003)
            if linked_bundle is not None and has_mft_discrepancy:
                _track_file_signal(linked_bundle.mft_record.entry_key, "NTFS-003", "ntfs_usn_csv", f003)

        # Rule NTFS-004: Repeated Metadata Modification Burst
        if u_sum.repeated_metadata_burst:
            conf_lvl, conf_rat = derive_confidence(
                independent_artifact_count=2 if linked_bundle else 1,
                has_file_ref_match=bool(linked_bundle and linked_bundle.has_reliable_identifier_link),
            )
            fp = _fingerprint(investigation_id, "NTFS-004", fkey, f"burst:{u_sum.metadata_only_change_count}")
            summary = build_concise_summary(
                rule_id="NTFS-004",
                rule_name=NTFS_RULE_CATALOG["NTFS-004"]["rule_name"],
                file_name=u_sum.file_name,
                classification="suspicious_timestamp_pattern",
                key_observation=(
                    f"{u_sum.metadata_only_change_count} repeated metadata-only USN updates within "
                    f"{u_sum.burst_window_seconds if u_sum.burst_window_seconds is not None else 0:.1f}s "
                    f"(threshold >= {repeated_metadata_threshold})."
                ),
                calculated_difference_seconds=u_sum.burst_window_seconds,
            )
            explanation = build_ntfs_explanation(
                what_was_detected=(
                    f"Detected {u_sum.metadata_only_change_count} repeated metadata-only BASIC_INFO_CHANGE "
                    f"updates on '{u_sum.file_name}' (FileRef={u_sum.file_reference or 'n/a'}) within "
                    f"{u_sum.burst_window_seconds if u_sum.burst_window_seconds is not None else 0:.1f}s."
                ),
                supporting_ntfs_artifacts=["ntfs_usn_csv"],
                exact_source_records=[r.source_record_id for r in isolated_recs[:10]],
                timestamps_compared={
                    "burst_timestamps": [r.timestamp_utc for r in isolated_recs[:10]],
                    "burst_span_seconds": u_sum.burst_window_seconds,
                },
                calculated_difference=(
                    f"{u_sum.metadata_only_change_count} updates in {u_sum.burst_window_seconds or 0:.2f}s"
                ),
                detection_rule_applied="NTFS-004 — Repeated Metadata Modification",
                why_pattern_is_suspicious=(
                    "Multiple consecutive metadata-only updates without intervening content writes can "
                    "indicate scripted or iterative timestamp adjustment attempts."
                ),
                alternative_explanations=[
                    "Backup agents, cloud-drive clients (OneDrive/Dropbox), or antivirus tools toggling archive/indexing attributes repeatedly.",
                    "Software installers setting attributes in separate API calls.",
                ],
                phase5_anchor_assessment=p5_text,
                phase6_boundary_assessment=p6_text,
                additional_evidence_needed=["Process activity logs and $LogFile redo details for the burst interval."],
                what_cannot_be_concluded="Repeated metadata updates do not prove unauthorized timestamp manipulation without corroborating $MFT or $LogFile evidence.",
            )
            f004 = NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                evidence_id=isolated_recs[0].evidence_id if isolated_recs else None,
                rule_id="NTFS-004",
                rule_name=NTFS_RULE_CATALOG["NTFS-004"]["rule_name"],
                classification="suspicious_timestamp_pattern",
                severity="medium",
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name=u_sum.file_name,
                file_path=u_sum.file_path,
                file_reference=u_sum.file_reference,
                sequence_number=u_sum.sequence_number,
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=["ntfs_usn_csv"],
                supporting_record_ids=[r.source_record_id for r in isolated_recs[:10]],
                supporting_event_ids=[r.event_id for r in isolated_recs[:10] if r.event_id],
                timestamps_compared={"burst_timestamps": [r.timestamp_utc for r in isolated_recs[:10]]},
                calculated_difference_seconds=u_sum.burst_window_seconds,
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations=" ".join(usn_result.limitations),
                created_at=now,
                updated_at=now,
            )
            _register_finding(f004)
            if linked_bundle is not None:
                _track_file_signal(linked_bundle.mft_record.entry_key, "NTFS-004", "ntfs_usn_csv", f004)

    # ------------------------------------------------------------------
    # RULE NTFS-005: MFT and Journal Conflict
    # ------------------------------------------------------------------
    for entry_key, bundle in corr_result.bundles.items():
        if not bundle.usn_records:
            continue
        mft = bundle.mft_record
        if bundle.explaining_boundaries:
            continue  # Explained by Phase 6 clock shift

        p5_text = _phase5_note(bundle, len(valid_anchors))
        p6_text = _phase6_note(bundle, len(temporal_boundaries), len(clock_segments))

        si_c_ep = _try_epoch(mft.si_timestamps.get("created"))
        si_m_ep = _try_epoch(mft.si_timestamps.get("modified"))
        create_usns = [r for r in bundle.usn_records if "FILE_CREATE" in r.reason_flags and r.epoch_seconds is not None]
        bic_usns = [r for r in bundle.usn_records if r.has_basic_info_change and r.epoch_seconds is not None]

        conflict_desc = ""
        conflict_delta: Optional[float] = None
        compared_ts: Dict[str, Any] = {}
        involved_usns: List[str] = []
        involved_ev_ids: List[str] = list(mft.source_event_ids[:4])

        if create_usns and si_c_ep is not None:
            first_create = min(create_usns, key=lambda r: r.epoch_seconds or 0.0)
            delta_c = si_c_ep - (first_create.epoch_seconds or 0.0)
            if delta_c < -discrepancy_threshold_seconds and not mft.is_possible_tunneling:
                conflict_desc = (
                    f"$MFT $SI Created ({mft.si_timestamps.get('created')}) predates correlated $UsnJrnl "
                    f"FILE_CREATE ({first_create.timestamp_utc}) by {abs(delta_c):.2f}s."
                )
                conflict_delta = round(delta_c, 4)
                compared_ts = {
                    "mft_si_created": mft.si_timestamps.get("created"),
                    "usn_file_create": first_create.timestamp_utc,
                }
                involved_usns.append(first_create.source_record_id)
                if first_create.event_id:
                    involved_ev_ids.append(first_create.event_id)

        if not conflict_desc and bic_usns and si_m_ep is not None and not mft.is_likely_file_copy:
            last_bic = max(bic_usns, key=lambda r: r.epoch_seconds or 0.0)
            delta_m = si_m_ep - (last_bic.epoch_seconds or 0.0)
            # If isolated BASIC_INFO_CHANGE occurred much later than $SI Modified (e.g., backdated $SI Modified)
            if last_bic.is_metadata_only_change and delta_m < -discrepancy_threshold_seconds:
                conflict_desc = (
                    f"$MFT $SI Modified ({mft.si_timestamps.get('modified')}) predates correlated isolated "
                    f"$UsnJrnl BASIC_INFO_CHANGE ({last_bic.timestamp_utc}) by {abs(delta_m):.2f}s."
                )
                conflict_delta = round(delta_m, 4)
                compared_ts = {
                    "mft_si_modified": mft.si_timestamps.get("modified"),
                    "usn_basic_info_change": last_bic.timestamp_utc,
                }
                involved_usns.append(last_bic.source_record_id)
                if last_bic.event_id:
                    involved_ev_ids.append(last_bic.event_id)

        if conflict_desc:
            conf_lvl, conf_rat = derive_confidence(
                independent_artifact_count=2,
                has_file_ref_match=bundle.has_reliable_identifier_link,
                has_both_si_fn=mft.has_si and mft.has_fn,
                has_supported_temporal_context=bool(bundle.relevant_anchors),
                has_conflicting_anchors=bool(bundle.conflicting_anchors),
            )
            fp = _fingerprint(investigation_id, "NTFS-005", entry_key, ",".join(involved_usns))
            summary = build_concise_summary(
                rule_id="NTFS-005",
                rule_name=NTFS_RULE_CATALOG["NTFS-005"]["rule_name"],
                file_name=mft.file_name,
                classification="suspicious_timestamp_pattern",
                key_observation=conflict_desc,
                calculated_difference_seconds=conflict_delta,
            )
            explanation = build_ntfs_explanation(
                what_was_detected=conflict_desc,
                supporting_ntfs_artifacts=["ntfs_mft_csv", "ntfs_usn_csv"],
                exact_source_records=mft.source_record_ids[:4] + involved_usns,
                timestamps_compared=compared_ts,
                calculated_difference=(
                    f"MFT $SI - USN delta = {conflict_delta:+.2f}s" if conflict_delta is not None else conflict_desc
                ),
                detection_rule_applied="NTFS-005 — MFT and Journal Conflict",
                why_pattern_is_suspicious=(
                    "When $MFT $STANDARD_INFORMATION timestamps significantly predate the correlated $UsnJrnl "
                    "FILE_CREATE or isolated BASIC_INFO_CHANGE timestamp for the same file reference, it "
                    "indicates the $SI timestamp may have been set backward after journaled creation or metadata update."
                ),
                alternative_explanations=[
                    "Archive extraction or restore tools that create a file and immediately restore historical timestamps via SetFileTime.",
                    "File copy across volumes or NTFS tunneling (if created within the tunneling window).",
                    "System clock rollback occurring between USN logging and MFT updates.",
                ],
                phase5_anchor_assessment=p5_text,
                phase6_boundary_assessment=p6_text,
                additional_evidence_needed=[
                    "$LogFile redo/undo records, Prefetch/Amcache execution history for archive or timestomping utilities."
                ],
                what_cannot_be_concluded=(
                    "An MFT vs. USN timestamp conflict does not alone distinguish malicious backdating from "
                    "legitimate backup restoration or archive extraction."
                ),
            )
            f005 = NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                evidence_id=mft.evidence_id or None,
                rule_id="NTFS-005",
                rule_name=NTFS_RULE_CATALOG["NTFS-005"]["rule_name"],
                classification="suspicious_timestamp_pattern",
                severity="high" if abs(conflict_delta or 0.0) >= large_discrepancy_threshold_seconds else "medium",
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name=mft.file_name,
                file_path=mft.file_path,
                file_reference=mft.entry_number,
                sequence_number=mft.sequence_number,
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=["ntfs_mft_csv", "ntfs_usn_csv"],
                supporting_record_ids=mft.source_record_ids[:4] + involved_usns,
                supporting_event_ids=involved_ev_ids,
                supporting_anchor_ids=[str(a.get("anchor_id")) for a in bundle.relevant_anchors[:5]],
                timestamps_compared=compared_ts,
                calculated_difference_seconds=conflict_delta,
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations=" ".join(mft.limitations[:1] + usn_result.limitations[:2]),
                created_at=now,
                updated_at=now,
            )
            _register_finding(f005)
            _track_file_signal(entry_key, "NTFS-005", "ntfs_usn_csv", f005)

    # ------------------------------------------------------------------
    # RULE NTFS-006: LogFile Transaction Correlation
    # ------------------------------------------------------------------
    for entry_key, bundle in corr_result.bundles.items():
        ts_lf_recs = [r for r in bundle.logfile_records if r.is_timestamp_modification_indicator]
        if not ts_lf_recs:
            continue
        mft = bundle.mft_record
        if bundle.explaining_boundaries:
            continue
        p5_text = _phase5_note(bundle, len(valid_anchors))
        p6_text = _phase6_note(bundle, len(temporal_boundaries), len(clock_segments))

        has_corroboration = bool(mft.suspicious_discrepancy_flags or any(r.is_metadata_only_change for r in bundle.usn_records))
        cls = "suspicious_timestamp_pattern" if has_corroboration else "informational_indicator"
        sev = "high" if (has_corroboration and any(r.is_si_resident_update for r in ts_lf_recs)) else ("medium" if has_corroboration else "low")
        ind_count = 1 + (1 if mft.suspicious_discrepancy_flags else 0) + (1 if bundle.usn_records else 0)
        conf_lvl, conf_rat = derive_confidence(
            independent_artifact_count=ind_count,
            has_file_ref_match=bundle.has_reliable_identifier_link,
            has_both_si_fn=mft.has_si and mft.has_fn,
            has_supported_temporal_context=bool(bundle.relevant_anchors),
        )
        fp = _fingerprint(investigation_id, "NTFS-006", entry_key, ",".join(r.lsn or r.source_record_id for r in ts_lf_recs[:5]))
        first_lf = ts_lf_recs[0]
        summary = build_concise_summary(
            rule_id="NTFS-006",
            rule_name=NTFS_RULE_CATALOG["NTFS-006"]["rule_name"],
            file_name=mft.file_name,
            classification=cls,
            key_observation=(
                f"{len(ts_lf_recs)} parsed $LogFile CSV metadata/timestamp update transaction(s) "
                f"(LSN={first_lf.lsn or 'n/a'}, Redo={first_lf.redo_operation or 'n/a'}) linked to MFT entry {mft.entry_number or 'n/a'}."
            ),
        )
        explanation = build_ntfs_explanation(
            what_was_detected=(
                f"Parsed $LogFile CSV records {len(ts_lf_recs)} timestamp/metadata update transaction(s) "
                f"(e.g., LSN={first_lf.lsn or 'n/a'}, Tx={first_lf.transaction_id or 'n/a'}, "
                f"Redo={first_lf.redo_operation or 'n/a'}, Attribute={first_lf.attribute_type or '$STANDARD_INFORMATION'}) "
                f"correlated to '{mft.file_name}'."
            ),
            supporting_ntfs_artifacts=sorted(
                set(["ntfs_logfile_csv", "ntfs_mft_csv"] + (["ntfs_usn_csv"] if bundle.usn_records else []))
            ),
            exact_source_records=[r.source_record_id for r in ts_lf_recs[:6]] + mft.source_record_ids[:4],
            timestamps_compared={
                "logfile_timestamps_utc": [r.timestamp_utc for r in ts_lf_recs[:6]],
                "mft_si_timestamps": mft.si_timestamps,
                "mft_fn_timestamps": mft.fn_timestamps,
            },
            calculated_difference=(
                f"{len(ts_lf_recs)} $STANDARD_INFORMATION / metadata transaction(s) in parsed $LogFile CSV"
            ),
            detection_rule_applied="NTFS-006 — LogFile Transaction Correlation",
            why_pattern_is_suspicious=(
                "UpdateResidentValue transactions targeting $STANDARD_INFORMATION (0x10) in $LogFile record "
                "direct metadata overwrites. When correlated with an $MFT SI/FN discrepancy or isolated "
                "$UsnJrnl BASIC_INFO_CHANGE on the same file reference, this strengthens evidence of a "
                "post-creation metadata modification."
            ),
            alternative_explanations=[
                "Legitimate OS/application resident attribute updates (standard writes, attribute bit changes, backup restoration).",
                "Derived from investigator-supplied parsed $LogFile CSV export (raw binary RCRD page verification not performed).",
            ],
            phase5_anchor_assessment=p5_text,
            phase6_boundary_assessment=p6_text,
            additional_evidence_needed=[
                "Raw binary $LogFile RCRD page verification of exact before/after $SI timestamp bytes in Redo/Undo buffers."
            ],
            what_cannot_be_concluded=(
                "Parsed $LogFile CSV metadata rows do not constitute direct raw binary transaction byte reconstruction "
                "and cannot prove malicious intent without full context."
            ),
        )
        f006 = NTFSDetectionFindingRecord(
            finding_id=_gen_finding_id(),
            run_id=run_id,
            investigation_id=investigation_id,
            evidence_id=first_lf.evidence_id or mft.evidence_id or None,
            rule_id="NTFS-006",
            rule_name=NTFS_RULE_CATALOG["NTFS-006"]["rule_name"],
            classification=cls,
            severity=sev,
            confidence_level=conf_lvl,
            confidence_rationale=conf_rat,
            file_name=mft.file_name,
            file_path=mft.file_path,
            file_reference=mft.entry_number,
            sequence_number=mft.sequence_number,
            summary=summary,
            finding_fingerprint=fp,
            supporting_artifacts=sorted(
                set(["ntfs_logfile_csv", "ntfs_mft_csv"] + (["ntfs_usn_csv"] if bundle.usn_records else []))
            ),
            supporting_record_ids=[r.source_record_id for r in ts_lf_recs[:6]] + mft.source_record_ids[:4],
            supporting_event_ids=[r.event_id for r in ts_lf_recs[:6] if r.event_id] + mft.source_event_ids[:4],
            timestamps_compared={
                "logfile_timestamps": [r.timestamp_utc for r in ts_lf_recs[:6]],
                "mft_si": mft.si_timestamps,
            },
            explanation=explanation,
            alternative_explanations=explanation["8_alternative_explanations"],
            limitations=" ".join(logfile_result.limitations),
            created_at=now,
            updated_at=now,
        )
        _register_finding(f006)
        if cls == "suspicious_timestamp_pattern":
            _track_file_signal(entry_key, "NTFS-006", "ntfs_logfile_csv", f006)

    # ------------------------------------------------------------------
    # RULE NTFS-007: Time-Anchor Conflict (Phase 5 integration)
    # ------------------------------------------------------------------
    for entry_key, bundle in corr_result.bundles.items():
        mft = bundle.mft_record
        p5_text = _phase5_note(bundle, len(valid_anchors))
        p6_text = _phase6_note(bundle, len(temporal_boundaries), len(clock_segments))

        # Case A: Conflicting external Phase 5 anchors in the file's time period
        if bundle.conflicting_anchors:
            anc_ids = [str(a.get("anchor_id")) for a in bundle.conflicting_anchors[:6]]
            offsets = [float(a["calculated_offset_seconds"]) for a in bundle.conflicting_anchors if a.get("calculated_offset_seconds") is not None]
            spread = round(max(offsets) - min(offsets), 4) if len(offsets) >= 2 else None
            fp = _fingerprint(investigation_id, "NTFS-007", entry_key, "conflicting:" + ",".join(sorted(anc_ids)))
            summary = build_concise_summary(
                rule_id="NTFS-007",
                rule_name=NTFS_RULE_CATALOG["NTFS-007"]["rule_name"],
                file_name=mft.file_name,
                classification="insufficient_evidence",
                key_observation=(
                    f"Conflicting Phase 5 external time anchors ({', '.join(anc_ids)}) disagree by "
                    f"{spread if spread is not None else 0:.2f}s around this file's period."
                ),
                calculated_difference_seconds=spread,
            )
            explanation = build_ntfs_explanation(
                what_was_detected=(
                    f"External Phase 5 time anchors covering '{mft.file_name}' contradict each other "
                    f"(offset spread {spread if spread is not None else 0:.2f}s across {', '.join(anc_ids)})."
                ),
                supporting_ntfs_artifacts=["ntfs_mft_csv", "time_anchors"],
                exact_source_records=mft.source_record_ids[:4] + anc_ids,
                timestamps_compared={
                    "mft_si_timestamps": mft.si_timestamps,
                    "conflicting_anchor_offsets": {
                        str(a.get("anchor_id")): a.get("calculated_offset_seconds")
                        for a in bundle.conflicting_anchors[:6]
                    },
                },
                calculated_difference=(
                    f"External anchor offset spread = {spread:.2f}s" if spread is not None else "Conflicting anchor offsets"
                ),
                detection_rule_applied="NTFS-007 — Time-Anchor Conflict",
                why_pattern_is_suspicious=(
                    "Contradictory external references prevent establishing a reliable real-world baseline "
                    "for interpreting whether this file's observed timestamps are skewed or modified."
                ),
                alternative_explanations=[
                    "Timezone mislabeling in one external log source, uncalibrated remote server clock, or rapid clock transition between anchor samples."
                ],
                phase5_anchor_assessment=p5_text,
                phase6_boundary_assessment=p6_text,
                additional_evidence_needed=["Independent stratum-1/2 NTP or authenticated external server logs to resolve anchor disagreement."],
                what_cannot_be_concluded="Neither timestamp manipulation nor clock accuracy can be established while external time anchors conflict.",
            )
            _register_finding(
                NTFSDetectionFindingRecord(
                    finding_id=_gen_finding_id(),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    evidence_id=mft.evidence_id or None,
                    rule_id="NTFS-007",
                    rule_name=NTFS_RULE_CATALOG["NTFS-007"]["rule_name"],
                    classification="insufficient_evidence",
                    severity="medium",
                    confidence_level="insufficient",
                    confidence_rationale="Downgraded to insufficient because Phase 5 external time anchors conflict.",
                    file_name=mft.file_name,
                    file_path=mft.file_path,
                    file_reference=mft.entry_number,
                    sequence_number=mft.sequence_number,
                    summary=summary,
                    finding_fingerprint=fp,
                    supporting_artifacts=["ntfs_mft_csv", "time_anchors"],
                    supporting_record_ids=mft.source_record_ids[:4] + anc_ids,
                    supporting_event_ids=mft.source_event_ids[:4],
                    supporting_anchor_ids=anc_ids,
                    timestamps_compared=explanation["4_timestamps_compared"],
                    calculated_difference_seconds=spread,
                    explanation=explanation,
                    alternative_explanations=explanation["8_alternative_explanations"],
                    limitations="Conflicting Phase 5 anchors must be resolved before relying on external offset estimates.",
                    created_at=now,
                    updated_at=now,
                )
            )
            continue

        # Case B: File has a correlated external download/event or strong supported anchor showing
        # $SI Created/Modified contradicts the anchor-corrected external arrival/creation time!
        if bundle.relevant_anchors and mft.suspicious_discrepancy_flags and not bundle.explaining_boundaries:
            # Check if the observed SI-FN discrepancy persists even after accounting for anchor clock offset
            anc = bundle.relevant_anchors[0]
            anc_off = float(anc.get("calculated_offset_seconds") or 0.0)
            anc_unc = float(anc.get("uncertainty_seconds") or 0.0)
            diff_c = mft.si_fn_differences_seconds.get("created")
            diff_m = mft.si_fn_differences_seconds.get("modified")
            primary_diff = diff_c if (diff_c is not None and abs(diff_c) >= discrepancy_threshold_seconds) else diff_m
            if primary_diff is not None and abs(abs(primary_diff) - abs(anc_off)) > max(discrepancy_threshold_seconds, anc_unc * 3.0):
                anc_ids = [str(a.get("anchor_id")) for a in bundle.relevant_anchors[:4]]
                conf_lvl, conf_rat = derive_confidence(
                    independent_artifact_count=2,
                    has_both_si_fn=mft.has_si and mft.has_fn,
                    has_supported_temporal_context=True,
                )
                fp = _fingerprint(investigation_id, "NTFS-007", entry_key, "anchor_mismatch:" + ",".join(anc_ids))
                summary = build_concise_summary(
                    rule_id="NTFS-007",
                    rule_name=NTFS_RULE_CATALOG["NTFS-007"]["rule_name"],
                    file_name=mft.file_name,
                    classification="suspicious_timestamp_pattern",
                    key_observation=(
                        f"File SI/FN discrepancy ({primary_diff:+.2f}s) is NOT accounted for by validated "
                        f"Phase 5 anchor offset ({anc_off:+.2f}s ± {anc_unc:.2f}s)."
                    ),
                    calculated_difference_seconds=primary_diff,
                )
                explanation = build_ntfs_explanation(
                    what_was_detected=(
                        f"Validated Phase 5 time anchor(s) ({', '.join(anc_ids)}) show system clock offset "
                        f"{anc_off:+.2f}s (±{anc_unc:.2f}s), which does not explain the {primary_diff:+.2f}s "
                        f"SI/FN discrepancy on '{mft.file_name}'."
                    ),
                    supporting_ntfs_artifacts=["ntfs_mft_csv", "time_anchors"],
                    exact_source_records=mft.source_record_ids[:4] + anc_ids,
                    timestamps_compared={
                        "mft_si_timestamps": mft.si_timestamps,
                        "mft_fn_timestamps": mft.fn_timestamps,
                        "anchor_offset_seconds": anc_off,
                        "anchor_uncertainty_seconds": anc_unc,
                    },
                    calculated_difference=(
                        f"Observed SI-FN delta ({primary_diff:+.2f}s) differs from anchor offset ({anc_off:+.2f}s)"
                    ),
                    detection_rule_applied="NTFS-007 — Time-Anchor Conflict",
                    why_pattern_is_suspicious=(
                        "External time anchors confirm the host clock was accurately bounded near this period, "
                        "weakening host clock skew as a benign explanation for the file's large timestamp discrepancy."
                    ),
                    alternative_explanations=mft.alternative_explanations,
                    phase5_anchor_assessment=p5_text,
                    phase6_boundary_assessment=p6_text,
                    additional_evidence_needed=["$UsnJrnl and $LogFile records covering the exact file write/modification window."],
                    what_cannot_be_concluded=(
                        "External time anchors bound host clock accuracy but cannot distinguish archive restoration "
                        "from deliberate user-mode timestomping on their own."
                    ),
                )
                f007 = NTFSDetectionFindingRecord(
                    finding_id=_gen_finding_id(),
                    run_id=run_id,
                    investigation_id=investigation_id,
                    evidence_id=mft.evidence_id or None,
                    rule_id="NTFS-007",
                    rule_name=NTFS_RULE_CATALOG["NTFS-007"]["rule_name"],
                    classification="suspicious_timestamp_pattern",
                    severity="high",
                    confidence_level=conf_lvl,
                    confidence_rationale=conf_rat,
                    file_name=mft.file_name,
                    file_path=mft.file_path,
                    file_reference=mft.entry_number,
                    sequence_number=mft.sequence_number,
                    summary=summary,
                    finding_fingerprint=fp,
                    supporting_artifacts=["ntfs_mft_csv", "time_anchors"],
                    supporting_record_ids=mft.source_record_ids[:4] + anc_ids,
                    supporting_event_ids=mft.source_event_ids[:4],
                    supporting_anchor_ids=anc_ids,
                    timestamps_compared=explanation["4_timestamps_compared"],
                    calculated_difference_seconds=primary_diff,
                    explanation=explanation,
                    alternative_explanations=mft.alternative_explanations,
                    limitations="Anchor coverage applies to the host clock near anchor observation times; brief unlogged clock jumps between anchors remain possible.",
                    created_at=now,
                    updated_at=now,
                )
                _register_finding(f007)
                _track_file_signal(entry_key, "NTFS-007", "time_anchors", f007)

    # ------------------------------------------------------------------
    # RULE NTFS-009: Cross-Artifact Suspicious Pattern
    # Synthesizes >= 2 independent artifact categories for the same file
    # ------------------------------------------------------------------
    for entry_key, sig_info in per_file_suspicious_sources.items():
        ind_artifacts = sorted(sig_info["artifacts"])
        triggered_rules = sorted(sig_info["rules"])
        sub_findings: List[NTFSDetectionFindingRecord] = sig_info["findings"]
        if len(ind_artifacts) < 2 or len(triggered_rules) < 2:
            continue

        bundle = corr_result.bundles.get(entry_key)
        if bundle is None or bundle.explaining_boundaries:
            continue
        mft = bundle.mft_record
        p5_text = _phase5_note(bundle, len(valid_anchors))
        p6_text = _phase6_note(bundle, len(temporal_boundaries), len(clock_segments))

        conf_lvl, conf_rat = derive_confidence(
            independent_artifact_count=len(ind_artifacts),
            has_file_ref_match=bundle.has_reliable_identifier_link,
            has_both_si_fn=mft.has_si and mft.has_fn,
            has_supported_temporal_context=bool(bundle.relevant_anchors) and not mft.outside_supported_clock_period,
            has_conflicting_anchors=bool(bundle.conflicting_anchors),
        )
        sev = "critical" if len(ind_artifacts) >= 3 else "high"
        all_rec_ids: List[str] = []
        all_ev_ids: List[str] = []
        all_anc_ids: List[str] = []
        for sf in sub_findings:
            for r_id in sf.supporting_record_ids:
                if r_id not in all_rec_ids:
                    all_rec_ids.append(r_id)
            for e_id in sf.supporting_event_ids:
                if e_id not in all_ev_ids:
                    all_ev_ids.append(e_id)
            for a_id in sf.supporting_anchor_ids:
                if a_id not in all_anc_ids:
                    all_anc_ids.append(a_id)

        primary_diff = (
            mft.si_fn_differences_seconds.get("created")
            if mft.si_fn_differences_seconds.get("created") is not None
            else mft.max_abs_difference_seconds
        )
        fp = _fingerprint(investigation_id, "NTFS-009", entry_key, ",".join(ind_artifacts))
        summary = build_concise_summary(
            rule_id="NTFS-009",
            rule_name=NTFS_RULE_CATALOG["NTFS-009"]["rule_name"],
            file_name=mft.file_name,
            classification="strong_cross_artifact_indicator",
            key_observation=(
                f"Corroborated across {len(ind_artifacts)} independent artifact sources "
                f"({', '.join(ind_artifacts)}) via rules {', '.join(triggered_rules)}."
            ),
            calculated_difference_seconds=primary_diff,
        )
        explanation = build_ntfs_explanation(
            what_was_detected=(
                f"Multiple independent forensic artifacts ({', '.join(ind_artifacts)}) corroborate a "
                f"suspicious timestamp pattern on '{mft.file_name}' (MFT Entry {mft.entry_number or 'n/a'}, "
                f"Seq {mft.sequence_number or 'n/a'}) across rules {', '.join(triggered_rules)}."
            ),
            supporting_ntfs_artifacts=ind_artifacts,
            exact_source_records=all_rec_ids[:12],
            timestamps_compared={
                "mft_si_timestamps": mft.si_timestamps,
                "mft_fn_timestamps": mft.fn_timestamps,
                "si_fn_differences_seconds": mft.si_fn_differences_seconds,
                "usn_timestamps": [r.timestamp_utc for r in bundle.usn_records[:5]],
                "logfile_timestamps": [r.timestamp_utc for r in bundle.logfile_records[:5]],
            },
            calculated_difference=(
                f"Corroborated across {len(ind_artifacts)} independent artifact categories "
                f"(primary SI-FN delta: {primary_diff:+.2f}s)"
                if primary_diff is not None
                else f"Corroborated across {len(ind_artifacts)} independent artifact categories"
            ),
            detection_rule_applied="NTFS-009 — Cross-Artifact Suspicious Pattern",
            why_pattern_is_suspicious=(
                "Independent forensic sources (such as $MFT SI/FN discrepancy, $UsnJrnl BASIC_INFO_CHANGE / "
                "creation conflict, $LogFile $SI resident update transactions, and/or validated Phase 5 external "
                "anchors) converge on the same file reference without duplicate-row double-counting or an "
                "explaining Phase 6 clock-offset shift."
            ),
            alternative_explanations=[
                "Specialized backup/restore, archive extraction, or enterprise deployment tools that write a file and subsequently restore historical $SI timestamps.",
                "Legitimate administrative scripting using SetFileTime APIs.",
                *mft.alternative_explanations[:2],
            ],
            phase5_anchor_assessment=p5_text,
            phase6_boundary_assessment=p6_text,
            additional_evidence_needed=[
                "Execution artifacts (Prefetch, Amcache, ShimCache, Sysmon/PowerShell logs), raw binary NTFS verification, and Volume Shadow Copies."
            ],
            what_cannot_be_concluded=(
                "Even a strong cross-artifact indicator is NOT confirmed proof of malicious timestamp manipulation "
                "and does not establish human or attacker intent without investigator review and execution context."
            ),
        )
        _register_finding(
            NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                evidence_id=mft.evidence_id or None,
                rule_id="NTFS-009",
                rule_name=NTFS_RULE_CATALOG["NTFS-009"]["rule_name"],
                classification="strong_cross_artifact_indicator",
                severity=sev,
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name=mft.file_name,
                file_path=mft.file_path,
                file_reference=mft.entry_number,
                sequence_number=mft.sequence_number,
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=ind_artifacts,
                supporting_record_ids=all_rec_ids[:12],
                supporting_event_ids=all_ev_ids[:12],
                supporting_anchor_ids=all_anc_ids[:6],
                supporting_boundary_ids=[str(b.get("boundary_id")) for b in bundle.nearby_boundaries[:4]],
                timestamps_compared=explanation["4_timestamps_compared"],
                calculated_difference_seconds=primary_diff,
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations=(
                    "Derived from parsed CSV NTFS exports rather than raw binary NTFS structures; "
                    "human forensic review is mandatory before drawing conclusions."
                ),
                created_at=now,
                updated_at=now,
            )
        )

    # ------------------------------------------------------------------
    # RULE NTFS-010: Insufficient Forensic Coverage
    # ------------------------------------------------------------------
    coverage_gaps: List[str] = []
    if not artifact_coverage["has_mft_csv"]:
        coverage_gaps.append("Missing parsed NTFS $MFT CSV (ntfs_mft_csv)")
    elif mft_batch.entries_missing_fn > 0:
        coverage_gaps.append(
            f"{mft_batch.entries_missing_fn} $MFT entry(ies) missing $FILE_NAME (0x30) columns"
        )
    if not artifact_coverage["has_usn_csv"]:
        coverage_gaps.append("Missing parsed NTFS $UsnJrnl CSV (ntfs_usn_csv)")
    if not artifact_coverage["has_logfile_csv"]:
        coverage_gaps.append("Missing parsed NTFS $LogFile CSV (ntfs_logfile_csv)")
    if not artifact_coverage["has_phase5_anchors"]:
        coverage_gaps.append("Missing validated Phase 5 external time anchors")
    if not artifact_coverage["has_phase6_temporal_model"]:
        coverage_gaps.append("Missing Phase 6 windowed clock-offset / temporal boundary analysis")

    if coverage_gaps:
        conf_lvl, conf_rat = derive_confidence(independent_artifact_count=0, is_coverage_gap=True)
        fp = _fingerprint(investigation_id, "NTFS-010", "coverage", "|".join(sorted(coverage_gaps)))
        sev = "low" if artifact_coverage["has_mft_csv"] else "medium"
        summary = build_concise_summary(
            rule_id="NTFS-010",
            rule_name=NTFS_RULE_CATALOG["NTFS-010"]["rule_name"],
            file_name="",
            classification="insufficient_evidence",
            key_observation="; ".join(coverage_gaps) + ".",
        )
        explanation = build_ntfs_explanation(
            what_was_detected="Incomplete NTFS and/or temporal artifact coverage: " + "; ".join(coverage_gaps) + ".",
            supporting_ntfs_artifacts=available_artifacts or ["none"],
            exact_source_records=[],
            timestamps_compared={"artifact_coverage": artifact_coverage},
            calculated_difference=f"{len(coverage_gaps)} forensic coverage gap(s) identified",
            detection_rule_applied="NTFS-010 — Insufficient Forensic Coverage",
            why_pattern_is_suspicious=(
                "Missing journal or temporal reference artifacts is not itself suspicious, but it restricts "
                "cross-artifact corroboration and prevents distinguishing legitimate filesystem operations "
                "from timestamp manipulation."
            ),
            alternative_explanations=[
                "Artifact not collected during acquisition, journal rollover before imaging, or analysis run prior to uploading remaining exports."
            ],
            phase5_anchor_assessment=_phase5_note(None, len(valid_anchors)),
            phase6_boundary_assessment=_phase6_note(None, len(temporal_boundaries), len(clock_segments)),
            additional_evidence_needed=coverage_gaps,
            what_cannot_be_concluded=(
                "Absence of anomalies in partial artifacts does NOT prove timestamps are authentic, nor does "
                "missing journal coverage imply deliberate log clearing."
            ),
        )
        _register_finding(
            NTFSDetectionFindingRecord(
                finding_id=_gen_finding_id(),
                run_id=run_id,
                investigation_id=investigation_id,
                rule_id="NTFS-010",
                rule_name=NTFS_RULE_CATALOG["NTFS-010"]["rule_name"],
                classification="insufficient_evidence",
                severity=sev,
                confidence_level=conf_lvl,
                confidence_rationale=conf_rat,
                file_name="",
                file_path="",
                summary=summary,
                finding_fingerprint=fp,
                supporting_artifacts=available_artifacts,
                timestamps_compared={"artifact_coverage": artifact_coverage},
                explanation=explanation,
                alternative_explanations=explanation["8_alternative_explanations"],
                limitations="Upload and extract missing NTFS CSV exports and run Phase 5/6 temporal analyses to expand coverage.",
                created_at=now,
                updated_at=now,
            )
        )

    # ------------------------------------------------------------------
    # Build per-rule execution results for all 10 rules (NTFS-001..010)
    # ------------------------------------------------------------------
    rule_results: List[NTFSRuleResultRecord] = []
    avail_set = set(available_artifacts)
    records_eval_map = {
        "NTFS-001": mft_batch.entries_with_both_si_and_fn,
        "NTFS-002": mft_batch.unique_mft_entries + usn_result.unique_records + logfile_result.unique_records,
        "NTFS-003": usn_result.unique_records,
        "NTFS-004": len(usn_result.file_summaries),
        "NTFS-005": sum(1 for b in corr_result.bundles.values() if b.usn_records),
        "NTFS-006": sum(1 for b in corr_result.bundles.values() if b.logfile_records),
        "NTFS-007": sum(1 for b in corr_result.bundles.values() if b.relevant_anchors or b.conflicting_anchors),
        "NTFS-008": sum(1 for b in corr_result.bundles.values() if b.nearby_boundaries or b.explaining_boundaries),
        "NTFS-009": len(corr_result.bundles),
        "NTFS-010": 1,
    }
    cls_priority = {
        "strong_cross_artifact_indicator": 5,
        "suspicious_timestamp_pattern": 4,
        "informational_indicator": 3,
        "insufficient_evidence": 2,
        "no_anomaly_detected": 1,
        "analysis_error": 6,
    }

    for rule_id, meta in NTFS_RULE_CATALOG.items():
        req = list(meta["required_artifacts"])
        r_findings = rule_findings_map.get(rule_id, [])
        missing_req = [a for a in req if a not in avail_set]
        if rule_id == "NTFS-009":
            # Requires at least 2 available artifact types
            ntfs_or_temp = [a for a in available_artifacts if a in {"ntfs_mft_csv", "ntfs_usn_csv", "ntfs_logfile_csv", "time_anchors"}]
            missing_req = [] if len(ntfs_or_temp) >= 2 else ["at_least_two_independent_artifacts"]

        if r_findings:
            top_cls = max(r_findings, key=lambda f: cls_priority.get(f.classification, 0)).classification
            status = "executed"
        elif missing_req and rule_id != "NTFS-010":
            top_cls = "insufficient_evidence"
            status = "insufficient_inputs"
        else:
            top_cls = "no_anomaly_detected"
            status = "executed"

        lim_note = (
            f"Missing required input(s): {', '.join(missing_req)}."
            if missing_req
            else "Operates on parsed CSV exports and persisted Phase 4–6 records."
        )
        rule_results.append(
            NTFSRuleResultRecord(
                rule_result_id=_gen_rule_res_id(rule_id),
                run_id=run_id,
                investigation_id=investigation_id,
                rule_id=rule_id,
                rule_name=meta["rule_name"],
                description=meta["description"],
                required_artifacts=req,
                available_artifacts=sorted(avail_set),
                status=status,
                classification=top_cls,
                records_evaluated=records_eval_map.get(rule_id, 0),
                findings_triggered=len(r_findings),
                conditions_summary=(
                    f"discrepancy>={discrepancy_threshold_seconds:g}s, large>={large_discrepancy_threshold_seconds:g}s, "
                    f"tunneling<={tunneling_window_seconds:g}s, burst>={repeated_metadata_threshold}"
                ),
                limitations=lim_note,
                created_at=now,
            )
        )

    # Sort findings by severity & rule_id
    sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f.severity, 0), f.rule_id, f.file_name.lower()))

    suspicious_count = sum(1 for f in findings if f.classification == "suspicious_timestamp_pattern")
    strong_count = sum(1 for f in findings if f.classification == "strong_cross_artifact_indicator")
    info_count = sum(1 for f in findings if f.classification == "informational_indicator")
    insuff_count = sum(1 for f in findings if f.classification == "insufficient_evidence")

    all_limitations: List[str] = []
    for item in (
        mft_batch.limitations
        + usn_result.limitations
        + logfile_result.limitations
        + corr_result.limitations
    ):
        if item and item not in all_limitations:
            all_limitations.append(item)

    summary_payload = {
        "total_findings": len(findings),
        "strong_cross_artifact_indicator": strong_count,
        "suspicious_timestamp_pattern": suspicious_count,
        "informational_indicator": info_count,
        "insufficient_evidence": insuff_count,
        "correlations_count": len(corr_result.correlations),
        "rules_executed": sum(1 for r in rule_results if r.status == "executed"),
        "rules_insufficient_inputs": sum(1 for r in rule_results if r.status == "insufficient_inputs"),
        "si_fn_comparisons": [c.to_dict() for c in mft_batch.comparisons],
        "usn_records": [r.to_dict() for r in usn_result.records],
        "usn_reason_distribution": usn_result.reason_flag_distribution,
        "logfile_records": [r.to_dict() for r in logfile_result.records],
    }

    return NTFSDetectionPipelineResult(
        investigation_id=investigation_id,
        run_id=run_id,
        mft_batch=mft_batch,
        usn_result=usn_result,
        logfile_result=logfile_result,
        correlation_result=corr_result,
        findings=findings,
        rule_results=rule_results,
        correlations=corr_result.correlations,
        artifact_coverage=artifact_coverage,
        summary=summary_payload,
        limitations=all_limitations,
    )
