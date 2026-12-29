"""Phase 11 Evidence Gap & Next-Step Recommendation Engine.

Inspects the investigation context bundle to identify concrete, verifiable
evidence gaps, missing artifacts, unverified hashes, insufficient time anchors,
uncertain clock segments, unexecuted analysis phases, and missing knowledge
references.

Strict forensic rules:
  - Never claims that missing evidence proves tampering or concealment.
  - Never recommends modifying, repairing, or overwriting original evidence files.
  - Produces prioritized, actionable recommendations grounded in actual DB state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Set

from forensic_engine.ai_investigation.context_builder import InvestigationContextBundle


@dataclass
class EvidenceGapItem:
    """Single identified evidence or analytical coverage gap."""

    gap_code: str
    category: str
    priority: str  # high | medium | low
    title: str
    rationale: str
    suggested_action: str
    supporting_record_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gap_code": self.gap_code,
            "category": self.category,
            "priority": self.priority,
            "title": self.title,
            "rationale": self.rationale,
            "suggested_action": self.suggested_action,
            "supporting_record_ids": self.supporting_record_ids,
        }


@dataclass
class EvidenceGapReport:
    """Structured evidence-gap and further-investigation recommendation report."""

    investigation_id: str
    gaps: List[EvidenceGapItem] = field(default_factory=list)
    artifact_coverage: Dict[str, bool] = field(default_factory=dict)
    high_priority_count: int = 0
    medium_priority_count: int = 0
    low_priority_count: int = 0
    forensic_caution: str = (
        "Missing artifacts or unexecuted modules limit analytical certainty and do NOT "
        "constitute proof of tampering or anti-forensic deletion. Always acquire additional "
        "artifacts as separate read-only evidence copies without altering existing files."
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "gaps": [g.to_dict() for g in self.gaps],
            "artifact_coverage": self.artifact_coverage,
            "high_priority_count": self.high_priority_count,
            "medium_priority_count": self.medium_priority_count,
            "low_priority_count": self.low_priority_count,
            "forensic_caution": self.forensic_caution,
        }


def _present_artifact_types(bundle: InvestigationContextBundle) -> Set[str]:
    present: Set[str] = set()
    for ev in bundle.evidence_inventory:
        cat = str(ev.get("evidence_category") or "").lower()
        fname = str(ev.get("original_filename") or "").lower()
        if "mft" in cat or "$mft" in fname:
            present.add("mft")
        if "usn" in cat or "usnjrnl" in fname:
            present.add("usn_journal")
        if "logfile" in cat or "$logfile" in fname:
            present.add("logfile")
        if "evtx" in cat or "event_log" in cat or fname.endswith(".evtx"):
            present.add("evtx")
        if "chrome" in cat or "browser" in cat or "history" in fname:
            present.add("chrome_history")
        if "external" in cat or "ntp" in cat or "reference" in cat or "server" in cat:
            present.add("external_reference")

    for src in bundle.event_counts_by_artifact.keys():
        low = src.lower()
        if "mft" in low:
            present.add("mft")
        if "usn" in low:
            present.add("usn_journal")
        if "logfile" in low:
            present.add("logfile")
        if "evtx" in low or "windows_event" in low:
            present.add("evtx")
        if "chrome" in low:
            present.add("chrome_history")
    return present


def analyze_evidence_gaps(bundle: InvestigationContextBundle) -> EvidenceGapReport:
    """Evaluates missing artifacts, integrity gaps, anchor sufficiency, and pending modules."""
    gaps: List[EvidenceGapItem] = []
    present = _present_artifact_types(bundle)

    coverage = {
        "mft": "mft" in present,
        "usn_journal": "usn_journal" in present,
        "logfile": "logfile" in present,
        "evtx": "evtx" in present,
        "chrome_history": "chrome_history" in present,
        "external_time_anchors": any(
            a.get("anchor_scope") in ("remote", "manual_reference", "external")
            for a in bundle.time_anchors
        ),
    }

    # 1. Integrity verification failures or unverified evidence
    failed_ev = [
        ev["evidence_id"]
        for ev in bundle.evidence_inventory
        if ev.get("verification_status") in ("failed", "missing")
    ]
    if failed_ev:
        gaps.append(
            EvidenceGapItem(
                gap_code="INTEGRITY_VERIFICATION_FAILED",
                category="evidence_integrity",
                priority="high",
                title="Evidence SHA-256 Integrity Verification Failure",
                rationale=(
                    f"{len(failed_ev)} evidence file(s) ({', '.join(failed_ev[:5])}) failed SHA-256 "
                    "verification or are missing on disk. Findings derived from compromised files "
                    "cannot be relied upon in formal proceedings."
                ),
                suggested_action=(
                    "Re-acquire read-only forensic copies from the original source image, verify "
                    "SHA-256 hashes upon intake, and document the discrepancy in the custody log "
                    "without altering the existing stored files."
                ),
                supporting_record_ids=failed_ev[:10],
            )
        )

    unverified_ev = [
        ev["evidence_id"]
        for ev in bundle.evidence_inventory
        if ev.get("verification_count", 0) == 0 and ev.get("evidence_id") not in failed_ev
    ]
    if unverified_ev:
        gaps.append(
            EvidenceGapItem(
                gap_code="EVIDENCE_NOT_REVERIFIED",
                category="evidence_integrity",
                priority="medium",
                title="Evidence Files Pending Independent SHA-256 Re-Verification",
                rationale=(
                    f"{len(unverified_ev)} uploaded evidence file(s) have not yet undergone a "
                    "post-intake SHA-256 re-verification check."
                ),
                suggested_action=(
                    "Run Phase 3 SHA-256 integrity verification on all uploaded evidence files "
                    "to establish continuous chain-of-custody validation."
                ),
                supporting_record_ids=unverified_ev[:10],
            )
        )

    # 2. No evidence uploaded yet
    if not bundle.evidence_inventory:
        gaps.append(
            EvidenceGapItem(
                gap_code="NO_EVIDENCE_UPLOADED",
                category="artifact_coverage",
                priority="high",
                title="No Forensic Evidence Uploaded",
                rationale=(
                    "This investigation currently has zero uploaded evidence files, preventing "
                    "event extraction, time-anchor estimation, NTFS correlation, and ML analysis."
                ),
                suggested_action=(
                    "Upload read-only forensic artifacts (e.g., $MFT, $UsnJrnl, $LogFile, Windows EVTX, "
                    "Chrome History) in Phase 3 Evidence Upload & Integrity."
                ),
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    # 3. Missing core NTFS / Windows forensic artifacts
    if not coverage["mft"]:
        gaps.append(
            EvidenceGapItem(
                gap_code="MISSING_MFT",
                category="ntfs_artifacts",
                priority="high" if bundle.evidence_inventory else "medium",
                title="Missing NTFS $MFT Artifact",
                rationale=(
                    "No $MFT artifact is present. Without $MFT, $STANDARD_INFORMATION (0x10) vs. "
                    "$FILE_NAME (0x30) timestamp comparisons and MFT sequence-number checks cannot be performed."
                ),
                suggested_action=(
                    "Acquire a read-only $MFT extract from the NTFS volume and ingest it via Phase 3 & Phase 4 "
                    "to enable Phase 7 NTFS timestamp manipulation rules (NTFS-001 through NTFS-008)."
                ),
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    if not coverage["usn_journal"]:
        gaps.append(
            EvidenceGapItem(
                gap_code="MISSING_USN_JOURNAL",
                category="ntfs_artifacts",
                priority="high" if coverage["mft"] else "medium",
                title="Missing NTFS $UsnJrnl ($J) Artifact",
                rationale=(
                    "No USN Journal artifact is present. Without $UsnJrnl records (e.g., BASIC_INFO_CHANGE "
                    "reason flags), cross-artifact corroboration of $STANDARD_INFORMATION changes is limited."
                ),
                suggested_action=(
                    "Collect a read-only copy of $Extend\\$UsnJrnl:$J from the target NTFS volume if available, "
                    "then re-run Phase 4 extraction and Phase 7 cross-artifact correlation."
                ),
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    if not coverage["logfile"]:
        gaps.append(
            EvidenceGapItem(
                gap_code="MISSING_LOGFILE",
                category="ntfs_artifacts",
                priority="medium",
                title="Missing NTFS $LogFile Artifact",
                rationale=(
                    "No $LogFile transaction journal is present. $LogFile redo/undo records provide "
                    "short-window LSN-ordered corroboration of recent NTFS metadata operations."
                ),
                suggested_action=(
                    "If investigating recent filesystem activity within the $LogFile ring-buffer window, "
                    "ingest a read-only $LogFile extract for Phase 7 transaction-log correlation."
                ),
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    if not coverage["evtx"]:
        gaps.append(
            EvidenceGapItem(
                gap_code="MISSING_EVTX",
                category="windows_logs",
                priority="high" if bundle.evidence_inventory else "medium",
                title="Missing Windows Event Logs (EVTX)",
                rationale=(
                    "No Windows EVTX logs are present. System and Security logs (e.g., Event ID 4616 "
                    "system time change, W32Time/Kernel-General events, Event ID 1102 log clear) are essential "
                    "for separating legitimate clock adjustments from file-level timestamp tampering."
                ),
                suggested_action=(
                    "Ingest read-only copies of Security.evtx and System.evtx to detect observed clock "
                    "change events and strengthen Phase 5/6 temporal boundary analysis."
                ),
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    # 4. Insufficient time anchors / missing external references / conflicting offsets
    valid_anchors = [a for a in bundle.time_anchors if a.get("detection_status") != "invalid"]
    external_anchors = [
        a for a in valid_anchors if a.get("anchor_scope") in ("remote", "manual_reference", "external")
    ]
    if len(valid_anchors) < 2:
        gaps.append(
            EvidenceGapItem(
                gap_code="INSUFFICIENT_TIME_ANCHORS",
                category="temporal_anchoring",
                priority="high",
                title="Insufficient Verified Time Anchors for Offset & Drift Analysis",
                rationale=(
                    f"Only {len(valid_anchors)} valid time anchor(s) are recorded. At least 2 independent "
                    "anchors are needed to validate offset consistency, and 3+ anchors across time are "
                    "required to estimate clock drift or detect abrupt offset boundaries."
                ),
                suggested_action=(
                    "Correlate additional independent external time references (e.g., NTP/W32Time sync logs, "
                    "authenticated email headers, proxy/firewall logs, or cloud audit logs) in Phase 5."
                ),
                supporting_record_ids=[a["anchor_id"] for a in valid_anchors[:5]],
            )
        )
    elif not external_anchors:
        gaps.append(
            EvidenceGapItem(
                gap_code="MISSING_EXTERNAL_REFERENCES",
                category="temporal_anchoring",
                priority="high",
                title="No Independent External Time References Recorded",
                rationale=(
                    "All recorded time anchors are local-scope only. Without independent external UTC "
                    "references, local clock skew relative to true UTC cannot be bounded."
                ),
                suggested_action=(
                    "Add independent external reference timestamps (e.g., server logs, TLS/HTTP Date headers, "
                    "network gateway logs) in Phase 5 Time-Anchor Identification."
                ),
                supporting_record_ids=[a["anchor_id"] for a in valid_anchors[:5]],
            )
        )

    conflicting_estimates = [e for e in bundle.clock_offset_estimates if e.get("has_conflicts")]
    if conflicting_estimates:
        gaps.append(
            EvidenceGapItem(
                gap_code="CONFLICTING_CLOCK_OFFSETS",
                category="temporal_anchoring",
                priority="high",
                title="Conflicting Clock-Offset Estimates Detected",
                rationale=(
                    f"Offset estimate {conflicting_estimates[0]['estimate_id']} reports conflicting anchors "
                    f"(outliers: {', '.join(conflicting_estimates[0].get('outlier_anchor_ids', [])) or 'variance high'}). "
                    "Single-offset correction across the whole timeline is unreliable."
                ),
                suggested_action=(
                    "Inspect outlier anchors for timezone mismatches or system clock jumps, and rely on "
                    "Phase 6 piecewise windowed clock models rather than a single global offset."
                ),
                supporting_record_ids=[e["estimate_id"] for e in conflicting_estimates[:3]],
            )
        )

    unsupported_segs = [s for s in bundle.clock_model_segments if not s.get("is_supported")]
    if unsupported_segs:
        gaps.append(
            EvidenceGapItem(
                gap_code="UNSUPPORTED_CLOCK_SEGMENTS",
                category="temporal_analysis",
                priority="medium",
                title="Clock-Model Segments Without Sufficient Anchor Support",
                rationale=(
                    f"{len(unsupported_segs)} clock-model segment(s) lack adequate anchor coverage, "
                    "leaving events in those periods with uncertain or unestimated UTC bounds."
                ),
                suggested_action=(
                    "Seek external time references falling within the unsupported segment intervals "
                    "and avoid extrapolating offsets across clock-change boundaries."
                ),
                supporting_record_ids=[s["segment_id"] for s in unsupported_segs[:5]],
            )
        )

    # 5. Missing or invalid source timestamps in extracted events
    if bundle.missing_timestamp_event_count > 0:
        gaps.append(
            EvidenceGapItem(
                gap_code="MISSING_OR_INVALID_TIMESTAMPS",
                category="event_extraction",
                priority="medium",
                title="Extracted Events With Missing or Invalid Source Timestamps",
                rationale=(
                    f"{bundle.missing_timestamp_event_count} extracted forensic event(s) have missing or "
                    "unparseable timestamps and cannot be placed definitively in chronological order."
                ),
                suggested_action=(
                    "Review raw artifact records for those events in Phase 4 and confirm whether the "
                    "missing timestamps reflect source format quirks, uninitialized fields, or corruption."
                ),
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    # 6. Pending / unexecuted forensic pipeline modules
    total_events = sum(bundle.event_counts_by_artifact.values())
    if bundle.evidence_inventory and total_events == 0:
        gaps.append(
            EvidenceGapItem(
                gap_code="EXTRACTION_NOT_RUN",
                category="pipeline_coverage",
                priority="high",
                title="Phase 4 Artifact Extraction Not Yet Executed",
                rationale="Evidence files are uploaded, but no normalized forensic events have been extracted yet.",
                suggested_action="Run Phase 4 Automated Forensic Artifact Extraction on the uploaded evidence.",
                supporting_record_ids=[ev["evidence_id"] for ev in bundle.evidence_inventory[:5]],
            )
        )

    if total_events > 0 and not bundle.temporal_runs:
        gaps.append(
            EvidenceGapItem(
                gap_code="PHASE6_NOT_EXECUTED",
                category="pipeline_coverage",
                priority="medium",
                title="Phase 6 Windowed Clock & Boundary Analysis Not Executed",
                rationale="Windowed offset modeling, drift estimation, and clock-change boundary detection have not been run.",
                suggested_action="Execute Phase 6 Temporal Analysis once sufficient time anchors are registered.",
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    if (coverage["mft"] or coverage["usn_journal"] or coverage["logfile"]) and not bundle.ntfs_runs:
        gaps.append(
            EvidenceGapItem(
                gap_code="PHASE7_NOT_EXECUTED",
                category="pipeline_coverage",
                priority="high",
                title="Phase 7 NTFS Manipulation Detection Not Executed",
                rationale="NTFS artifacts are present, but deterministic NTFS timestamp manipulation rules have not been run.",
                suggested_action="Run Phase 7 NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation.",
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    if total_events >= 10 and not bundle.ml_predictions:
        gaps.append(
            EvidenceGapItem(
                gap_code="PHASE8_NOT_EXECUTED",
                category="pipeline_coverage",
                priority="low",
                title="Phase 8 Isolation Forest ML Screening Not Executed",
                rationale="Unsupervised Isolation Forest temporal anomaly screening has not been run on this case.",
                suggested_action="Optionally train and run Phase 8 Isolation Forest screening for advisory anomaly prioritization.",
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    if total_events > 0 and bundle.timeline_snapshot is None:
        gaps.append(
            EvidenceGapItem(
                gap_code="PHASE9_TIMELINE_NOT_BUILT",
                category="pipeline_coverage",
                priority="medium",
                title="Phase 9 Unified Forensic Timeline Not Yet Built",
                rationale="No unified chronological timeline snapshot has been materialized for cross-phase review.",
                suggested_action="Build the Phase 9 Unified Forensic Timeline to inspect observed vs. estimated UTC chronology.",
                supporting_record_ids=[bundle.investigation_id],
            )
        )

    # 7. Unreviewed findings backlog
    pending_ntfs = [f["finding_id"] for f in bundle.ntfs_findings if f["review_status"] == "pending_review"]
    pending_ml = [
        p["prediction_id"]
        for p in bundle.ml_predictions
        if p["anomaly_classification"] in ("high_anomaly_score", "unusual_pattern")
        and p["review_status"] == "pending_review"
    ]
    if pending_ntfs or pending_ml:
        gaps.append(
            EvidenceGapItem(
                gap_code="PENDING_INVESTIGATOR_REVIEWS",
                category="investigator_review",
                priority="medium",
                title="Automated Findings Awaiting Investigator Review",
                rationale=(
                    f"{len(pending_ntfs)} NTFS finding(s) and {len(pending_ml)} flagged ML prediction(s) "
                    "remain in 'pending_review' status. Automated indicators must be reviewed by a human investigator."
                ),
                suggested_action=(
                    "Review and adjudicate pending Phase 7 NTFS findings and Phase 8 ML anomalies with "
                    "documented rationale before drawing case conclusions."
                ),
                supporting_record_ids=(pending_ntfs[:5] + pending_ml[:5]),
            )
        )

    # Sort high -> medium -> low
    prio_rank = {"high": 0, "medium": 1, "low": 2}
    gaps.sort(key=lambda g: (prio_rank.get(g.priority, 3), g.gap_code))

    return EvidenceGapReport(
        investigation_id=bundle.investigation_id,
        gaps=gaps,
        artifact_coverage=coverage,
        high_priority_count=sum(1 for g in gaps if g.priority == "high"),
        medium_priority_count=sum(1 for g in gaps if g.priority == "medium"),
        low_priority_count=sum(1 for g in gaps if g.priority == "low"),
    )
