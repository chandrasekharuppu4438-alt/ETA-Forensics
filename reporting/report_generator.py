"""Structured forensic report assembler for Phase 12 Automated Forensic Report Generation."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence

from database.db import DatabaseManager
from database.models import (
    REPORT_DISCLAIMER_TEXT,
    REPORT_SECTION_LABELS,
    utc_now_iso,
)
from reporting.report_data_collector import ReportDataCollector
from reporting.report_validator import ReportValidator


def _safe_json(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


class ForensicReportGenerator:
    """Assembles verified Phase 1–11 forensic data into the 16-section Phase 12 report."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db_manager = db_manager
        self.collector = ReportDataCollector(db_manager)
        self.validator = ReportValidator()

    def build_report_document(
        self,
        investigation_id: str,
        report_id: str,
        version_number: int,
        report_title: Optional[str] = None,
        selected_sections: Optional[Sequence[str]] = None,
        generated_by: str = "investigator",
        report_status: str = "generated",
        timeline_limit: int = 500,
    ) -> Dict[str, Any]:
        collected = self.collector.collect(investigation_id, timeline_limit=timeline_limit)
        validation = self.validator.validate(collected, selected_sections=selected_sections)

        inv = collected["investigation"]
        generated_at = utc_now_iso()
        resolved_title = (
            (report_title or "").strip()
            or f"Digital Forensic Investigation Report — {inv['case_title']}"
        )

        ev_items = collected["evidence_inventory"]
        ev_integrity = validation["evidence_integrity_summary"]
        anchors = collected["time_anchors"]
        segments = collected["clock_model_segments"]
        ntfs_findings = collected["ntfs_findings"]
        ml_preds = collected["ml_predictions"]
        temporal_anomalies = collected["temporal_anomalies"]
        reviews = collected["report_reviews"]

        current_review_status = (
            str(reviews[0]["review_status"]) if reviews else "pending"
        )

        # Build 16 structured sections
        sec_status = validation["section_status"]
        sections: Dict[str, Dict[str, Any]] = {}

        def _put(key: str, data: Dict[str, Any]) -> None:
            st = sec_status.get(key, {})
            sections[key] = {
                "section_key": key,
                "title": REPORT_SECTION_LABELS[key],
                "availability_status": st.get("availability_status", "available"),
                "record_count": st.get("record_count", 0),
                "warnings": st.get("warnings", []),
                "data": data,
            }

        # 4.1 Cover Page
        _put(
            "cover_page",
            {
                "framework_title": "ETA-Forensics: An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and Temporal Anomaly Analysis in Digital Forensics",
                "report_title": resolved_title,
                "investigation_id": inv["investigation_id"],
                "report_id": report_id,
                "version_number": f"v{version_number}",
                "generated_at_utc": generated_at,
                "report_status": report_status,
                "generated_by": generated_by,
            },
        )

        # 4.2 Executive Summary
        if segments:
            clock_overview = (
                f"{len(segments)} piecewise clock segment(s) modeled; "
                f"{len(collected['temporal_boundaries'])} temporal boundary/boundaries detected."
            )
        elif anchors:
            clock_overview = f"{len(anchors)} time anchor(s) identified; Phase 6 piecewise model not yet run."
        else:
            clock_overview = "Clock offset analysis unavailable (no Phase 5/6 records)."

        _put(
            "executive_summary",
            {
                "investigation_objective": inv["case_description"] or f"Case type: {inv['case_type']}",
                "evidence_sources_count": len(ev_items),
                "evidence_integrity_summary_text": (
                    f"Total: {ev_integrity['total']} | PASS: {ev_integrity['pass']} | "
                    f"FAIL: {ev_integrity['fail']} | MISSING: {ev_integrity['missing']} | "
                    f"NOT VERIFIED: {ev_integrity['not_verified']}"
                ),
                "major_findings_summary": (
                    f"Extracted events: {collected['total_extracted_events']}; "
                    f"NTFS findings: {len(ntfs_findings)}; "
                    f"ML anomaly predictions: {len(ml_preds)}."
                ),
                "temporal_anomalies_summary": (
                    f"Phase 6 temporal anomalies: {len(temporal_anomalies)}; "
                    f"Missing/invalid event timestamps: {collected['missing_timestamp_events']}."
                ),
                "clock_analysis_overview": clock_overview,
                "important_limitations": (
                    "Missing sections or unverified evidence are explicitly marked. "
                    "Automated indicators and ML scores are advisory only."
                ),
                "investigator_review_status": current_review_status,
            },
        )

        # 4.3 Investigation Details
        _put(
            "investigation_details",
            {
                "investigation_id": inv["investigation_id"],
                "case_title": inv["case_title"],
                "case_type": inv["case_type"],
                "investigation_status": inv["investigation_status"],
                "scope": inv["case_description"] or "Unavailable",
                "investigator_name": inv["investigator_name"],
                "investigator_id": inv["investigator_id"] or "Unavailable",
                "created_at_utc": inv["created_at"],
                "updated_at_utc": inv["updated_at"],
            },
        )

        # 4.4 Evidence Inventory and Chain of Custody
        _put(
            "evidence_inventory",
            {
                "items": ev_items,
                "verifications": collected["verifications"],
                "integrity_summary": ev_integrity,
            },
        )

        # 4.5 Artifact Extraction Results
        _put(
            "artifact_extraction",
            {
                "extraction_runs": collected["extraction_runs"],
                "event_counts_by_artifact": collected["event_counts_by_artifact"],
                "total_extracted_events": collected["total_extracted_events"],
                "missing_timestamp_events": collected["missing_timestamp_events"],
                "cookie_metadata_samples": collected["cookie_metadata_samples"],
                "cookie_secret_policy": (
                    "Chrome Cookies metadata only; encrypted_value and cookie secrets are strictly excluded. "
                    "Parsed CSV exports (MFTECmd/$UsnJrnl/$LogFile) are distinguished from raw binary/SQLite parsing."
                ),
            },
        )

        # 4.6 Time Anchor Analysis
        _put(
            "time_anchor_analysis",
            {
                "anchors": anchors,
                "clock_offset_estimates": collected["clock_offset_estimates"],
                "offset_convention": (
                    "Offset Convention: Positive = system clock behind reference; "
                    "Negative = system clock ahead of reference. Ordinary local NTFS timestamps "
                    "are NOT treated as independent external time anchors."
                ),
            },
        )

        # 4.7 Clock Offset and Temporal Boundary Analysis
        _put(
            "clock_offset_analysis",
            {
                "temporal_runs": collected["temporal_runs"],
                "temporal_windows": collected["temporal_windows"],
                "temporal_boundaries": collected["temporal_boundaries"],
                "temporal_anomalies": temporal_anomalies,
                "clock_model_segments": segments,
                "timestamp_separation_note": (
                    "Observed system timestamps and estimated piecewise-corrected UTC timestamps "
                    "are preserved as strictly separate fields."
                ),
            },
        )

        # 4.8 NTFS Timestamp Analysis
        _put(
            "ntfs_timestamp_analysis",
            {
                "ntfs_runs": collected["ntfs_runs"],
                "findings": ntfs_findings,
                "rule_results": collected["ntfs_rule_results"],
                "correlations": collected["ntfs_correlations"],
                "limitations": (
                    "NTFS-001 through NTFS-010 are deterministic heuristic indicators. "
                    "File system tunneling, legitimate file copies, and backup restores can produce "
                    "similar $SI/$FN patterns and must be evaluated with alternative explanations."
                ),
            },
        )

        # 4.9 Machine Learning Anomaly Analysis
        _put(
            "ml_anomaly_analysis",
            {
                "ml_runs": collected["ml_runs"],
                "models": collected["ml_models"],
                "predictions": ml_preds,
                "explanations": collected["ml_explanations"],
                "ml_distinction_note": (
                    "Isolation Forest anomaly scores are unsupervised statistical outlier indicators, "
                    "not probabilities of tampering, and are distinct from deterministic forensic rules."
                ),
            },
        )

        # 4.10 Timeline and Event Reconstruction
        snap = collected["timeline_snapshot"] or {}
        _put(
            "timeline_reconstruction",
            {
                "timeline_mode": snap.get("timeline_mode", "unavailable"),
                "snapshot_id": snap.get("snapshot_id", ""),
                "events": collected["timeline_events"],
                "missing_or_invalid_timestamp_count": collected["missing_timestamp_events"],
            },
        )

        # 4.11 RAG Knowledge References
        _put(
            "rag_knowledge_references",
            {
                "references": collected["rag_references"],
            },
        )

        # 4.12 Explainable AI Investigation Findings
        formatted_ai: List[Dict[str, Any]] = []
        for x in collected["ai_explanations"]:
            struct = _safe_json(x.get("explanation_structure_json"), {})
            bounded = ""
            if isinstance(struct, dict):
                b_sec = struct.get("bounded_conclusion") or struct.get("conclusion") or {}
                if isinstance(b_sec, dict):
                    bounded = str(b_sec.get("content") or b_sec.get("summary") or "")
                elif isinstance(b_sec, str):
                    bounded = b_sec
            formatted_ai.append(
                {
                    "explanation_id": x.get("explanation_id", ""),
                    "question_text": x.get("question_text", ""),
                    "question_category": x.get("question_category", ""),
                    "model_used": x.get("model_used", ""),
                    "generation_mode": x.get("generation_mode", ""),
                    "review_status": x.get("review_status", "pending"),
                    "bounded_conclusion": bounded or str(x.get("response_markdown", ""))[:300],
                    "explanation_structure": struct,
                }
            )
        _put(
            "explainable_ai_findings",
            {
                "explanations": formatted_ai,
                "summaries": collected["ai_summaries"],
                "advisory_notice": (
                    "All Phase 11 AI outputs are advisory investigative interpretations grounded "
                    "in recorded case data and require human investigator verification."
                ),
            },
        )

        # 4.13 Evidence Gaps and Recommendations
        gap_items: List[Dict[str, Any]] = []
        for rec in collected["ai_recommendations"]:
            gap_items.append(
                {
                    "priority": rec.get("priority", "medium"),
                    "related_evidence": ", ".join(_safe_json(rec.get("supporting_record_ids_json"), []))
                    or rec.get("category", "General"),
                    "reason": rec.get("rationale") or rec.get("title", ""),
                    "additional_info_required": rec.get("suggested_action", ""),
                    "expected_investigative_value": f"Addresses gap {rec.get('gap_code', '')} ({rec.get('status', 'open')}).",
                }
            )
        for miss_key in validation["missing_sections"]:
            gap_items.append(
                {
                    "priority": "medium",
                    "related_evidence": REPORT_SECTION_LABELS.get(miss_key, miss_key),
                    "reason": "Section data unavailable at report generation time.",
                    "additional_info_required": f"Execute upstream analysis for {REPORT_SECTION_LABELS.get(miss_key, miss_key)}.",
                    "expected_investigative_value": "Completes end-to-end temporal corroboration.",
                }
            )
        _put("evidence_gaps_recommendations", {"items": gap_items})

        # 4.14 Limitations and Disclaimers
        _put(
            "limitations_disclaimers",
            {
                "disclaimer": REPORT_DISCLAIMER_TEXT,
            },
        )

        # 4.15 Investigator Review
        _put(
            "investigator_review",
            {
                "current_review_status": current_review_status,
                "reviews": [
                    {
                        "review_id": r.get("review_id", ""),
                        "review_status": r.get("review_status", ""),
                        "reviewer_name": r.get("reviewer_name", ""),
                        "reviewed_at": r.get("reviewed_at", ""),
                        "rationale": r.get("rationale", ""),
                        "accepted_findings": _safe_json(r.get("accepted_findings_json"), []),
                        "rejected_findings": _safe_json(r.get("rejected_findings_json"), []),
                        "inconclusive_findings": _safe_json(r.get("inconclusive_findings_json"), []),
                    }
                    for r in reviews
                ],
                "ntfs_reviews": collected["ntfs_reviews"],
            },
        )

        # 4.16 Appendices
        source_refs = {
            "evidence_ids": [e["evidence_id"] for e in ev_items],
            "extraction_run_ids": [r["run_id"] for r in collected["extraction_runs"]],
            "time_anchor_ids": [a["anchor_id"] for a in anchors],
            "clock_segment_ids": [s.get("segment_id", "") for s in segments],
            "ntfs_finding_ids": [f.get("finding_id", "") for f in ntfs_findings],
            "ml_model_ids": [m.get("model_id", "") for m in collected["ml_models"]],
            "ai_explanation_ids": [x.get("explanation_id", "") for x in collected["ai_explanations"]],
            "rag_source_ids": [r["knowledge_source_id"] for r in collected["rag_references"]],
        }
        _put(
            "appendices",
            {
                "source_reference_counts": {k: len(v) for k, v in source_refs.items()},
                "source_references": source_refs,
                "generated_at_utc": generated_at,
                "schema_version": "v12",
            },
        )

        selected = [k for k in validation["selected_sections"] if k in sections]

        return {
            "metadata": {
                "report_id": report_id,
                "investigation_id": inv["investigation_id"],
                "version_number": version_number,
                "report_title": resolved_title,
                "report_status": report_status,
                "generated_by": generated_by,
                "generated_at_utc": generated_at,
            },
            "selected_sections": selected,
            "validation": validation,
            "sections": sections,
            "source_record_refs": source_refs,
            "disclaimer": REPORT_DISCLAIMER_TEXT,
        }
