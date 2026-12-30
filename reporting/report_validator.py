"""Validation engine for Phase 12 Automated Forensic Report Generation.

Evaluates data availability across Phases 1–11, flags missing sections and
integrity warnings without fabricating data, and allows report generation even
when partial data is missing (with explicit labelling).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from database.models import (
    REPORT_SECTION_LABELS,
    REPORT_SECTION_ORDER,
    ValidationError,
)


def validate_selected_sections(selected_sections: Optional[Sequence[str]]) -> List[str]:
    """Validates and orders selected report sections; defaults to all 16 sections."""
    if not selected_sections:
        return list(REPORT_SECTION_ORDER)

    cleaned: List[str] = []
    seen = set()
    for raw in selected_sections:
        key = str(raw or "").strip()
        if not key:
            continue
        if key not in REPORT_SECTION_LABELS:
            raise ValidationError(f"Unsupported report section key: '{key}'")
        if key not in seen:
            seen.add(key)
            cleaned.append(key)

    if not cleaned:
        raise ValidationError("At least one valid report section must be selected.")

    order_index = {k: i for i, k in enumerate(REPORT_SECTION_ORDER)}
    cleaned.sort(key=lambda k: order_index.get(k, 999))
    return cleaned


class ReportValidator:
    """Validates collected Phase 1–11 investigation data prior to report generation."""

    def validate(
        self,
        collected: Dict[str, Any],
        selected_sections: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        sections = validate_selected_sections(selected_sections)
        section_status: Dict[str, Dict[str, Any]] = {}
        available_sections: List[str] = []
        missing_sections: List[str] = []
        warnings: List[str] = []

        ev_list = collected.get("evidence_inventory", [])
        failed_ev = [e for e in ev_list if e.get("integrity_status") == "FAIL"]
        missing_ev = [e for e in ev_list if e.get("integrity_status") == "MISSING"]
        unverified_ev = [e for e in ev_list if e.get("integrity_status") == "NOT VERIFIED"]

        if failed_ev:
            warnings.append(
                f"{len(failed_ev)} evidence file(s) have integrity status FAIL."
            )
        if missing_ev:
            warnings.append(
                f"{len(missing_ev)} evidence file(s) have integrity status MISSING."
            )
        if unverified_ev:
            warnings.append(
                f"{len(unverified_ev)} evidence file(s) are NOT VERIFIED."
            )

        def _record(
            key: str,
            count: int,
            status: str,
            sec_warnings: Optional[List[str]] = None,
        ) -> None:
            w = list(sec_warnings or [])
            section_status[key] = {
                "section_key": key,
                "section_title": REPORT_SECTION_LABELS[key],
                "availability_status": status,
                "record_count": count,
                "warnings": w,
            }
            if status in {"available", "partial"}:
                available_sections.append(key)
            else:
                missing_sections.append(key)
            warnings.extend(w)

        for key in sections:
            if key in {"cover_page", "investigation_details", "limitations_disclaimers"}:
                _record(key, 1, "available")
            elif key == "executive_summary":
                _record(key, 1, "available" if ev_list else "partial")
            elif key == "evidence_inventory":
                if not ev_list:
                    _record(key, 0, "missing", ["No Phase 3 evidence files recorded."])
                elif failed_ev or missing_ev or unverified_ev:
                    _record(key, len(ev_list), "partial")
                else:
                    _record(key, len(ev_list), "available")
            elif key == "artifact_extraction":
                runs = collected.get("extraction_runs", [])
                ev_total = int(collected.get("total_extracted_events", 0))
                if not runs and ev_total == 0:
                    _record(key, 0, "missing", ["No Phase 4 artifact extraction runs or events found."])
                else:
                    failed_runs = [r for r in runs if str(r.get("status", "")).lower() == "failed"]
                    w = [f"{len(failed_runs)} extraction run(s) failed."] if failed_runs else []
                    _record(key, max(len(runs), ev_total), "partial" if failed_runs else "available", w)
            elif key == "time_anchor_analysis":
                anchors = collected.get("time_anchors", [])
                if not anchors:
                    _record(key, 0, "missing", ["No Phase 5 time anchors identified."])
                else:
                    _record(key, len(anchors), "available")
            elif key == "clock_offset_analysis":
                segs = collected.get("clock_model_segments", [])
                wins = collected.get("temporal_windows", [])
                bnds = collected.get("temporal_boundaries", [])
                total = len(segs) + len(wins) + len(bnds)
                if total == 0:
                    _record(key, 0, "missing", ["No Phase 6 temporal windows or boundaries recorded."])
                else:
                    _record(key, total, "available")
            elif key == "ntfs_timestamp_analysis":
                findings = collected.get("ntfs_findings", [])
                rules = collected.get("ntfs_rule_results", [])
                if not findings and not rules:
                    _record(key, 0, "missing", ["No Phase 7 NTFS analysis results recorded."])
                else:
                    _record(key, len(findings) + len(rules), "available")
            elif key == "ml_anomaly_analysis":
                preds = collected.get("ml_predictions", [])
                models = collected.get("ml_models", [])
                if not preds and not models:
                    _record(key, 0, "missing", ["No Phase 8 ML anomaly predictions recorded."])
                else:
                    _record(key, len(preds), "available")
            elif key == "timeline_reconstruction":
                tl = collected.get("timeline_events", [])
                if not tl:
                    _record(key, 0, "missing", ["No Phase 9 timeline events cached."])
                else:
                    _record(key, len(tl), "available")
            elif key == "rag_knowledge_references":
                refs = collected.get("rag_references", [])
                if not refs:
                    _record(key, 0, "missing", ["No validated Phase 10 RAG citations referenced."])
                else:
                    _record(key, len(refs), "available")
            elif key == "explainable_ai_findings":
                ai_expl = collected.get("ai_explanations", [])
                if not ai_expl:
                    _record(key, 0, "missing", ["No Phase 11 AI investigation explanations recorded."])
                else:
                    _record(key, len(ai_expl), "available")
            elif key == "evidence_gaps_recommendations":
                recs = collected.get("ai_recommendations", [])
                if not recs:
                    _record(key, 0, "partial", ["No recorded AI evidence-gap recommendations; derived gaps will be noted."])
                else:
                    _record(key, len(recs), "available")
            elif key == "investigator_review":
                revs = collected.get("report_reviews", [])
                ntfs_revs = collected.get("ntfs_reviews", [])
                if not revs and not ntfs_revs:
                    _record(key, 0, "not_verified", ["No investigator review decision recorded yet; report is NOT auto-approved."])
                else:
                    _record(key, len(revs) + len(ntfs_revs), "available")
            elif key == "appendices":
                _record(key, 1, "available")

        if missing_sections:
            validation_status = "passed_with_warnings"
        elif warnings:
            validation_status = "passed_with_warnings"
        else:
            validation_status = "passed"

        # Deduplicate warnings while preserving order
        unique_warnings = list(dict.fromkeys(warnings))

        return {
            "validation_status": validation_status,
            "selected_sections": sections,
            "available_sections": available_sections,
            "missing_sections": missing_sections,
            "warnings": unique_warnings,
            "section_status": section_status,
            "evidence_integrity_summary": {
                "total": len(ev_list),
                "pass": len([e for e in ev_list if e.get("integrity_status") == "PASS"]),
                "fail": len(failed_ev),
                "missing": len(missing_ev),
                "not_verified": len(unverified_ev),
            },
            "can_generate": True,
        }
