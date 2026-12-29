"""Streamlit UI Module — Phase 7 Advanced NTFS Timestamp Manipulation Detection & Cross-Artifact Correlation."""

from __future__ import annotations

from typing import Any, Dict, List

import streamlit as st

from config.settings import AppSettings
from database.db import get_database_manager
from database.models import NTFS_REVIEW_STATUS_LABELS, VALID_NTFS_REVIEW_STATUSES, ValidationError
from database.ntfs_repository import NTFSAnalysisRepository
from database.repository import InvestigationRepository

EXPLANATION_KEYS = [
    ("1_what_was_detected", "1. What Was Detected"),
    ("2_supporting_ntfs_artifacts", "2. Supporting NTFS Artifacts"),
    ("3_exact_source_records", "3. Exact Source Records"),
    ("4_timestamps_compared", "4. Timestamps Compared"),
    ("5_calculated_difference", "5. Calculated Difference"),
    ("6_detection_rule_applied", "6. Detection Rule Applied"),
    ("7_why_pattern_is_suspicious", "7. Why Pattern Is Suspicious / Notable"),
    ("8_alternative_explanations", "8. Legitimate Alternative Explanations"),
    ("9_phase5_anchor_assessment", "9. Phase 5 Time-Anchor Assessment"),
    ("10_phase6_boundary_assessment", "10. Phase 6 Clock-Boundary Assessment"),
    ("11_additional_evidence_needed", "11. Additional Evidence Needed"),
    ("12_what_cannot_be_concluded", "12. What Cannot Be Concluded"),
]


def render_ntfs_analysis(settings: AppSettings) -> None:
    """Renders the interactive Phase 7 NTFS Manipulation Detection workbench in Streamlit."""
    db = get_database_manager(settings)
    inv_repo = InvestigationRepository(db)
    ntfs_repo = NTFSAnalysisRepository(db)

    st.header("NTFS Timestamp Manipulation Detection")
    st.caption(
        "Phase 7 · Explainable 10-rule analysis across parsed $MFT, $UsnJrnl, and $LogFile CSV exports, "
        "Phase 5 external time anchors, and Phase 6 temporal boundaries. Raw binary NTFS parsing is not performed; "
        "indicators are never standalone proof of deliberate manipulation."
    )

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.info("No investigations exist yet. Create an investigation and upload parsed NTFS CSV evidence first.")
        return

    inv_options = {
        f"{inv.investigation_id} — {inv.case_title}": inv.investigation_id for inv in investigations
    }
    selected_label = st.selectbox("Active Investigation", options=list(inv_options.keys()))
    inv_id = inv_options[selected_label]

    with st.expander("Detection Thresholds & Analysis Controls", expanded=False):
        c1, c2, c3, c4, c5 = st.columns(5)
        discrepancy_threshold = c1.number_input("SI/FN Discrepancy (s)", min_value=1.0, value=300.0, step=30.0)
        large_threshold = c2.number_input("Large Discrepancy (s)", min_value=60.0, value=86400.0, step=3600.0)
        tunneling_window = c3.number_input("Tunneling Window (s)", min_value=0.0, value=15.0, step=1.0)
        burst_threshold = c4.number_input("Metadata Burst Count", min_value=2, value=3, step=1)
        corr_tolerance = c5.number_input("Correlation Tolerance (s)", min_value=0.0, value=300.0, step=30.0)
        actor = st.text_input("Analyst / Examiner", value="investigator")

    if st.button("Run Phase 7 NTFS Analysis", type="primary"):
        try:
            res = ntfs_repo.run_analysis(
                investigation_id=inv_id,
                discrepancy_threshold_seconds=float(discrepancy_threshold),
                large_discrepancy_threshold_seconds=float(large_threshold),
                tunneling_window_seconds=float(tunneling_window),
                repeated_metadata_threshold=int(burst_threshold),
                correlation_tolerance_seconds=float(corr_tolerance),
                actor=actor,
            )
            run_info = res["run"]
            st.success(
                f"Completed run {run_info['run_id']}: {run_info['mft_records_analyzed']} MFT, "
                f"{run_info['usn_records_analyzed']} USN, {run_info['logfile_records_analyzed']} LogFile; "
                f"{run_info['findings_count']} finding(s), {run_info['correlations_count']} correlation(s)."
            )
        except ValidationError as exc:
            st.error(str(exc))

    runs = ntfs_repo.list_runs(investigation_id=inv_id, limit=25)
    selected_run_id = None
    if runs:
        run_map = {
            f"{r['run_id']} · {r['completed_at']} · {r['findings_count']} finding(s)": r["run_id"]
            for r in runs
        }
        chosen_run_label = st.selectbox("Analysis Run Snapshot", options=list(run_map.keys()))
        selected_run_id = run_map[chosen_run_label]

    summary = ntfs_repo.get_summary(investigation_id=inv_id, run_id=selected_run_id)
    findings_resp = ntfs_repo.list_findings(investigation_id=inv_id, run_id=selected_run_id, limit=300)
    corr_resp = ntfs_repo.list_correlations(investigation_id=inv_id, run_id=selected_run_id, limit=300)
    findings: List[Dict[str, Any]] = findings_resp["findings"]
    correlations: List[Dict[str, Any]] = corr_resp["correlations"]

    tab_a, tab_b, tab_c, tab_d, tab_e, tab_f = st.tabs(
        [
            "A. Analysis Dashboard",
            "B. $SI vs $FN Comparison",
            "C. USN Journal Explorer",
            "D. LogFile Explorer",
            "E. Findings & Correlations",
            "F. Investigator Review",
        ]
    )

    with tab_a:
        run_obj = summary.get("run") or {}
        counts = summary.get("counts") or {}
        by_cls = counts.get("by_classification") or {}
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Unique $MFT Entries", int(run_obj.get("mft_records_analyzed", 0)))
        m2.metric(
            "USN + LogFile Records",
            int(run_obj.get("usn_records_analyzed", 0)) + int(run_obj.get("logfile_records_analyzed", 0)),
        )
        m3.metric("Total Findings", int(counts.get("total_findings", 0)))
        m4.metric("Strong Cross-Artifact", int(by_cls.get("strong_cross_artifact_indicator", 0)))

        st.subheader("Artifact Coverage & Provenance")
        st.json(summary.get("artifact_coverage", {}))

        st.subheader("Rule Execution Matrix (NTFS-001 to NTFS-010)")
        rule_rows = summary.get("rule_results", [])
        if rule_rows:
            st.dataframe(
                [
                    {
                        "Rule ID": r["rule_id"],
                        "Rule Name": r["rule_name"],
                        "Status": r["status"],
                        "Classification": r["classification_label"],
                        "Evaluated": r["records_evaluated"],
                        "Triggered": r["findings_triggered"],
                        "Limitations": r["limitations"],
                    }
                    for r in rule_rows
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No NTFS analysis run has been executed yet for this investigation.")

        for lim in summary.get("limitations", []):
            st.warning(lim)

    with tab_b:
        comps = summary.get("si_fn_comparisons", [])
        if comps:
            st.dataframe(
                [
                    {
                        "File Name": c["file_name"],
                        "Ref": c["entry_number"],
                        "Seq": c["sequence_number"],
                        "$SI Created": (c.get("si_timestamps") or {}).get("created"),
                        "$FN Created": (c.get("fn_timestamps") or {}).get("created"),
                        "Delta Created (s)": (c.get("si_fn_differences_seconds") or {}).get("created"),
                        "Delta Modified (s)": (c.get("si_fn_differences_seconds") or {}).get("modified"),
                        "Flags": ", ".join(c.get("suspicious_discrepancy_flags") or []),
                        "Tunneling": c.get("is_possible_tunneling", False),
                        "File Copy": c.get("is_likely_file_copy", False),
                    }
                    for c in comps
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No $MFT $SI/$FN comparisons available in this run.")

    with tab_c:
        st.caption("Source: Parsed $UsnJrnl CSV export (raw_binary_usn_parsed = False).")
        dist = summary.get("usn_reason_distribution", {})
        if dist:
            st.subheader("Reason Flag Distribution")
            st.bar_chart(dist)
        usn_recs = summary.get("usn_records", [])
        if usn_recs:
            st.dataframe(
                [
                    {
                        "USN": u["usn_record_id"],
                        "Timestamp UTC": u["timestamp_utc"],
                        "File Name": u["file_name"],
                        "Ref": u["file_reference"],
                        "Reason Flags": " | ".join(u.get("reason_flags") or []),
                        "Metadata Only": u.get("is_metadata_only_change", False),
                        "Classification": u.get("context_classification", ""),
                    }
                    for u in usn_recs
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No $UsnJrnl CSV records available in this run.")

    with tab_d:
        st.caption("Source: Parsed $LogFile CSV export (raw_binary_logfile_parsed = False).")
        log_recs = summary.get("logfile_records", [])
        if log_recs:
            st.dataframe(
                [
                    {
                        "LSN": lr["lsn"],
                        "Transaction ID": lr["transaction_id"],
                        "Timestamp UTC": lr["timestamp_utc"],
                        "File Ref": lr["file_reference"],
                        "Target Attribute": lr["attribute_type"],
                        "Redo Op": lr["redo_operation"],
                        "Undo Op": lr["undo_operation"],
                        "SI Indicator": lr.get("is_si_resident_update", False),
                        "Timestamp Indicator": lr.get("is_timestamp_modification_indicator", False),
                    }
                    for lr in log_recs
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No $LogFile parsed CSV records available in this run.")

    with tab_e:
        if findings:
            st.dataframe(
                [
                    {
                        "Finding ID": f["finding_id"],
                        "Rule": f["rule_id"],
                        "File": f["file_name"] or f["rule_name"],
                        "Classification": f["classification_label"],
                        "Severity": f["severity_label"],
                        "Confidence": f["confidence_level"],
                        "Delta (s)": f["calculated_difference_seconds"],
                        "Review": f["review_status_label"],
                    }
                    for f in findings
                ],
                use_container_width=True,
                hide_index=True,
            )

            f_map = {
                f"{f['finding_id']} · {f['rule_id']} · {f['file_name'] or f['rule_name']}": f["finding_id"]
                for f in findings
            }
            chosen_fid = f_map[st.selectbox("Inspect 12-Part Explanation", options=list(f_map.keys()))]
            detail = ntfs_repo.get_finding_detail(chosen_fid, investigation_id=inv_id)
            exp = detail["finding"].get("explanation") or {}
            st.subheader(f"12-Part Structured Explanation — {chosen_fid}")
            for key, title in EXPLANATION_KEYS:
                val = exp.get(key)
                st.markdown(f"**{title}**")
                if isinstance(val, (dict, list)):
                    st.json(val)
                else:
                    st.write(val or "Not applicable.")
        else:
            st.info("No NTFS detection findings recorded for this run.")

        st.subheader("Cross-Artifact Record Correlations")
        if correlations:
            st.dataframe(
                [
                    {
                        "File": c["file_name"],
                        "Ref": c["file_reference"],
                        "Artifact A": f"{c['source_artifact_a']} ({c['source_record_a']})",
                        "Artifact B": f"{c['source_artifact_b']} ({c['source_record_b']})",
                        "Method": c["correlation_method"],
                        "Delta (s)": c["time_delta_seconds"],
                        "Confidence": c["confidence_level"],
                    }
                    for c in correlations
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No cross-artifact correlations established in this run.")

    with tab_f:
        if not findings:
            st.info("No findings available to review.")
        else:
            f_map = {
                f"{f['finding_id']} · {f['rule_id']} · {f['file_name'] or f['rule_name']} ({f['review_status_label']})": f["finding_id"]
                for f in findings
            }
            rev_fid = f_map[st.selectbox("Select Finding to Review", options=list(f_map.keys()))]
            rev_detail = ntfs_repo.get_finding_detail(rev_fid, investigation_id=inv_id)
            with st.form("ntfs_review_form"):
                new_status = st.selectbox(
                    "New Review Status",
                    options=list(VALID_NTFS_REVIEW_STATUSES),
                    format_func=lambda s: NTFS_REVIEW_STATUS_LABELS.get(s, s),
                )
                reviewer = st.text_input("Reviewer Name", value="Lead Forensic Examiner")
                reason = st.text_area(
                    "Forensic Rationale (required for Accepted / Rejected)",
                    value=rev_detail["finding"].get("reviewer_notes", ""),
                )
                submitted = st.form_submit_button("Record Investigator Review")
                if submitted:
                    try:
                        ntfs_repo.review_finding(
                            finding_id=rev_fid,
                            review_status=new_status,
                            reason=reason,
                            reviewer=reviewer,
                            investigation_id=inv_id,
                        )
                        st.success(f"Updated review status of {rev_fid} to {new_status}.")
                    except ValidationError as exc:
                        st.error(str(exc))

            st.subheader("Immutable Review History")
            revs = ntfs_repo.get_finding_detail(rev_fid, investigation_id=inv_id)["reviews"]
            if revs:
                st.dataframe(revs, use_container_width=True, hide_index=True)
            else:
                st.info("No reviews recorded for this finding yet.")
