"""Phase 5: Time-Anchor Identification & External Reference Correlation Streamlit Module."""

from __future__ import annotations

import streamlit as st

from config.settings import AppSettings
from database.anchor_repository import AnchorRepository
from database.models import (
    ANCHOR_TYPE_LABELS,
    CORRELATION_CLASSIFICATION_LABELS,
    InvestigationNotFoundError,
    ValidationError,
)
from database.repository import InvestigationRepository


def _fmt_offset(value: float | None) -> str:
    if value is None:
        return "N/A"
    sign = "+" if value > 0 else ("-" if value < 0 else "")
    return f"{sign}{abs(value):.2f}s"


def render_time_anchors(settings: AppSettings) -> None:
    """Renders the Phase 5 Time-Anchor Identification & Correlation workbench."""
    st.header("Time-Anchor Identification & External Reference Correlation")
    st.caption(
        "Detects candidate time anchors from Phase 4 artifacts, validates investigator-supplied external "
        "reference timestamps (strict timezone enforcement), computes Clock Offset = Reference - System "
        "(Vanini et al., 2024), and correlates extracted events without altering observed timestamps."
    )

    inv_repo = InvestigationRepository()
    anchor_repo = AnchorRepository()
    investigations = inv_repo.list_investigations()

    if not investigations:
        st.info(
            "No investigations exist yet. Create an investigation, upload evidence, and extract "
            "Phase 4 forensic artifacts before running time-anchor analysis."
        )
        return

    inv_options = {f"{inv.investigation_id} — {inv.case_title}": inv.investigation_id for inv in investigations}
    selected_label = st.selectbox("Target Investigation", options=list(inv_options.keys()))
    case_id = inv_options[selected_label]

    col_tol, col_conf, col_btn = st.columns([1, 1, 1])
    with col_tol:
        matching_tol = float(
            st.number_input("Matching Tolerance (seconds)", min_value=1, max_value=86400, value=300, step=30)
        )
    with col_conf:
        conflict_th = float(
            st.number_input("Conflict Threshold (seconds)", min_value=1, max_value=86400, value=15, step=5)
        )
    with col_btn:
        st.write("")
        st.write("")
        run_detect = st.button("Detect Time Anchors", type="primary", use_container_width=True)

    if run_detect:
        try:
            res = anchor_repo.detect_anchors(
                investigation_id=case_id,
                matching_tolerance_seconds=matching_tol,
                conflict_threshold_seconds=conflict_th,
            )
            st.success(
                f"Scanned {res['events_scanned']} events: {res['new_anchors_added']} new candidate anchor(s) added, "
                f"{res['duplicates_skipped']} duplicate(s) skipped, {res['correlations_count']} correlation(s) computed."
            )
        except (ValidationError, InvestigationNotFoundError) as exc:
            st.error(str(exc))

    summary = anchor_repo.get_summary(investigation_id=case_id)
    off_sum = summary["offset_summary"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Identified Anchors", summary["total_anchors"])
    m2.metric("Valid Reference Anchors", summary["valid_reference_anchors"])
    m3.metric("Median Clock Offset", _fmt_offset(off_sum.get("median_offset_seconds")))
    unc_val = off_sum.get("propagated_uncertainty_seconds")
    m4.metric("Propagated Uncertainty", f"±{unc_val:.2f}s" if unc_val is not None else "N/A")

    if off_sum.get("has_conflicts"):
        st.warning(
            "Conflicting clock offsets were detected across external references for this investigation. "
            "Review the Anchor Inventory and Explainability tabs before applying any offset estimate."
        )

    tab_inv, tab_explain, tab_corr, tab_import = st.tabs(
        [
            "Anchor Inventory & Offsets",
            "Explainability & Detail",
            "Event Correlations",
            "Import External References (CSV / JSON)",
        ]
    )

    anchors = anchor_repo.list_anchors(investigation_id=case_id)

    with tab_inv:
        f1, f2, f3 = st.columns(3)
        with f1:
            type_filter = st.selectbox(
                "Anchor Category",
                options=["all"] + list(ANCHOR_TYPE_LABELS.keys()),
                format_func=lambda k: "All Categories" if k == "all" else ANCHOR_TYPE_LABELS.get(k, k),
            )
        with f2:
            status_filter = st.selectbox(
                "Detection Status",
                options=["all", "verified", "candidate", "conflicting", "unreliable", "insufficient_reference"],
            )
        with f3:
            conf_filter = st.selectbox(
                "Confidence Level",
                options=["all", "high", "medium", "low", "insufficient"],
            )

        filtered = anchor_repo.list_anchors(
            investigation_id=case_id,
            anchor_type=None if type_filter == "all" else type_filter,
            detection_status=None if status_filter == "all" else status_filter,
            confidence_level=None if conf_filter == "all" else conf_filter,
        )

        if not filtered:
            st.info("No time anchors match the active filters.")
        else:
            st.dataframe(
                [
                    {
                        "Anchor ID": a.anchor_id,
                        "Category": ANCHOR_TYPE_LABELS.get(a.anchor_type, a.anchor_type),
                        "Observed System UTC": a.system_timestamp_utc or "Unmatched",
                        "External Reference UTC": a.external_timestamp_utc or "Not available",
                        "Reference TZ": a.reference_timezone,
                        "Offset (s)": _fmt_offset(a.calculated_offset_seconds),
                        "Uncertainty (±s)": f"{a.uncertainty_seconds:.2f}",
                        "Confidence": f"{a.confidence_level.upper()} ({a.confidence_score:.2f})",
                        "Status": a.detection_status,
                        "Source": a.reference_source,
                    }
                    for a in filtered
                ],
                use_container_width=True,
                hide_index=True,
            )

        st.subheader("Aggregate Clock-Offset Statistics")
        s1, s2, s3, s4, s5 = st.columns(5)
        s1.metric("Mean Offset", _fmt_offset(off_sum.get("mean_offset_seconds")))
        s2.metric("Weighted Mean", _fmt_offset(off_sum.get("weighted_mean_offset_seconds")))
        s3.metric("Min Offset", _fmt_offset(off_sum.get("min_offset_seconds")))
        s4.metric("Max Offset", _fmt_offset(off_sum.get("max_offset_seconds")))
        var_val = off_sum.get("offset_variation_seconds")
        s5.metric("Offset Variation", f"{var_val:.2f}s" if var_val is not None else "N/A")
        if off_sum.get("limitations"):
            st.caption(f"Limitations: {off_sum['limitations']}")

    with tab_explain:
        if not anchors:
            st.info("Detect or import at least one time anchor to inspect its explainability breakdown.")
        else:
            chosen_anchor_id = st.selectbox(
                "Select Time Anchor to Inspect",
                options=[a.anchor_id for a in anchors],
            )
            detail = anchor_repo.get_anchor(chosen_anchor_id)
            anc = detail["anchor"]
            expl = anc.get("explanation") or {}

            st.subheader(f"{anc['anchor_id']} — {anc['anchor_type_label']}")
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Observed System UTC", anc.get("system_timestamp_utc") or "None")
            c2.metric("External Reference UTC", anc.get("external_timestamp_utc") or "Not available")
            c3.metric("Calculated Offset", _fmt_offset(anc.get("calculated_offset_seconds")))
            c4.metric("Estimated Corrected UTC", anc.get("estimated_corrected_timestamp") or "Not computed")

            st.markdown(f"**1. Why candidate anchor:** {expl.get('why_candidate', 'N/A')}")
            st.markdown(
                f"**2. Supporting evidence:** {', '.join(expl.get('supporting_evidence') or anc.get('supporting_evidence') or ['None'])}"
            )
            st.markdown(f"**3. Reference timestamp used:** {expl.get('reference_timestamp_used', 'N/A')}")
            st.markdown(f"**4. Offset calculation:** `{expl.get('offset_calculation', 'N/A')}`")
            st.markdown("**5. Assumptions:**")
            for assumption in expl.get("assumptions") or []:
                st.markdown(f"- {assumption}")
            st.markdown(f"**6. Remaining uncertainty:** {expl.get('remaining_uncertainty', 'N/A')}")
            unrel = expl.get("unreliability_factors") or []
            if unrel:
                st.markdown("**7. Unreliability factors:**")
                for factor in unrel:
                    st.markdown(f"- {factor}")
            if anc.get("limitations"):
                st.warning(f"Limitations: {anc['limitations']}")

    with tab_corr:
        cls_filter = st.selectbox(
            "Correlation Classification",
            options=["all"] + list(CORRELATION_CLASSIFICATION_LABELS.keys()),
            format_func=lambda k: "All 7 Classifications" if k == "all" else CORRELATION_CLASSIFICATION_LABELS.get(k, k),
        )
        corr_data = anchor_repo.list_correlations(
            investigation_id=case_id,
            classification=None if cls_filter == "all" else cls_filter,
        )
        corr_rows = corr_data["correlations"]
        if not corr_rows:
            st.info("No event correlations recorded yet for the selected filter.")
        else:
            st.dataframe(
                [
                    {
                        "Event ID": c["forensic_event_id"] or "—",
                        "Anchor ID": c["anchor_id"] or "—",
                        "Classification": c["classification_label"],
                        "Observed UTC": c["observed_timestamp_utc"],
                        "Applied Offset": _fmt_offset(c["applied_offset_seconds"]),
                        "Estimated Corrected UTC": c["estimated_corrected_timestamp_utc"] or "Not estimated",
                        "Reason": c["reason"],
                    }
                    for c in corr_rows
                ],
                use_container_width=True,
                hide_index=True,
            )

    with tab_import:
        st.markdown(
            "Upload or paste external reference records in CSV or JSON format. "
            "Every record **must** include an explicit timezone offset or IANA timezone name; "
            "records with missing/unknown timezones, duplicates, or uncorroborated local file timestamps are rejected."
        )
        uploaded = st.file_uploader("Upload CSV or JSON reference file", type=["csv", "json"])
        pasted = st.text_area("Or paste CSV / JSON payload directly", height=180)
        fmt_choice = st.selectbox("Format", options=["auto", "csv", "json"])
        if st.button("Validate & Import External References", type="primary"):
            raw_text = ""
            fname = "pasted_references.json" if fmt_choice == "json" else "pasted_references.csv"
            if uploaded is not None:
                raw_text = uploaded.getvalue().decode("utf-8", errors="replace")
                fname = uploaded.name
            elif pasted.strip():
                raw_text = pasted
            if not raw_text.strip():
                st.error("Upload a file or paste reference content first.")
            else:
                try:
                    imp = anchor_repo.import_references(
                        investigation_id=case_id,
                        raw_content=raw_text,
                        filename=fname,
                        file_format=fmt_choice,
                        matching_tolerance_seconds=matching_tol,
                        conflict_threshold_seconds=conflict_th,
                    )
                    st.success(
                        f"Scanned {imp['rows_scanned']} row(s): {imp['imported_count']} accepted, "
                        f"{imp['rejected_count']} rejected ({imp['duplicate_count']} duplicate)."
                    )
                    if imp["consistency_warnings"]:
                        for warn in imp["consistency_warnings"]:
                            st.warning(warn)
                    if imp["rejected_records"]:
                        st.subheader("Rejected Reference Records")
                        st.dataframe(imp["rejected_records"], use_container_width=True, hide_index=True)
                except (ValidationError, InvestigationNotFoundError) as exc:
                    st.error(str(exc))
