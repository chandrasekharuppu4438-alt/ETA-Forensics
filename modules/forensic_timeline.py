"""Streamlit Phase 9 Unified Interactive Digital Forensic Timeline Workbench.

Reuses `TimelineRepository` and `InvestigationRepository` directly against the
shared SQLite v9 database with full parity across all 5 timeline modes,
filtering, pagination, 10-part forensic explainability, correlated event
exploration, and formula-neutralized CSV export.
"""

from __future__ import annotations

from typing import Any, Dict, List

import streamlit as st

from config.settings import Settings
from database.db import DatabaseManager
from database.models import (
    TIMELINE_EVENT_CATEGORY_LABELS,
    TIMELINE_MODE_LABELS,
    TIMELINE_SEVERITY_LABELS,
    ValidationError,
)
from database.repository import InvestigationRepository
from database.timeline_repository import TimelineRepository


def render_forensic_timeline(settings: Settings) -> None:
    """Renders the Phase 9 Unified Forensic Timeline page in Streamlit."""
    st.header("Unified Digital Forensic Timeline")
    st.caption(
        "Phase 9 — Combines Phase 4 normalized events, Phase 5 time anchors, Phase 6 clock-model "
        "segments & temporal boundaries, Phase 7 NTFS indicators, and Phase 8 Isolation Forest "
        "predictions while strictly preserving observed UTC timestamps."
    )

    db_manager = DatabaseManager(settings.db_path)
    inv_repo = InvestigationRepository(db_manager)
    tl_repo = TimelineRepository(db_manager)

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.info(
            "No investigations found. Create an investigation, upload evidence, and extract "
            "forensic artifacts before reconstructing a unified timeline."
        )
        return

    inv_options = {
        f"{inv['investigation_id']} — {inv['case_title']}": inv["investigation_id"]
        for inv in investigations
    }
    selected_label = st.selectbox("Select Investigation", list(inv_options.keys()))
    inv_id = inv_options[selected_label]

    col_ref, col_mode = st.columns([1, 3])
    with col_ref:
        force_refresh = st.button("Rebuild Timeline Cache", use_container_width=True)
    with col_mode:
        mode = st.selectbox(
            "Timeline Mode",
            options=list(TIMELINE_MODE_LABELS.keys()),
            format_func=lambda k: TIMELINE_MODE_LABELS[k],
        )

    summary = tl_repo.get_summary(inv_id, force_refresh=force_refresh)
    sources = tl_repo.get_sources(inv_id)
    cov = summary["coverage"]

    # Coverage metric row
    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Evidence Files", summary["investigation"]["evidence_count"])
    m2.metric("Timeline Events", summary["snapshot"]["event_count"])
    m3.metric("Phase 5 Anchors", int(cov.get("phase5_anchors_count", 0)))
    m4.metric("Clock Boundaries", int(cov.get("phase6_boundaries_count", 0)))
    m5.metric("NTFS Indicators", int(cov.get("phase7_ntfs_findings_count", 0)))
    m6.metric("ML Predictions", int(cov.get("phase8_ml_predictions_count", 0)))

    st.info(summary["forensic_notice"])

    # Filter panel
    with st.expander("Timeline Filters & Sorting", expanded=True):
        f1, f2, f3, f4 = st.columns(4)
        with f1:
            search_q = st.text_input("Search", placeholder="Event ID, file, path, summary...")
            date_from = st.text_input("Date From (YYYY-MM-DD)", placeholder="2024-01-01")
        with f2:
            src_opts = [""] + [item["value"] for item in sources["source_artifacts"]]
            source_artifact = st.selectbox(
                "Source Artifact", src_opts, format_func=lambda v: v or "All sources"
            )
            date_to = st.text_input("Date To (YYYY-MM-DD)", placeholder="2024-12-31")
        with f3:
            cat_opts = [""] + list(TIMELINE_EVENT_CATEGORY_LABELS.keys())
            event_category = st.selectbox(
                "Category",
                cat_opts,
                format_func=lambda v: TIMELINE_EVENT_CATEGORY_LABELS.get(v, "All categories"),
            )
            sev_opts = [""] + list(TIMELINE_SEVERITY_LABELS.keys())
            severity = st.selectbox(
                "Severity",
                sev_opts,
                format_func=lambda v: TIMELINE_SEVERITY_LABELS.get(v, "All severities"),
            )
        with f4:
            ntfs_opts = [""] + [item["value"] for item in sources["ntfs_rules"]]
            ntfs_rule_id = st.selectbox(
                "NTFS Rule ID", ntfs_opts, format_func=lambda v: v or "All NTFS rules"
            )
            ml_opts = [""] + [item["value"] for item in sources["ml_classifications"]]
            ml_classification = st.selectbox(
                "ML Classification", ml_opts, format_func=lambda v: v or "All ML classes"
            )

        s1, s2, s3 = st.columns(3)
        with s1:
            sort_by = st.selectbox(
                "Sort By",
                [
                    "observed_timestamp_utc",
                    "estimated_corrected_timestamp_utc",
                    "severity_rank",
                    "source_artifact",
                    "event_category",
                ],
                index=1 if mode == "corrected" else 0,
            )
        with s2:
            sort_dir = st.selectbox("Sort Direction", ["asc", "desc"])
        with s3:
            page_size = st.selectbox("Events Per Page", [25, 50, 100, 200], index=1)

    page = int(st.number_input("Page", min_value=1, value=1, step=1))

    filter_kwargs: Dict[str, Any] = {
        "mode": mode,
        "date_from": date_from.strip() or None,
        "date_to": date_to.strip() or None,
        "source_artifact": source_artifact or None,
        "event_category": event_category or None,
        "severity": severity or None,
        "ntfs_rule_id": ntfs_rule_id or None,
        "ml_classification": ml_classification or None,
        "search": search_q.strip() or None,
        "sort_by": sort_by,
        "sort_dir": sort_dir,
    }

    try:
        result = tl_repo.query_events(
            inv_id,
            page=page,
            page_size=int(page_size),
            **filter_kwargs,
        )
    except ValidationError as exc:
        st.error(str(exc))
        return

    st.caption(result["mode_description"])
    if mode in {"corrected", "comparative"} and not result["has_supported_clock_model"]:
        st.warning(
            "No supported Phase 6 piecewise clock model exists for this investigation. "
            "Estimated corrected timestamps are intentionally withheld."
        )

    missing_cnt = int(result["time_bounds"].get("missing_timestamp_count") or 0)
    if missing_cnt > 0:
        st.warning(
            f"{missing_cnt} filtered record(s) have missing or invalid timestamps and are never "
            "assigned fabricated timestamps."
        )

    # Export filtered CSV button
    export_res = tl_repo.export_timeline_csv(inv_id, actor="streamlit_investigator", **filter_kwargs)
    st.download_button(
        label=f"Export Filtered Timeline CSV ({export_res['row_count']} rows)",
        data=export_res["csv_content"].encode("utf-8"),
        file_name=export_res["filename"],
        mime="text/csv",
    )

    events: List[Dict[str, Any]] = result["events"]
    st.subheader(
        f"Timeline Events (Page {result['pagination']['page']} of {result['pagination']['total_pages']} "
        f"— {result['pagination']['total_items']} total)"
    )

    if not events:
        st.info("No timeline events match the current filters.")
        return

    table_rows = [
        {
            "Event ID": ev["timeline_event_id"],
            "Observed UTC": ev["observed_timestamp_utc"] or "Missing/Invalid",
            "Estimated Corrected UTC": ev["estimated_corrected_timestamp_utc"] or ev["timestamp_status_label"],
            "Offset (s)": ev["clock_offset_seconds"],
            "Uncertainty (±s)": ev["uncertainty_seconds"],
            "Source Artifact": ev["source_artifact"],
            "Category": ev["event_category_label"],
            "Object": ev["object_name"] or ev["source_record_id"],
            "Severity": ev["severity_label"],
            "NTFS Rules": ", ".join(ev["ntfs_rule_ids"]),
            "ML Class": ev["ml_classification"],
        }
        for ev in events
    ]
    st.dataframe(table_rows, use_container_width=True, hide_index=True)

    # Event Detail & 10-Part Explainability Inspector
    st.divider()
    st.subheader("Event Detail, 10-Part Explainability & Correlation Explorer")
    ev_choices = {
        f"{ev['timeline_event_id']} · {ev['observed_timestamp_utc'] or 'No TS'} · {ev['object_name'] or ev['event_type']}": ev["timeline_event_id"]
        for ev in events
    }
    chosen_ev_label = st.selectbox("Inspect Timeline Event", list(ev_choices.keys()))
    chosen_ev_id = ev_choices[chosen_ev_label]

    detail = tl_repo.get_event_detail(chosen_ev_id, investigation_id=inv_id)
    related = tl_repo.get_related_events(chosen_ev_id, investigation_id=inv_id, limit=50)
    exp = detail["explanation"]

    tab_exp, tab_rel = st.tabs(
        ["10-Part Forensic Explanation", f"Correlated Events ({related['related_count']})"]
    )

    with tab_exp:
        st.markdown("**Evidentiary Distinctions**")
        st.json(exp["evidentiary_distinctions"])
        for key, label in [
            ("1_what_happened", "1. What happened according to the available record?"),
            ("2_evidence_source", "2. Which evidence source contains the event?"),
            ("3_observed_timestamp", "3. What is the observed timestamp?"),
            ("4_corrected_timestamp_availability", "4. Is a corrected timestamp available?"),
            ("5_supporting_clock_model", "5. Which clock model supports the correction?"),
            ("6_temporal_uncertainty", "6. What uncertainty exists?"),
            ("7_supporting_anchors", "7. Which anchors support the temporal interpretation?"),
            ("8_related_ntfs_findings", "8. Which NTFS findings are related?"),
            ("9_related_ml_predictions", "9. Which ML predictions are related?"),
            ("10_what_cannot_be_concluded", "10. What cannot be concluded?"),
        ]:
            st.markdown(f"**{label}**\n\n{exp[key]}")

    with tab_rel:
        st.caption(related["correlation_policy"])
        if related["related_events"]:
            st.dataframe(
                [
                    {
                        "Related ID": r["timeline_event_id"],
                        "Source": r["source_artifact"],
                        "Observed UTC": r["observed_timestamp_utc"] or "No TS",
                        "Relationship": r["relationship_type"],
                        "Confidence": r["confidence"],
                        "Delta (s)": r["time_delta_seconds"],
                        "Reason": r["reason"],
                    }
                    for r in related["related_events"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No identifier-grounded related events found for this record.")
