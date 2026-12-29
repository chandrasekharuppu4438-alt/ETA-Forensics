"""Streamlit Workbench for Phase 6 — Windowed Clock Offset & Temporal Boundary Analysis.

Mirrors the React TemporalAnalysisView using the shared SQLite database via
TemporalAnalysisRepository and InvestigationRepository.
"""

from __future__ import annotations

import streamlit as st

from config.settings import AppSettings
from database.models import (
    BOUNDARY_TYPE_LABELS,
    TEMPORAL_ANOMALY_TYPE_LABELS,
    VALID_ANOMALY_SEVERITIES,
    VALID_REVIEW_STATUSES,
    ValidationError,
)
from database.repository import InvestigationRepository
from database.temporal_repository import TemporalAnalysisRepository


def render_temporal_analysis(settings: AppSettings) -> None:
    """Renders the Phase 6 Clock Offset & Temporal Boundary Analysis module."""
    st.header("Windowed Clock Offset & Temporal Boundary Analysis")
    st.caption(
        "Computes fixed/sliding windowed clock offsets, statistical clock drift, interval-bounded "
        "temporal transitions, explainable temporal anomalies, and piecewise clock models. "
        "Sign convention: Clock Offset = Reference UTC − System UTC. Observed Phase 4 timestamps "
        "are never overwritten."
    )

    inv_repo = InvestigationRepository()
    temp_repo = TemporalAnalysisRepository()

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.info("No investigations found. Create an investigation in Phase 2 first.")
        return

    inv_options = {f"{inv.investigation_id} — {inv.case_title}": inv.investigation_id for inv in investigations}
    selected_label = st.selectbox("Investigation Case", options=list(inv_options.keys()))
    case_id = inv_options[selected_label]

    # Section A: Configuration & Run Controls
    with st.expander("Analysis Configuration & Execution", expanded=True):
        c1, c2, c3 = st.columns(3)
        window_duration = c1.number_input(
            "Window Duration (seconds)", min_value=60, max_value=2592000, value=3600, step=300
        )
        overlap_seconds = c2.number_input(
            "Sliding Overlap (seconds, 0 = fixed)",
            min_value=0,
            max_value=max(0, int(window_duration) - 60),
            value=0,
            step=300,
        )
        min_anchors = c3.number_input("Minimum Anchors per Window", min_value=1, max_value=50, value=2)

        c4, c5, c6 = st.columns(3)
        offset_threshold = c4.number_input(
            "Offset-Change Threshold (s)", min_value=1.0, max_value=86400.0, value=15.0, step=1.0
        )
        uncertainty_threshold = c5.number_input(
            "Uncertainty Threshold (s)", min_value=1.0, max_value=86400.0, value=10.0, step=1.0
        )
        drift_threshold = c6.number_input(
            "Drift Rate Threshold (s/hr)", min_value=0.1, max_value=3600.0, value=2.0, step=0.5
        )

        if st.button("Run Temporal Analysis", type="primary"):
            try:
                res = temp_repo.run_analysis(
                    investigation_id=case_id,
                    window_duration_seconds=float(window_duration),
                    overlap_seconds=float(overlap_seconds),
                    min_anchor_count=int(min_anchors),
                    offset_change_threshold_seconds=float(offset_threshold),
                    uncertainty_threshold_seconds=float(uncertainty_threshold),
                    drift_rate_threshold_sec_per_hour=float(drift_threshold),
                )
                st.success(
                    f"Completed run {res['run']['run_id']}: {res['run']['window_count']} window(s), "
                    f"{res['run']['boundary_count']} boundary(ies), {res['run']['anomaly_count']} anomaly(ies)."
                )
            except ValidationError as exc:
                st.error(str(exc))

    runs = temp_repo.list_runs(investigation_id=case_id)
    if not runs:
        st.info("No Phase 6 temporal analysis run has been executed for this investigation yet.")
        return

    run_map = {
        f"{r['run_id']} ({r['window_duration_seconds']}s · {r['drift_classification']})": r["run_id"]
        for r in runs
    }
    selected_run_label = st.selectbox("Select Analysis Run", options=list(run_map.keys()))
    run_id = run_map[selected_run_label]

    summary = temp_repo.get_summary(investigation_id=case_id, run_id=run_id)
    counts = summary["counts"]
    drift = summary["drift_summary"] or {}

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Clock Classification", drift.get("classification_label", "Insufficient"))
    m2.metric("Supported Windows", f"{counts['supported_windows']} / {counts['total_windows']}")
    m3.metric("Boundaries", f"{counts['total_boundaries']}")
    m4.metric("Anomalies", f"{counts['total_anomalies']}")
    m5.metric("Supported Segments", f"{counts['supported_segments']} / {counts['total_segments']}")

    tab_win, tab_drift, tab_bnd, tab_anom, tab_mod = st.tabs(
        [
            "Windowed Offsets",
            "Clock Drift",
            "Temporal Boundaries",
            "Temporal Anomalies",
            "Piecewise Clock Model",
        ]
    )

    with tab_win:
        win_data = temp_repo.list_windows(investigation_id=case_id, run_id=run_id)["windows"]
        if win_data:
            st.dataframe(win_data, use_container_width=True)
        else:
            st.info("No temporal windows recorded for this run.")

    with tab_drift:
        st.subheader(drift.get("classification_label", "Clock Drift Summary"))
        st.write(drift.get("explanation", ""))
        st.json(
            {
                "drift_rate_sec_per_hour": drift.get("drift_rate_sec_per_hour"),
                "drift_rate_sec_per_day": drift.get("drift_rate_sec_per_day"),
                "drift_rate_uncertainty_sec_per_hour": drift.get("drift_rate_uncertainty_sec_per_hour"),
                "r_squared": drift.get("r_squared"),
                "residual_rms_seconds": drift.get("residual_rms_seconds"),
                "confidence_level": drift.get("confidence_level"),
                "supporting_anchor_ids": drift.get("supporting_anchor_ids", []),
            }
        )
        if drift.get("limitations"):
            st.caption(f"Limitations: {drift['limitations']}")

    with tab_bnd:
        bt_filter = st.selectbox(
            "Filter Boundary Type",
            options=["all"] + list(BOUNDARY_TYPE_LABELS.keys()),
        )
        bnd_list = temp_repo.list_boundaries(
            investigation_id=case_id, run_id=run_id, boundary_type=bt_filter
        )["boundaries"]
        for b in bnd_list:
            tag = "Observed OS Event" if b["is_observed_system_event"] else "Algorithmic Interval"
            with st.expander(f"{b['boundary_id']} · {b['boundary_type_label']} ({tag})"):
                st.write(b["explanation"])
                st.code(
                    f"Earliest: {b['earliest_possible_time']} | Latest: {b['latest_possible_time']} | "
                    f"Est: {b['estimated_transition_time']} (±{b['transition_time_uncertainty']}s) | "
                    f"ΔOffset: {b['offset_change_seconds']}s"
                )
                st.json(b.get("explanation_details", {}))

    with tab_anom:
        fa1, fa2, fa3 = st.columns(3)
        at_filter = fa1.selectbox(
            "Anomaly Type", options=["all"] + list(TEMPORAL_ANOMALY_TYPE_LABELS.keys())
        )
        sev_filter = fa2.selectbox("Severity", options=["all"] + list(VALID_ANOMALY_SEVERITIES))
        rev_filter = fa3.selectbox("Review Status", options=["all"] + list(VALID_REVIEW_STATUSES))

        anm_list = temp_repo.list_anomalies(
            investigation_id=case_id,
            run_id=run_id,
            anomaly_type=at_filter,
            severity=sev_filter,
            review_status=rev_filter,
        )["anomalies"]
        for a in anm_list:
            with st.expander(
                f"{a['anomaly_id']} · {a['anomaly_type_label']} [{a['severity'].upper()} · {a['review_status']}]"
            ):
                st.write(a["explanation"])
                st.caption(
                    f"Observed: {a['observed_value']} | Expected: {a['expected_value']} | "
                    f"Threshold: {a['threshold_used']}"
                )
                st.json(a.get("explanation_details", {}))
                new_status = st.selectbox(
                    f"Review Status ({a['anomaly_id']})",
                    options=list(VALID_REVIEW_STATUSES),
                    index=list(VALID_REVIEW_STATUSES).index(a["review_status"])
                    if a["review_status"] in VALID_REVIEW_STATUSES
                    else 0,
                    key=f"rev_sel_{a['anomaly_id']}",
                )
                notes = st.text_input(
                    f"Review Notes ({a['anomaly_id']})",
                    value=a.get("review_notes", ""),
                    key=f"rev_note_{a['anomaly_id']}",
                )
                if st.button(f"Save Review ({a['anomaly_id']})", key=f"rev_btn_{a['anomaly_id']}"):
                    temp_repo.update_anomaly_review(
                        anomaly_id=a["anomaly_id"],
                        review_status=new_status,
                        review_notes=notes,
                    )
                    st.success(f"Updated {a['anomaly_id']} to {new_status}.")

    with tab_mod:
        model_data = temp_repo.get_clock_model(investigation_id=case_id, run_id=run_id)
        st.subheader("Piecewise Clock Model Segments")
        st.dataframe(model_data["segments"], use_container_width=True)
        st.subheader("Observed Normalized UTC vs. Estimated Corrected UTC (Advisory)")
        st.caption(model_data["event_corrections"]["note"])
        st.dataframe(model_data["event_corrections"]["event_estimates"], use_container_width=True)
