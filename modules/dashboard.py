"""Module 1: Live Digital Forensic Investigation Dashboard (Streamlit)."""

from __future__ import annotations

from typing import Any, Dict

import streamlit as st

from config.settings import AppSettings


def render_dashboard(settings: AppSettings, metrics: Dict[str, Any]) -> None:
    """Renders real database-backed investigation metrics and audit activity."""
    counts = metrics["counts"]
    db_info = metrics["database"]

    st.header("Forensic Investigation Dashboard")
    st.caption(settings.app_full_title)

    row1 = st.columns(3)
    row1[0].metric("Total Investigations", counts["total_investigations"])
    row1[1].metric("Uploaded Evidence Files", counts["uploaded_evidence_files"])
    row1[2].metric("Extracted Forensic Events", counts["extracted_forensic_events"])

    row2 = st.columns(3)
    row2[0].metric("Identified Time Anchors", counts["identified_time_anchors"])
    row2[1].metric("Detected Anomalies", counts["detected_anomalies"])
    row2[2].metric("Manipulation Indicators", counts["manipulation_indicators"])

    st.divider()

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Recent Investigations")
        investigations = metrics.get("recent_investigations", [])
        if investigations:
            st.dataframe(
                [
                    {
                        "Investigation ID": inv["investigation_id"],
                        "Case Title": inv["case_title"],
                        "Investigator": inv["investigator_name"],
                        "Case Type": inv.get("case_type", "General Digital Forensics"),
                        "Status": inv.get("investigation_status", inv.get("status", "open")),
                        "Evidence": inv.get("evidence_count", 0),
                        "Updated (UTC)": inv["updated_at"],
                    }
                    for inv in investigations
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info(
                "No investigations recorded yet. Open the Investigations module in the sidebar "
                "to create your first digital forensic case."
            )

    with right:
        st.subheader("Audit & Processing Activity")
        activity = metrics.get("recent_activity", [])
        if activity:
            st.dataframe(
                [
                    {
                        "Timestamp (UTC)": item["created_at"],
                        "Action": item["action"],
                        "Module": item["module"],
                        "Actor": item["actor"],
                    }
                    for item in activity
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No audit records found.")

    st.divider()
    st.caption(
        f"Database: {db_info['path']} | SQLite {db_info['sqlite_version']} | "
        f"{db_info['table_count']} tables initialized | WAL + Foreign Keys enabled"
    )
