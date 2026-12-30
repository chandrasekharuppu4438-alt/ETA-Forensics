"""Module 1: Live Digital Forensic Investigation Dashboard (Streamlit)."""

from __future__ import annotations

from typing import Any, Dict

import streamlit as st

from config.settings import AppSettings


def render_dashboard(settings: AppSettings, metrics: Dict[str, Any]) -> None:
    """Renders real database-backed investigation metrics, integrity alerts, and audit activity."""
    counts = metrics["counts"]
    db_info = metrics["database"]

    st.header("Forensic Investigation Dashboard")
    st.caption(settings.app_full_title)

    integrity_failures = int(counts.get("integrity_failures", 0))
    if integrity_failures > 0:
        st.error(
            f"Evidence Integrity Alert: {integrity_failures} evidence file(s) report "
            "FAIL or MISSING verification status."
        )

    row1 = st.columns(3)
    row1[0].metric("Total Investigations", counts["total_investigations"])
    row1[1].metric(
        "Evidence Files (Verified)",
        f"{counts['uploaded_evidence_files']} ({counts.get('verified_evidence_files', 0)} PASS)",
    )
    row1[2].metric("Extracted Forensic Events", counts["extracted_forensic_events"])

    row2 = st.columns(3)
    row2[0].metric(
        "Time Anchors (Boundaries)",
        f"{counts['identified_time_anchors']} ({counts.get('temporal_boundaries', 0)} bnd)",
    )
    row2[1].metric("NTFS Manipulation Indicators", counts["manipulation_indicators"])
    row2[2].metric(
        "Anomalies (Generated Reports)",
        f"{counts['detected_anomalies']} ({counts.get('generated_reports', 0)} rpts)",
    )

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
        f"Schema v{db_info['schema_version']} | {db_info['table_count']} tables initialized | WAL + Foreign Keys enabled"
    )
