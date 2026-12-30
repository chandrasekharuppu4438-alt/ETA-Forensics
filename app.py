"""ETA-Forensics — Main Streamlit Application Entry Point (Phase 14 UI/UX Refined).

Run locally after installing requirements.txt:
    streamlit run app.py
"""

from __future__ import annotations

import streamlit as st

from config.settings import get_settings
from database.db import get_dashboard_metrics, init_database
from modules.artifact_extraction import render_artifact_extraction
from modules.dashboard import render_dashboard
from modules.evidence_upload import render_evidence_upload
from modules.experimental_validation import render_experimental_validation
from modules.forensic_knowledge import render_forensic_knowledge
from modules.forensic_reports import render_forensic_reports
from modules.forensic_timeline import render_forensic_timeline
from modules.investigation_ai import render_investigation_ai
from modules.investigations import render_investigations
from modules.ml_analysis import render_ml_analysis
from modules.ntfs_analysis import render_ntfs_analysis
from modules.settings_docs import render_settings_and_docs
from modules.temporal_analysis import render_temporal_analysis
from modules.time_anchors import render_time_anchors

NAV_GROUPS = {
    "Investigation Management": [
        "Dashboard",
        "Investigations",
        "Evidence Upload",
    ],
    "Forensic Analysis": [
        "Artifact Extraction",
        "Time Anchor Analysis",
        "Clock Offset Analysis",
        "NTFS Manipulation Detection",
        "ML Anomaly Detection",
        "Forensic Timeline",
    ],
    "AI Investigation": [
        "AI Knowledge Assistant",
        "Investigation AI Assistant",
    ],
    "Reporting": [
        "Investigation Reports",
    ],
    "Research & Evaluation": [
        "Experimental Validation",
        "Benchmark Results",
    ],
    "System": [
        "Settings and Documentation",
    ],
}


def _apply_theme_css() -> None:
    st.markdown(
        """
        <style>
            .stApp {
                background-color: #0A1120;
                color: #E2E8F0;
            }
            section[data-testid="stSidebar"] {
                background-color: #0D1526;
                border-right: 1px solid #1E293B;
            }
            div[data-testid="stMetric"] {
                background-color: #111B2E;
                border: 1px solid #1E293B;
                border-radius: 8px;
                padding: 14px 16px;
            }
            div[data-testid="stMetricValue"] {
                font-variant-numeric: tabular-nums;
                color: #F8FAFC;
            }
            .eta-banner {
                background-color: #111B2E;
                border: 1px solid #1E293B;
                border-radius: 8px;
                padding: 18px 20px;
                margin-bottom: 16px;
            }
        </style>
        """,
        unsafe_allow_html=True,
    )


def main() -> None:
    settings = get_settings()
    settings.configure_logging()
    init_database(settings.db_path)

    st.set_page_config(
        page_title=f"{settings.app_name} — Digital Forensics Workbench",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _apply_theme_css()

    with st.sidebar:
        st.title(settings.app_name)
        st.caption("Explainable Temporal Digital Forensics")
        st.divider()
        selected_group = st.selectbox("Workspace Section", options=list(NAV_GROUPS.keys()))
        selected_page = st.radio(
            "Module",
            options=NAV_GROUPS[selected_group],
            label_visibility="collapsed",
        )
        st.divider()
        st.caption(f"Build: {settings.app_version}")
        st.caption(f"SQLite Schema: v{settings.schema_version}")

    if selected_page == "Dashboard":
        metrics = get_dashboard_metrics(settings.db_path)
        render_dashboard(settings, metrics)
    elif selected_page == "Investigations":
        render_investigations(settings)
    elif selected_page == "Evidence Upload":
        render_evidence_upload(settings)
    elif selected_page == "Artifact Extraction":
        render_artifact_extraction(settings)
    elif selected_page == "Time Anchor Analysis":
        render_time_anchors(settings)
    elif selected_page == "Clock Offset Analysis":
        render_temporal_analysis(settings)
    elif selected_page == "NTFS Manipulation Detection":
        render_ntfs_analysis(settings)
    elif selected_page == "ML Anomaly Detection":
        render_ml_analysis(settings)
    elif selected_page == "Forensic Timeline":
        render_forensic_timeline(settings)
    elif selected_page == "AI Knowledge Assistant":
        render_forensic_knowledge(settings)
    elif selected_page == "Investigation AI Assistant":
        render_investigation_ai(settings)
    elif selected_page == "Investigation Reports":
        render_forensic_reports(settings)
    elif selected_page == "Experimental Validation":
        render_experimental_validation(settings, initial_tab="overview")
    elif selected_page == "Benchmark Results":
        render_experimental_validation(settings, initial_tab="charts")
    elif selected_page == "Settings and Documentation":
        metrics = get_dashboard_metrics(settings.db_path)
        render_settings_and_docs(settings, metrics)


if __name__ == "__main__":
    main()
