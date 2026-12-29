"""Module 12: System Configuration, Forensic Integrity Policy, and Documentation View."""

from __future__ import annotations

from typing import Any, Dict

import streamlit as st

from config.settings import AppSettings


def render_settings_and_docs(settings: AppSettings, metrics: Dict[str, Any]) -> None:
    """Displays active runtime configuration, integrity controls, and architecture references."""
    st.header("Settings and Documentation")
    st.caption("Active environment configuration, evidence integrity policies, and project architecture.")

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Forensic Integrity & Storage")
        st.table(
            [
                {"Parameter": "Database Path", "Value": str(settings.db_path)},
                {"Parameter": "Upload Directory", "Value": str(settings.upload_dir)},
                {"Parameter": "Processed Directory", "Value": str(settings.processed_dir)},
                {"Parameter": "Knowledge Base Directory", "Value": str(settings.knowledge_base_dir)},
                {"Parameter": "Read-Only Evidence Enforcement", "Value": str(settings.enforce_read_only_uploads)},
                {"Parameter": "Hash Algorithm", "Value": settings.hash_algorithm.upper()},
                {"Parameter": "Max Upload Size", "Value": f"{settings.max_upload_mb} MB"},
            ]
        )

    with col2:
        st.subheader("ML, RAG & Privacy Controls")
        st.table(
            [
                {"Parameter": "Isolation Forest Contamination", "Value": str(settings.isolation_forest_contamination)},
                {"Parameter": "Isolation Forest Random State", "Value": str(settings.isolation_forest_random_state)},
                {"Parameter": "Embedding Model", "Value": settings.embedding_model},
                {"Parameter": "Gemini Model Alias", "Value": settings.gemini_model},
                {"Parameter": "Gemini API Key Configured", "Value": str(settings.gemini_api_key_configured)},
                {"Parameter": "External AI Transfer Opt-In", "Value": str(settings.allow_external_ai)},
                {"Parameter": "SQLite Tables Initialized", "Value": str(metrics["database"]["table_count"])},
            ]
        )

    st.subheader("Initialized Database Tables")
    st.code(", ".join(metrics["database"]["tables"]), language="text")

    arch_path = settings.project_root / "docs" / "SYSTEM_ARCHITECTURE.md"
    if arch_path.exists():
        with st.expander("View System Architecture (docs/SYSTEM_ARCHITECTURE.md)", expanded=False):
            st.markdown(arch_path.read_text(encoding="utf-8"))
