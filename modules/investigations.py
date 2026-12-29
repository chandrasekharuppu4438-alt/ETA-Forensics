"""Module 2: Investigation Management Interface (Streamlit).

Provides real SQLite-backed investigation dashboard summary, creation form with
unique ID generation, searchable/filterable listing, detail inspection, update
form, status transitions, evidence registry foundation table (Phase 3 ready),
audit history log, and confirmed deletion.
"""

from __future__ import annotations

from datetime import date
from typing import Optional

import streamlit as st

from config.settings import AppSettings
from database.db import get_dashboard_metrics, get_database_manager
from database.models import (
    STATUS_LABELS,
    VALID_INVESTIGATION_STATUSES,
    DuplicateInvestigationError,
    InvestigationNotFoundError,
    ValidationError,
)
from database.repository import InvestigationRepository


def _format_status(status_value: str) -> str:
    return STATUS_LABELS.get(status_value, status_value)


def _render_overview_strip(settings: AppSettings) -> None:
    metrics = get_dashboard_metrics(settings.db_path)
    counts = metrics["counts"]
    breakdown = metrics.get("status_breakdown", {})

    cols = st.columns(5)
    cols[0].metric("Total Cases", counts["total_investigations"])
    cols[1].metric("Open", breakdown.get("open", 0))
    cols[2].metric("In Progress", breakdown.get("in_progress", 0))
    cols[3].metric("Under Review", breakdown.get("under_review", 0))
    cols[4].metric("Completed", breakdown.get("completed", 0))


def _render_create_form(settings: AppSettings, repo: InvestigationRepository) -> None:
    st.subheader("Register New Investigation")
    st.caption(
        "Creates a new case record in SQLite with a collision-checked unique Investigation ID "
        "and automatically records an audit trail entry."
    )

    if "eta_draft_investigation_id" not in st.session_state:
        st.session_state["eta_draft_investigation_id"] = repo.generate_unique_id()

    id_col, btn_col = st.columns([4, 1])
    with id_col:
        st.text_input(
            "Generated Investigation ID",
            value=st.session_state["eta_draft_investigation_id"],
            disabled=True,
            help="Unique identifier format: INV-YYYYMMDD-XXXXXX.",
        )
    with btn_col:
        st.write("")
        st.write("")
        if st.button("Regenerate ID", use_container_width=True):
            st.session_state["eta_draft_investigation_id"] = repo.generate_unique_id()
            st.rerun()

    with st.form("create_investigation_form", clear_on_submit=False):
        case_title = st.text_input("Case Title *", max_chars=200, placeholder="e.g., Workstation Clock Skew Examination")
        col_a, col_b = st.columns(2)
        with col_a:
            investigator_name = st.text_input("Investigator Name *", max_chars=120, placeholder="Lead Analyst Name")
        with col_b:
            case_type = st.selectbox("Case Type *", options=list(settings.case_types))

        investigation_status = st.selectbox(
            "Initial Investigation Status *",
            options=list(VALID_INVESTIGATION_STATUSES),
            format_func=_format_status,
        )
        case_description = st.text_area(
            "Case Description",
            max_chars=4000,
            height=120,
            placeholder="Scope, device context, acquisition notes, and initial temporal questions...",
        )

        submitted = st.form_submit_button("Save Investigation", type="primary")
        if submitted:
            try:
                created = repo.create_investigation(
                    investigation_id=st.session_state["eta_draft_investigation_id"],
                    case_title=case_title,
                    investigator_name=investigator_name,
                    case_description=case_description,
                    case_type=case_type,
                    investigation_status=investigation_status,
                    actor=investigator_name or "investigator",
                )
                st.session_state["eta_draft_investigation_id"] = repo.generate_unique_id()
                st.session_state["eta_selected_investigation_id"] = created.investigation_id
                st.success(f"Investigation {created.investigation_id} created and logged in audit history.")
            except (ValidationError, DuplicateInvestigationError) as exc:
                st.error(str(exc))


def _render_investigation_list(settings: AppSettings, repo: InvestigationRepository) -> None:
    st.subheader("Investigation Registry")

    f1, f2, f3 = st.columns([2, 1, 1])
    with f1:
        search_query = st.text_input(
            "Search Investigations",
            placeholder="Search by ID, title, investigator, description, or case type",
        )
    with f2:
        status_filter = st.selectbox(
            "Filter by Status",
            options=["all", *VALID_INVESTIGATION_STATUSES],
            format_func=lambda s: "All Statuses" if s == "all" else _format_status(s),
        )
    with f3:
        type_filter = st.selectbox(
            "Filter by Case Type",
            options=["all", *settings.case_types],
            format_func=lambda t: "All Case Types" if t == "all" else t,
        )

    d1, d2, d3 = st.columns([1, 1, 2])
    with d1:
        use_date_filter = st.checkbox("Filter by creation date", value=False)
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    if use_date_filter:
        with d2:
            start_dt = st.date_input("Created From", value=date.today())
            date_from = start_dt.isoformat()
        with d3:
            end_dt = st.date_input("Created To", value=date.today())
            date_to = end_dt.isoformat()

    try:
        records = repo.list_investigations(
            search=search_query,
            status=status_filter,
            case_type=type_filter,
            date_from=date_from,
            date_to=date_to,
        )
    except ValidationError as exc:
        st.error(str(exc))
        return

    if not records:
        st.info("No investigations match the current filter criteria.")
        return

    table_rows = [
        {
            "Investigation ID": rec.investigation_id,
            "Case Title": rec.case_title,
            "Investigator": rec.investigator_name,
            "Case Type": rec.case_type,
            "Status": _format_status(rec.investigation_status),
            "Evidence Files": rec.evidence_count,
            "Created (UTC)": rec.created_at,
            "Updated (UTC)": rec.updated_at,
        }
        for rec in records
    ]
    st.dataframe(table_rows, use_container_width=True, hide_index=True)

    st.divider()
    st.caption("Select a case to inspect details, edit metadata, change status, or review audit logs:")
    selected_id = st.selectbox(
        "Open Investigation Details",
        options=[rec.investigation_id for rec in records],
        format_func=lambda cid: next(
            (f"{r.investigation_id} — {r.case_title}" for r in records if r.investigation_id == cid),
            cid,
        ),
        key="eta_list_open_selector",
    )
    if st.button("Open Selected Investigation", type="primary"):
        st.session_state["eta_selected_investigation_id"] = selected_id
        st.info(f"Loaded {selected_id} in the Investigation Detail tab.")


def _render_investigation_detail(settings: AppSettings, repo: InvestigationRepository) -> None:
    st.subheader("Investigation Details, Updates & Audit Trail")

    all_cases = repo.list_investigations()
    if not all_cases:
        st.info("No investigations exist yet. Create an investigation first in the New Investigation tab.")
        return

    default_id = st.session_state.get("eta_selected_investigation_id")
    case_ids = [c.investigation_id for c in all_cases]
    default_index = case_ids.index(default_id) if default_id in case_ids else 0

    chosen_id = st.selectbox(
        "Active Investigation",
        options=case_ids,
        index=default_index,
        format_func=lambda cid: next(
            (f"{c.investigation_id} — {c.case_title}" for c in all_cases if c.investigation_id == cid),
            cid,
        ),
    )
    st.session_state["eta_selected_investigation_id"] = chosen_id

    try:
        case = repo.get_investigation(chosen_id)
        audits = repo.get_investigation_audit_logs(chosen_id)
        evidence_rows = repo.get_investigation_evidence(chosen_id)
    except InvestigationNotFoundError as exc:
        st.error(str(exc))
        return

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Investigation ID", case.investigation_id)
    m2.metric("Status", _format_status(case.investigation_status))
    m3.metric("Registered Evidence", case.evidence_count)
    m4.metric("Audit Entries", len(audits))

    st.markdown(f"**Case Title:** {case.case_title}")
    st.markdown(f"**Investigator:** {case.investigator_name}  |  **Case Type:** {case.case_type}")
    st.markdown(f"**Created (UTC):** `{case.created_at}`  |  **Last Updated (UTC):** `{case.updated_at}`")
    st.markdown("**Case Description:**")
    st.write(case.case_description or "No case description recorded.")

    st.divider()
    left, right = st.columns(2)

    with left:
        st.markdown("#### Update Investigation Information")
        with st.form(f"edit_form_{case.investigation_id}"):
            new_title = st.text_input("Case Title *", value=case.case_title, max_chars=200)
            new_investigator = st.text_input("Investigator Name *", value=case.investigator_name, max_chars=120)
            case_type_options = list(settings.case_types)
            if case.case_type not in case_type_options:
                case_type_options.append(case.case_type)
            new_type = st.selectbox(
                "Case Type *",
                options=case_type_options,
                index=case_type_options.index(case.case_type),
            )
            new_desc = st.text_area("Case Description", value=case.case_description, max_chars=4000, height=110)
            save_edits = st.form_submit_button("Save Changes", type="primary")
            if save_edits:
                try:
                    repo.update_investigation(
                        investigation_id=case.investigation_id,
                        case_title=new_title,
                        investigator_name=new_investigator,
                        case_type=new_type,
                        case_description=new_desc,
                        actor=new_investigator or case.investigator_name,
                    )
                    st.success("Investigation details updated and logged.")
                    st.rerun()
                except (ValidationError, InvestigationNotFoundError) as exc:
                    st.error(str(exc))

    with right:
        st.markdown("#### Update Investigation Status")
        with st.form(f"status_form_{case.investigation_id}"):
            status_idx = (
                VALID_INVESTIGATION_STATUSES.index(case.investigation_status)
                if case.investigation_status in VALID_INVESTIGATION_STATUSES
                else 0
            )
            new_status = st.selectbox(
                "Target Status",
                options=list(VALID_INVESTIGATION_STATUSES),
                index=status_idx,
                format_func=_format_status,
            )
            reason = st.text_input(
                "Transition Note (optional)",
                max_chars=300,
                placeholder="Reason for status update recorded in audit log",
            )
            save_status = st.form_submit_button("Update Status")
            if save_status:
                try:
                    repo.update_investigation_status(
                        investigation_id=case.investigation_id,
                        new_status=new_status,
                        actor=case.investigator_name,
                        reason=reason,
                    )
                    st.success(f"Status updated to {_format_status(new_status)}.")
                    st.rerun()
                except (ValidationError, InvestigationNotFoundError) as exc:
                    st.error(str(exc))

        with st.expander("Delete Investigation (Requires Confirmation)", expanded=False):
            st.warning(
                "Deleting an investigation removes the case and linked records permanently. "
                "Type the exact Investigation ID below to confirm."
            )
            confirm_input = st.text_input(
                "Confirm Investigation ID",
                key=f"confirm_delete_{case.investigation_id}",
                placeholder=case.investigation_id,
            )
            if st.button("Confirm Permanent Deletion", key=f"btn_delete_{case.investigation_id}"):
                try:
                    repo.delete_investigation(
                        investigation_id=case.investigation_id,
                        confirm_id=confirm_input,
                        actor=case.investigator_name,
                    )
                    st.session_state.pop("eta_selected_investigation_id", None)
                    st.success(f"Investigation {case.investigation_id} deleted.")
                    st.rerun()
                except (ValidationError, InvestigationNotFoundError) as exc:
                    st.error(str(exc))

    st.divider()
    st.markdown("#### Evidence Registry Foundation (Phase 3 Ready)")
    if evidence_rows:
        st.dataframe(evidence_rows, use_container_width=True, hide_index=True)
    else:
        st.info(
            "No evidence files registered for this investigation yet. "
            "Read-only evidence upload and SHA-256 verification will be enabled in Phase 3."
        )

    st.divider()
    st.markdown("#### Investigation Audit History")
    if audits:
        st.dataframe(
            [
                {
                    "Timestamp (UTC)": item.timestamp,
                    "Action": item.action,
                    "Description": item.description,
                    "Actor": item.actor,
                }
                for item in audits
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No audit entries recorded for this investigation.")


def render_investigations(settings: AppSettings) -> None:
    """Entry point for Module 2: Investigation Management."""
    st.header("Investigation Management")
    st.caption("Manage digital forensic cases, lifecycle statuses, evidence inventory foundations, and audit history.")

    db_manager = get_database_manager(settings)
    repo = InvestigationRepository(db=db_manager)

    _render_overview_strip(settings)
    st.divider()

    tab_list, tab_create, tab_detail = st.tabs(
        ["All Investigations", "New Investigation", "Investigation Details & Audit"]
    )

    with tab_list:
        _render_investigation_list(settings, repo)
    with tab_create:
        _render_create_form(settings, repo)
    with tab_detail:
        _render_investigation_detail(settings, repo)
