"""Artifact Extraction & Unified Event Normalization UI Module (Phase 4 — Streamlit)."""

from __future__ import annotations

import json

import streamlit as st

from config.settings import AppSettings
from database.event_repository import EventRepository
from database.evidence_repository import EvidenceRepository
from database.models import (
    EVIDENCE_CATEGORY_LABELS,
    EXTRACTION_MODULE_LABELS,
    ForensicDatabaseError,
)
from database.repository import InvestigationRepository


def render_artifact_extraction(settings: AppSettings) -> None:
    """Renders the Phase 4 Artifact Extraction workbench in Streamlit."""
    inv_repo = InvestigationRepository()
    ev_repo = EvidenceRepository(upload_dir=settings.upload_dir)
    event_repo = EventRepository(upload_dir=settings.upload_dir)

    st.header("Automated Forensic Artifact Extraction")
    st.caption(
        "Extract and normalize Chrome SQLite, Windows EVTX, and NTFS ($MFT, $UsnJrnl, $LogFile CSV) "
        "artifacts into unified UTC forensic events without altering original read-only evidence."
    )

    summary = event_repo.get_extraction_summary()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Extracted Forensic Events", summary["total_events"])
    m2.metric("Total Extraction Runs", summary["total_runs"])
    m3.metric("Successful Runs", summary["successful_runs"])
    m4.metric("Timestamp Errors", summary["timestamp_errors"])

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.warning(
            "No investigations exist yet. Create an investigation in Phase 2 and upload evidence in "
            "Phase 3 before running automated artifact extraction."
        )
        return

    tab_run, tab_events, tab_history = st.tabs(
        ["Run Artifact Extraction", "Normalized Events Preview", "Extraction History"]
    )

    with tab_run:
        inv_map = {
            f"{inv.investigation_id} — {inv.case_title}": inv.investigation_id
            for inv in investigations
        }
        selected_inv_label = st.selectbox("1. Select Investigation", options=list(inv_map.keys()))
        selected_inv_id = inv_map[selected_inv_label]

        evidence_list = ev_repo.list_evidence(investigation_id=selected_inv_id)
        if not evidence_list:
            st.info(
                f"Investigation {selected_inv_id} has no uploaded evidence files yet. "
                "Upload artifacts in the Evidence Upload module first."
            )
        else:
            ev_map = {
                f"{ev.evidence_id} — {ev.original_filename} ({EVIDENCE_CATEGORY_LABELS.get(ev.artifact_type, ev.artifact_type)} · {ev.parser_status})": ev
                for ev in evidence_list
            }
            selected_ev_label = st.selectbox("2. Select Uploaded Evidence File", options=list(ev_map.keys()))
            selected_ev = ev_map[selected_ev_label]

            c_parser, c_actor = st.columns([2, 1])
            with c_parser:
                parser_choice = st.selectbox(
                    "3. Extraction Module",
                    options=list(EXTRACTION_MODULE_LABELS.keys()),
                    format_func=lambda k: EXTRACTION_MODULE_LABELS[k],
                )
            with c_actor:
                actor = st.text_input("Investigator / Actor", value="investigator")

            st.caption(
                f"Stored Evidence SHA-256: `{selected_ev.sha256_hash}` · "
                f"Read-Only: `{'Yes' if selected_ev.is_read_only else 'No'}` · "
                f"Size: `{selected_ev.file_size_bytes:,} bytes`"
            )

            if st.button("Start Artifact Extraction", type="primary"):
                progress = st.progress(15, text="Verifying pre-extraction SHA-256 integrity...")
                try:
                    progress.progress(45, text="Parsing artifact read-only and normalizing UTC timestamps...")
                    outcome = event_repo.run_extraction(
                        investigation_id=selected_inv_id,
                        evidence_id=selected_ev.evidence_id,
                        parser_choice=parser_choice,
                        actor=actor or "investigator",
                    )
                    progress.progress(100, text="Extraction run completed and persisted to SQLite.")
                    run_info = outcome["run"]

                    if run_info["status"] == "failed":
                        st.error(
                            f"Extraction run {run_info['run_id']} failed "
                            f"({run_info['errors_count']} errors)."
                        )
                    elif run_info["status"] == "completed_with_warnings":
                        st.warning(
                            f"Extraction run {run_info['run_id']} completed with "
                            f"{run_info['warnings_count']} warning(s): "
                            f"{run_info['events_extracted']} events normalized."
                        )
                    else:
                        st.success(
                            f"Extraction run {run_info['run_id']} succeeded: "
                            f"{run_info['events_extracted']} events normalized from "
                            f"{run_info['records_scanned']} scanned records."
                        )

                    st.markdown("**Post-Extraction Forensic Integrity Proof**")
                    st.code(
                        f"SHA-256 Before : {run_info['sha256_before']}\n"
                        f"SHA-256 After  : {run_info['sha256_after']}\n"
                        f"Preserved      : {run_info['integrity_preserved']}",
                        language="text",
                    )

                    if run_info["errors"]:
                        st.markdown("**Parser Errors**")
                        for err in run_info["errors"]:
                            st.error(err)

                    if run_info["warnings"]:
                        st.markdown("**Parser & Normalization Warnings**")
                        for warn in run_info["warnings"][:25]:
                            st.warning(warn)

                    if outcome["events_preview"]:
                        st.markdown("**Extracted Events Preview (First 100 Records)**")
                        preview_rows = [
                            {
                                "Event ID": e["event_id"],
                                "Artifact": e["source_artifact"],
                                "Event Type": e["event_type"],
                                "Object": e["object_name"],
                                "Original Timestamp": e["original_timestamp"],
                                "Normalized UTC": e["normalized_timestamp_utc"],
                                "Timestamp Type": e["timestamp_type"],
                                "Status": e["extraction_status"],
                            }
                            for e in outcome["events_preview"]
                        ]
                        st.dataframe(preview_rows, use_container_width=True, hide_index=True)

                except ForensicDatabaseError as exc:
                    progress.empty()
                    st.error(str(exc))

    with tab_events:
        f1, f2, f3, f4 = st.columns([2, 2, 1.5, 2])
        case_opts = ["all"] + [inv.investigation_id for inv in investigations]
        filter_case = f1.selectbox("Filter Investigation", options=case_opts, key="ext_ev_case")
        artifact_opts = [
            "all",
            "chrome_history",
            "chrome_downloads",
            "chrome_cookies",
            "windows_evtx",
            "ntfs_mft_csv",
            "ntfs_usn_csv",
            "ntfs_logfile_csv",
        ]
        filter_artifact = f2.selectbox("Source Artifact", options=artifact_opts, key="ext_ev_art")
        filter_status = f3.selectbox(
            "Status",
            options=["all", "parsed", "warning_naive_timezone", "timestamp_error"],
            key="ext_ev_stat",
        )
        filter_search = f4.text_input("Search object, path, or record ID", key="ext_ev_search")

        listing = event_repo.list_events(
            investigation_id=filter_case,
            source_artifact=filter_artifact,
            extraction_status=filter_status,
            search=filter_search,
            limit=200,
        )
        st.caption(f"Showing {len(listing['events'])} of {listing['total_count']} normalized forensic events.")
        if listing["events"]:
            table_rows = [
                {
                    "Event ID": e["event_id"],
                    "Case": e["investigation_id"],
                    "Artifact": e["source_artifact"],
                    "Type": e["event_type"],
                    "Object": e["object_name"],
                    "Original Timestamp": e["original_timestamp"],
                    "Normalized UTC": e["normalized_timestamp_utc"],
                    "Timestamp Type": e["timestamp_type"],
                    "Timezone Assumption": e["timezone_assumption"],
                    "Status": e["extraction_status"],
                }
                for e in listing["events"]
            ]
            st.dataframe(table_rows, use_container_width=True, hide_index=True)

            with st.expander("Inspect Event Raw Metadata (JSON)"):
                ev_ids = [e["event_id"] for e in listing["events"]]
                chosen_id = st.selectbox("Select Event ID", options=ev_ids)
                chosen = next((e for e in listing["events"] if e["event_id"] == chosen_id), None)
                if chosen:
                    st.code(json.dumps(chosen, indent=2), language="json")
        else:
            st.info("No extracted forensic events match the current filter criteria.")

    with tab_history:
        runs = event_repo.list_extraction_runs(limit=50)
        if not runs:
            st.info("No artifact extraction runs have been recorded yet.")
        else:
            run_rows = [
                {
                    "Run ID": r.run_id,
                    "Case": r.investigation_id,
                    "Evidence": r.evidence_id,
                    "Parser": r.parser_name,
                    "Status": r.status,
                    "Scanned": r.records_scanned,
                    "Extracted": r.events_extracted,
                    "Warnings": r.warnings_count,
                    "Errors": r.errors_count,
                    "SHA-256 Preserved": "Yes" if r.integrity_preserved else "FAIL",
                    "Completed (UTC)": r.completed_at,
                }
                for r in runs
            ]
            st.dataframe(run_rows, use_container_width=True, hide_index=True)
