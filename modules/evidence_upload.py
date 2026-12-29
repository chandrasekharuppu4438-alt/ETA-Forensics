"""Module 3: Evidence Upload, Validation, and SHA-256 Integrity Management (Streamlit).

Provides single and multi-file read-only evidence ingestion bound to Phase 2
investigations, live SQLite dashboard summaries, searchable/sortable evidence
inventory, non-destructive SHA-256 integrity verification with history, and
controlled read-only evidence download.
"""

from __future__ import annotations

import streamlit as st

from config.settings import AppSettings
from database.db import get_database_manager
from database.evidence_repository import EvidenceRepository
from database.models import (
    EVIDENCE_CATEGORY_LABELS,
    VALID_EVIDENCE_CATEGORIES,
    DuplicateEvidenceError,
    EvidenceNotFoundError,
    InvestigationNotFoundError,
    PathTraversalError,
    ValidationError,
)
from database.repository import InvestigationRepository


def _format_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB ({num_bytes:,} B)"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB ({num_bytes:,} B)"
    return f"{num_bytes:,} B"


def _render_dashboard_overview(repo: EvidenceRepository) -> None:
    summary = repo.get_dashboard_summary()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Evidence Files", summary["total_evidence"])
    c2.metric("Verified Evidence", summary["verified_evidence"])
    c3.metric("Integrity Failures", summary["integrity_failures"])
    c4.metric("Total Stored Volume", _format_size(summary["total_bytes"]))

    left, right = st.columns(2)
    with left:
        st.markdown("#### Evidence by Category")
        if summary["by_category"]:
            st.dataframe(
                [{"Category": row["label"], "Count": row["count"]} for row in summary["by_category"]],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No evidence registered yet.")

    with right:
        st.markdown("#### Evidence by Investigation")
        if summary["by_investigation"]:
            st.dataframe(
                [
                    {
                        "Investigation ID": row["investigation_id"],
                        "Case Title": row["case_title"],
                        "Files": row["count"],
                    }
                    for row in summary["by_investigation"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No investigations have registered evidence yet.")

    if summary["recent_uploads"]:
        st.markdown("#### Recent Uploads")
        st.dataframe(
            [
                {
                    "Evidence ID": item["evidence_id"],
                    "Investigation ID": item["investigation_id"],
                    "Filename": item["original_filename"],
                    "Category": item["category_label"],
                    "SHA-256 (Prefix)": f"{item['sha256_hash'][:16]}...",
                    "Status": item["verification_status"].upper(),
                    "Uploaded (UTC)": item["uploaded_at"],
                }
                for item in summary["recent_uploads"]
            ],
            use_container_width=True,
            hide_index=True,
        )


def _render_upload_tab(
    settings: AppSettings,
    inv_repo: InvestigationRepository,
    ev_repo: EvidenceRepository,
) -> None:
    st.subheader("Upload Forensic Evidence (Read-Only Custody)")
    st.caption(
        "Supported artifacts: Chrome History & Cookies SQLite databases, Windows EVTX logs, "
        "MFTECmd/Plaso parsed NTFS CSV ($MFT, $UsnJrnl, $LogFile), general forensic CSV, JSON, and PDF. "
        "Note: Parsed NTFS CSV exports are derived tool outputs and are not equivalent to raw NTFS binary journals."
    )

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.warning(
            "Evidence cannot be uploaded without a registered investigation. "
            "Create an investigation in Module 2 (Investigations) first."
        )
        return

    case_ids = [inv.investigation_id for inv in investigations]
    selected_case = st.selectbox(
        "Associate with Investigation *",
        options=case_ids,
        format_func=lambda cid: next(
            (f"{c.investigation_id} — {c.case_title} ({c.investigator_name})" for c in investigations if c.investigation_id == cid),
            cid,
        ),
    )

    col_cat, col_actor = st.columns(2)
    with col_cat:
        declared_category = st.selectbox(
            "Evidence Category",
            options=["auto", *VALID_EVIDENCE_CATEGORIES],
            format_func=lambda k: "Auto-detect from file signature & structure" if k == "auto" else EVIDENCE_CATEGORY_LABELS[k],
        )
    with col_actor:
        active_case = next((c for c in investigations if c.investigation_id == selected_case), None)
        actor = st.text_input(
            "Custodian / Investigator Name",
            value=active_case.investigator_name if active_case else "investigator",
            max_chars=120,
        )

    notes = st.text_input(
        "Chain-of-Custody / Acquisition Notes (optional)",
        max_chars=1000,
        placeholder="e.g., Extracted via MFTECmd v1.2 from read-only image acquisition",
    )
    allow_duplicate = st.checkbox(
        "Allow registering duplicate SHA-256 copy within the same investigation",
        value=False,
        help="By default, duplicate files matching an existing SHA-256 in the same case are flagged and rejected.",
    )

    uploaded_files = st.file_uploader(
        f"Select one or more evidence files (Max {settings.max_upload_mb} MB each)",
        accept_multiple_files=True,
        help="Original files are hashed with SHA-256, validated, and persisted read-only (0o444).",
    )

    if st.button("Validate, Hash & Register Evidence", type="primary", disabled=not uploaded_files):
        total = len(uploaded_files)
        progress = st.progress(0.0, text="Starting read-only evidence ingestion...")
        succeeded = 0
        failed = 0

        for index, uploaded in enumerate(uploaded_files, start=1):
            progress.progress(
                (index - 1) / total,
                text=f"Validating and hashing ({index}/{total}): {uploaded.name}",
            )
            try:
                raw_bytes = uploaded.getvalue()
                record = ev_repo.register_evidence_from_bytes(
                    investigation_id=selected_case,
                    original_filename=uploaded.name,
                    content=raw_bytes,
                    declared_category=declared_category,
                    actor=actor or "investigator",
                    notes=notes,
                    allow_duplicate=allow_duplicate,
                )
                succeeded += 1
                st.success(
                    f"Registered {record.evidence_id} — {record.original_filename} "
                    f"[{EVIDENCE_CATEGORY_LABELS.get(record.evidence_category, record.evidence_category)}] "
                    f"SHA-256: `{record.sha256_hash}`"
                )
            except DuplicateEvidenceError as exc:
                failed += 1
                st.warning(f"{uploaded.name}: {exc}")
            except (ValidationError, PathTraversalError, InvestigationNotFoundError) as exc:
                failed += 1
                st.error(f"{uploaded.name}: {exc}")
            except Exception as exc:
                failed += 1
                st.error(f"{uploaded.name}: Unexpected ingestion error ({exc})")

            progress.progress(index / total, text=f"Processed {index}/{total} files.")

        st.info(f"Batch complete: {succeeded} registered, {failed} rejected.")


def _render_inventory_tab(
    inv_repo: InvestigationRepository,
    ev_repo: EvidenceRepository,
) -> None:
    st.subheader("Evidence Inventory")

    investigations = inv_repo.list_investigations()
    f1, f2, f3, f4 = st.columns([2, 1, 1, 1])
    with f1:
        search = st.text_input("Search Evidence", placeholder="Evidence ID, filename, SHA-256, case ID")
    with f2:
        inv_filter = st.selectbox(
            "Investigation",
            options=["all", *[inv.investigation_id for inv in investigations]],
            format_func=lambda x: "All Investigations" if x == "all" else x,
        )
    with f3:
        cat_filter = st.selectbox(
            "Category",
            options=["all", *VALID_EVIDENCE_CATEGORIES],
            format_func=lambda x: "All Categories" if x == "all" else EVIDENCE_CATEGORY_LABELS[x],
        )
    with f4:
        status_filter = st.selectbox(
            "Verification Status",
            options=["all", "verified", "failed", "missing", "pending"],
            format_func=lambda x: "All Statuses" if x == "all" else x.upper(),
        )

    s1, s2 = st.columns(2)
    with s1:
        sort_by = st.selectbox(
            "Sort By",
            options=["uploaded_at", "filename", "file_size", "category", "status", "investigation_id"],
            format_func=lambda x: x.replace("_", " ").title(),
        )
    with s2:
        sort_dir = st.selectbox("Sort Order", options=["desc", "asc"], format_func=lambda x: "Descending" if x == "desc" else "Ascending")

    records = ev_repo.list_evidence(
        investigation_id=inv_filter,
        category=cat_filter,
        status=status_filter,
        search=search,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )

    if not records:
        st.info("No evidence records match the current filters.")
        return

    st.dataframe(
        [
            {
                "Evidence ID": rec.evidence_id,
                "Investigation ID": rec.investigation_id,
                "Filename": rec.original_filename,
                "Category": EVIDENCE_CATEGORY_LABELS.get(rec.evidence_category, rec.evidence_category),
                "File Size": _format_size(rec.file_size_bytes),
                "SHA-256": rec.sha256_hash,
                "Uploaded Date (UTC)": rec.uploaded_at,
                "Status": rec.verification_status.upper(),
            }
            for rec in records
        ],
        use_container_width=True,
        hide_index=True,
    )

    chosen = st.selectbox(
        "Inspect Evidence Record",
        options=[rec.evidence_id for rec in records],
        format_func=lambda eid: next(
            (f"{r.evidence_id} — {r.original_filename} ({r.investigation_id})" for r in records if r.evidence_id == eid),
            eid,
        ),
    )
    if st.button("Load in Detail & Verification Tab"):
        st.session_state["eta_selected_evidence_id"] = chosen
        st.info(f"Loaded {chosen}. Switch to the Detail & SHA-256 Verification tab.")


def _render_detail_and_verification_tab(ev_repo: EvidenceRepository) -> None:
    st.subheader("Evidence Details & SHA-256 Integrity Verification")

    all_records = ev_repo.list_evidence()
    if not all_records:
        st.info("No evidence files registered yet. Upload an artifact first.")
        return

    ids = [r.evidence_id for r in all_records]
    default_id = st.session_state.get("eta_selected_evidence_id")
    default_idx = ids.index(default_id) if default_id in ids else 0

    selected_id = st.selectbox(
        "Select Evidence Item",
        options=ids,
        index=default_idx,
        format_func=lambda eid: next(
            (f"{r.evidence_id} — {r.original_filename} ({r.investigation_id})" for r in all_records if r.evidence_id == eid),
            eid,
        ),
    )
    st.session_state["eta_selected_evidence_id"] = selected_id

    try:
        record = ev_repo.get_evidence(selected_id)
        history = ev_repo.get_verification_history(selected_id)
    except EvidenceNotFoundError as exc:
        st.error(str(exc))
        return

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Evidence ID", record.evidence_id)
    m2.metric("Status", record.verification_status.upper())
    m3.metric("File Size", _format_size(record.file_size_bytes))
    m4.metric("Read-Only Lock", "Protected (0444)" if record.is_read_only else "Check Permissions")

    st.markdown(f"**Investigation ID:** `{record.investigation_id}`  |  **Original Filename:** `{record.original_filename}`")
    st.markdown(
        f"**Category:** {EVIDENCE_CATEGORY_LABELS.get(record.evidence_category, record.evidence_category)}  |  "
        f"**MIME Type:** `{record.mime_type}`"
    )
    st.markdown(f"**Stored Filename:** `{record.stored_filename}`")
    st.markdown(f"**Registered SHA-256:** `{record.sha256_hash}`")
    if record.last_verified_hash:
        st.markdown(f"**Last Computed SHA-256:** `{record.last_verified_hash}` (at `{record.last_verified_at}`)")
    if record.metadata.get("provenance_caveat"):
        st.info(str(record.metadata["provenance_caveat"]))
    if record.notes:
        st.markdown(f"**Custody Notes:** {record.notes}")

    st.divider()
    act_col, dl_col = st.columns([2, 1])
    with act_col:
        verifier_name = st.text_input("Verifier Name", value="investigator", max_chars=120)
        if st.button("Verify SHA-256 Integrity Now", type="primary"):
            result = ev_repo.verify_evidence(record.evidence_id, actor=verifier_name or "investigator")
            ver = result["verification"]
            if ver["status"] == "PASS":
                st.success(
                    f"PASS — Integrity verified at {ver['verified_at']}.\n"
                    f"Original SHA-256: {ver['original_sha256']}\n"
                    f"Current SHA-256:  {ver['current_sha256']}"
                )
            else:
                st.error(
                    f"{ver['status']} — Integrity mismatch detected at {ver['verified_at']}!\n"
                    f"Original SHA-256: {ver['original_sha256']}\n"
                    f"Current SHA-256:  {ver['current_sha256'] or '(file missing)'}"
                )
            history = ev_repo.get_verification_history(record.evidence_id)

    with dl_col:
        st.write("")
        st.write("")
        try:
            dl_path, dl_name, dl_mime = ev_repo.resolve_download_target(record.evidence_id)
            st.download_button(
                label="Download Evidence Copy (Read-Only)",
                data=dl_path.read_bytes(),
                file_name=dl_name,
                mime=dl_mime,
                use_container_width=True,
            )
        except (EvidenceNotFoundError, PathTraversalError) as exc:
            st.warning(str(exc))

    st.divider()
    st.markdown("#### SHA-256 Verification History")
    if history:
        st.dataframe(
            [
                {
                    "Verified At (UTC)": h.verified_at,
                    "Status": h.status,
                    "Expected SHA-256": h.expected_sha256,
                    "Computed SHA-256": h.computed_sha256 or "(missing)",
                    "Verified By": h.verified_by,
                    "Notes": h.notes,
                }
                for h in history
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No verification checks recorded yet.")


def render_evidence_upload(settings: AppSettings) -> None:
    """Entry point for Module 3: Evidence Upload and Integrity Management."""
    st.header("Evidence Upload & Integrity Management")
    st.caption(
        "Read-only forensic evidence acquisition, magic-byte & structural validation, "
        "SHA-256 integrity hashing, verification history, and auditable custody tracking."
    )

    db_manager = get_database_manager(settings)
    inv_repo = InvestigationRepository(db=db_manager)
    ev_repo = EvidenceRepository(db=db_manager, upload_dir=settings.upload_dir, max_upload_bytes=settings.max_upload_bytes)

    tab_dash, tab_upload, tab_inventory, tab_detail = st.tabs(
        ["Evidence Dashboard", "Upload Evidence", "Evidence Inventory", "Detail & SHA-256 Verification"]
    )
    with tab_dash:
        _render_dashboard_overview(ev_repo)
    with tab_upload:
        _render_upload_tab(settings, inv_repo, ev_repo)
    with tab_inventory:
        _render_inventory_tab(inv_repo, ev_repo)
    with tab_detail:
        _render_detail_and_verification_tab(ev_repo)
