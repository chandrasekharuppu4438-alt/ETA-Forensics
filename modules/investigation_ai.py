"""Phase 11 Streamlit Workbench — Explainable AI-Assisted Digital Forensic Investigation.

Directly reuses `InvestigationAIRepository` and `InvestigationRepository` with
zero duplicated reasoning logic, exposing all 8 workbench sections (A–H):
  A. Dashboard
  B. Investigation Chat (strictly investigation-locked + dual-consent privacy notice)
  C. Evidence Explanation Panel (10-part A–J + correlations + RAG citations)
  D. Temporal Interpretation (observed vs. estimated UTC)
  E. ML Explanation Panel (Isolation Forest advisory interpretation)
  F. Evidence Gap Explorer
  G. Investigation Summary
  H. Investigator Review (Accept / Reject / Inconclusive + audit trail)
"""

from __future__ import annotations

import streamlit as st

from config.settings import AppSettings
from database.db import get_database_manager
from database.investigation_ai_repository import InvestigationAIRepository
from database.repository import InvestigationRepository


def render_investigation_ai(settings: AppSettings) -> None:
    db_manager = get_database_manager(settings)
    inv_repo = InvestigationRepository(db=db_manager)
    ai_repo = InvestigationAIRepository(db_manager=db_manager, settings=settings)

    st.header("Explainable AI-Assisted Forensic Investigation (Phase 11)")
    st.caption(
        "Read-only, investigation-isolated forensic reasoning across Phases 1–10. "
        "All outputs are advisory and never constitute legally definitive proof."
    )

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.info("No investigations found. Create an investigation in Phase 2 first.")
        return

    inv_options = {
        f"{inv.investigation_id} — {inv.case_title}": inv.investigation_id
        for inv in investigations
    }
    selected_label = st.selectbox("Locked Investigation Scope", options=list(inv_options.keys()))
    investigation_id = inv_options[selected_label]

    dashboard = ai_repo.get_dashboard(investigation_id)

    tabs = st.tabs(
        [
            "A. Dashboard",
            "B. Investigation Chat",
            "C. Evidence Explanation",
            "D. Temporal Interpretation",
            "E. ML Explanation",
            "F. Evidence Gaps",
            "G. Case Summary",
            "H. Investigator Review",
        ]
    )

    # ------------------------------------------------------------------
    # A. Dashboard
    # ------------------------------------------------------------------
    with tabs[0]:
        counts = dashboard["context_overview"]["counts"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Evidence Files", counts.get("evidence_files", 0))
        c2.metric("Extracted Events", counts.get("forensic_events_total", 0))
        c3.metric("NTFS Findings", counts.get("ntfs_findings", 0))
        c4.metric("Evidence Gaps", len(dashboard["evidence_gap_report"]["gaps"]))

        st.subheader("Pipeline Module Coverage (Phases 2–10)")
        for mod in dashboard["module_completion"].values():
            status_txt = "Completed" if mod["completed"] else "Pending"
            st.write(f"- **{mod['label']}**: `{status_txt}`")

    # ------------------------------------------------------------------
    # B. Investigation Chat
    # ------------------------------------------------------------------
    with tabs[1]:
        st.info(
            "Local Grounded Mode is active by default. Private investigation records are never "
            "transmitted to external AI services without explicit dual authorization."
        )
        session_key = f"p11_session_{investigation_id}"
        if session_key not in st.session_state:
            st.session_state[session_key] = None

        col_l, col_r = st.columns([3, 1])
        with col_r:
            if st.button("New Session", key=f"p11_new_{investigation_id}"):
                st.session_state[session_key] = None
                st.rerun()
            sessions = dashboard["sessions"]
            if sessions:
                sess_map = {f"{s['session_id']} ({s['message_count']} msgs)": s["session_id"] for s in sessions}
                chosen_s = st.selectbox("Existing Sessions", options=["(Current)"] + list(sess_map.keys()))
                if chosen_s != "(Current)":
                    st.session_state[session_key] = sess_map[chosen_s]
                if st.session_state[session_key] and st.button("Clear Session", key=f"p11_clr_{investigation_id}"):
                    ai_repo.clear_session(st.session_state[session_key], investigation_id=investigation_id)
                    st.session_state[session_key] = None
                    st.success("Session cleared.")
                    st.rerun()

        with col_l:
            include_rag = st.checkbox("Include Phase 10 RAG Citations", value=True, key=f"p11_rag_{investigation_id}")
            include_private = st.checkbox(
                "Include Authorized Case Private Docs", value=True, key=f"p11_priv_{investigation_id}"
            )
            query = st.text_area(
                "Ask a forensic investigation question",
                placeholder="Explain NTFS findings, clock offsets, ML anomalies, or evidence gaps in this case...",
                key=f"p11_q_{investigation_id}",
            )
            if st.button("Analyze Investigation", type="primary", key=f"p11_send_{investigation_id}"):
                if query.strip():
                    result = ai_repo.chat(
                        investigation_id=investigation_id,
                        query=query.strip(),
                        session_id=st.session_state[session_key],
                        include_rag=include_rag,
                        include_private_docs=include_private,
                        allow_external_ai=False,
                        authorize_external_ai_for_case=False,
                    )
                    st.session_state[session_key] = result["session_id"]
                    st.session_state[f"p11_last_expl_{investigation_id}"] = result["explanation"]["explanation_id"]
                    st.rerun()

            if st.session_state[session_key]:
                sess_data = ai_repo.get_session(st.session_state[session_key], investigation_id=investigation_id)
                for msg in sess_data["messages"]:
                    with st.chat_message(msg["role"]):
                        st.markdown(msg["content"])

    # ------------------------------------------------------------------
    # C. Evidence Explanation Panel
    # ------------------------------------------------------------------
    with tabs[2]:
        explanations = dashboard["recent_explanations"]
        if not explanations:
            st.info("Ask a question in Investigation Chat to inspect its 10-part explanation.")
        else:
            expl_map = {
                f"{e['explanation_id']} — {e['question_text'][:60]}": e["explanation_id"]
                for e in explanations
            }
            chosen_e = st.selectbox("Explanation Record", options=list(expl_map.keys()))
            detail = ai_repo.get_explanation(expl_map[chosen_e], investigation_id=investigation_id)
            expl = detail["explanation"]
            st.write(f"**Category:** {expl['question_category_label']} · **Review:** `{expl['review_status']}`")
            for sec_key, sec in expl["explanation_structure"].items():
                with st.expander(sec.get("title", sec_key), expanded=True):
                    if sec.get("summary"):
                        st.write(sec["summary"])
                    for item in sec.get("items", []):
                        st.write(f"- {item}")

    # ------------------------------------------------------------------
    # D. Temporal Interpretation
    # ------------------------------------------------------------------
    with tabs[3]:
        ti = dashboard["temporal_interpretation"]
        st.subheader("Observed vs. Estimated Corrected Timestamps")
        for pt in ti["summary_points"]:
            st.write(f"- {pt}")
        for cav in ti["caveats"]:
            st.warning(cav)
        if ti["observed_vs_estimated_samples"]:
            st.dataframe(ti["observed_vs_estimated_samples"], use_container_width=True)

    # ------------------------------------------------------------------
    # E. ML Explanation Panel
    # ------------------------------------------------------------------
    with tabs[4]:
        ml = dashboard["ml_interpretation"]
        st.write(ml["methodology_explanation"])
        if not ml["has_ml_results"]:
            st.info("No Phase 8 Isolation Forest predictions exist yet for this case.")
        else:
            for p in ml["interpreted_predictions"]:
                with st.expander(
                    f"{p['prediction_id']} — {p['object_name']} ({p['anomaly_classification']}, score={p['anomaly_score']})"
                ):
                    st.write(p["score_meaning"])
                    st.write(f"**Correlation:** {p['correlation_status']} — {p['correlation_summary']}")

    # ------------------------------------------------------------------
    # F. Evidence Gaps
    # ------------------------------------------------------------------
    with tabs[5]:
        gr = dashboard["evidence_gap_report"]
        st.warning(gr["forensic_caution"])
        if st.button("Persist Gap Recommendations", key=f"p11_save_gaps_{investigation_id}"):
            ai_repo.get_recommendations(investigation_id, persist=True)
            st.success("Persisted prioritized evidence-gap recommendations.")
        for g in gr["gaps"]:
            st.markdown(f"**[{g['priority'].upper()}] {g['title']}**  \n{g['rationale']}  \n*Next step:* {g['suggested_action']}")

    # ------------------------------------------------------------------
    # G. Case Summary
    # ------------------------------------------------------------------
    with tabs[6]:
        if st.button("Generate & Persist Case Summary", key=f"p11_sum_{investigation_id}"):
            res = ai_repo.get_summary(investigation_id, persist=True)
            st.success(f"Saved summary {res['summary']['summary_id']}.")
        live = dashboard["live_summary"]
        st.write("**Completed Modules:**", ", ".join(live["completed_modules"]) or "None")
        st.write("**Pending Modules:**", ", ".join(live["pending_modules"]) or "None")
        for lim in live["limitations"]:
            st.caption(f"• {lim}")

    # ------------------------------------------------------------------
    # H. Investigator Review
    # ------------------------------------------------------------------
    with tabs[7]:
        explanations = dashboard["recent_explanations"]
        if not explanations:
            st.info("No AI explanations available to review yet.")
        else:
            expl_map = {
                f"{e['explanation_id']} ({e['review_status']}) — {e['question_text'][:50]}": e["explanation_id"]
                for e in explanations
            }
            target_lbl = st.selectbox("Select Explanation for Review", options=list(expl_map.keys()))
            target_id = expl_map[target_lbl]
            new_status = st.selectbox("Determination", options=["accepted", "rejected", "inconclusive", "pending_review"])
            reviewer = st.text_input("Investigator Name", value="Lead Investigator")
            notes = st.text_area("Review Rationale (Required)")
            if st.button("Record Investigator Review", key=f"p11_rev_{investigation_id}"):
                if not notes.strip():
                    st.error("Review rationale notes are required.")
                else:
                    out = ai_repo.review_explanation(
                        explanation_id=target_id,
                        review_status=new_status,
                        reviewer_name=reviewer,
                        reviewer_notes=notes,
                        investigation_id=investigation_id,
                    )
                    st.success(out["notice"])
                    st.rerun()
