"""Streamlit workbench for Phase 10: RAG-Based Digital Forensic Knowledge Assistant.

Reuses the shared SQLite `KnowledgeRepository` and `ForensicRAGPipeline` directly
so both the Streamlit and React interfaces maintain identical retrieval, citation
verification, privacy isolation, and audit logging guarantees.
"""

from __future__ import annotations

import streamlit as st

from config.settings import Settings
from database.knowledge_repository import KnowledgeRepository
from database.models import (
    KNOWLEDGE_DOCUMENT_TYPE_LABELS,
    KNOWLEDGE_VERIFICATION_STATUS_LABELS,
)
from database.repository import InvestigationRepository


def render_forensic_knowledge(settings: Settings) -> None:
    """Renders the Phase 10 RAG Digital Forensic Knowledge Assistant in Streamlit."""
    repo = KnowledgeRepository()
    inv_repo = InvestigationRepository()

    st.header("AI Forensic Knowledge Assistant (Phase 10 RAG)")
    st.caption(
        "Grounded, source-cited digital forensic knowledge assistant powered by local embeddings, "
        "integrity-checked vector indexing, and strict privacy isolation."
    )

    status = repo.get_index_status()
    counts = status["counts"]
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Indexed Documents", f"{counts['indexed_documents']} / {counts['total_documents']}")
    m2.metric("Indexed Chunks", counts["total_chunks"])
    m3.metric("Verified Sources", counts["verified_documents"])
    m4.metric("Vector Integrity", "SHA-256 Valid" if status["vector_store"]["integrity_valid"] else "Check Needed")

    tab_chat, tab_library, tab_index, tab_history = st.tabs(
        [
            "Forensic Chat & Citations",
            "Document Library & Upload",
            "Vector Index & Domains",
            "Conversation History",
        ]
    )

    categories = repo.list_categories()["categories"]
    cat_options = {c["display_name"]: c["slug"] for c in categories}
    investigations = inv_repo.list_investigations()
    inv_options = {
        f"{inv.investigation_id} — {inv.case_title}": inv.investigation_id for inv in investigations
    }

    # ------------------------------------------------------------------
    # Tab 1: Grounded Chat & Retrieval Inspector
    # ------------------------------------------------------------------
    with tab_chat:
        col_cfg, col_main = st.columns([1, 2])
        with col_cfg:
            st.subheader("Context & Privacy Controls")
            mode_label = st.radio(
                "Assistant Mode",
                ["General Forensic Knowledge", "Authorized Investigation Context"],
                key="rag_mode_radio",
            )
            mode = "investigation" if mode_label == "Authorized Investigation Context" else "general"

            selected_inv_id = None
            include_private_docs = False
            if mode == "investigation":
                if not inv_options:
                    st.warning("Create an investigation in Phase 2 first to use Investigation Context Mode.")
                else:
                    chosen_label = st.selectbox("Authorized Investigation", list(inv_options.keys()))
                    selected_inv_id = inv_options[chosen_label]
                    include_private_docs = st.checkbox(
                        "Include private documents for this case only",
                        value=False,
                    )

            allow_external_ai = st.checkbox(
                f"Allow external Gemini synthesis ({settings.gemini_model})",
                value=False,
                help="Disabled by default. Keeps all processing strictly local unless enabled.",
            )
            authorize_case_ai = False
            if allow_external_ai and mode == "investigation":
                authorize_case_ai = st.checkbox(
                    f"Explicitly authorize sending retrieved excerpts for {selected_inv_id or 'case'} to Gemini",
                    value=False,
                )

            st.divider()
            filter_cat_name = st.selectbox("Filter by Domain", ["All Domains"] + list(cat_options.keys()))
            filter_cat_slug = None if filter_cat_name == "All Domains" else cat_options[filter_cat_name]
            top_k = st.slider("Top-K Passages", min_value=1, max_value=10, value=5)
            sim_threshold = st.slider("Similarity Threshold", min_value=0.05, max_value=0.80, value=0.18, step=0.02)

        with col_main:
            st.subheader("Ask a Grounded Forensic Question")
            question = st.text_area(
                "Forensic Question",
                placeholder="e.g., How do $STANDARD_INFORMATION and $FILE_NAME timestamps differ during NTFS timestomping?",
                height=100,
            )
            if st.button("Retrieve & Answer", type="primary"):
                if not question.strip():
                    st.error("Please enter a forensic question.")
                elif mode == "investigation" and not selected_inv_id:
                    st.error("Please select an authorized investigation.")
                else:
                    try:
                        res = repo.chat(
                            query=question.strip(),
                            mode=mode,
                            investigation_id=selected_inv_id,
                            conversation_id=st.session_state.get("rag_active_conv_id"),
                            top_k=top_k,
                            similarity_threshold=sim_threshold,
                            category_slug=filter_cat_slug,
                            include_private_docs=include_private_docs,
                            allow_external_ai=allow_external_ai,
                            authorize_external_ai_for_case=authorize_case_ai,
                        )
                        st.session_state["rag_active_conv_id"] = res["conversation_id"]
                        st.session_state["rag_last_result"] = res
                    except Exception as exc:
                        st.error(f"RAG query failed: {exc}")

            last_res = st.session_state.get("rag_last_result")
            if last_res:
                ans = last_res["answer"]
                st.info(
                    f"Mode: {ans['generation_mode']} | Model: {ans['model_name']} | "
                    f"Privacy: {ans['privacy_notice']}"
                )
                st.markdown(ans["answer_text"])
                if ans.get("warnings"):
                    for w in ans["warnings"]:
                        st.warning(w)
                with st.expander(f"Verified Source Citations ({len(ans['citations'])})", expanded=True):
                    for cit in ans["citations"]:
                        page_txt = f"Page {cit['page_number']}" if cit["page_number"] is not None else "N/A"
                        st.markdown(
                            f"**[{cit['source_ref']}] {cit['document_title']}** "
                            f"(`{cit['chunk_id']}`, {cit['section_title']}, {page_txt}, "
                            f"score={cit['similarity_score']}, status={cit['verification_status']})"
                        )
                        st.caption(cit["supporting_passage"])

    # ------------------------------------------------------------------
    # Tab 2: Document Library & Upload
    # ------------------------------------------------------------------
    with tab_library:
        st.subheader("Upload Trusted Forensic Reference Document")
        with st.form("rag_upload_form"):
            uploaded = st.file_uploader(
                "Supported formats: PDF, DOCX, TXT, Markdown, HTML",
                type=["pdf", "docx", "txt", "md", "markdown", "html", "htm"],
            )
            title = st.text_input("Document Title (optional — auto-detected)")
            c1, c2 = st.columns(2)
            cat_choice = c1.selectbox("Category", list(cat_options.keys()))
            doc_type_key = c2.selectbox(
                "Source Classification",
                list(KNOWLEDGE_DOCUMENT_TYPE_LABELS.keys()),
                format_func=lambda k: KNOWLEDGE_DOCUMENT_TYPE_LABELS[k],
            )
            c3, c4 = st.columns(2)
            author = c3.text_input("Author (optional)")
            publisher = c4.text_input("Publisher (optional)")
            c5, c6 = st.columns(2)
            pub_date = c5.text_input("Publication Date (optional)")
            ver_keys = list(KNOWLEDGE_VERIFICATION_STATUS_LABELS.keys())
            ver_status = c6.selectbox(
                "Verification Status",
                ver_keys,
                index=ver_keys.index("unverified") if "unverified" in ver_keys else 0,
                format_func=lambda k: KNOWLEDGE_VERIFICATION_STATUS_LABELS[k],
            )
            scope = st.selectbox("Access Scope", ["public_knowledge", "investigation_private"])
            scope_inv_id = None
            if scope == "investigation_private" and inv_options:
                inv_pick = st.selectbox("Target Investigation", list(inv_options.keys()), key="upload_inv")
                scope_inv_id = inv_options[inv_pick]
            auto_idx = st.checkbox("Auto-index after SHA-256 verification", value=True)
            submitted = st.form_submit_button("Ingest & Register Document", type="primary")
            if submitted:
                if uploaded is None:
                    st.error("Select a file to upload.")
                else:
                    try:
                        out = repo.upload_document_bytes(
                            filename=uploaded.name,
                            raw_bytes=uploaded.getvalue(),
                            title=title or None,
                            category_slug=cat_options[cat_choice],
                            document_type=doc_type_key,
                            author=author or None,
                            publisher=publisher or None,
                            publication_date=pub_date or None,
                            verification_status=ver_status,
                            access_scope=scope,
                            investigation_id=scope_inv_id,
                            auto_index=auto_idx,
                        )
                        st.success(
                            f"Uploaded '{out['document']['title']}' ({out['document']['document_id']}), "
                            f"SHA-256: {out['document']['sha256_hash'][:16]}..."
                        )
                    except Exception as exc:
                        st.error(f"Upload failed: {exc}")

        st.divider()
        st.subheader("Registered Knowledge Documents")
        docs = repo.list_documents(access_scope="public_knowledge")["documents"]
        if not docs:
            st.info("No public knowledge documents uploaded yet.")
        else:
            for d in docs:
                with st.expander(f"{d['title']} ({d['document_id']}) — {d['index_status']} / {d['verification_status']}"):
                    st.code(f"SHA-256: {d['sha256_hash']} | Chunks: {d['chunk_count']} | Format: {d['file_format']}")
                    b1, b2 = st.columns(2)
                    if b1.button("Verify SHA-256", key=f"ver_{d['document_id']}"):
                        v = repo.verify_document(d["document_id"])
                        if v["integrity_valid"]:
                            st.success(v["message"])
                        else:
                            st.error(v["message"])
                    if b2.button("Delete Document & Vectors", key=f"del_{d['document_id']}"):
                        repo.delete_document(d["document_id"])
                        st.success(f"Deleted {d['document_id']}")
                        st.rerun()

    # ------------------------------------------------------------------
    # Tab 3: Vector Index & Domains
    # ------------------------------------------------------------------
    with tab_index:
        st.subheader("Vector Store Diagnostics")
        st.json(status["embedding"])
        st.json(status["vector_store"])
        col_i1, col_i2 = st.columns(2)
        if col_i1.button("Index Pending Documents"):
            res = repo.run_index(rebuild=False)
            st.success(f"Run {res['index_run']['run_id']}: {res['index_run']['notes']}")
        if col_i2.button("Rebuild Full Vector Index"):
            res = repo.run_index(rebuild=True)
            st.success(f"Rebuild {res['index_run']['run_id']}: {res['index_run']['notes']}")

    # ------------------------------------------------------------------
    # Tab 4: Conversation History
    # ------------------------------------------------------------------
    with tab_history:
        convs = repo.list_conversations(limit=30)["conversations"]
        if not convs:
            st.info("No saved knowledge conversations yet.")
        else:
            for c in convs:
                with st.expander(f"{c['title']} ({c['conversation_id']}) — {c['mode']} ({c['message_count']} msgs)"):
                    detail = repo.get_conversation(c["conversation_id"])["conversation"]
                    for m in detail.get("messages", []):
                        st.markdown(f"**{m['role'].upper()}**: {m['content']}")
