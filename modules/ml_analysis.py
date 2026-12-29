"""Streamlit Workbench — Phase 8 Isolation Forest Temporal Anomaly Detection.

Provides full parity with the React ML workbench (Sections A–G):
  A. Model Dashboard & Score Distribution
  B. Feature Explorer
  C. Explicit Investigator-Authorized Model Training & Prediction
  D. Ranked Anomaly Results
  E. 8-Part Analytical Explainability
  F. Cross-Module Forensic Correlation
  G. Audited Investigator Review
"""

from __future__ import annotations

import streamlit as st

from config.settings import AppSettings
from database.ml_repository import MLAnalysisRepository
from database.models import (
    ML_CLASSIFICATION_LABELS,
    ML_CORRELATION_LABELS,
    ML_REVIEW_STATUS_LABELS,
    ValidationError,
)
from database.repository import InvestigationRepository


def render_ml_analysis(settings: AppSettings) -> None:
    st.header("ML Anomaly Detection — Isolation Forest Temporal Analysis")
    st.caption(
        "Phase 8 · Unsupervised temporal anomaly scoring across normalized Phase 4–7 features "
        "with SHA-256-verified JSON model persistence, 8-part explainability, and cross-module correlation."
    )

    st.info(
        "Forensic Interpretability Notice: Isolation Forest anomaly scores ([0.0, 1.0], higher = shorter "
        "isolation path) indicate statistical rarity relative to the training baseline. They are NOT "
        "probabilities and do NOT prove malicious timestamp manipulation. Observed Phase 4 timestamps "
        "remain strictly immutable."
    )

    inv_repo = InvestigationRepository()
    ml_repo = MLAnalysisRepository()

    investigations = inv_repo.list_investigations()
    if not investigations:
        st.warning("No investigations exist yet. Create an investigation and extract forensic events first.")
        return

    inv_options = {f"{i.investigation_id} — {i.case_title}": i.investigation_id for i in investigations}
    selected_label = st.selectbox("Active Investigation", options=list(inv_options.keys()))
    inv_id = inv_options[selected_label]

    summary = ml_repo.get_summary(investigation_id=inv_id)
    active_model = summary.get("active_model")
    latest_pred_run = summary.get("latest_prediction_run")
    cls_counts = summary.get("classification_counts") or {}

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Active Model", active_model["model_version"] if active_model else "Untrained")
    m2.metric("Normalized Events", int(summary.get("forensic_events_available", 0)))
    m3.metric("Records Scored", int(latest_pred_run["records_analyzed"]) if latest_pred_run else 0)
    m4.metric(
        "High / Unusual",
        f"{int(cls_counts.get('high_anomaly_score', 0))} / {int(cls_counts.get('unusual_pattern', 0))}",
    )
    m5.metric("Avg Coverage", f"{round(float(summary.get('average_feature_coverage', 0.0)) * 100)}%")

    tab_dash, tab_train, tab_preds, tab_corr, tab_feat = st.tabs(
        [
            "A. Model Dashboard",
            "C. Train & Predict",
            "D & E. Anomalies & Explainability",
            "F. Cross-Module Correlation",
            "B. Feature Explorer",
        ]
    )

    with tab_dash:
        st.subheader("Active Model Metadata")
        if active_model:
            st.json(
                {
                    "model_id": active_model["model_id"],
                    "model_version": active_model["model_version"],
                    "backend": active_model["backend"],
                    "feature_schema_version": active_model["feature_schema_version"],
                    "training_sample_count": active_model["training_sample_count"],
                    "feature_count": active_model["feature_count"],
                    "artifact_sha256": active_model["artifact_sha256"],
                    "created_at": active_model["created_at"],
                }
            )
        else:
            st.write("No active model trained for this investigation. Authorize training in Tab C.")

        hist = summary.get("score_histogram") or []
        if hist and any(b["count"] > 0 for b in hist):
            st.subheader("Anomaly Score Distribution")
            st.bar_chart({f"{b['bin_start']:.1f}-{b['bin_end']:.1f}": b["count"] for b in hist})

    with tab_train:
        col_t, col_p = st.columns(2)
        with col_t:
            st.subheader("Explicitly Authorized Model Training")
            contamination = st.slider("Contamination", 0.01, 0.50, 0.05, 0.01)
            n_estimators = st.number_input("n_estimators", min_value=10, max_value=500, value=100, step=10)
            random_state = st.number_input("random_state", value=42, step=1)
            actor = st.text_input("Investigator Name", value="investigator", key="ml_train_actor")
            confirm = st.checkbox(
                "I explicitly authorize training an unsupervised Isolation Forest model on observed temporal features."
            )
            if st.button("Train Isolation Forest Model", disabled=not confirm, type="primary"):
                try:
                    res = ml_repo.train_model(
                        investigation_id=inv_id,
                        contamination=float(contamination),
                        n_estimators=int(n_estimators),
                        random_state=int(random_state),
                        confirm_training=True,
                        actor=actor,
                    )
                    st.success(
                        f"Trained {res['model']['model_id']} ({res['model']['model_version']}, "
                        f"backend={res['model']['backend']}) on {res['model']['training_sample_count']} records."
                    )
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))

        with col_p:
            st.subheader("Run Prediction, Explainability & Correlation")
            all_models = ml_repo.list_models(investigation_id=inv_id, include_all_compatible=True)["models"]
            model_map = {"Active Model for Current Investigation": None}
            for m in all_models:
                model_map[f"{m['model_id']} ({m['investigation_id']} · {m['model_version']})"] = m["model_id"]
            chosen_model_label = st.selectbox("Model to Execute", options=list(model_map.keys()))
            unusual_t = st.slider("Unusual Threshold", 0.10, 0.95, 0.54, 0.02)
            high_t = st.slider("High Anomaly Threshold", 0.10, 0.99, 0.62, 0.02)
            min_cov = st.slider("Minimum Feature Coverage", 0.0, 1.0, 0.35, 0.05)
            use_off = st.checkbox("Use model contamination decision offset", value=True)
            if st.button("Run Anomaly Detection"):
                try:
                    pred_res = ml_repo.predict_anomalies(
                        investigation_id=inv_id,
                        model_id=model_map[chosen_model_label],
                        high_anomaly_threshold=float(high_t),
                        unusual_threshold=float(unusual_t),
                        min_feature_coverage=float(min_cov),
                        use_model_offset=bool(use_off),
                        actor=actor,
                    )
                    st.success(
                        f"Run {pred_res['run']['run_id']} completed: {pred_res['predictions_count']} records, "
                        f"{pred_res['anomalies_detected']} unusual/high indicators."
                    )
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))

    with tab_preds:
        cls_filter = st.selectbox(
            "Filter Classification",
            options=["All"] + list(ML_CLASSIFICATION_LABELS.keys()),
        )
        preds = ml_repo.list_predictions(
            investigation_id=inv_id,
            classification=None if cls_filter == "All" else cls_filter,
            limit=200,
        )["predictions"]
        if not preds:
            st.write("No predictions available yet.")
        else:
            st.dataframe(
                [
                    {
                        "Rank": p["anomaly_rank"],
                        "Prediction ID": p["prediction_id"],
                        "Object": p["object_name"] or p["record_key"],
                        "Artifact": p["source_artifact"],
                        "Observed UTC": p["observed_timestamp_utc"],
                        "Score": p["anomaly_score"],
                        "Decision": p["raw_decision_score"],
                        "Classification": ML_CLASSIFICATION_LABELS.get(
                            p["anomaly_classification"], p["anomaly_classification"]
                        ),
                        "Coverage": f"{round(p['feature_coverage_ratio'] * 100)}%",
                        "Review": ML_REVIEW_STATUS_LABELS.get(p["review_status"], p["review_status"]),
                    }
                    for p in preds
                ],
                use_container_width=True,
            )

            pred_ids = [p["prediction_id"] for p in preds]
            chosen_pid = st.selectbox("Inspect 8-Part Forensic Explanation & Review", options=pred_ids)
            detail = ml_repo.get_prediction_detail(chosen_pid, investigation_id=inv_id)
            exp = detail.get("explanation")
            if exp and isinstance(exp.get("explanation"), dict):
                st.subheader(f"8-Part Forensic Explanation — {chosen_pid}")
                for key, val in exp["explanation"].items():
                    if key in ("alternative_explanations", "model_limitations"):
                        continue
                    if isinstance(val, dict):
                        st.markdown(f"**{key}**")
                        st.json(val)
                    else:
                        st.markdown(f"**{key}**: {val}")

            st.subheader("Investigator Review (Audited)")
            rev_status = st.selectbox(
                "Review Status",
                options=list(ML_REVIEW_STATUS_LABELS.keys()),
                index=list(ML_REVIEW_STATUS_LABELS.keys()).index(
                    detail["prediction"]["review_status"]
                ),
            )
            reviewer = st.text_input("Reviewer", value="investigator", key="ml_rev_actor")
            reason = st.text_area("Forensic Rationale", value=detail["prediction"]["reviewer_notes"])
            if st.button("Save Review Decision"):
                try:
                    ml_repo.review_prediction(
                        prediction_id=chosen_pid,
                        review_status=rev_status,
                        reason=reason,
                        reviewer=reviewer,
                        investigation_id=inv_id,
                    )
                    st.success(f"Updated review status for {chosen_pid}.")
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))

    with tab_corr:
        corrs = ml_repo.list_correlations(investigation_id=inv_id, limit=200)["correlations"]
        if not corrs:
            st.write("No cross-module correlations recorded yet.")
        else:
            st.dataframe(
                [
                    {
                        "Category": ML_CORRELATION_LABELS.get(c["correlation_type"], c["correlation_type"]),
                        "ML Classification": c["ml_classification"],
                        "Rule Classification": c["rule_classification"],
                        "Sources": c["independent_evidence_count"],
                        "Summary": c["summary"],
                    }
                    for c in corrs
                ],
                use_container_width=True,
            )

    with tab_feat:
        feat_info = ml_repo.get_feature_overview(investigation_id=inv_id)
        st.caption(
            f"Feature Schema: {feat_info['feature_schema_version']} · "
            f"Records Inspected: {feat_info['records_inspected']} ({feat_info['source_mode']})"
        )
        st.dataframe(
            [
                {
                    "Feature": f["name"],
                    "Group": f["group"],
                    "Scaling": f["scaling"],
                    "Coverage": f"{round(f['coverage_ratio'] * 100)}%",
                    "Min": f["min_value"],
                    "Median": f["median_value"],
                    "Max": f["max_value"],
                }
                for f in feat_info["feature_stats"]
            ],
            use_container_width=True,
        )
