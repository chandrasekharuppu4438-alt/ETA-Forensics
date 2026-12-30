"""Phase 13/14 Streamlit Workbench — Experimental Validation & Benchmark Results.

Reads actual measured synthetic benchmark outputs from
`data/synthetic/experimental_results.json` and renders the generated
Matplotlib figures from `docs/figures/`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import streamlit as st

from config.settings import AppSettings


def render_experimental_validation(settings: AppSettings, initial_tab: str = "overview") -> None:
    st.header("Experimental Validation & Benchmark Results (Phase 13)")
    results_path = settings.synthetic_dir / "experimental_results.json"
    figures_dir = settings.project_root / "docs" / "figures"

    if not results_path.exists():
        st.warning(
            "No experimental results file found. Run "
            "`python -m forensic_engine.experimental_validation` to execute the synthetic benchmarks."
        )
        return

    data: Dict[str, Any] = json.loads(results_path.read_text(encoding="utf-8"))
    st.warning(
        f"**Scientific Caveat ({data.get('caveat', 'CONTROLLED_SYNTHETIC_BENCHMARK_ONLY')}):** "
        f"All metrics were measured on deterministic synthetic ground-truth datasets "
        f"(seed={data.get('seed')}, executed {data.get('executed_at_utc')}) and do not establish "
        "real-world forensic accuracy on live systems."
    )

    exp1 = data["exp1_time_anchors_and_offsets"]
    exp2 = data["exp2_ntfs_detection"]
    exp3 = data["exp3_ml_anomaly_detection"]
    exp4 = data["exp4_scalability_and_reporting"]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Time-Anchor F1 (Exp 1)", f"{exp1['f1']:.4f}", f"MAE {exp1['offset_mae_seconds']}s")
    c2.metric("NTFS Rules F1 (Exp 2)", f"{exp2['metrics']['f1_score']:.4f}", f"FP={exp2['confusion_matrix']['fp']}")
    c3.metric("ML Isolation Forest F1 (Exp 3)", f"{exp3['test_evaluation']['metrics']['f1_score']:.4f}", exp3["backend"])
    c4.metric(
        "Report Gen (Exp 4)",
        f"{exp4['phase12_report_benchmark']['generate_pdf_html_csv_ms']} ms",
        exp4["phase12_report_benchmark"]["verification_status"],
    )

    tab_names = ["Metrics & Tables", "Research Visualizations", "Dataset SHA-256 Manifest"]
    tabs = st.tabs(tab_names)

    with tabs[0]:
        st.subheader("ML Contamination Sweep (Validation Split)")
        st.dataframe(
            [
                {
                    "Contamination": row["contamination"],
                    "Precision": row["validation_metrics"]["precision"],
                    "Recall": row["validation_metrics"]["recall"],
                    "F1-Score": row["validation_metrics"]["f1_score"],
                    "FPR": row["validation_metrics"]["false_positive_rate"],
                    "PR-AUC": row["validation_metrics"]["pr_auc"],
                }
                for row in exp3["contamination_sweep"]
            ],
            use_container_width=True,
            hide_index=True,
        )

        st.subheader("Timeline Reconstruction Scalability (Exp 4)")
        st.dataframe(
            exp4["timeline_benchmarks"],
            use_container_width=True,
            hide_index=True,
        )

    with tabs[1]:
        figure_files = [
            ("Figure 1: NTFS Rule Trigger Hit Rates", "fig1_ntfs_rule_performance.png"),
            ("Figure 2: ML Contamination Sweep", "fig2_ml_contamination_sweep.png"),
            ("Figure 3: ML vs. Deterministic Rules", "fig3_ml_vs_rules_comparison.png"),
            ("Figure 4: Timeline Scalability", "fig4_pipeline_scalability.png"),
            ("Figure 5: Clock Offset Accuracy", "fig5_clock_offset_accuracy.png"),
        ]
        for caption, fname in figure_files:
            fpath: Path = figures_dir / fname
            if fpath.exists():
                st.image(str(fpath), caption=caption, use_container_width=True)

    with tabs[2]:
        st.dataframe(
            data["dataset_manifest"]["files"],
            use_container_width=True,
            hide_index=True,
        )
