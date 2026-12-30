"""Research visualization generator for Phase 13 Experimental Validation.

Reads measured benchmark results from `experimental_results.json` and renders
publication-grade PNG charts under `docs/figures/` using Matplotlib (`Agg` backend).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def generate_phase13_charts(
    results: Dict[str, Any],
    figures_dir: Path | None = None,
) -> List[Path]:
    """Generates all 5 Phase 13 research figures from measured `results`."""
    out_dir = figures_dir or (Path(__file__).resolve().parent.parent / "docs" / "figures")
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []

    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#f8fafc",
            "axes.edgecolor": "#cbd5e1",
            "axes.grid": True,
            "grid.color": "#e2e8f0",
            "grid.linestyle": "--",
            "grid.linewidth": 0.7,
            "font.size": 9.5,
        }
    )

    # 1. NTFS Rule Performance (Exp 2)
    exp2 = results["exp2_ntfs_detection"]
    rule_perf = exp2.get("rule_performance", {})
    if rule_perf:
        rules = list(rule_perf.keys())
        hit_rates = [rule_perf[r]["hit_rate"] for r in rules]
        fig, ax = plt.subplots(figsize=(8.5, 4.2))
        bars = ax.bar(rules, hit_rates, color="#2563eb", edgecolor="#1e3a8a", width=0.6)
        ax.set_ylim(0, 1.15)
        ax.set_ylabel("Synthetic Trigger Hit Rate")
        ax.set_title("Phase 7 NTFS Rules (NTFS-001..010) — Controlled Synthetic Benchmark")
        plt.xticks(rotation=30, ha="right")
        for bar, val in zip(bars, hit_rates):
            ax.text(bar.get_x() + bar.get_width() / 2, val + 0.03, f"{val:.2f}", ha="center", fontsize=8)
        fig.tight_layout()
        p1 = out_dir / "fig1_ntfs_rule_performance.png"
        fig.savefig(p1, dpi=180)
        plt.close(fig)
        generated.append(p1)

    # 2. ML Contamination Sweep (Exp 3)
    exp3 = results["exp3_ml_anomaly_detection"]
    sweep = exp3.get("contamination_sweep", [])
    if sweep:
        conts = [s["contamination"] for s in sweep]
        prec = [s["validation_metrics"]["precision"] for s in sweep]
        rec = [s["validation_metrics"]["recall"] for s in sweep]
        f1 = [s["validation_metrics"]["f1_score"] for s in sweep]
        fpr = [s["validation_metrics"]["false_positive_rate"] for s in sweep]

        fig, ax = plt.subplots(figsize=(8.0, 4.2))
        ax.plot(conts, prec, marker="o", label="Precision", linewidth=2, color="#2563eb")
        ax.plot(conts, rec, marker="s", label="Recall", linewidth=2, color="#16a34a")
        ax.plot(conts, f1, marker="^", label="F1-Score", linewidth=2, color="#9333ea")
        ax.plot(conts, fpr, marker="x", linestyle="--", label="FPR", linewidth=1.8, color="#dc2626")
        ax.set_ylim(-0.05, 1.1)
        ax.set_xlabel("Isolation Forest Contamination Parameter")
        ax.set_ylabel("Metric Value")
        ax.set_title(f"Phase 8 Isolation Forest Contamination Sweep ({exp3.get('backend', '')}, Synthetic)")
        ax.legend(loc="best", frameon=True)
        fig.tight_layout()
        p2 = out_dir / "fig2_ml_contamination_sweep.png"
        fig.savefig(p2, dpi=180)
        plt.close(fig)
        generated.append(p2)

    # 3. ML vs Phase 7 Rules Comparison (Exp 3 Held-out Test)
    test_eval = exp3.get("test_evaluation", {})
    ml_m = test_eval.get("metrics", {})
    r_m = test_eval.get("phase7_rule_comparison", {})
    if ml_m and r_m:
        labels = ["Precision", "Recall", "F1-Score", "FPR", "ROC-AUC", "PR-AUC"]
        keys = ["precision", "recall", "f1_score", "false_positive_rate", "roc_auc", "pr_auc"]
        ml_vals = [ml_m.get(k, 0.0) for k in keys]
        r_vals = [r_m.get(k, 0.0) for k in keys]

        x = list(range(len(labels)))
        w = 0.35
        fig, ax = plt.subplots(figsize=(8.5, 4.3))
        ax.bar([i - w / 2 for i in x], ml_vals, width=w, label="Phase 8 Isolation Forest", color="#2563eb")
        ax.bar([i + w / 2 for i in x], r_vals, width=w, label="Phase 7 Deterministic Rules", color="#0d9488")
        ax.set_xticks(x)
        ax.set_xticklabels(labels)
        ax.set_ylim(0, 1.15)
        ax.set_ylabel("Score")
        ax.set_title("Phase 8 ML vs. Phase 7 Rules (Held-Out Synthetic Test Split)")
        ax.legend(loc="best", frameon=True)
        fig.tight_layout()
        p3 = out_dir / "fig3_ml_vs_rules_comparison.png"
        fig.savefig(p3, dpi=180)
        plt.close(fig)
        generated.append(p3)

    # 4. Pipeline Scalability (Exp 4)
    exp4 = results["exp4_scalability_and_reporting"]
    tl_runs = exp4.get("timeline_benchmarks", [])
    if tl_runs:
        counts = [r["event_count"] for r in tl_runs]
        ms_vals = [r["elapsed_ms"] for r in tl_runs]
        fig, ax = plt.subplots(figsize=(7.8, 4.0))
        ax.plot(counts, ms_vals, marker="o", linewidth=2.2, color="#1d4ed8")
        for c, m in zip(counts, ms_vals):
            ax.text(c, m + max(ms_vals) * 0.04, f"{m:.1f} ms", ha="center", fontsize=8.5)
        ax.set_xlabel("Input Forensic Event Count")
        ax.set_ylabel("Timeline Build Latency (ms)")
        ax.set_title("Phase 9 Unified Timeline Reconstruction Scalability (Synthetic)")
        ax.set_ylim(0, max(ms_vals) * 1.25)
        fig.tight_layout()
        p4 = out_dir / "fig4_pipeline_scalability.png"
        fig.savefig(p4, dpi=180)
        plt.close(fig)
        generated.append(p4)

    # 5. Clock Offset Accuracy (Exp 1)
    exp1 = results["exp1_time_anchors_and_offsets"]
    pts = exp1.get("points", [])
    if pts:
        idxs = [p["index"] for p in pts]
        true_off = [p["true_offset_seconds"] for p in pts]
        est_off = [p["estimated_offset_seconds"] for p in pts]
        fig, ax = plt.subplots(figsize=(8.2, 4.2))
        ax.plot(idxs, true_off, marker="o", linewidth=2, label="True Offset (s)", color="#0f172a")
        ax.plot(idxs, est_off, marker="x", linestyle="--", linewidth=1.8, label="Estimated Offset (s)", color="#2563eb")
        ax.set_xlabel("Synthetic Anchor Index (Stable -> Drift -> Abrupt Jump)")
        ax.set_ylabel("Clock Offset (seconds)")
        ax.set_title(
            f"Phase 5 Clock Offset Estimation Accuracy (MAE={exp1['offset_mae_seconds']:.3f}s, "
            f"RMSE={exp1['offset_rmse_seconds']:.3f}s)"
        )
        ax.legend(loc="best", frameon=True)
        fig.tight_layout()
        p5 = out_dir / "fig5_clock_offset_accuracy.png"
        fig.savefig(p5, dpi=180)
        plt.close(fig)
        generated.append(p5)

    return generated


if __name__ == "__main__":
    res_path = Path(__file__).resolve().parent.parent / "data" / "synthetic" / "experimental_results.json"
    data = json.loads(res_path.read_text(encoding="utf-8"))
    paths = generate_phase13_charts(data)
    for p in paths:
        print(str(p))
