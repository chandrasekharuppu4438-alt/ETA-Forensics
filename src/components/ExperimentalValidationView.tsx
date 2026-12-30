import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Anchor,
  BarChart3,
  Clock,
  Cpu,
  Database,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import MetricCard from './ui/MetricCard';
import PageHeader from './ui/PageHeader';
import StatusBadge from './ui/StatusBadge';
import { ChartContainer, EmptyState, ErrorState, LoadingState } from './ui/StateBlocks';

interface ExperimentalResultsPayload {
  phase: string;
  executed_at_utc: string;
  caveat: string;
  seed: number;
  dataset_manifest: {
    files: Array<{ filename: string; size_bytes: number; sha256: string }>;
  };
  exp1_time_anchors_and_offsets: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
    decoy_rejection_rate: number;
    offset_mae_seconds: number;
    offset_rmse_seconds: number;
  };
  exp2_ntfs_detection: {
    dataset_size: number;
    confusion_matrix: { tp: number; fp: number; tn: number; fn: number };
    metrics: {
      precision: number;
      recall: number;
      f1_score: number;
      false_positive_rate: number;
      false_negative_rate: number;
    };
  };
  exp3_ml_anomaly_detection: {
    backend: string;
    selected_contamination: number;
    contamination_sweep: Array<{
      contamination: number;
      validation_metrics: {
        precision: number;
        recall: number;
        f1_score: number;
        false_positive_rate: number;
        roc_auc: number;
        pr_auc: number;
      };
    }>;
    test_evaluation: {
      metrics: {
        precision: number;
        recall: number;
        f1_score: number;
        false_positive_rate: number;
        roc_auc: number;
        pr_auc: number;
      };
      phase7_rule_comparison: {
        precision: number;
        recall: number;
        f1_score: number;
        false_positive_rate: number;
        roc_auc: number;
        pr_auc: number;
      };
    };
  };
  exp4_scalability_and_reporting: {
    timeline_benchmarks: Array<{
      event_count: number;
      timeline_events_built: number;
      elapsed_ms: number;
      events_per_second: number;
    }>;
    phase12_report_benchmark: {
      generate_pdf_html_csv_ms: number;
      verify_sha256_ms: number;
      verification_status: string;
      export_count: number;
    };
  };
}

interface Props {
  initialSection?: 'validation' | 'benchmarks';
}

export default function ExperimentalValidationView({ initialSection = 'validation' }: Props) {
  const [results, setResults] = useState<ExperimentalResultsPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'overview' | 'datasets' | 'charts'>(
    initialSection === 'benchmarks' ? 'charts' : 'overview'
  );

  useEffect(() => {
    setActiveTab(initialSection === 'benchmarks' ? 'charts' : 'overview');
  }, [initialSection]);

  const loadResults = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/experimental-validation/results');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load experimental results.');
      setResults(data as ExperimentalResultsPayload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load experimental results.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadResults();
  }, [loadResults]);

  if (loading && !results) {
    return <LoadingState message="Loading Phase 13 synthetic benchmark results..." />;
  }

  if (error) {
    return <ErrorState message={error} />;
  }

  if (!results) {
    return (
      <EmptyState
        title="No Experimental Results Available"
        description="Run python -m forensic_engine.experimental_validation to generate synthetic benchmark metrics."
      />
    );
  }

  const exp1 = results.exp1_time_anchors_and_offsets;
  const exp2 = results.exp2_ntfs_detection;
  const exp3 = results.exp3_ml_anomaly_detection;
  const exp4 = results.exp4_scalability_and_reporting;

  return (
    <div className="space-y-6">
      <PageHeader
        phase="Phase 13 · Controlled Synthetic Validation"
        title="Experimental Validation & Benchmark Results"
        description="Measured performance across Time-Anchor Identification, Clock Offset Estimation, NTFS Manipulation Rules, Isolation Forest ML Anomaly Detection, Timeline Scalability, and Phase 12 Report Generation."
        statusLabel={results.caveat}
        actions={
          <button
            type="button"
            onClick={() => void loadResults()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Reload Results
          </button>
        }
      />

      <div
        role="note"
        className="rounded-lg border border-amber-700/70 bg-amber-950/30 px-4 py-3 text-xs text-amber-200 flex items-start gap-2.5"
      >
        <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400 mt-0.5" aria-hidden="true" />
        <div>
          <strong>Scientific Caveat ({results.caveat}):</strong> All datasets and metrics below were measured on deterministic synthetic ground-truth simulations (seed={results.seed}, executed {results.executed_at_utc}). Synthetic benchmark scores verify internal logic and false-positive guards and <strong>do not</strong> establish real-world forensic accuracy on live systems.
        </div>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2" role="tablist" aria-label="Benchmark views">
        {(
          [
            { id: 'overview', label: 'Metrics & Confusion Matrices' },
            { id: 'charts', label: 'Research Visualizations (5 Figures)' },
            { id: 'datasets', label: 'Synthetic Datasets & SHA-256 Manifest' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            role="tab"
            aria-selected={activeTab === tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
              activeTab === tab.id
                ? 'bg-blue-600 text-white'
                : 'bg-[#111B2E] text-slate-300 border border-slate-800 hover:bg-slate-800'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <MetricCard
              label="Time-Anchor F1 (Exp 1)"
              value={exp1.f1.toFixed(4)}
              subtitle={`MAE ${exp1.offset_mae_seconds}s · RMSE ${exp1.offset_rmse_seconds}s`}
              icon={Anchor}
            />
            <MetricCard
              label="NTFS Rules F1 (Exp 2)"
              value={exp2.metrics.f1_score.toFixed(4)}
              subtitle={`TP=${exp2.confusion_matrix.tp} FP=${exp2.confusion_matrix.fp} TN=${exp2.confusion_matrix.tn} FN=${exp2.confusion_matrix.fn}`}
              icon={ShieldCheck}
            />
            <MetricCard
              label="ML Isolation Forest F1 (Exp 3)"
              value={exp3.test_evaluation.metrics.f1_score.toFixed(4)}
              subtitle={`${exp3.backend} · c=${exp3.selected_contamination}`}
              icon={Cpu}
            />
            <MetricCard
              label="Report Gen + Verify (Exp 4)"
              value={`${exp4.phase12_report_benchmark.generate_pdf_html_csv_ms} ms`}
              subtitle={`Verify ${exp4.phase12_report_benchmark.verify_sha256_ms} ms · ${exp4.phase12_report_benchmark.verification_status}`}
              icon={Clock}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <BarChart3 className="h-4 w-4 text-blue-400" aria-hidden="true" />
                  ML Contamination Sweep (Validation Split)
                </h2>
                <StatusBadge label={exp3.backend} tone="info" />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3">Contam.</th>
                      <th className="py-2 pr-3">Precision</th>
                      <th className="py-2 pr-3">Recall</th>
                      <th className="py-2 pr-3">F1</th>
                      <th className="py-2 pr-3">FPR</th>
                      <th className="py-2">PR-AUC</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {exp3.contamination_sweep.map((row) => (
                      <tr key={row.contamination}>
                        <td className="py-2 pr-3">{row.contamination.toFixed(2)}</td>
                        <td className="py-2 pr-3">{row.validation_metrics.precision.toFixed(4)}</td>
                        <td className="py-2 pr-3">{row.validation_metrics.recall.toFixed(4)}</td>
                        <td className="py-2 pr-3">{row.validation_metrics.f1_score.toFixed(4)}</td>
                        <td className="py-2 pr-3">{row.validation_metrics.false_positive_rate.toFixed(4)}</td>
                        <td className="py-2">{row.validation_metrics.pr_auc.toFixed(4)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Activity className="h-4 w-4 text-blue-400" aria-hidden="true" />
                  Timeline Reconstruction Scalability (Exp 4)
                </h2>
                <StatusBadge label="PASS" tone="pass" />
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3">Input Events</th>
                      <th className="py-2 pr-3">Built Events</th>
                      <th className="py-2 pr-3">Latency (ms)</th>
                      <th className="py-2">Throughput (ev/s)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {exp4.timeline_benchmarks.map((row) => (
                      <tr key={row.event_count}>
                        <td className="py-2 pr-3">{row.event_count}</td>
                        <td className="py-2 pr-3">{row.timeline_events_built}</td>
                        <td className="py-2 pr-3">{row.elapsed_ms.toFixed(2)}</td>
                        <td className="py-2">{row.events_per_second.toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        </div>
      )}

      {activeTab === 'charts' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <ChartContainer
            title="Figure 1: NTFS Rule Trigger Hit Rates (NTFS-001..010)"
            subtitle="14 controlled synthetic NTFS manipulation & benign scenarios"
          >
            <img
              src="/api/experimental-validation/figures/fig1_ntfs_rule_performance.png"
              alt="NTFS Rule Performance Chart"
              className="w-full h-auto"
            />
          </ChartContainer>
          <ChartContainer
            title="Figure 2: ML Isolation Forest Contamination Sweep"
            subtitle="Precision, Recall, F1, and FPR across contamination 0.05–0.20"
          >
            <img
              src="/api/experimental-validation/figures/fig2_ml_contamination_sweep.png"
              alt="ML Contamination Sweep Chart"
              className="w-full h-auto"
            />
          </ChartContainer>
          <ChartContainer
            title="Figure 3: Phase 8 ML vs. Phase 7 Deterministic Rules"
            subtitle="Held-out synthetic test split comparison"
          >
            <img
              src="/api/experimental-validation/figures/fig3_ml_vs_rules_comparison.png"
              alt="ML vs Deterministic Rules Comparison Chart"
              className="w-full h-auto"
            />
          </ChartContainer>
          <ChartContainer
            title="Figure 4: Timeline Reconstruction Scalability"
            subtitle="Latency (ms) across 250–1,500 synthetic forensic events"
          >
            <img
              src="/api/experimental-validation/figures/fig4_pipeline_scalability.png"
              alt="Pipeline Scalability Chart"
              className="w-full h-auto"
            />
          </ChartContainer>
          <div className="lg:col-span-2">
            <ChartContainer
              title="Figure 5: Clock Offset Estimation Accuracy"
              subtitle="True vs. estimated offset across stable, gradual drift, and abrupt jump regimes"
            >
              <img
                src="/api/experimental-validation/figures/fig5_clock_offset_accuracy.png"
                alt="Clock Offset Accuracy Chart"
                className="w-full max-w-3xl mx-auto h-auto"
              />
            </ChartContainer>
          </div>
        </div>
      )}

      {activeTab === 'datasets' && (
        <section className="eta-card rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Database className="h-4 w-4 text-blue-400" aria-hidden="true" />
            Synthetic Dataset SHA-256 Manifest
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-4">Dataset File</th>
                  <th className="py-2 pr-4">Size (Bytes)</th>
                  <th className="py-2">SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {results.dataset_manifest.files.map((f) => (
                  <tr key={f.filename}>
                    <td className="py-2.5 pr-4 text-slate-100">{f.filename}</td>
                    <td className="py-2.5 pr-4">{f.size_bytes.toLocaleString()}</td>
                    <td className="py-2.5 break-all text-slate-300">{f.sha256}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
