import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  GitCompare,
  Info,
  Layers,
  Play,
  RefreshCw,
  Search,
  Sliders,
  Sparkles,
} from 'lucide-react';

interface InvestigationOption {
  investigation_id: string;
  case_title: string;
  investigation_status: string;
}

interface MLModelItem {
  model_id: string;
  investigation_id: string;
  training_run_id: string;
  model_version: string;
  backend: string;
  feature_schema_version: string;
  selected_features: string[];
  config: Record<string, unknown>;
  training_sample_count: number;
  feature_count: number;
  artifact_sha256: string;
  status: string;
  is_active: boolean;
  created_by: string;
  created_at: string;
}

interface MLRunItem {
  run_id: string;
  investigation_id: string;
  run_type: 'training' | 'prediction';
  status: string;
  model_id: string | null;
  model_version: string;
  feature_schema_version: string;
  records_analyzed: number;
  feature_count: number;
  anomalies_detected: number;
  high_anomaly_count: number;
  unusual_pattern_count: number;
  normal_pattern_count: number;
  insufficient_coverage_count: number;
  prediction_error_count: number;
  correlations_count: number;
  config: Record<string, unknown>;
  summary: Record<string, unknown>;
  limitations: string;
  actor: string;
  started_at: string;
  completed_at: string;
}

interface MLPredictionItem {
  prediction_id: string;
  run_id: string;
  investigation_id: string;
  model_id: string;
  model_version: string;
  record_key: string;
  primary_event_id: string | null;
  observed_timestamp_utc: string;
  source_artifact: string;
  object_name: string;
  anomaly_score: number | null;
  raw_decision_score: number | null;
  anomaly_rank: number | null;
  anomaly_classification: string;
  feature_coverage_ratio: number;
  missing_feature_count: number;
  feature_contributions: Array<{
    feature: string;
    label?: string;
    score_delta_on_median_replacement?: number;
    direction?: string;
  }>;
  related_event_ids: string[];
  related_evidence_ids: string[];
  related_anchor_ids: string[];
  related_ntfs_finding_ids: string[];
  review_status: string;
  reviewer_name: string;
  reviewer_notes: string;
  reviewed_at: string | null;
  created_at: string;
}

interface MLCorrelationItem {
  correlation_id: string;
  run_id: string;
  investigation_id: string;
  prediction_id: string | null;
  correlation_type: string;
  ml_classification: string;
  rule_classification: string;
  related_event_ids: string[];
  related_anchor_ids: string[];
  related_boundary_ids: string[];
  related_ntfs_finding_ids: string[];
  independent_evidence_count: number;
  summary: string;
  limitations: string;
  created_at: string;
}

interface FeatureStatItem {
  name: string;
  group: string;
  label: string;
  description: string;
  scaling: string;
  unit: string;
  non_null_count: number;
  missing_count: number;
  coverage_ratio: number;
  min_value: number | null;
  median_value: number | null;
  max_value: number | null;
}

interface MLSummaryResponse {
  has_investigation: boolean;
  investigation_id?: string;
  forensic_events_available?: number;
  models_trained_count?: number;
  active_model?: MLModelItem | null;
  latest_training_run?: MLRunItem | null;
  latest_prediction_run?: MLRunItem | null;
  classification_counts?: Record<string, number>;
  review_counts?: Record<string, number>;
  correlation_counts?: Record<string, number>;
  average_feature_coverage?: number;
  score_histogram?: Array<{ bin_start: number; bin_end: number; count: number }>;
  top_predictions?: MLPredictionItem[];
  feature_schema_version?: string;
  feature_catalog_count?: number;
  classification_labels?: Record<string, string>;
  correlation_labels?: Record<string, string>;
  review_status_labels?: Record<string, string>;
  score_methodology?: string;
}

interface PredictionDetailResponse {
  prediction: MLPredictionItem;
  explanation: {
    explanation_id: string;
    unusual_features: Array<{
      feature: string;
      label: string;
      observed_value: number;
      baseline_median: number | null;
      baseline_iqr: number | null;
      robust_z_score: number | null;
      empirical_percentile: number | null;
      perturbation_delta: number | null;
      unit: string;
    }>;
    baseline_comparison: Array<{
      feature: string;
      label: string;
      observed_value: number | null;
      baseline_median: number | null;
      baseline_iqr: number | null;
      robust_z_score: number | null;
      empirical_percentile: number | null;
      is_missing: boolean;
    }>;
    perturbation_sensitivity: Array<{
      feature: string;
      label?: string;
      observed_value: number;
      baseline_median: number | null;
      score_delta_on_median_replacement?: number;
      perturbation_delta?: number;
      direction?: string;
    }>;
    explanation: Record<string, unknown>;
  } | null;
  feature_snapshot: {
    snapshot_id: string;
    feature_values: Record<string, number | null>;
    missing_flags: Record<string, boolean>;
    feature_coverage_ratio: number;
  } | null;
  model: MLModelItem | null;
  correlations: MLCorrelationItem[];
  score_methodology: string;
}

interface MLAnalysisViewProps {
  onNavigateToExtraction: () => void;
  onDataMutated: () => void;
}

type ActiveTab = 'overview' | 'train_predict' | 'predictions' | 'correlations' | 'features';

const CLASSIFICATION_STYLES: Record<string, string> = {
  high_anomaly_score: 'text-rose-400',
  unusual_pattern: 'text-amber-400',
  normal_pattern: 'text-emerald-400',
  insufficient_feature_coverage: 'text-slate-400',
  prediction_error: 'text-rose-300',
};

const CORRELATION_STYLES: Record<string, string> = {
  ml_supported_by_ntfs: 'text-rose-400',
  ml_supported_by_clock_behavior: 'text-amber-400',
  ml_without_rule_support: 'text-blue-400',
  rule_not_detected_by_ml: 'text-purple-400',
  conflicting_evidence: 'text-orange-400',
  insufficient_coverage: 'text-slate-400',
};

const SECTION_TITLES: Record<string, string> = {
  '1_why_unusual_score': '1. Why Record Received This Score',
  '2_unusual_features': '2. Primary Deviating Temporal Features',
  '3_baseline_comparison': '3. Baseline Distribution Comparison',
  '4_supporting_forensic_events': '4. Supporting Forensic Events & Artifacts',
  '5_phase7_ntfs_rule_context': '5. Phase 7 NTFS Rule Context',
  '6_phase6_clock_behavior_context': '6. Phase 5/6 Clock Behavior Context',
  '7_additional_evidence_required': '7. Additional Evidence Required',
  '8_what_cannot_be_concluded': '8. What Cannot Be Concluded',
};

export default function MLAnalysisView({
  onNavigateToExtraction,
  onDataMutated,
}: MLAnalysisViewProps) {
  const [investigations, setInvestigations] = useState<InvestigationOption[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');

  const [summary, setSummary] = useState<MLSummaryResponse | null>(null);
  const [models, setModels] = useState<MLModelItem[]>([]);
  const [allModels, setAllModels] = useState<MLModelItem[]>([]);
  const [runs, setRuns] = useState<MLRunItem[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>('');
  const [predictions, setPredictions] = useState<MLPredictionItem[]>([]);
  const [correlations, setCorrelations] = useState<MLCorrelationItem[]>([]);
  const [featureStats, setFeatureStats] = useState<FeatureStatItem[]>([]);
  const [featureSourceMode, setFeatureSourceMode] = useState<string>('live_preview');
  const [featureRecordsCount, setFeatureRecordsCount] = useState<number>(0);

  const [selectedPredictionId, setSelectedPredictionId] = useState<string | null>(null);
  const [predictionDetail, setPredictionDetail] = useState<PredictionDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);

  // Filters
  const [clsFilter, setClsFilter] = useState<string>('');
  const [revFilter, setRevFilter] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [corrFilter, setCorrFilter] = useState<string>('');
  const [featureGroupFilter, setFeatureGroupFilter] = useState<string>('');

  // Training configuration (explicit confirmation required)
  const [contamination, setContamination] = useState<number>(0.05);
  const [nEstimators, setNEstimators] = useState<number>(100);
  const [randomState, setRandomState] = useState<number>(42);
  const [confirmTraining, setConfirmTraining] = useState<boolean>(false);
  const [trainingBusy, setTrainingBusy] = useState<boolean>(false);

  // Prediction configuration
  const [predictModelId, setPredictModelId] = useState<string>('');
  const [highThreshold, setHighThreshold] = useState<number>(0.62);
  const [unusualThreshold, setUnusualThreshold] = useState<number>(0.54);
  const [minCoverage, setMinCoverage] = useState<number>(0.35);
  const [useModelOffset, setUseModelOffset] = useState<boolean>(true);
  const [predictBusy, setPredictBusy] = useState<boolean>(false);

  // Review form state
  const [reviewStatus, setReviewStatus] = useState<string>('under_review');
  const [reviewerName, setReviewerName] = useState<string>('investigator');
  const [reviewReason, setReviewReason] = useState<string>('');
  const [reviewBusy, setReviewBusy] = useState<boolean>(false);

  const [loading, setLoading] = useState<boolean>(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerSuccess, setBannerSuccess] = useState<string | null>(null);

  const loadInvestigations = useCallback(async () => {
    try {
      const res = await fetch('/api/investigations');
      if (!res.ok) return;
      const data = await res.json();
      const list: InvestigationOption[] = Array.isArray(data.investigations)
        ? data.investigations
        : [];
      setInvestigations(list);
      if (list.length > 0 && !selectedInvId) {
        setSelectedInvId(list[0].investigation_id);
      }
    } catch {
      // Handled gracefully in empty state
    }
  }, [selectedInvId]);

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  const loadAllForInvestigation = useCallback(
    async (invId: string, runIdOverride?: string) => {
      if (!invId) return;
      setLoading(true);
      setBannerError(null);
      try {
        const runParam = runIdOverride ? `&run_id=${encodeURIComponent(runIdOverride)}` : '';
        const [sumRes, modRes, allModRes, runsRes, featRes, corrRes] = await Promise.all([
          fetch(`/api/ml-analysis/summary?investigation_id=${encodeURIComponent(invId)}${runParam}`),
          fetch(`/api/ml-analysis/models?investigation_id=${encodeURIComponent(invId)}`),
          fetch(
            `/api/ml-analysis/models?investigation_id=${encodeURIComponent(invId)}&include_all_compatible=true`
          ),
          fetch(`/api/ml-analysis/runs?investigation_id=${encodeURIComponent(invId)}&limit=30`),
          fetch(`/api/ml-analysis/features?investigation_id=${encodeURIComponent(invId)}${runParam}`),
          fetch(
            `/api/ml-analysis/correlations?investigation_id=${encodeURIComponent(invId)}${runParam}&limit=250`
          ),
        ]);

        const sumJson = (await sumRes.json()) as MLSummaryResponse & { error?: string };
        if (!sumRes.ok) {
          throw new Error(sumJson.error || 'Failed to load ML analysis summary.');
        }
        setSummary(sumJson);

        const modJson = await modRes.json();
        setModels(Array.isArray(modJson.models) ? modJson.models : []);

        const allModJson = await allModRes.json();
        setAllModels(Array.isArray(allModJson.models) ? allModJson.models : []);

        const runsJson = await runsRes.json();
        setRuns(Array.isArray(runsJson.runs) ? runsJson.runs : []);

        const featJson = await featRes.json();
        setFeatureStats(Array.isArray(featJson.feature_stats) ? featJson.feature_stats : []);
        setFeatureSourceMode(typeof featJson.source_mode === 'string' ? featJson.source_mode : 'live_preview');
        setFeatureRecordsCount(Number(featJson.records_inspected || 0));

        const corrJson = await corrRes.json();
        setCorrelations(Array.isArray(corrJson.correlations) ? corrJson.correlations : []);
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : 'Failed to load ML analysis data.');
      } finally {
        setLoading(false);
      }
    },
    []
  );

  const loadPredictions = useCallback(async () => {
    if (!selectedInvId) return;
    try {
      const qs = new URLSearchParams({
        investigation_id: selectedInvId,
        limit: '300',
      });
      if (selectedRunId) qs.set('run_id', selectedRunId);
      if (clsFilter) qs.set('classification', clsFilter);
      if (revFilter) qs.set('review_status', revFilter);
      if (searchQuery.trim()) qs.set('search', searchQuery.trim());

      const res = await fetch(`/api/ml-analysis/predictions?${qs.toString()}`);
      const data = await res.json();
      if (res.ok) {
        setPredictions(Array.isArray(data.predictions) ? data.predictions : []);
      }
    } catch {
      // Keep prior predictions on transient error
    }
  }, [selectedInvId, selectedRunId, clsFilter, revFilter, searchQuery]);

  useEffect(() => {
    if (selectedInvId) {
      setSelectedRunId('');
      setSelectedPredictionId(null);
      setPredictionDetail(null);
      setPredictModelId('');
      void loadAllForInvestigation(selectedInvId);
    }
  }, [selectedInvId, loadAllForInvestigation]);

  useEffect(() => {
    if (selectedInvId) {
      void loadPredictions();
    }
  }, [selectedInvId, selectedRunId, clsFilter, revFilter, searchQuery, loadPredictions]);

  const loadPredictionDetail = useCallback(
    async (predictionId: string) => {
      setSelectedPredictionId(predictionId);
      setDetailLoading(true);
      try {
        const res = await fetch(
          `/api/ml-analysis/predictions/${encodeURIComponent(predictionId)}?investigation_id=${encodeURIComponent(selectedInvId)}`
        );
        const data = (await res.json()) as PredictionDetailResponse & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || 'Failed to load anomaly explanation.');
        }
        setPredictionDetail(data);
        setReviewStatus(data.prediction.review_status || 'under_review');
        setReviewReason(data.prediction.reviewer_notes || '');
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : 'Failed to load prediction details.');
      } finally {
        setDetailLoading(false);
      }
    },
    [selectedInvId]
  );

  const handleTrainModel = async () => {
    if (!selectedInvId) return;
    setBannerError(null);
    setBannerSuccess(null);
    if (!confirmTraining) {
      setBannerError(
        'Explicit investigator confirmation is required before training an Isolation Forest model.'
      );
      return;
    }
    setTrainingBusy(true);
    try {
      const res = await fetch('/api/ml-analysis/train', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedInvId,
          contamination,
          n_estimators: nEstimators,
          random_state: randomState,
          max_samples: 'auto',
          confirm_training: true,
          actor: reviewerName || 'investigator',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Model training failed.');
      }
      setConfirmTraining(false);
      setBannerSuccess(
        `Trained model ${data.model.model_id} (${data.model.model_version}, backend: ${data.model.backend}) on ${data.model.training_sample_count} normalized temporal records.`
      );
      await loadAllForInvestigation(selectedInvId);
      onDataMutated();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Model training failed.');
    } finally {
      setTrainingBusy(false);
    }
  };

  const handleRunPrediction = async () => {
    if (!selectedInvId) return;
    setBannerError(null);
    setBannerSuccess(null);
    setPredictBusy(true);
    try {
      const res = await fetch('/api/ml-analysis/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          investigation_id: selectedInvId,
          model_id: predictModelId || undefined,
          high_anomaly_threshold: highThreshold,
          unusual_threshold: unusualThreshold,
          min_feature_coverage: minCoverage,
          use_model_offset: useModelOffset,
          actor: reviewerName || 'investigator',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Prediction run failed.');
      }
      setSelectedRunId(data.run.run_id);
      setBannerSuccess(
        `Prediction run ${data.run.run_id} completed: ${data.predictions_count} records evaluated, ${data.anomalies_detected} unusual/high anomaly indicator(s), ${data.correlations_count} cross-module correlation(s).`
      );
      await loadAllForInvestigation(selectedInvId, data.run.run_id);
      await loadPredictions();
      setActiveTab('predictions');
      onDataMutated();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Prediction execution failed.');
    } finally {
      setPredictBusy(false);
    }
  };

  const handleSubmitReview = async () => {
    if (!selectedPredictionId) return;
    setBannerError(null);
    setBannerSuccess(null);
    setReviewBusy(true);
    try {
      const res = await fetch(
        `/api/ml-analysis/predictions/${encodeURIComponent(selectedPredictionId)}/review`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            investigation_id: selectedInvId,
            review_status: reviewStatus,
            reason: reviewReason,
            reviewer: reviewerName || 'investigator',
          }),
        }
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to save investigator review.');
      }
      setBannerSuccess(`Updated review status for ${selectedPredictionId} to ${reviewStatus}.`);
      await loadPredictionDetail(selectedPredictionId);
      await loadPredictions();
      await loadAllForInvestigation(selectedInvId, selectedRunId || undefined);
      onDataMutated();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : 'Review update failed.');
    } finally {
      setReviewBusy(false);
    }
  };

  const predictionRuns = useMemo(
    () => runs.filter((r) => r.run_type === 'prediction'),
    [runs]
  );

  const filteredCorrelations = useMemo(() => {
    if (!corrFilter) return correlations;
    return correlations.filter((c) => c.correlation_type === corrFilter);
  }, [correlations, corrFilter]);

  const filteredFeatures = useMemo(() => {
    if (!featureGroupFilter) return featureStats;
    return featureStats.filter((f) => f.group === featureGroupFilter);
  }, [featureStats, featureGroupFilter]);

  const featureGroups = useMemo(
    () => Array.from(new Set(featureStats.map((f) => f.group))),
    [featureStats]
  );

  const histogramMax = useMemo(() => {
    const counts = (summary?.score_histogram ?? []).map((b) => b.count);
    return Math.max(1, ...counts);
  }, [summary]);

  const clsLabels = summary?.classification_labels ?? {};
  const corrLabels = summary?.correlation_labels ?? {};
  const revLabels = summary?.review_status_labels ?? {};

  return (
    <div className="space-y-6">
      {/* Header & Investigation Context */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="text-xs font-mono text-blue-400">
            Phase 8 · Unsupervised Temporal ML Anomaly Detection
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Isolation Forest Temporal Anomaly Detection
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Explicitly authorized unsupervised Isolation Forest scoring across normalized Phase 4–7
            temporal features with analytical baseline explanations and independent cross-module correlation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Select Investigation"
            value={selectedInvId}
            onChange={(e) => setSelectedInvId(e.target.value)}
            className="h-9 px-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-blue-500"
          >
            {investigations.length === 0 ? (
              <option value="">No investigations found</option>
            ) : (
              investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.investigation_id} — {inv.case_title}
                </option>
              ))
            )}
          </select>

          {predictionRuns.length > 0 && (
            <select
              aria-label="Select Prediction Run"
              value={selectedRunId}
              onChange={(e) => {
                setSelectedRunId(e.target.value);
                void loadAllForInvestigation(selectedInvId, e.target.value || undefined);
              }}
              className="h-9 px-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500"
            >
              <option value="">Latest Prediction Run</option>
              {predictionRuns.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {r.run_id} ({r.model_version} · {r.anomalies_detected}/{r.records_analyzed})
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={() => void loadAllForInvestigation(selectedInvId, selectedRunId || undefined)}
            disabled={!selectedInvId || loading}
            className="h-9 px-3 rounded-md border border-slate-700 bg-[#111B2E] hover:bg-slate-800 text-xs font-medium text-slate-200 flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </section>

      {/* Forensic Methodology Guardrail Banner */}
      <section className="rounded-lg border border-slate-800 bg-[#111B2E] px-4 py-3 flex items-start gap-3 text-xs text-slate-300">
        <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-1 leading-relaxed">
          <span className="font-semibold text-slate-100">Forensic Interpretability Notice: </span>
          Isolation Forest anomaly scores (<span className="font-mono text-slate-200">[0.00, 1.00]</span>,
          higher = shorter isolation path) measure statistical rarity relative to the training baseline.
          They are <strong className="text-slate-100">not probabilities</strong>, carry no fabricated
          confidence percentage, and <strong className="text-slate-100">never prove malicious tampering</strong>.
          Phase 4 observed timestamps remain strictly immutable.
        </div>
      </section>

      {bannerError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          <span>{bannerError}</span>
        </div>
      )}

      {bannerSuccess && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200 flex items-start gap-2.5">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>{bannerSuccess}</span>
        </div>
      )}

      {/* KPI Summary Strip */}
      <section className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {[
          {
            label: 'Active Model',
            value: summary?.active_model ? summary.active_model.model_version : 'Untrained',
            sub: summary?.active_model ? summary.active_model.backend : 'Explicit training required',
          },
          {
            label: 'Normalized Events',
            value: String(summary?.forensic_events_available ?? 0),
            sub: 'Phase 4 immutable input',
          },
          {
            label: 'Records Scored',
            value: String(summary?.latest_prediction_run?.records_analyzed ?? 0),
            sub: summary?.latest_prediction_run?.run_id ?? 'No prediction run',
          },
          {
            label: 'High / Unusual',
            value: `${summary?.classification_counts?.high_anomaly_score ?? 0} / ${summary?.classification_counts?.unusual_pattern ?? 0}`,
            sub: 'Advisory indicators',
          },
          {
            label: 'Avg Feature Coverage',
            value: `${Math.round((summary?.average_feature_coverage ?? 0) * 100)}%`,
            sub: `${summary?.feature_catalog_count ?? 27} catalog features`,
          },
          {
            label: 'Cross-Module Links',
            value: String(summary?.latest_prediction_run?.correlations_count ?? 0),
            sub: 'ML vs. Phase 5–7',
          },
        ].map((kpi) => (
          <div
            key={kpi.label}
            className="rounded-lg border border-slate-800 bg-[#111B2E] px-4 py-3.5 space-y-1"
          >
            <div className="text-[11px] font-medium text-slate-400">{kpi.label}</div>
            <div className="text-lg font-semibold font-mono text-slate-50 tabular-nums truncate">
              {kpi.value}
            </div>
            <div className="text-[11px] text-slate-500 font-mono truncate">{kpi.sub}</div>
          </div>
        ))}
      </section>

      {/* Section Navigation Tabs */}
      <div className="border-b border-slate-800 flex flex-wrap gap-1">
        {(
          [
            { key: 'overview', label: 'A. Model Dashboard', icon: Cpu },
            { key: 'train_predict', label: 'C. Train & Predict', icon: Sliders },
            { key: 'predictions', label: 'D & E. Anomalies & Explainability', icon: Sparkles },
            { key: 'correlations', label: 'F. Cross-Module Correlation', icon: GitCompare },
            { key: 'features', label: 'B. Feature Explorer', icon: Layers },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.key;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => setActiveTab(tab.key)}
              className={`px-4 py-2.5 text-xs font-medium flex items-center gap-2 border-b-2 transition-colors ${
                isActive
                  ? 'border-blue-500 text-slate-50 bg-[#111B2E]/60'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB A: MODEL DASHBOARD & SCORE DISTRIBUTION */}
      {activeTab === 'overview' && (
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Score Distribution SVG Chart */}
          <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">
                Anomaly Score Distribution (Isolation Index [0.0 – 1.0])
              </h2>
              <span className="text-[11px] font-mono text-slate-400">
                Higher score = shorter isolation path
              </span>
            </div>
            <div className="p-5">
              {summary?.score_histogram && summary.score_histogram.some((b) => b.count > 0) ? (
                <div className="space-y-3">
                  <svg
                    viewBox="0 0 560 210"
                    className="w-full h-52"
                    role="img"
                    aria-label="Isolation Forest anomaly score histogram"
                  >
                    {/* Horizontal gridlines */}
                    {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                      const y = 175 - frac * 145;
                      return (
                        <g key={frac}>
                          <line
                            x1={42}
                            y1={y}
                            x2={540}
                            y2={y}
                            stroke="#1E293B"
                            strokeWidth="1"
                          />
                          <text
                            x={36}
                            y={y + 4}
                            textAnchor="end"
                            fill="#64748B"
                            fontSize="10"
                            fontFamily="monospace"
                          >
                            {Math.round(frac * histogramMax)}
                          </text>
                        </g>
                      );
                    })}

                    {/* Bars */}
                    {summary.score_histogram.map((bin, idx) => {
                      const barW = 42;
                      const gap = 7;
                      const x = 48 + idx * (barW + gap);
                      const barH = (bin.count / histogramMax) * 145;
                      const y = 175 - barH;
                      const fill =
                        bin.bin_start >= 0.6
                          ? '#F43F5E'
                          : bin.bin_start >= 0.5
                            ? '#F59E0B'
                            : '#3B82F6';
                      return (
                        <g key={bin.bin_start}>
                          <rect
                            x={x}
                            y={y}
                            width={barW}
                            height={Math.max(bin.count > 0 ? 3 : 0, barH)}
                            rx={2}
                            fill={fill}
                            fillOpacity={0.85}
                          />
                          {bin.count > 0 && (
                            <text
                              x={x + barW / 2}
                              y={y - 5}
                              textAnchor="middle"
                              fill="#E2E8F0"
                              fontSize="10"
                              fontFamily="monospace"
                            >
                              {bin.count}
                            </text>
                          )}
                          <text
                            x={x + barW / 2}
                            y={192}
                            textAnchor="middle"
                            fill="#94A3B8"
                            fontSize="9"
                            fontFamily="monospace"
                          >
                            {bin.bin_start.toFixed(1)}
                          </text>
                        </g>
                      );
                    })}

                    {/* Threshold guide lines */}
                    <line
                      x1={48 + unusualThreshold * 490}
                      y1={24}
                      x2={48 + unusualThreshold * 490}
                      y2={175}
                      stroke="#F59E0B"
                      strokeDasharray="4 3"
                      strokeWidth="1.2"
                    />
                    <line
                      x1={48 + highThreshold * 490}
                      y1={24}
                      x2={48 + highThreshold * 490}
                      y2={175}
                      stroke="#F43F5E"
                      strokeDasharray="4 3"
                      strokeWidth="1.2"
                    />
                  </svg>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                    <span>Blue: &lt; 0.50 · Amber: 0.50–0.59 · Rose: &gt;= 0.60</span>
                    <span>
                      Dashed guides: Unusual ({unusualThreshold.toFixed(2)}) · High ({highThreshold.toFixed(2)})
                    </span>
                  </div>
                </div>
              ) : (
                <div className="py-10 text-center space-y-3">
                  <p className="text-sm text-slate-400">
                    No Isolation Forest prediction run has been executed for this investigation yet.
                  </p>
                  <div className="flex justify-center gap-3">
                    <button
                      type="button"
                      onClick={() => setActiveTab('train_predict')}
                      className="px-3.5 py-2 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white transition-colors"
                    >
                      Configure & Authorize Training
                    </button>
                    {(summary?.forensic_events_available ?? 0) === 0 && (
                      <button
                        type="button"
                        onClick={onNavigateToExtraction}
                        className="px-3.5 py-2 rounded-md border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors"
                      >
                        Go to Phase 4 Extraction
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Active Model & Classification Summary */}
          <div className="lg:col-span-5 space-y-6">
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Active Model Metadata</h2>
                <span className="text-[11px] font-mono text-slate-400">JSON SHA-256 Verified</span>
              </div>
              {summary?.active_model ? (
                <dl className="divide-y divide-slate-800/70 text-xs">
                  {[
                    ['Model ID', summary.active_model.model_id],
                    ['Version / Status', `${summary.active_model.model_version} · ${summary.active_model.status}`],
                    ['ML Engine Backend', summary.active_model.backend],
                    ['Feature Schema', `${summary.active_model.feature_schema_version} (${summary.active_model.feature_count} features)`],
                    ['Training Samples', String(summary.active_model.training_sample_count)],
                    ['Artifact SHA-256', `${summary.active_model.artifact_sha256.slice(0, 24)}…`],
                    ['Trained At (UTC)', summary.active_model.created_at],
                  ].map(([k, v]) => (
                    <div key={k} className="px-5 py-2.5 flex items-center justify-between gap-4">
                      <dt className="text-slate-400">{k}</dt>
                      <dd className="font-mono text-slate-200 text-right truncate">{v}</dd>
                    </div>
                  ))}
                </dl>
              ) : (
                <div className="p-5 text-xs text-slate-400 leading-relaxed">
                  No trained model exists for this investigation. Automatic background training is
                  disabled by forensic policy — authorize training explicitly under{' '}
                  <strong className="text-slate-200">C. Train & Predict</strong>.
                </div>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800">
                <h2 className="text-sm font-semibold text-slate-100">Classification Breakdown</h2>
              </div>
              <dl className="divide-y divide-slate-800/70 text-xs">
                {Object.entries(summary?.classification_counts ?? {}).map(([cls, count]) => (
                  <div key={cls} className="px-5 py-2.5 flex items-center justify-between">
                    <dt className={CLASSIFICATION_STYLES[cls] ?? 'text-slate-300'}>
                      {clsLabels[cls] ?? cls}
                    </dt>
                    <dd className="font-mono text-slate-100 tabular-nums">{count}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </section>
      )}

      {/* TAB C: MODEL TRAINING & PREDICTION */}
      {activeTab === 'train_predict' && (
        <section className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Explicit Model Training Card */}
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-slate-100">
                  Train Unsupervised Isolation Forest Model
                </h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Fits an unsupervised Isolation Forest strictly on observed Phase 4–6 temporal features
                  for <span className="font-mono text-slate-200">{selectedInvId || '—'}</span>. Phase 7
                  detection labels and case metadata are never used as training inputs.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <label className="space-y-1 block">
                  <span className="text-slate-400">Contamination (0.01–0.50)</span>
                  <input
                    type="number"
                    min={0.01}
                    max={0.5}
                    step={0.01}
                    value={contamination}
                    onChange={(e) => setContamination(Number(e.target.value))}
                    className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1 block">
                  <span className="text-slate-400">Trees (n_estimators)</span>
                  <input
                    type="number"
                    min={10}
                    max={500}
                    step={10}
                    value={nEstimators}
                    onChange={(e) => setNEstimators(Number(e.target.value))}
                    className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1 block">
                  <span className="text-slate-400">Random Seed</span>
                  <input
                    type="number"
                    step={1}
                    value={randomState}
                    onChange={(e) => setRandomState(Number(e.target.value))}
                    className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                  />
                </label>
              </div>

              <label className="flex items-start gap-2.5 p-3 rounded-md bg-[#0A1120] border border-slate-800 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={confirmTraining}
                  onChange={(e) => setConfirmTraining(e.target.checked)}
                  className="mt-0.5 accent-blue-500"
                />
                <span>
                  I explicitly authorize training a new unsupervised Isolation Forest model on this
                  investigation&apos;s observed temporal features and understand that model outputs are
                  advisory indicators only.
                </span>
              </label>

              <button
                type="button"
                onClick={() => void handleTrainModel()}
                disabled={!selectedInvId || !confirmTraining || trainingBusy}
                className="w-full h-9 px-4 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white flex items-center justify-center gap-2 transition-colors"
              >
                <Cpu className="w-3.5 h-3.5" />
                {trainingBusy ? 'Training Isolation Forest…' : 'Authorize & Train Model'}
              </button>
            </div>

            {/* Prediction Execution Card */}
            <div className="rounded-lg border border-slate-800 bg-[#111B2E] p-5 space-y-4">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-slate-100">
                  Run Anomaly Scoring, Explainability & Correlation
                </h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Loads a SHA-256-verified JSON model artifact (active case model or compatible
                  cross-investigation model), scores records with coverage safeguards, builds 8-part
                  explanations, and correlates against Phase 5–7 artifacts.
                </p>
              </div>

              <label className="space-y-1 block text-xs">
                <span className="text-slate-400">Model Selection (supports compatible cross-case reuse)</span>
                <select
                  value={predictModelId}
                  onChange={(e) => setPredictModelId(e.target.value)}
                  className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                >
                  <option value="">Active Model for {selectedInvId || 'Current Case'}</option>
                  {allModels.map((m) => (
                    <option key={m.model_id} value={m.model_id}>
                      {m.model_id} ({m.investigation_id} · {m.model_version} · {m.backend})
                    </option>
                  ))}
                </select>
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                <label className="space-y-1 block">
                  <span className="text-slate-400">Unusual Threshold</span>
                  <input
                    type="number"
                    min={0.1}
                    max={0.95}
                    step={0.02}
                    value={unusualThreshold}
                    onChange={(e) => setUnusualThreshold(Number(e.target.value))}
                    className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1 block">
                  <span className="text-slate-400">High Threshold</span>
                  <input
                    type="number"
                    min={0.1}
                    max={0.99}
                    step={0.02}
                    value={highThreshold}
                    onChange={(e) => setHighThreshold(Number(e.target.value))}
                    className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1 block">
                  <span className="text-slate-400">Min Coverage (0–1)</span>
                  <input
                    type="number"
                    min={0}
                    max={1}
                    step={0.05}
                    value={minCoverage}
                    onChange={(e) => setMinCoverage(Number(e.target.value))}
                    className="w-full h-9 px-2.5 rounded-md bg-[#0A1120] border border-slate-700 font-mono text-slate-100"
                  />
                </label>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={useModelOffset}
                  onChange={(e) => setUseModelOffset(e.target.checked)}
                  className="accent-blue-500"
                />
                <span>Use contamination-calibrated model decision offset for unusual boundary</span>
              </label>

              <button
                type="button"
                onClick={() => void handleRunPrediction()}
                disabled={!selectedInvId || predictBusy || (!summary?.active_model && !predictModelId)}
                className="w-full h-9 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-medium text-white flex items-center justify-center gap-2 transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                {predictBusy ? 'Scoring & Explaining Records…' : 'Run Anomaly Detection'}
              </button>
            </div>
          </div>

          {/* Model Version Registry */}
          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Trained Model Registry ({models.length})</h2>
              <span className="text-[11px] font-mono text-slate-400">
                Strict JSON serialization · Zero pickle deserialization
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Model ID</th>
                    <th className="py-2.5 px-4 font-medium">Version</th>
                    <th className="py-2.5 px-4 font-medium">Backend</th>
                    <th className="py-2.5 px-4 font-medium text-right">Samples</th>
                    <th className="py-2.5 px-4 font-medium text-right">Features</th>
                    <th className="py-2.5 px-4 font-medium">SHA-256 Digest</th>
                    <th className="py-2.5 px-4 font-medium text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {models.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-6 px-4 text-center text-slate-400">
                        No trained models recorded for this investigation.
                      </td>
                    </tr>
                  ) : (
                    models.map((m) => (
                      <tr key={m.model_id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 px-4 font-mono text-slate-100">{m.model_id}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-300">{m.model_version}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-300">{m.backend}</td>
                        <td className="py-2.5 px-4 font-mono text-right tabular-nums text-slate-200">
                          {m.training_sample_count}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-right tabular-nums text-slate-200">
                          {m.feature_count}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-400">
                          {m.artifact_sha256.slice(0, 16)}…
                        </td>
                        <td
                          className={`py-2.5 px-4 font-mono text-right ${
                            m.is_active ? 'text-emerald-400' : 'text-slate-500'
                          }`}
                        >
                          {m.is_active ? 'Active' : m.status}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* TAB D & E: ANOMALY RESULTS, 8-PART EXPLAINABILITY & INVESTIGATOR REVIEW */}
      {activeTab === 'predictions' && (
        <section className="space-y-6">
          {/* Filters Bar */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by object name, artifact, record key, or ID…"
                className="w-full h-9 pl-8 pr-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
            <select
              aria-label="Filter by Classification"
              value={clsFilter}
              onChange={(e) => setClsFilter(e.target.value)}
              className="h-9 px-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Classifications</option>
              {Object.entries(clsLabels).map(([k, lbl]) => (
                <option key={k} value={k}>
                  {lbl}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by Review Status"
              value={revFilter}
              onChange={(e) => setRevFilter(e.target.value)}
              className="h-9 px-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Review States</option>
              {Object.entries(revLabels).map(([k, lbl]) => (
                <option key={k} value={k}>
                  {lbl}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            {/* Ranked Predictions Table */}
            <div className="xl:col-span-7 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">
                  Ranked Temporal Predictions ({predictions.length})
                </h2>
                <span className="text-[11px] font-mono text-slate-400">
                  Click a row to inspect 8-part explanation & review
                </span>
              </div>
              <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-[#111B2E] border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2.5 px-3 font-medium w-12">Rank</th>
                      <th className="py-2.5 px-3 font-medium">Object / Artifact</th>
                      <th className="py-2.5 px-3 font-medium">Observed UTC</th>
                      <th className="py-2.5 px-3 font-medium text-right">Score</th>
                      <th className="py-2.5 px-3 font-medium">Classification</th>
                      <th className="py-2.5 px-3 font-medium text-right">Cov.</th>
                      <th className="py-2.5 px-3 font-medium">Review</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {predictions.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-8 px-4 text-center text-slate-400">
                          No predictions match the active filters.
                        </td>
                      </tr>
                    ) : (
                      predictions.map((p) => {
                        const isSelected = p.prediction_id === selectedPredictionId;
                        return (
                          <tr
                            key={p.prediction_id}
                            onClick={() => void loadPredictionDetail(p.prediction_id)}
                            className={`cursor-pointer transition-colors ${
                              isSelected ? 'bg-blue-950/40' : 'hover:bg-slate-800/40'
                            }`}
                          >
                            <td className="py-2.5 px-3 font-mono tabular-nums text-slate-400">
                              {p.anomaly_rank !== null ? `#${p.anomaly_rank}` : '—'}
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-mono text-slate-100 truncate max-w-[180px]">
                                {p.object_name || p.record_key}
                              </div>
                              <div className="text-[11px] font-mono text-slate-500">
                                {p.source_artifact} · {p.prediction_id}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                              {p.observed_timestamp_utc || '—'}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-100">
                              {p.anomaly_score !== null ? p.anomaly_score.toFixed(4) : 'Withheld'}
                            </td>
                            <td
                              className={`py-2.5 px-3 font-mono text-[11px] ${
                                CLASSIFICATION_STYLES[p.anomaly_classification] ?? 'text-slate-300'
                              }`}
                            >
                              {clsLabels[p.anomaly_classification] ?? p.anomaly_classification}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-400">
                              {Math.round(p.feature_coverage_ratio * 100)}%
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300">
                              {revLabels[p.review_status] ?? p.review_status}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Explainability & Investigator Review Panel */}
            <div className="xl:col-span-5 rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">
                  Explainability & Investigator Review
                </h2>
                {predictionDetail && (
                  <span className="text-[11px] font-mono text-blue-400">
                    {predictionDetail.prediction.prediction_id}
                  </span>
                )}
              </div>

              <div className="p-5 space-y-5 max-h-[600px] overflow-y-auto text-xs">
                {detailLoading ? (
                  <p className="text-slate-400">Loading analytical explanation…</p>
                ) : !predictionDetail ? (
                  <p className="text-slate-400 leading-relaxed">
                    Select any ranked prediction row on the left to inspect its 8-section forensic
                    explanation, baseline deviation comparison, local perturbation sensitivity proxies,
                    and submit an auditable investigator review decision.
                  </p>
                ) : (
                  <>
                    {/* Score Summary Strip */}
                    <div className="grid grid-cols-3 gap-2 p-3 rounded-md bg-[#0A1120] border border-slate-800 font-mono">
                      <div>
                        <div className="text-[10px] text-slate-500">Anomaly Score</div>
                        <div className="text-sm text-slate-100 tabular-nums">
                          {predictionDetail.prediction.anomaly_score !== null
                            ? predictionDetail.prediction.anomaly_score.toFixed(4)
                            : 'Withheld'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Decision Score</div>
                        <div className="text-sm text-slate-100 tabular-nums">
                          {predictionDetail.prediction.raw_decision_score !== null
                            ? predictionDetail.prediction.raw_decision_score.toFixed(4)
                            : '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] text-slate-500">Coverage</div>
                        <div className="text-sm text-slate-100 tabular-nums">
                          {Math.round(predictionDetail.prediction.feature_coverage_ratio * 100)}%
                        </div>
                      </div>
                    </div>

                    {/* Local Perturbation Sensitivity Bars */}
                    {predictionDetail.explanation &&
                      predictionDetail.explanation.perturbation_sensitivity.length > 0 && (
                        <div className="space-y-2">
                          <div className="flex items-center justify-between">
                            <h3 className="font-semibold text-slate-200">
                              Local Perturbation Sensitivity (Analytical Proxy)
                            </h3>
                            <span className="text-[10px] font-mono text-slate-500">
                              Δs on median replacement
                            </span>
                          </div>
                          <div className="space-y-1.5">
                            {predictionDetail.explanation.perturbation_sensitivity
                              .slice(0, 6)
                              .map((item) => {
                                const delta =
                                  item.perturbation_delta ??
                                  item.score_delta_on_median_replacement ??
                                  0;
                                const pct = Math.min(100, Math.abs(delta) * 500);
                                return (
                                  <div key={item.feature} className="space-y-0.5">
                                    <div className="flex items-center justify-between font-mono text-[11px]">
                                      <span className="text-slate-300 truncate max-w-[65%]">
                                        {item.label || item.feature}
                                      </span>
                                      <span
                                        className={
                                          delta > 0 ? 'text-rose-400 tabular-nums' : 'text-slate-400 tabular-nums'
                                        }
                                      >
                                        {delta >= 0 ? `+${delta.toFixed(4)}` : delta.toFixed(4)}
                                      </span>
                                    </div>
                                    <div className="h-1.5 rounded-sm bg-slate-800 overflow-hidden">
                                      <div
                                        className={`h-full ${
                                          delta > 0 ? 'bg-rose-500' : 'bg-blue-500'
                                        }`}
                                        style={{ width: `${Math.max(4, pct)}%` }}
                                      />
                                    </div>
                                  </div>
                                );
                              })}
                          </div>
                        </div>
                      )}

                    {/* 8-Section Structured Forensic Explanation */}
                    {predictionDetail.explanation?.explanation && (
                      <div className="space-y-3 border-t border-slate-800 pt-4">
                        <h3 className="font-semibold text-slate-200">
                          Structured 8-Part Forensic Explanation
                        </h3>
                        {Object.entries(SECTION_TITLES).map(([secKey, title]) => {
                          const rawContent =
                            predictionDetail.explanation?.explanation?.[secKey];
                          if (!rawContent) return null;
                          const rendered =
                            typeof rawContent === 'string'
                              ? rawContent
                              : JSON.stringify(rawContent, null, 2);
                          return (
                            <div
                              key={secKey}
                              className="p-3 rounded-md bg-[#0A1120] border border-slate-800/80 space-y-1"
                            >
                              <div className="text-[11px] font-semibold text-blue-300">{title}</div>
                              {typeof rawContent === 'string' ? (
                                <p className="text-slate-300 leading-relaxed">{rendered}</p>
                              ) : (
                                <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all">
                                  {rendered}
                                </pre>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {/* Investigator Review Controls (Section G) */}
                    <div className="border-t border-slate-800 pt-4 space-y-3">
                      <h3 className="font-semibold text-slate-200">
                        Investigator Review Decision (Audited)
                      </h3>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <label className="space-y-1 block">
                          <span className="text-slate-400">Review Status</span>
                          <select
                            value={reviewStatus}
                            onChange={(e) => setReviewStatus(e.target.value)}
                            className="w-full h-8 px-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                          >
                            {Object.entries(revLabels).map(([k, lbl]) => (
                              <option key={k} value={k}>
                                {lbl}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label className="space-y-1 block">
                          <span className="text-slate-400">Reviewer</span>
                          <input
                            type="text"
                            value={reviewerName}
                            onChange={(e) => setReviewerName(e.target.value)}
                            className="w-full h-8 px-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100"
                          />
                        </label>
                      </div>
                      <label className="space-y-1 block">
                        <span className="text-slate-400">
                          Forensic Rationale (required for Accept / Reject)
                        </span>
                        <textarea
                          rows={2}
                          value={reviewReason}
                          onChange={(e) => setReviewReason(e.target.value)}
                          placeholder="Document corroborating evidence or benign explanation…"
                          className="w-full p-2 rounded-md bg-[#0A1120] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500"
                        />
                      </label>
                      <button
                        type="button"
                        onClick={() => void handleSubmitReview()}
                        disabled={reviewBusy}
                        className="w-full h-8 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white transition-colors"
                      >
                        {reviewBusy ? 'Saving Review…' : 'Save Audited Review Decision'}
                      </button>
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        </section>
      )}

      {/* TAB F: CROSS-MODULE FORENSIC CORRELATION */}
      {activeTab === 'correlations' && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-400 max-w-3xl">
              Compares Phase 8 Isolation Forest outputs side-by-side with deterministic Phase 7 NTFS
              findings, Phase 6 temporal boundaries, and Phase 5 time anchors. ML classifications and
              deterministic rule classifications are strictly kept separate and never auto-escalated.
            </p>
            <select
              aria-label="Filter Correlation Category"
              value={corrFilter}
              onChange={(e) => setCorrFilter(e.target.value)}
              className="h-9 px-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Correlation Categories</option>
              {Object.entries(corrLabels).map(([k, lbl]) => (
                <option key={k} value={k}>
                  {lbl}
                </option>
              ))}
            </select>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Category</th>
                    <th className="py-2.5 px-4 font-medium">ML Classification</th>
                    <th className="py-2.5 px-4 font-medium">Rule Classification</th>
                    <th className="py-2.5 px-4 font-medium text-right">Sources</th>
                    <th className="py-2.5 px-4 font-medium">Summary & Linked References</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredCorrelations.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-8 px-4 text-center text-slate-400">
                        No cross-module correlations recorded for this prediction run.
                      </td>
                    </tr>
                  ) : (
                    filteredCorrelations.map((c) => (
                      <tr key={c.correlation_id} className="hover:bg-slate-800/30 align-top">
                        <td
                          className={`py-3 px-4 font-mono whitespace-nowrap ${
                            CORRELATION_STYLES[c.correlation_type] ?? 'text-slate-300'
                          }`}
                        >
                          {corrLabels[c.correlation_type] ?? c.correlation_type}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap">
                          {clsLabels[c.ml_classification] ?? c.ml_classification}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                          {c.rule_classification}
                        </td>
                        <td className="py-3 px-4 font-mono text-right tabular-nums text-slate-200">
                          {c.independent_evidence_count}
                        </td>
                        <td className="py-3 px-4 space-y-1">
                          <p className="text-slate-200 leading-relaxed">{c.summary}</p>
                          <div className="text-[11px] font-mono text-slate-500">
                            {c.prediction_id ? `Prediction: ${c.prediction_id} · ` : ''}
                            Events: {c.related_event_ids.length} · Anchors: {c.related_anchor_ids.length} ·
                            Boundaries: {c.related_boundary_ids.length} · NTFS Findings:{' '}
                            {c.related_ntfs_finding_ids.length}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* TAB B: FEATURE EXPLORER */}
      {activeTab === 'features' && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-400">
              Schema <span className="font-mono text-slate-200">{summary?.feature_schema_version}</span> ·
              Inspected <span className="font-mono text-slate-200">{featureRecordsCount}</span> record(s) (
              <span className="font-mono text-slate-300">{featureSourceMode}</span>). Case IDs and Phase 7
              detection labels are structurally blocked from feature extraction.
            </div>
            <select
              aria-label="Filter Feature Group"
              value={featureGroupFilter}
              onChange={(e) => setFeatureGroupFilter(e.target.value)}
              className="h-9 px-3 rounded-md bg-[#111B2E] border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Feature Groups</option>
              {featureGroups.map((g) => (
                <option key={g} value={g}>
                  {g}
                </option>
              ))}
            </select>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#111B2E] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Feature</th>
                    <th className="py-2.5 px-4 font-medium">Group</th>
                    <th className="py-2.5 px-4 font-medium">Scaling</th>
                    <th className="py-2.5 px-4 font-medium text-right">Coverage</th>
                    <th className="py-2.5 px-4 font-medium text-right">Min</th>
                    <th className="py-2.5 px-4 font-medium text-right">Median</th>
                    <th className="py-2.5 px-4 font-medium text-right">Max</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredFeatures.map((f) => (
                    <tr key={f.name} className="hover:bg-slate-800/30">
                      <td className="py-2.5 px-4">
                        <div className="font-mono text-slate-100">{f.name}</div>
                        <div className="text-[11px] text-slate-400">{f.description}</div>
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">{f.group}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-400">{f.scaling}</td>
                      <td className="py-2.5 px-4 font-mono text-right tabular-nums text-slate-200">
                        {Math.round(f.coverage_ratio * 100)}%
                      </td>
                      <td className="py-2.5 px-4 font-mono text-right tabular-nums text-slate-400">
                        {f.min_value !== null ? f.min_value.toFixed(3) : '—'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-right tabular-nums text-slate-200">
                        {f.median_value !== null ? f.median_value.toFixed(3) : '—'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-right tabular-nums text-slate-400">
                        {f.max_value !== null ? f.max_value.toFixed(3) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
