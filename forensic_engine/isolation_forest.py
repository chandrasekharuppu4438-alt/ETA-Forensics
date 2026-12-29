"""Isolation Forest Temporal Anomaly Detection Model (Phase 8).

Implements an unsupervised Isolation Forest model with mixed-distribution
preprocessing, explicit missing-value indicators, reproducible seeding, schema
compatibility validation, and tamper-evident JSON artifact serialization.

Backend Transparency:
  - Uses `scikit-learn`'s `IsolationForest` natively whenever `scikit-learn`
    and `numpy` are installed in the Python environment.
  - Provides an exact Liu et al. (2008) pure-Python `IsolationForest` engine
    with identical `decision_function`, `score_samples`, `predict`, `offset_`,
    and `c(n)` average path-length math when running in a stdlib-only
    environment. The active backend is always recorded explicitly in model
    metadata (`"scikit-learn"` vs `"pure_python_liu2008"`).

Security & Forensic Integrity:
  - Models are NEVER serialized or loaded via `pickle` / `joblib`.
  - Model artifacts are stored exclusively as validated JSON (`*.etaml.json`)
    confined inside the application's trusted `ml_models_dir`, with a SHA-256
    digest verified on every load before deserialization.
  - Isolation Forest is strictly unsupervised: Phase 7 rule labels or ground-
    truth labels are never used as training targets.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from forensic_engine.evidence_hasher import ensure_confined_path
from forensic_engine.temporal_features import (
    DEFAULT_FEATURE_NAMES,
    FEATURE_CATALOG_BY_NAME,
    FEATURE_SCHEMA_VERSION,
    ExtractedFeatureRecord,
    validate_selected_features,
)

try:  # pragma: no cover - optional in stdlib-only containers
    import numpy as _np
    from sklearn.ensemble import IsolationForest as _SklearnIsolationForest

    SKLEARN_AVAILABLE = True
except ImportError:
    _np = None
    _SklearnIsolationForest = None
    SKLEARN_AVAILABLE = False

EULER_MASCHERONI = 0.5772156649015329
ARTIFACT_FORMAT_VERSION = "etaml-json-v1"
DISALLOWED_ARTIFACT_EXTENSIONS = frozenset({".pkl", ".pickle", ".joblib", ".dill", ".bin", ".pt"})


class ModelSecurityError(ValueError):
    """Raised when a model artifact violates confinement, format, or SHA-256 integrity checks."""


class ModelCompatibilityError(ValueError):
    """Raised when a model's feature schema does not match the target dataset."""


def _average_path_length(n: float) -> float:
    """Liu et al. (2008) c(n): average path length of unsuccessful BST search."""
    if n <= 1.0:
        return 0.0
    if n <= 2.0:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + EULER_MASCHERONI) - (2.0 * (n - 1.0) / n)


def _signed_log1p(val: float) -> float:
    if val >= 0.0:
        return math.log1p(val)
    return -math.log1p(-val)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * pct
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


@dataclass
class IsolationForestConfig:
    contamination: float = 0.05
    n_estimators: int = 100
    random_state: int = 42
    max_samples: Union[str, int] = "auto"
    max_features: float = 1.0

    def validate(self) -> None:
        if not (0.001 <= float(self.contamination) <= 0.5):
            raise ValueError("contamination must be between 0.001 and 0.5.")
        if not (10 <= int(self.n_estimators) <= 1000):
            raise ValueError("n_estimators must be between 10 and 1000.")
        if int(self.random_state) < 0:
            raise ValueError("random_state must be >= 0.")
        if isinstance(self.max_samples, str):
            if self.max_samples != "auto":
                raise ValueError("max_samples string value must be 'auto'.")
        elif isinstance(self.max_samples, int):
            if self.max_samples < 2:
                raise ValueError("max_samples integer must be >= 2.")
        else:
            raise ValueError("max_samples must be 'auto' or an integer >= 2.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "contamination": float(self.contamination),
            "n_estimators": int(self.n_estimators),
            "random_state": int(self.random_state),
            "max_samples": self.max_samples,
            "max_features": float(self.max_features),
        }


class ForensicFeaturePreprocessor:
    """Mixed-distribution preprocessor fitted strictly on training data.

    Preprocessing policy (explicitly documented, never blindly standardizing):
      - `none` (cyclic/bounded features such as hour_of_day, day_of_week, ratios,
        binary flags): retained in natural scale; missing values imputed with
        training median AND explicitly flagged via `<feature>__is_missing`.
      - `robust_iqr` (counts & rates): centered by training median and scaled by
        IQR (fallback to 1.4826 * MAD, then 1.0 if constant) so extreme bursts do
        not distort scaling.
      - `log1p_robust` (heavy-tailed durations & clock offsets spanning seconds to
        years): signed_log1p compression followed by Robust IQR scaling.
    """

    def __init__(self, feature_names: Sequence[str]) -> None:
        self.feature_names: List[str] = list(feature_names)
        self.medians: Dict[str, float] = {}
        self.scales: Dict[str, float] = {}
        self.scaling_strategies: Dict[str, str] = {}
        self.baseline_stats: Dict[str, Dict[str, Any]] = {}
        self.missing_indicator_features: List[str] = []
        self.augmented_feature_names: List[str] = []
        self.is_fitted: bool = False

    def fit(self, records: Sequence[ExtractedFeatureRecord]) -> "ForensicFeaturePreprocessor":
        self.medians = {}
        self.scales = {}
        self.scaling_strategies = {}
        self.baseline_stats = {}
        self.missing_indicator_features = []

        for fname in self.feature_names:
            fdef = FEATURE_CATALOG_BY_NAME[fname]
            strat = fdef.scaling_strategy
            self.scaling_strategies[fname] = strat

            raw_vals = sorted(
                float(r.raw_features[fname])
                for r in records
                if r.raw_features.get(fname) is not None
            )
            missing_count = len(records) - len(raw_vals)
            # Always attach explicit missingness indicator for features that can be missing
            # (or have any missing entries in training), preventing missing evidence from looking normal.
            if missing_count > 0 or strat in ("log1p_robust", "robust_iqr"):
                self.missing_indicator_features.append(fname)

            if not raw_vals:
                self.medians[fname] = 0.0
                self.scales[fname] = 1.0
                self.baseline_stats[fname] = {
                    "count": 0,
                    "missing_count": missing_count,
                    "min": None,
                    "p10": None,
                    "p25": None,
                    "median": None,
                    "p75": None,
                    "p90": None,
                    "max": None,
                    "mean": None,
                    "std": None,
                    "mad": None,
                    "iqr": None,
                    "all_missing_in_training": True,
                }
                continue

            transformed_vals = sorted(
                _signed_log1p(v) if strat == "log1p_robust" else v for v in raw_vals
            )
            t_med = _percentile(transformed_vals, 0.5)
            t_p25 = _percentile(transformed_vals, 0.25)
            t_p75 = _percentile(transformed_vals, 0.75)
            t_iqr = t_p75 - t_p25
            t_mad = _percentile(sorted(abs(v - t_med) for v in transformed_vals), 0.5)
            scale = t_iqr if t_iqr > 1e-9 else (1.4826 * t_mad if t_mad > 1e-9 else 1.0)

            self.medians[fname] = float(t_med)
            self.scales[fname] = float(scale if strat != "none" else 1.0)

            # Raw baseline statistics for forensic explainability
            r_mean = sum(raw_vals) / len(raw_vals)
            r_std = math.sqrt(sum((v - r_mean) ** 2 for v in raw_vals) / len(raw_vals))
            r_med = _percentile(raw_vals, 0.5)
            r_p25 = _percentile(raw_vals, 0.25)
            r_p75 = _percentile(raw_vals, 0.75)
            r_mad = _percentile(sorted(abs(v - r_med) for v in raw_vals), 0.5)
            self.baseline_stats[fname] = {
                "count": len(raw_vals),
                "missing_count": missing_count,
                "min": round(raw_vals[0], 6),
                "p10": round(_percentile(raw_vals, 0.10), 6),
                "p25": round(r_p25, 6),
                "median": round(r_med, 6),
                "p75": round(r_p75, 6),
                "p90": round(_percentile(raw_vals, 0.90), 6),
                "max": round(raw_vals[-1], 6),
                "mean": round(r_mean, 6),
                "std": round(r_std, 6),
                "mad": round(r_mad, 6),
                "iqr": round(r_p75 - r_p25, 6),
                "all_missing_in_training": False,
                # Keep compact sorted quantiles for empirical percentile lookup without storing raw PII
                "quantiles": [round(_percentile(raw_vals, q / 20.0), 6) for q in range(21)],
            }

        self.augmented_feature_names = list(self.feature_names) + [
            f"{fname}__is_missing" for fname in self.missing_indicator_features
        ]
        self.is_fitted = True
        return self

    def transform_single(self, raw_features: Dict[str, Optional[float]]) -> List[float]:
        if not self.is_fitted:
            raise RuntimeError("Preprocessor must be fitted before transform.")
        row: List[float] = []
        for fname in self.feature_names:
            val = raw_features.get(fname)
            strat = self.scaling_strategies[fname]
            if val is None:
                # Impute with transformed median; companion __is_missing indicator preserves missingness
                t_val = self.medians[fname]
            else:
                t_val = _signed_log1p(float(val)) if strat == "log1p_robust" else float(val)
            if strat == "none":
                row.append(float(t_val))
            else:
                row.append(float((t_val - self.medians[fname]) / self.scales[fname]))
        for fname in self.missing_indicator_features:
            row.append(1.0 if raw_features.get(fname) is None else 0.0)
        return row

    def transform(self, records: Sequence[ExtractedFeatureRecord]) -> List[List[float]]:
        return [self.transform_single(r.raw_features) for r in records]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feature_names": self.feature_names,
            "medians": self.medians,
            "scales": self.scales,
            "scaling_strategies": self.scaling_strategies,
            "missing_indicator_features": self.missing_indicator_features,
            "augmented_feature_names": self.augmented_feature_names,
            "baseline_stats": self.baseline_stats,
            "policy_note": (
                "Mixed-distribution preprocessing: bounded/cyclic/ratio features remain unscaled; "
                "counts/rates use Robust IQR scaling; heavy-tailed durations/offsets use signed_log1p + "
                "Robust IQR scaling. Missing values are explicitly represented via companion __is_missing "
                "indicator columns rather than treated as normal zeros."
            ),
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "ForensicFeaturePreprocessor":
        obj = cls(payload["feature_names"])
        obj.medians = {str(k): float(v) for k, v in payload["medians"].items()}
        obj.scales = {str(k): float(v) for k, v in payload["scales"].items()}
        obj.scaling_strategies = {str(k): str(v) for k, v in payload["scaling_strategies"].items()}
        obj.missing_indicator_features = [str(x) for x in payload["missing_indicator_features"]]
        obj.augmented_feature_names = [str(x) for x in payload["augmented_feature_names"]]
        obj.baseline_stats = dict(payload.get("baseline_stats") or {})
        obj.is_fitted = True
        return obj


def _build_pure_itree(
    matrix: Sequence[Sequence[float]],
    indices: List[int],
    depth: int,
    max_depth: int,
    rng: random.Random,
    n_features: int,
) -> Dict[str, Any]:
    """Builds one Liu et al. (2008) isolation tree as a JSON-serializable node dict."""
    n = len(indices)
    if depth >= max_depth or n <= 1:
        return {"leaf": True, "size": n}

    # Find features with non-zero variance in the subsample
    candidate_feats = list(range(n_features))
    rng.shuffle(candidate_feats)
    chosen_feat = -1
    min_v = 0.0
    max_v = 0.0
    for f in candidate_feats:
        col_vals = [matrix[i][f] for i in indices]
        lo = min(col_vals)
        hi = max(col_vals)
        if hi > lo + 1e-12:
            chosen_feat = f
            min_v = lo
            max_v = hi
            break

    if chosen_feat < 0:
        return {"leaf": True, "size": n}

    split_val = rng.uniform(min_v, max_v)
    left_idx = [i for i in indices if matrix[i][chosen_feat] < split_val]
    right_idx = [i for i in indices if matrix[i][chosen_feat] >= split_val]
    if not left_idx or not right_idx:
        return {"leaf": True, "size": n}

    return {
        "leaf": False,
        "f": chosen_feat,
        "t": split_val,
        "l": _build_pure_itree(matrix, left_idx, depth + 1, max_depth, rng, n_features),
        "r": _build_pure_itree(matrix, right_idx, depth + 1, max_depth, rng, n_features),
    }


def _path_length_pure_itree(node: Dict[str, Any], row: Sequence[float], depth: int = 0) -> float:
    curr = node
    d = depth
    while not curr["leaf"]:
        if row[curr["f"]] < curr["t"]:
            curr = curr["l"]
        else:
            curr = curr["r"]
        d += 1
    return float(d) + _average_path_length(float(curr["size"]))


def _export_sklearn_tree(estimator: Any) -> Dict[str, Any]:
    """Converts a fitted sklearn ExtraTreeRegressor (inside IsolationForest) to JSON node tree."""
    tree = estimator.tree_

    def _recurse(node_id: int) -> Dict[str, Any]:
        left_id = int(tree.children_left[node_id])
        right_id = int(tree.children_right[node_id])
        if left_id == right_id:  # leaf (-1 == -1)
            return {"leaf": True, "size": int(tree.n_node_samples[node_id])}
        return {
            "leaf": False,
            "f": int(tree.feature[node_id]),
            "t": float(tree.threshold[node_id]),
            "l": _recurse(left_id),
            "r": _recurse(right_id),
        }

    return _recurse(0)


@dataclass
class TemporalIsolationForestModel:
    """Unsupervised Isolation Forest model wrapper with safe JSON serialization."""

    model_id: str
    model_version: str
    feature_schema_version: str
    selected_features: List[str]
    config: IsolationForestConfig
    preprocessor: ForensicFeaturePreprocessor
    backend: str
    max_samples_fitted: int
    offset_: float
    trees: List[Dict[str, Any]]
    training_sample_count: int
    training_score_summary: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def train(
        cls,
        records: Sequence[ExtractedFeatureRecord],
        model_id: str,
        model_version: str,
        selected_features: Optional[Sequence[str]] = None,
        config: Optional[IsolationForestConfig] = None,
    ) -> "TemporalIsolationForestModel":
        """Fits an unsupervised Isolation Forest strictly on extracted feature records."""
        cfg = config or IsolationForestConfig()
        cfg.validate()
        feats = validate_selected_features(selected_features)

        if len(records) < 3:
            raise ValueError(
                f"At least 3 deduplicated forensic records are required to train Isolation Forest (found {len(records)})."
            )

        preprocessor = ForensicFeaturePreprocessor(feats).fit(records)
        matrix = preprocessor.transform(records)
        n_samples = len(matrix)
        n_features = len(matrix[0])

        if cfg.max_samples == "auto":
            max_samples_fitted = min(256, n_samples)
        else:
            max_samples_fitted = min(int(cfg.max_samples), n_samples)

        if SKLEARN_AVAILABLE and _SklearnIsolationForest is not None and _np is not None:
            x_arr = _np.asarray(matrix, dtype=float)
            sk_model = _SklearnIsolationForest(
                n_estimators=cfg.n_estimators,
                max_samples=max_samples_fitted,
                contamination=cfg.contamination,
                max_features=cfg.max_features,
                random_state=cfg.random_state,
                bootstrap=False,
            )
            sk_model.fit(x_arr)
            trees = [_export_sklearn_tree(est) for est in sk_model.estimators_]
            offset_val = float(sk_model.offset_)
            backend = "scikit-learn"
        else:
            rng = random.Random(cfg.random_state)
            max_depth = max(1, int(math.ceil(math.log2(max(2, max_samples_fitted)))))
            trees = []
            all_indices = list(range(n_samples))
            for _ in range(cfg.n_estimators):
                if max_samples_fitted < n_samples:
                    sub_idx = rng.sample(all_indices, max_samples_fitted)
                else:
                    sub_idx = list(all_indices)
                trees.append(_build_pure_itree(matrix, sub_idx, 0, max_depth, rng, n_features))

            c_norm = _average_path_length(float(max_samples_fitted))
            train_score_samples: List[float] = []
            for row in matrix:
                avg_h = sum(_path_length_pure_itree(t, row) for t in trees) / float(len(trees))
                s_val = -(2.0 ** (-avg_h / c_norm)) if c_norm > 0 else -0.5
                train_score_samples.append(s_val)
            # Match scikit-learn: offset_ is the `contamination` quantile of score_samples
            sorted_ss = sorted(train_score_samples)
            offset_val = float(_percentile(sorted_ss, cfg.contamination))
            backend = "pure_python_liu2008"

        model = cls(
            model_id=model_id,
            model_version=model_version,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            selected_features=list(feats),
            config=cfg,
            preprocessor=preprocessor,
            backend=backend,
            max_samples_fitted=max_samples_fitted,
            offset_=offset_val,
            trees=trees,
            training_sample_count=n_samples,
        )

        # Compute training score summary (diagnostic only)
        scored = model.score_matrix(matrix)
        anom_scores = sorted(s["anomaly_score"] for s in scored)
        model.training_score_summary = {
            "n_samples": n_samples,
            "n_features_raw": len(feats),
            "n_features_augmented": n_features,
            "offset_": round(offset_val, 6),
            "anomaly_score_min": round(anom_scores[0], 6),
            "anomaly_score_median": round(_percentile(anom_scores, 0.5), 6),
            "anomaly_score_p95": round(_percentile(anom_scores, 0.95), 6),
            "anomaly_score_max": round(anom_scores[-1], 6),
            "flagged_in_training_count": sum(1 for s in scored if s["binary_prediction"] == -1),
        }
        return model

    def assert_compatible(self, feature_schema_version: str, feature_names: Sequence[str]) -> None:
        """Verifies schema version and feature presence before cross-investigation inference."""
        if feature_schema_version != self.feature_schema_version:
            raise ModelCompatibilityError(
                f"Feature schema mismatch: model expects '{self.feature_schema_version}', "
                f"got '{feature_schema_version}'."
            )
        missing = [f for f in self.selected_features if f not in set(feature_names)]
        if missing:
            raise ModelCompatibilityError(
                f"Target dataset is missing required model features: {', '.join(missing)}."
            )

    def score_row(self, transformed_row: Sequence[float]) -> Dict[str, Any]:
        """Computes exact Liu et al. (2008) / scikit-learn scores for one transformed vector.

        Score conventions:
          - `score_samples`: negative isolation score in [-1, 0]; more negative = more anomalous.
          - `decision_function` (`raw_decision_score`): `score_samples - offset_`; negative = anomalous.
          - `anomaly_score`: `-score_samples` = `2^(-E(h(x))/c(n))` in [0, 1]; HIGHER = more anomalous.
            This is an unsupervised isolation index, NOT a probability.
        """
        c_norm = _average_path_length(float(self.max_samples_fitted))
        avg_h = sum(_path_length_pure_itree(t, transformed_row) for t in self.trees) / float(len(self.trees))
        isolation_index = (2.0 ** (-avg_h / c_norm)) if c_norm > 0 else 0.5
        score_sample = -isolation_index
        decision_val = score_sample - self.offset_
        return {
            "anomaly_score": round(float(isolation_index), 6),
            "score_samples": round(float(score_sample), 6),
            "raw_decision_score": round(float(decision_val), 6),
            "binary_prediction": -1 if decision_val < 0.0 else 1,
            "avg_path_length": round(float(avg_h), 6),
        }

    def score_matrix(self, matrix: Sequence[Sequence[float]]) -> List[Dict[str, Any]]:
        return [self.score_row(row) for row in matrix]

    def score_records(
        self,
        records: Sequence[ExtractedFeatureRecord],
        feature_schema_version: str = FEATURE_SCHEMA_VERSION,
        available_feature_names: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        if available_feature_names is not None:
            self.assert_compatible(feature_schema_version, available_feature_names)
        matrix = self.preprocessor.transform(records)
        return self.score_matrix(matrix)

    def to_artifact_dict(self) -> Dict[str, Any]:
        return {
            "artifact_format": ARTIFACT_FORMAT_VERSION,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "feature_schema_version": self.feature_schema_version,
            "selected_features": self.selected_features,
            "config": self.config.to_dict(),
            "preprocessor": self.preprocessor.to_dict(),
            "backend": self.backend,
            "max_samples_fitted": self.max_samples_fitted,
            "offset_": self.offset_,
            "training_sample_count": self.training_sample_count,
            "training_score_summary": self.training_score_summary,
            "trees": self.trees,
        }

    def save_artifact(self, models_dir: Path) -> Tuple[str, str]:
        """Saves model strictly as JSON inside trusted `models_dir` and returns (filename, sha256)."""
        base = Path(models_dir).resolve()
        base.mkdir(parents=True, exist_ok=True)
        safe_id = "".join(ch for ch in self.model_id if ch.isalnum() or ch in ("-", "_"))
        if not safe_id:
            raise ModelSecurityError("Invalid model_id for artifact persistence.")
        filename = f"{safe_id}.etaml.json"
        target = ensure_confined_path(base, base / filename)
        canonical_bytes = json.dumps(self.to_artifact_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical_bytes).hexdigest()
        target.write_bytes(canonical_bytes)
        return filename, digest

    @classmethod
    def load_artifact(
        cls,
        models_dir: Path,
        artifact_filename: str,
        expected_sha256: Optional[str] = None,
    ) -> "TemporalIsolationForestModel":
        """Safely loads a JSON model artifact strictly from trusted `models_dir` after SHA-256 verification."""
        if not artifact_filename or "/" in artifact_filename or "\\" in artifact_filename or ".." in artifact_filename:
            raise ModelSecurityError("Invalid model artifact filename; path traversal rejected.")
        lower_name = artifact_filename.lower()
        for bad_ext in DISALLOWED_ARTIFACT_EXTENSIONS:
            if lower_name.endswith(bad_ext):
                raise ModelSecurityError(f"Refusing to load unsafe serialized format '{bad_ext}'. Only validated JSON artifacts are permitted.")
        if not lower_name.endswith(".etaml.json"):
            raise ModelSecurityError("Model artifact must use the trusted '.etaml.json' format.")

        base = Path(models_dir).resolve()
        target = ensure_confined_path(base, base / artifact_filename)
        if not target.exists() or not target.is_file():
            raise ModelSecurityError(f"Trusted model artifact '{artifact_filename}' was not found.")

        raw_bytes = target.read_bytes()
        computed_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        if expected_sha256 and computed_sha256 != expected_sha256:
            raise ModelSecurityError(
                f"Model artifact SHA-256 integrity mismatch for '{artifact_filename}': "
                f"expected {expected_sha256[:12]}..., got {computed_sha256[:12]}..."
            )

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelSecurityError(f"Model artifact '{artifact_filename}' is not valid JSON: {exc}") from exc

        if not isinstance(payload, dict) or payload.get("artifact_format") != ARTIFACT_FORMAT_VERSION:
            raise ModelSecurityError("Unrecognized or unsupported model artifact format version.")

        cfg_raw = payload["config"]
        cfg = IsolationForestConfig(
            contamination=float(cfg_raw["contamination"]),
            n_estimators=int(cfg_raw["n_estimators"]),
            random_state=int(cfg_raw["random_state"]),
            max_samples=cfg_raw.get("max_samples", "auto"),
            max_features=float(cfg_raw.get("max_features", 1.0)),
        )
        cfg.validate()

        return cls(
            model_id=str(payload["model_id"]),
            model_version=str(payload["model_version"]),
            feature_schema_version=str(payload["feature_schema_version"]),
            selected_features=[str(f) for f in payload["selected_features"]],
            config=cfg,
            preprocessor=ForensicFeaturePreprocessor.from_dict(payload["preprocessor"]),
            backend=str(payload["backend"]),
            max_samples_fitted=int(payload["max_samples_fitted"]),
            offset_=float(payload["offset_"]),
            trees=list(payload["trees"]),
            training_sample_count=int(payload["training_sample_count"]),
            training_score_summary=dict(payload.get("training_score_summary") or {}),
        )
