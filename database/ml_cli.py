"""Structured JSON-over-stdin CLI bridge for Phase 8 ML Temporal Anomaly Detection.

Invoked safely via spawn('python3', ['-m', 'database.ml_cli', '<command>'], { shell: false })
with request payloads supplied exclusively over stdin JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from database.ml_repository import MLAnalysisRepository, MLRecordNotFoundError
from database.models import InvestigationNotFoundError, ValidationError


def _read_stdin_json() -> Dict[str, Any]:
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValidationError("Request payload must be a JSON object.")
    return parsed


def _emit(payload: Dict[str, Any], exit_code: int = 0) -> None:
    print(json.dumps(payload))
    sys.exit(exit_code)


def main() -> None:
    if len(sys.argv) < 2:
        _emit({"error": "Missing command", "code": "VALIDATION_ERROR"}, 1)

    command = sys.argv[1]
    repo = MLAnalysisRepository()

    try:
        payload = _read_stdin_json()

        if command == "train":
            selected_features = payload.get("selected_features")
            if selected_features is not None and not isinstance(selected_features, list):
                raise ValidationError("selected_features must be a list of feature names.")
            result = repo.train_model(
                investigation_id=str(payload.get("investigation_id", "")),
                contamination=float(payload.get("contamination", 0.05)),
                n_estimators=int(payload.get("n_estimators", 100)),
                random_state=int(payload.get("random_state", 42)),
                max_samples=payload.get("max_samples", "auto"),
                selected_features=selected_features,
                confirm_training=payload.get("confirm_training") is True,
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        elif command == "predict":
            result = repo.predict_anomalies(
                investigation_id=str(payload.get("investigation_id", "")),
                model_id=payload.get("model_id"),
                high_anomaly_threshold=float(payload.get("high_anomaly_threshold", 0.62)),
                unusual_threshold=float(payload.get("unusual_threshold", 0.54)),
                min_feature_coverage=float(payload.get("min_feature_coverage", 0.35)),
                use_model_offset=bool(payload.get("use_model_offset", True)),
                actor=str(payload.get("actor", "investigator")),
            )
            _emit(result)

        elif command == "summary":
            _emit(
                repo.get_summary(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                )
            )

        elif command == "predictions":
            _emit(
                repo.list_predictions(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    classification=payload.get("classification"),
                    review_status=payload.get("review_status"),
                    search=payload.get("search"),
                    limit=int(payload.get("limit", 200) or 200),
                )
            )

        elif command == "prediction-detail":
            _emit(
                repo.get_prediction_detail(
                    prediction_id=str(payload.get("prediction_id", "")),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        elif command == "review-prediction":
            _emit(
                repo.review_prediction(
                    prediction_id=str(payload.get("prediction_id", "")),
                    review_status=str(payload.get("review_status", "")),
                    reason=str(payload.get("reason", "")),
                    reviewer=str(payload.get("reviewer", "investigator")),
                    investigation_id=payload.get("investigation_id"),
                )
            )

        elif command == "models":
            _emit(
                repo.list_models(
                    investigation_id=payload.get("investigation_id"),
                    include_all_compatible=bool(payload.get("include_all_compatible", False)),
                    limit=int(payload.get("limit", 50) or 50),
                )
            )

        elif command == "runs":
            _emit(
                repo.list_runs(
                    investigation_id=payload.get("investigation_id"),
                    run_type=payload.get("run_type"),
                    limit=int(payload.get("limit", 25) or 25),
                )
            )

        elif command == "features":
            _emit(
                repo.get_feature_overview(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                )
            )

        elif command == "correlations":
            _emit(
                repo.list_correlations(
                    investigation_id=payload.get("investigation_id"),
                    run_id=payload.get("run_id"),
                    correlation_type=payload.get("correlation_type"),
                    limit=int(payload.get("limit", 200) or 200),
                )
            )

        else:
            _emit({"error": f"Unknown command: {command}", "code": "VALIDATION_ERROR"}, 1)

    except MLRecordNotFoundError as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except InvestigationNotFoundError as exc:
        _emit({"error": str(exc), "code": "NOT_FOUND"}, 4)
    except ValidationError as exc:
        _emit({"error": str(exc), "code": "VALIDATION_ERROR"}, 2)
    except (ValueError, TypeError) as exc:
        _emit({"error": f"Invalid parameter value: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except json.JSONDecodeError as exc:
        _emit({"error": f"Invalid JSON payload: {exc}", "code": "VALIDATION_ERROR"}, 2)
    except Exception as exc:
        _emit({"error": f"ML analysis operation failed: {exc}", "code": "INTERNAL_ERROR"}, 5)


if __name__ == "__main__":
    main()
