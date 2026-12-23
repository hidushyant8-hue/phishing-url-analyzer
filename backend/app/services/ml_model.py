"""AI/ML inference service loading trained RandomForest artifact (model.joblib)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.schemas import FeatureContribution, MlResult
from ml.features import FEATURE_LABELS, FEATURE_NAMES, extract_features, features_to_vector

logger = logging.getLogger(__name__)


class MlClassifierService:
    """Loads model.joblib at startup and returns phishing probability + top feature drivers."""

    def __init__(self, model_path: str) -> None:
        self._model_path = Path(model_path)
        self._model: Any = None
        self._feature_names: list[str] = FEATURE_NAMES
        self._model_type: str = "RandomForestClassifier"
        self._metrics: dict[str, float | int] = {}
        self._benign_means: np.ndarray | None = None
        self._phish_means: np.ndarray | None = None
        self._feature_stds: np.ndarray | None = None
        self._loaded: bool = False

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    @property
    def model_type(self) -> str:
        return self._model_type

    @property
    def metrics(self) -> dict[str, float | int]:
        return self._metrics

    def load(self) -> bool:
        if not self._model_path.exists():
            logger.warning("ML artifact not found at %s. Run ml/train_model.py to generate it.", self._model_path)
            self._loaded = False
            return False

        try:
            artifact = joblib.load(self._model_path)
            self._model = artifact["model"]
            self._feature_names = list(artifact.get("feature_names", FEATURE_NAMES))
            self._model_type = str(artifact.get("model_type", type(self._model).__name__))
            self._metrics = dict(artifact.get("metrics", {}))
            if "benign_means" in artifact:
                self._benign_means = np.array(artifact["benign_means"], dtype=np.float64)
            if "phish_means" in artifact:
                self._phish_means = np.array(artifact["phish_means"], dtype=np.float64)
            if "feature_stds" in artifact:
                self._feature_stds = np.array(artifact["feature_stds"], dtype=np.float64)
            self._loaded = True
            logger.info("Loaded ML model (%s) from %s", self._model_type, self._model_path)
            return True
        except Exception as exc:
            logger.exception("Failed to load ML artifact from %s: %s", self._model_path, exc)
            self._loaded = False
            return False

    def _compute_contributions(
        self, raw_features: dict[str, float], vector: np.ndarray
    ) -> list[FeatureContribution]:
        importances = getattr(self._model, "feature_importances_", None)
        if importances is None:
            importances = np.ones(len(self._feature_names), dtype=np.float64) / len(self._feature_names)

        contributions: list[FeatureContribution] = []
        for idx, name in enumerate(self._feature_names):
            val = float(vector[idx])
            imp = float(importances[idx])

            if self._benign_means is not None and self._phish_means is not None and self._feature_stds is not None:
                std = float(self._feature_stds[idx]) or 1.0
                # Direction of feature relative to phishing vs benign class centroids
                class_diff = float(self._phish_means[idx] - self._benign_means[idx])
                sign = 1.0 if class_diff >= 0 else -1.0
                z_from_benign = (val - float(self._benign_means[idx])) / std
                # Clamped interpretable impact weighted by tree feature importance
                impact = float(np.clip(z_from_benign * sign, -3.5, 3.5)) * imp * 10.0
            else:
                impact = val * imp

            # Skip near-zero noise for readability
            if abs(impact) < 0.01:
                continue

            contributions.append(
                FeatureContribution(
                    feature=name,
                    label=FEATURE_LABELS.get(name, name),
                    value=round(val, 3),
                    impact=round(impact, 3),
                    direction="risk" if impact > 0 else "safe",
                )
            )

        contributions.sort(key=lambda c: abs(c.impact), reverse=True)
        return contributions[:6]

    def _fallback_predict(self, features: dict[str, float]) -> MlResult:
        """Deterministic lexical fallback if model.joblib has not been trained yet."""
        score = 0.08
        if features.get("has_ip_address", 0) > 0:
            score += 0.42
        if features.get("typosquat_score", 0) >= 0.78:
            score += 0.35
        if features.get("has_suspicious_tld", 0) > 0:
            score += 0.25
        if features.get("is_url_shortener", 0) > 0:
            score += 0.20
        if features.get("https_token_in_domain", 0) > 0:
            score += 0.20
        if features.get("at_count", 0) > 0:
            score += 0.25
        score += min(features.get("suspicious_keyword_count", 0) * 0.08, 0.24)
        if features.get("has_https_scheme", 0) == 0:
            score += 0.12

        prob = float(max(0.0, min(0.99, score)))
        return MlResult(
            status="fallback",
            model_type="LexicalFallback",
            phishing_probability=round(prob, 4),
            prediction="PHISHING" if prob >= 0.5 else "BENIGN",
            top_features=[],
            raw_features={k: round(float(v), 4) for k, v in features.items()},
        )

    def predict(self, url: str) -> MlResult:
        features = extract_features(url)
        if not self._loaded or self._model is None:
            return self._fallback_predict(features)

        try:
            vec = np.array(features_to_vector(features), dtype=np.float64)
            proba = float(self._model.predict_proba(vec.reshape(1, -1))[0][1])
            proba = max(0.0, min(1.0, proba))
            top_features = self._compute_contributions(features, vec)

            return MlResult(
                status="ok",
                model_type=self._model_type,
                phishing_probability=round(proba, 4),
                prediction="PHISHING" if proba >= 0.5 else "BENIGN",
                top_features=top_features,
                raw_features={k: round(float(v), 4) for k, v in features.items()},
            )
        except Exception as exc:
            logger.exception("ML inference error for %s: %s", url, exc)
            result = self._fallback_predict(features)
            result.status = "error"
            return result
