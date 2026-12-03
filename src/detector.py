"""Hybrid detector: supervised classifier plus benign-only anomaly model."""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .flow_extractor import FEATURE_COLUMNS

ALERT_VERDICTS = ["known_attack", "unknown_anomaly"]


class HybridDetector:
    def __init__(self, threshold: float = 0.85, anomaly_fpr: float = 0.01, random_state: int = 42):
        self.threshold = threshold
        self.anomaly_fpr = anomaly_fpr
        self.random_state = random_state

    @staticmethod
    def _matrix(features: pd.DataFrame) -> np.ndarray:
        X = features[FEATURE_COLUMNS].to_numpy(dtype=float)
        if not np.isfinite(X).all():
            raise ValueError("Features contain NaN or infinite values")
        return np.log1p(X)  # all features are non-negative and many are skewed

    def fit(self, features: pd.DataFrame) -> "HybridDetector":
        y = features["label"].to_numpy()
        benign = features[features["label"] == "benign"]
        if len(benign) < 100 or len(set(y)) < 2:
            raise ValueError("Need at least 100 benign flows and one attack class")

        self.classifier = RandomForestClassifier(
            n_estimators=100, max_depth=16, min_samples_leaf=2,
            class_weight="balanced", random_state=self.random_state,
        ).fit(self._matrix(features), y)

        # Fit on part of the benign data and calibrate the threshold on the rest.
        order = np.random.default_rng(self.random_state).permutation(len(benign))
        cut = int(len(benign) * 0.7)
        self.anomaly_model = IsolationForest(
            n_estimators=200, random_state=self.random_state,
        ).fit(self._matrix(benign.iloc[order[:cut]]))
        scores = -self.anomaly_model.score_samples(self._matrix(benign.iloc[order[cut:]]))
        self.anomaly_threshold = float(np.quantile(scores, 1 - self.anomaly_fpr))
        return self

    def detect_zero_day_anomaly(self, features: pd.DataFrame) -> pd.DataFrame:
        """Add probability, anomaly score, attack type and verdict to each flow."""
        out = features.copy()
        if out.empty:
            for col in ["attack_probability", "anomaly_score", "is_anomaly", "attack_type", "verdict"]:
                out[col] = []
            return out

        X = self._matrix(features)
        proba = self.classifier.predict_proba(X)
        classes = self.classifier.classes_
        attack_idx = np.flatnonzero(classes != "benign")
        likely = classes[attack_idx][proba[:, attack_idx].argmax(axis=1)]

        out["attack_probability"] = proba[:, attack_idx].sum(axis=1)
        out["anomaly_score"] = -self.anomaly_model.score_samples(X)
        out["is_anomaly"] = out["anomaly_score"] > self.anomaly_threshold
        out["verdict"] = np.select(
            [out["attack_probability"] > self.threshold, out["is_anomaly"],
             out["attack_probability"] >= 0.5],
            ["known_attack", "unknown_anomaly", "suspicious"], default="benign",
        )
        out["attack_type"] = np.select(
            [out["verdict"].isin(["known_attack", "suspicious"]),
             out["verdict"] == "unknown_anomaly"],
            [likely, "unknown"], default="benign",
        )
        return out

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: str) -> "HybridDetector":
        # joblib files can execute code: only load models you created yourself.
        return joblib.load(path)
