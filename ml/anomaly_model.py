"""Scikit-learn Isolation Forest anomaly detection wrapper."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from ml.feature_extraction import FEATURE_COLUMNS, validate_and_sanitize_features


ANOMALY_DISCLAIMER = (
    "Anomalies flagged by Isolation Forest represent statistical deviations from "
    "baseline traffic features, not confirmed cyberattacks."
)


class NetworkAnomalyModel:
    """Wrapper around StandardScaler + IsolationForest with safe validation and explainability."""

    def __init__(
        self,
        contamination: float = 0.1,
        n_estimators: int = 100,
        random_state: int = 42,
    ) -> None:
        self.contamination = float(min(0.49, max(0.01, contamination)))
        self.n_estimators = max(10, int(n_estimators))
        self.random_state = int(random_state)
        self.scaler: StandardScaler | None = None
        self.model: IsolationForest | None = None
        self.feature_columns: list[str] = list(FEATURE_COLUMNS)
        self.is_trained: bool = False
        self.training_meta: dict[str, Any] = {}
        self._baseline_means: np.ndarray | None = None
        self._baseline_stds: np.ndarray | None = None

    def train(
        self,
        data: pd.DataFrame | list[dict[str, Any]],
        source_label: str = "sample_training_data",
    ) -> dict[str, Any]:
        """Train scaler and Isolation Forest on sanitized feature vectors."""
        features_df, warnings = validate_and_sanitize_features(data)
        if len(features_df) < 10:
            raise ValueError(
                f"Need at least 10 valid rows to train IsolationForest (received {len(features_df)})."
            )

        X = features_df[self.feature_columns].to_numpy(dtype=float)
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

        model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=1,
        )
        model.fit(X_scaled)

        self.scaler = scaler
        self.model = model
        self._baseline_means = scaler.mean_.copy()
        self._baseline_stds = np.where(scaler.scale_ == 0, 1.0, scaler.scale_.copy())
        self.is_trained = True

        self.training_meta = {
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "training_samples": int(len(features_df)),
            "feature_count": len(self.feature_columns),
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
            "source_label": source_label,
            "warnings": warnings,
            "note": ANOMALY_DISCLAIMER,
        }
        return self.training_meta

    def train_from_csv(self, csv_path: str | Path) -> dict[str, Any]:
        path = Path(csv_path)
        if not path.exists():
            raise FileNotFoundError(f"Training dataset not found: {path}")
        df = pd.read_csv(path)
        # Filter to benign rows if label column exists so baseline learns normal traffic
        if "label" in df.columns:
            benign = df[df["label"].astype(int) == 0]
            train_df = benign if len(benign) >= 20 else df
            source_label = f"{path.name} ({len(train_df)} baseline rows)"
        else:
            train_df = df
            source_label = path.name
        return self.train(train_df, source_label=source_label)

    def predict(
        self,
        data: pd.DataFrame | list[dict[str, Any]],
        identifiers: list[str] | None = None,
    ) -> dict[str, Any]:
        """Score feature vectors and explain largest deviations relative to baseline."""
        if not self.is_trained or self.model is None or self.scaler is None:
            raise RuntimeError("Anomaly detection model is not trained yet.")

        features_df, warnings = validate_and_sanitize_features(data)
        if features_df.empty:
            return {
                "results": [],
                "warnings": warnings,
                "disclaimer": ANOMALY_DISCLAIMER,
            }

        if identifiers is None:
            if isinstance(data, pd.DataFrame) and "src_ip" in data.columns:
                ids = [str(v) for v in data["src_ip"].tolist()]
            else:
                ids = [f"row_{i}" for i in range(len(features_df))]
        else:
            ids = list(identifiers)

        X = features_df[self.feature_columns].to_numpy(dtype=float)
        X_scaled = self.scaler.transform(X)
        raw_preds = self.model.predict(X_scaled)  # -1 = anomaly, 1 = normal
        decision_scores = self.model.decision_function(X_scaled)  # lower = more anomalous

        results: list[dict[str, Any]] = []
        for idx in range(len(features_df)):
            raw_score = float(decision_scores[idx])
            is_anomaly = bool(raw_preds[idx] == -1)
            # Map decision_function (~ -0.35 to +0.25) to intuitive 0..100 risk index
            normalized_score = float(np.clip((0.15 - raw_score) / 0.45 * 100.0, 0.0, 100.0))

            z_scores = X_scaled[idx]
            top_indices = np.argsort(np.abs(z_scores))[::-1][:3]
            top_deviations = [
                {
                    "feature": self.feature_columns[f_idx],
                    "value": round(float(X[idx, f_idx]), 3),
                    "z_score": round(float(z_scores[f_idx]), 2),
                }
                for f_idx in top_indices
                if abs(float(z_scores[f_idx])) >= 1.0
            ]

            results.append(
                {
                    "src_ip": ids[idx] if idx < len(ids) else f"row_{idx}",
                    "is_anomaly": is_anomaly,
                    "decision_score": round(raw_score, 4),
                    "anomaly_score": round(normalized_score, 2),
                    "top_deviations": top_deviations,
                    "interpretation": (
                        "Statistical deviation from baseline traffic (not a confirmed attack)."
                        if is_anomaly
                        else "Within learned baseline traffic distribution."
                    ),
                }
            )

        return {
            "results": results,
            "warnings": warnings,
            "disclaimer": ANOMALY_DISCLAIMER,
        }

    def save(self, path: str | Path) -> Path:
        if not self.is_trained or self.model is None or self.scaler is None:
            raise RuntimeError("Cannot save an untrained model.")
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "model": self.model,
            "scaler": self.scaler,
            "feature_columns": self.feature_columns,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
            "training_meta": self.training_meta,
            "baseline_means": self._baseline_means,
            "baseline_stds": self._baseline_stds,
        }
        joblib.dump(payload, target)
        return target

    def load(self, path: str | Path) -> dict[str, Any]:
        source = Path(path)
        if not source.exists():
            raise FileNotFoundError(f"Saved model not found: {source}")
        payload = joblib.load(source)
        self.model = payload["model"]
        self.scaler = payload["scaler"]
        self.feature_columns = list(payload.get("feature_columns", FEATURE_COLUMNS))
        self.contamination = float(payload.get("contamination", self.contamination))
        self.n_estimators = int(payload.get("n_estimators", self.n_estimators))
        self.random_state = int(payload.get("random_state", self.random_state))
        self.training_meta = dict(payload.get("training_meta", {}))
        self._baseline_means = payload.get("baseline_means")
        self._baseline_stds = payload.get("baseline_stds")
        self.is_trained = True
        return self.training_meta
