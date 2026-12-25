"""Evaluation utilities for the NetSentry Isolation Forest model."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from ml.anomaly_model import ANOMALY_DISCLAIMER, NetworkAnomalyModel
from ml.feature_extraction import validate_and_sanitize_features


def evaluate_anomaly_model(
    dataset_path: str | Path,
    contamination: float = 0.1,
    n_estimators: int = 100,
    random_state: int = 42,
    test_size: float = 0.3,
) -> dict[str, Any]:
    """Train on a baseline split and compute honest, measured metrics on held-out labeled data.

    Expects a CSV with feature columns and a binary `label` column (0 = baseline, 1 = anomalous).
    """
    path = Path(dataset_path)
    if not path.exists():
        raise FileNotFoundError(f"Evaluation dataset not found: {path}")

    df = pd.read_csv(path)
    if "label" not in df.columns:
        raise ValueError("Evaluation dataset must include a 'label' column (0=normal, 1=anomaly).")

    y_all = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int).to_numpy()
    X_all, warnings = validate_and_sanitize_features(df)

    if len(X_all) < 20 or len(np.unique(y_all)) < 2:
        raise ValueError("Dataset needs at least 20 rows with both class 0 and class 1 labels.")

    # Train strictly on baseline (label == 0) rows from the training partition
    X_train_all, X_test, y_train_all, y_test = train_test_split(
        X_all,
        y_all,
        test_size=test_size,
        random_state=random_state,
        stratify=y_all,
    )
    X_train_normal = X_train_all[y_train_all == 0]
    if len(X_train_normal) < 10:
        raise ValueError("Not enough normal baseline rows in training split.")

    evaluator_model = NetworkAnomalyModel(
        contamination=contamination,
        n_estimators=n_estimators,
        random_state=random_state,
    )
    evaluator_model.train(X_train_normal, source_label=f"{path.name}:train_split_normal")
    prediction_output = evaluator_model.predict(X_test)
    results = prediction_output["results"]

    y_pred = np.array([1 if r["is_anomaly"] else 0 for r in results], dtype=int)
    scores = np.array([float(r["anomaly_score"]) for r in results], dtype=float)

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    precision = float(precision_score(y_test, y_pred, zero_division=0))
    recall = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    roc_auc = float(roc_auc_score(y_test, scores)) if len(np.unique(y_test)) == 2 else None

    normal_scores = scores[y_test == 0]
    anomaly_scores = scores[y_test == 1]

    return {
        "dataset": path.name,
        "total_rows": int(len(df)),
        "train_normal_rows": int(len(X_train_normal)),
        "test_rows": int(len(X_test)),
        "test_normal_rows": int((y_test == 0).sum()),
        "test_anomaly_rows": int((y_test == 1).sum()),
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
            "false_positive_rate": round(float(fp / max(fp + tn, 1)), 4),
        },
        "confusion_matrix": {
            "true_negatives": int(tn),
            "false_positives": int(fp),
            "false_negatives": int(fn),
            "true_positives": int(tp),
        },
        "score_distribution": {
            "normal_mean": round(float(normal_scores.mean()), 2) if len(normal_scores) else 0.0,
            "normal_std": round(float(normal_scores.std()), 2) if len(normal_scores) else 0.0,
            "anomaly_mean": round(float(anomaly_scores.mean()), 2) if len(anomaly_scores) else 0.0,
            "anomaly_std": round(float(anomaly_scores.std()), 2) if len(anomaly_scores) else 0.0,
        },
        "hyperparameters": {
            "contamination": contamination,
            "n_estimators": n_estimators,
            "random_state": random_state,
            "test_size": test_size,
        },
        "warnings": warnings,
        "disclaimer": (
            f"{ANOMALY_DISCLAIMER} Metrics above are measured strictly on synthetic "
            "sample data and do not guarantee equivalent performance on live enterprise networks."
        ),
    }
