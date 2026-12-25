"""Service layer integrating Isolation Forest ML anomaly detection into NetSentry."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Sequence

from backend.config import Config
from backend.models.schemas import AlertRecord, PacketMetadata
from backend.services.alert_manager import AlertManager
from backend.utils.logger import get_logger
from ml.anomaly_model import ANOMALY_DISCLAIMER, NetworkAnomalyModel
from ml.feature_extraction import extract_source_features
from ml.model_evaluation import evaluate_anomaly_model

logger = get_logger("ml_service")


class AnomalyDetectorService:
    """Manages ML model lifecycle, scoring of captured traffic, and evaluation metrics."""

    def __init__(self, alert_manager: AlertManager) -> None:
        self.alert_manager = alert_manager
        self._lock = threading.Lock()
        self.model = NetworkAnomalyModel(
            contamination=Config.ML_CONTAMINATION,
            n_estimators=Config.ML_N_ESTIMATORS,
            random_state=Config.ML_RANDOM_STATE,
        )
        self._last_analysis: dict[str, Any] = {
            "results": [],
            "anomalies_found": 0,
            "hosts_scored": 0,
            "warnings": [],
            "disclaimer": ANOMALY_DISCLAIMER,
        }
        self._last_evaluation: dict[str, Any] | None = None
        self._bootstrap_model()

    def _bootstrap_model(self) -> None:
        """Load persisted model if available, otherwise train from sample baseline dataset."""
        try:
            if Config.ML_MODEL_PATH.exists():
                self.model.load(Config.ML_MODEL_PATH)
                logger.info("Loaded ML anomaly model from %s", Config.ML_MODEL_PATH)
                if Config.SAMPLE_TRAINING_CSV_PATH.exists():
                    self._last_evaluation = evaluate_anomaly_model(
                        Config.SAMPLE_TRAINING_CSV_PATH,
                        contamination=self.model.contamination,
                        n_estimators=self.model.n_estimators,
                        random_state=self.model.random_state,
                    )
            elif Config.SAMPLE_TRAINING_CSV_PATH.exists():
                self.train_on_sample()
                logger.info("Bootstrapped ML anomaly model from sample training dataset.")
        except Exception as exc:
            logger.warning("ML bootstrap skipped: %s", exc)

    def train_on_sample(self, dataset_path: Path | None = None) -> dict[str, Any]:
        target = dataset_path or Config.SAMPLE_TRAINING_CSV_PATH
        with self._lock:
            meta = self.model.train_from_csv(target)
            self.model.save(Config.ML_MODEL_PATH)
            self._last_evaluation = evaluate_anomaly_model(
                target,
                contamination=self.model.contamination,
                n_estimators=self.model.n_estimators,
                random_state=self.model.random_state,
            )
        return {"training": meta, "evaluation": self._last_evaluation}

    def evaluate(self, dataset_path: Path | None = None) -> dict[str, Any]:
        target = dataset_path or Config.SAMPLE_TRAINING_CSV_PATH
        with self._lock:
            result = evaluate_anomaly_model(
                target,
                contamination=self.model.contamination,
                n_estimators=self.model.n_estimators,
                random_state=self.model.random_state,
            )
            self._last_evaluation = result
        return result

    def analyze_packets(
        self,
        packets: Sequence[PacketMetadata | dict[str, Any]],
        emit_alerts: bool = False,
        data_source: str = "live",
    ) -> dict[str, Any]:
        """Extract per-source features from packets and run Isolation Forest scoring."""
        if not self.model.is_trained:
            return {
                "results": [],
                "anomalies_found": 0,
                "hosts_scored": 0,
                "warnings": ["ML model is not trained yet. Train using the sample dataset first."],
                "disclaimer": ANOMALY_DISCLAIMER,
            }

        features_df = extract_source_features(packets, min_packets=2)
        if features_df.empty:
            summary = {
                "results": [],
                "anomalies_found": 0,
                "hosts_scored": 0,
                "warnings": ["Not enough packets per host (minimum 2) to score traffic anomalies."],
                "disclaimer": ANOMALY_DISCLAIMER,
            }
            with self._lock:
                self._last_analysis = summary
            return summary

        with self._lock:
            pred = self.model.predict(features_df, identifiers=features_df["src_ip"].tolist())

        results = sorted(pred["results"], key=lambda item: item["anomaly_score"], reverse=True)
        anomalies = [r for r in results if r["is_anomaly"]]

        emitted_alerts: list[AlertRecord] = []
        if emit_alerts:
            for item in anomalies:
                dev_text = ", ".join(
                    f"{d['feature']}={d['value']} (z={d['z_score']:+.1f})"
                    for d in item["top_deviations"]
                )
                reason = (
                    f"Isolation Forest flagged host {item['src_ip']} as a statistical deviation "
                    f"(anomaly score: {item['anomaly_score']}/100)"
                    + (f"; top deviations: {dev_text}." if dev_text else ".")
                    + f" {ANOMALY_DISCLAIMER}"
                )
                severity = "high" if item["anomaly_score"] >= 75 else "medium"
                alert = self.alert_manager.create_alert(
                    source_ip=item["src_ip"],
                    destination_ip=None,
                    category="ml_anomaly",
                    severity=severity,
                    reason=reason,
                    evidence={
                        "anomaly_score": item["anomaly_score"],
                        "decision_score": item["decision_score"],
                        "top_deviations": item["top_deviations"],
                        "disclaimer": ANOMALY_DISCLAIMER,
                    },
                    rule_name="isolation_forest_anomaly",
                    data_source=data_source,
                )
                emitted_alerts.append(alert)

        summary = {
            "results": results,
            "anomalies_found": len(anomalies),
            "hosts_scored": len(results),
            "alerts_emitted": len(emitted_alerts),
            "warnings": pred["warnings"],
            "disclaimer": ANOMALY_DISCLAIMER,
        }
        with self._lock:
            self._last_analysis = summary
        return summary

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "is_trained": self.model.is_trained,
                "training_meta": self.model.training_meta,
                "last_analysis": self._last_analysis,
                "last_evaluation": self._last_evaluation,
                "disclaimer": ANOMALY_DISCLAIMER,
            }
