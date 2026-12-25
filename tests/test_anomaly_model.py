"""Tests for Isolation Forest anomaly model and evaluation."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from ml.anomaly_model import NetworkAnomalyModel
from ml.model_evaluation import evaluate_anomaly_model

SAMPLE_TRAIN = Path(__file__).resolve().parent.parent / "data" / "sample" / "sample_training_data.csv"


def test_anomaly_model_train_predict_and_persist(tmp_path: Path):
    model = NetworkAnomalyModel(contamination=0.08, n_estimators=50, random_state=42)
    meta = model.train_from_csv(SAMPLE_TRAIN)
    assert model.is_trained
    assert meta["training_samples"] >= 20

    # Score one normal-looking row and one extreme port-scan-like row
    probe_df = pd.DataFrame(
        [
            {
                "src_ip": "10.0.0.10",
                "packet_count": 30,
                "total_bytes": 12000,
                "avg_packet_size": 400,
                "std_packet_size": 120,
                "unique_dst_ips": 3,
                "unique_dst_ports": 2,
                "unique_src_ports": 6,
                "tcp_ratio": 0.7,
                "udp_ratio": 0.15,
                "icmp_ratio": 0.0,
                "dns_ratio": 0.15,
                "syn_ratio": 0.1,
                "rst_ratio": 0.02,
                "sensitive_port_ratio": 0.0,
                "dns_avg_len": 15,
                "dns_max_entropy": 2.6,
                "packets_per_second": 1.0,
                "bytes_per_second": 400.0,
            },
            {
                "src_ip": "192.168.1.250",
                "packet_count": 180,
                "total_bytes": 10800,
                "avg_packet_size": 60,
                "std_packet_size": 2,
                "unique_dst_ips": 1,
                "unique_dst_ports": 85,
                "unique_src_ports": 90,
                "tcp_ratio": 1.0,
                "udp_ratio": 0.0,
                "icmp_ratio": 0.0,
                "dns_ratio": 0.0,
                "syn_ratio": 0.99,
                "rst_ratio": 0.25,
                "sensitive_port_ratio": 0.5,
                "dns_avg_len": 0.0,
                "dns_max_entropy": 0.0,
                "packets_per_second": 40.0,
                "bytes_per_second": 2400.0,
            },
        ]
    )
    pred = model.predict(probe_df)
    assert len(pred["results"]) == 2
    by_ip = {r["src_ip"]: r for r in pred["results"]}
    assert by_ip["192.168.1.250"]["is_anomaly"] is True
    assert by_ip["192.168.1.250"]["anomaly_score"] > by_ip["10.0.0.10"]["anomaly_score"]

    # Roundtrip persistence
    artifact = tmp_path / "model.joblib"
    model.save(artifact)
    loaded = NetworkAnomalyModel()
    loaded.load(artifact)
    assert loaded.is_trained
    pred2 = loaded.predict(probe_df)
    assert len(pred2["results"]) == 2


def test_model_evaluation_returns_measured_metrics():
    result = evaluate_anomaly_model(SAMPLE_TRAIN, n_estimators=50, random_state=42)
    metrics = result["metrics"]
    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert 0.0 <= metrics["f1_score"] <= 1.0
    assert "synthetic" in result["disclaimer"].lower()
