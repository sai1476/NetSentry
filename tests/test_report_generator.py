"""Tests for JSON and CSV report generation and sanitization."""

from __future__ import annotations

import json
from pathlib import Path

from backend.services.report_generator import ReportGenerator


def test_report_export_json_and_csv_sanitization(tmp_path: Path):
    gen = ReportGenerator(exports_dir=tmp_path)
    payload = gen.build_report_payload(
        traffic_summary={"total_packets": 100, "data_sources": {"sample_simulation": 100}},
        alert_summary={"total_alerts": 1, "unacknowledged": 1},
        alerts=[
            {
                "alert_id": "ALT-001",
                "timestamp": "2026-12-25T10:00:00+00:00",
                "severity": "high",
                "category": "port_scan",
                "rule_name": "port_scan_sliding_window",
                "source_ip": "192.168.1.50",
                "destination_ip": "10.0.0.5",
                "data_source": "sample_simulation",
                "acknowledged": False,
                "reason": "=HYPERLINK(\"http://bad.example\")",
                "evidence": {"unique_dst_ports": 25},
            }
        ],
        ml_status={"is_trained": True, "disclaimer": "deviation only", "last_analysis": {}, "last_evaluation": None},
        capture_status={"running": False},
    )

    assert payload["report_metadata"]["contains_simulated_data"] is True

    json_path, json_str = gen.export_json(payload, "unit_report.json")
    assert json_path.exists()
    parsed = json.loads(json_str)
    assert parsed["alerts"][0]["alert_id"] == "ALT-001"

    csv_path, csv_str = gen.export_csv(payload, "unit_alerts.csv")
    assert csv_path.exists()
    # Formula injection should be neutralized with leading single quote
    assert "'=HYPERLINK" in csv_str

    listed = gen.list_exports()
    assert len(listed) == 2
