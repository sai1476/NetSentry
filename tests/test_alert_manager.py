"""Tests for alert generation, filtering, acknowledgment, and cooldown."""

from __future__ import annotations

from conftest import make_packet

from backend.services.alert_manager import AlertManager
from backend.services.detection_engine import DetectionEngine


def test_alert_manager_create_filter_ack():
    mgr = AlertManager(log_path=None)
    a1 = mgr.create_alert(
        source_ip="192.168.1.10",
        destination_ip="10.0.0.5",
        category="port_scan",
        severity="high",
        reason="Scanned 20 ports",
        evidence={"unique_dst_ports": 20},
        data_source="live",
    )
    a2 = mgr.create_alert(
        source_ip="10.0.0.99",
        destination_ip="8.8.8.8",
        category="dns_anomaly",
        severity="medium",
        reason="High entropy DNS query",
        evidence={"entropy": 4.1},
        data_source="sample_simulation",
    )

    assert a1.alert_id.startswith("ALT-")
    assert len(mgr.get_alerts(severity="high")) == 1
    assert len(mgr.get_alerts(category="dns_anomaly")) == 1
    assert len(mgr.get_alerts(data_source="live")) == 1
    assert len(mgr.get_alerts(search="entropy")) == 1

    assert mgr.acknowledge_alert(a2.alert_id, True) is True
    assert mgr.get_summary()["unacknowledged"] == 1


def test_detection_engine_cooldown_prevents_alert_flood():
    mgr = AlertManager(log_path=None)
    engine = DetectionEngine(alert_manager=mgr, cooldown_seconds=30)
    engine.update_settings({"port_scan": {"port_threshold": 5, "critical_threshold": 20, "window_seconds": 60}})

    emitted_count = 0
    for port in range(1, 16):
        alerts = engine.process_packet(
            make_packet(ts=1000.0 + port * 0.5, src_ip="192.168.1.5", dst_ip="10.0.0.2", dst_port=port, tcp_flags="S")
        )
        emitted_count += len(alerts)

    # Cooldown collapses duplicate port scan alerts within 30s
    assert emitted_count == 1
