"""Intrusion detection engine coordinating independent rule modules."""

from __future__ import annotations

import threading
from typing import Any

from backend.config import Config
from backend.models.schemas import AlertRecord, PacketMetadata
from backend.services.alert_manager import AlertManager
from detection_rules import (
    DnsAnomalyDetector,
    PortScanDetector,
    SuspiciousConnectionDetector,
    TrafficThresholdDetector,
)


class DetectionEngine:
    """Runs all rule-based detectors on incoming packets with alert cooldown deduplication."""

    def __init__(self, alert_manager: AlertManager, cooldown_seconds: int | None = None) -> None:
        self.alert_manager = alert_manager
        self.cooldown_seconds = (
            Config.ALERT_COOLDOWN_SECONDS if cooldown_seconds is None else max(0, int(cooldown_seconds))
        )
        self._lock = threading.Lock()
        self._last_emitted: dict[str, float] = {}

        self.port_scan_detector = PortScanDetector(
            window_seconds=Config.PORT_SCAN_WINDOW_SECONDS,
            port_threshold=Config.PORT_SCAN_PORT_THRESHOLD,
            critical_threshold=Config.PORT_SCAN_CRITICAL_THRESHOLD,
        )
        self.susp_conn_detector = SuspiciousConnectionDetector(
            window_seconds=Config.SUSP_CONN_WINDOW_SECONDS,
            freq_threshold=Config.SUSP_CONN_FREQ_THRESHOLD,
            syn_ratio_threshold=Config.SUSP_CONN_SYN_RATIO_THRESHOLD,
            min_packets=Config.SUSP_CONN_MIN_PACKETS,
        )
        self.dns_detector = DnsAnomalyDetector(
            window_seconds=Config.DNS_WINDOW_SECONDS,
            query_freq_threshold=Config.DNS_QUERY_FREQ_THRESHOLD,
            domain_len_threshold=Config.DNS_DOMAIN_LEN_THRESHOLD,
            entropy_threshold=Config.DNS_ENTROPY_THRESHOLD,
            subdomain_depth_threshold=Config.DNS_SUBDOMAIN_DEPTH_THRESHOLD,
        )
        self.traffic_detector = TrafficThresholdDetector(
            window_seconds=Config.TRAFFIC_WINDOW_SECONDS,
            packet_threshold=Config.TRAFFIC_PACKET_THRESHOLD,
            byte_threshold=Config.TRAFFIC_BYTE_THRESHOLD,
            source_packet_threshold=Config.TRAFFIC_SOURCE_PACKET_THRESHOLD,
        )

    def reset(self) -> None:
        with self._lock:
            self._last_emitted.clear()
            self.port_scan_detector.reset()
            self.susp_conn_detector.reset()
            self.dns_detector.reset()
            self.traffic_detector.reset()

    def get_settings(self) -> dict[str, Any]:
        return {
            "port_scan": {
                "window_seconds": self.port_scan_detector.window_seconds,
                "port_threshold": self.port_scan_detector.port_threshold,
                "critical_threshold": self.port_scan_detector.critical_threshold,
            },
            "suspicious_connections": {
                "window_seconds": self.susp_conn_detector.window_seconds,
                "freq_threshold": self.susp_conn_detector.freq_threshold,
                "syn_ratio_threshold": self.susp_conn_detector.syn_ratio_threshold,
                "min_packets": self.susp_conn_detector.min_packets,
            },
            "dns_anomaly": {
                "window_seconds": self.dns_detector.window_seconds,
                "query_freq_threshold": self.dns_detector.query_freq_threshold,
                "domain_len_threshold": self.dns_detector.domain_len_threshold,
                "entropy_threshold": self.dns_detector.entropy_threshold,
                "subdomain_depth_threshold": self.dns_detector.subdomain_depth_threshold,
            },
            "traffic_thresholds": {
                "window_seconds": self.traffic_detector.window_seconds,
                "packet_threshold": self.traffic_detector.packet_threshold,
                "byte_threshold": self.traffic_detector.byte_threshold,
                "source_packet_threshold": self.traffic_detector.source_packet_threshold,
            },
            "alert_cooldown_seconds": self.cooldown_seconds,
        }

    def update_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if isinstance(payload.get("port_scan"), dict):
                self.port_scan_detector.update_config(**payload["port_scan"])
            if isinstance(payload.get("suspicious_connections"), dict):
                self.susp_conn_detector.update_config(**payload["suspicious_connections"])
            if isinstance(payload.get("dns_anomaly"), dict):
                self.dns_detector.update_config(**payload["dns_anomaly"])
            if isinstance(payload.get("traffic_thresholds"), dict):
                self.traffic_detector.update_config(**payload["traffic_thresholds"])
            if "alert_cooldown_seconds" in payload:
                self.cooldown_seconds = max(0, int(payload["alert_cooldown_seconds"]))
        return self.get_settings()

    def process_packet(self, packet: PacketMetadata) -> list[AlertRecord]:
        """Run all detection rules against a packet and emit non-cooled-down alerts."""
        raw_findings: list[dict[str, Any]] = []
        with self._lock:
            raw_findings.extend(self.port_scan_detector.evaluate(packet))
            raw_findings.extend(self.susp_conn_detector.evaluate(packet))
            raw_findings.extend(self.dns_detector.evaluate(packet))
            raw_findings.extend(self.traffic_detector.evaluate(packet))

            emitted: list[AlertRecord] = []
            for finding in raw_findings:
                key = str(finding.get("cooldown_key") or f"{finding['category']}:{finding['source_ip']}")
                last_ts = self._last_emitted.get(key)
                if last_ts is not None and (packet.timestamp - last_ts) < self.cooldown_seconds:
                    continue
                self._last_emitted[key] = packet.timestamp
                alert = self.alert_manager.create_alert(
                    source_ip=str(finding["source_ip"]),
                    destination_ip=finding.get("destination_ip"),
                    category=str(finding["category"]),
                    severity=str(finding["severity"]),
                    reason=str(finding["reason"]),
                    evidence=finding.get("evidence", {}),
                    rule_name=str(finding.get("rule_name", "")),
                    data_source=packet.data_source,
                    timestamp=packet.timestamp_iso,
                )
                emitted.append(alert)
        return emitted
