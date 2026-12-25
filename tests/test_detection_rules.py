"""Tests for independent intrusion detection rule modules."""

from __future__ import annotations

from conftest import make_packet

from detection_rules import (
    DnsAnomalyDetector,
    PortScanDetector,
    SuspiciousConnectionDetector,
    TrafficThresholdDetector,
    calculate_shannon_entropy,
)


def test_port_scan_detection_single_target():
    detector = PortScanDetector(window_seconds=60, port_threshold=10, critical_threshold=20)
    triggered = []
    for port in range(1, 13):
        pkt = make_packet(ts=1000.0 + port, src_ip="192.168.1.50", dst_ip="10.0.0.5", dst_port=port, tcp_flags="S")
        triggered.extend(detector.evaluate(pkt))

    assert len(triggered) >= 1
    assert triggered[0]["category"] == "port_scan"
    assert triggered[0]["severity"] == "high"
    assert triggered[0]["evidence"]["unique_dst_ports"] >= 10


def test_port_scan_ignores_normal_small_port_set():
    detector = PortScanDetector(window_seconds=60, port_threshold=10, critical_threshold=25)
    for port in (80, 443, 80, 443, 53):
        pkt = make_packet(ts=2000.0, src_ip="10.0.0.10", dst_ip="93.184.216.34", dst_port=port, tcp_flags="PA")
        assert detector.evaluate(pkt) == []


def test_suspicious_connection_sensitive_port_and_syn_burst():
    detector = SuspiciousConnectionDetector(window_seconds=60, freq_threshold=12, syn_ratio_threshold=0.75, min_packets=8)
    ssh_findings = []
    for i in range(10):
        ssh_findings.extend(
            detector.evaluate(
                make_packet(ts=3000.0 + i, src_ip="203.0.113.9", dst_ip="10.0.0.5", dst_port=22, tcp_flags="S")
            )
        )
    assert any(f["rule_name"] == "repeated_sensitive_port_access" for f in ssh_findings)

    syn_findings = []
    for i in range(14):
        syn_findings.extend(
            detector.evaluate(
                make_packet(ts=3100.0 + i, src_ip="198.51.100.4", dst_ip="10.0.0.6", dst_port=8080, tcp_flags="S")
            )
        )
    assert any(f["rule_name"] == "high_syn_ratio_connection_burst" for f in syn_findings)


def test_dns_anomaly_heuristics_and_frequency():
    assert calculate_shannon_entropy("") == 0.0
    assert calculate_shannon_entropy("aaaaaaaaaa") == 0.0
    assert calculate_shannon_entropy("a9x7f2q8m4k1z6p3r0t5") > 3.5

    detector = DnsAnomalyDetector(window_seconds=60, query_freq_threshold=6, domain_len_threshold=45, entropy_threshold=3.4, subdomain_depth_threshold=3)

    # Normal domain should not alert
    normal_pkt = make_packet(ts=4000.0, protocol="DNS", dst_port=53, dns_query="github.com", dns_qtype="A")
    assert detector.evaluate(normal_pkt) == []

    # High-entropy long domain should alert with disclaimer
    susp_pkt = make_packet(
        ts=4001.0,
        src_ip="10.0.0.99",
        dst_ip="8.8.8.8",
        protocol="DNS",
        dst_port=53,
        dns_query="a9x7f2q8m4k1z6p3r0t5v8w2b7n4c9d1.sub1.sub2.example.test",
        dns_qtype="TXT",
    )
    findings = detector.evaluate(susp_pkt)
    assert len(findings) == 1
    assert findings[0]["category"] == "dns_anomaly"
    assert "does not confirm malware" in findings[0]["reason"].lower()

    # Query frequency burst
    freq_findings = []
    for i in range(7):
        freq_findings.extend(
            detector.evaluate(
                make_packet(ts=4010.0 + i, src_ip="10.0.0.77", dst_ip="8.8.8.8", protocol="DNS", dst_port=53, dns_query=f"host{i}.example.test")
            )
        )
    assert any(f["rule_name"] == "dns_high_query_frequency" for f in freq_findings)


def test_traffic_threshold_detection():
    detector = TrafficThresholdDetector(window_seconds=30, packet_threshold=20, byte_threshold=2000, source_packet_threshold=10)
    findings = []
    for i in range(22):
        findings.extend(
            detector.evaluate(
                make_packet(ts=5000.0 + i * 0.5, src_ip="198.51.100.8", dst_ip="10.0.0.10", length=150)
            )
        )
    rules = {f["rule_name"] for f in findings}
    assert "source_packet_spike_threshold" in rules
    assert "global_packet_rate_threshold" in rules or "global_byte_rate_threshold" in rules
