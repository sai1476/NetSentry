"""Tests for optional Zeek and Suricata JSON log adapters."""

from __future__ import annotations

from backend.utils.optional_integrations import (
    get_optional_tools_status,
    parse_suricata_eve_lines,
    parse_zeek_json_lines,
)


def test_optional_tools_status_never_crashes():
    status = get_optional_tools_status()
    assert "zeek" in status and "suricata" in status


def test_parse_zeek_json_lines():
    lines = "\n".join(
        [
            '{"ts": 1700000001.0, "id.orig_h": "10.0.0.2", "id.resp_h": "8.8.8.8", "id.orig_p": 53000, "id.resp_p": 53, "proto": "udp", "query": "example.com", "qtype_name": "A"}',
            '{"ts": 1700000002.0, "src": "192.168.1.99", "dst": "10.0.0.5", "note": "Scan::Port_Scan", "msg": "Scanned 25 ports"}',
            "not valid json",
        ]
    )
    parsed = parse_zeek_json_lines(lines)
    assert len(parsed["packets"]) == 1
    assert parsed["packets"][0].protocol == "DNS"
    assert len(parsed["alerts"]) == 1
    assert parsed["alerts"][0].category == "zeek_notice"
    assert parsed["parse_errors"][0] == 1


def test_parse_suricata_eve_lines():
    lines = "\n".join(
        [
            '{"timestamp":"2026-12-25T10:00:00+00:00","event_type":"alert","src_ip":"198.51.100.7","dest_ip":"10.0.0.5","proto":"TCP","src_port":44444,"dest_port":22,"alert":{"signature":"ET SCAN Potential SSH Scan","signature_id":2001219,"severity":1,"category":"Attempted Information Leak"}}',
            '{"timestamp":"2026-12-25T10:00:01+00:00","event_type":"dns","src_ip":"10.0.0.2","dest_ip":"8.8.8.8","proto":"UDP","dns":{"rrname":"test.example","rrtype":"A","type":"query"}}',
        ]
    )
    parsed = parse_suricata_eve_lines(lines)
    assert len(parsed["alerts"]) == 1
    assert parsed["alerts"][0].severity == "critical"
    assert parsed["alerts"][0].data_source == "suricata"
    assert len(parsed["packets"]) == 1
    assert parsed["packets"][0].protocol == "DNS"
