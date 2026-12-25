"""Tests for ML feature extraction and validation."""

from __future__ import annotations

import math

import pandas as pd
from conftest import make_packet

from ml.feature_extraction import FEATURE_COLUMNS, extract_source_features, validate_and_sanitize_features


def test_extract_source_features_basic():
    packets = [
        make_packet(ts=100.0, src_ip="10.0.0.1", dst_ip="93.184.216.34", protocol="TCP", dst_port=443, length=300, tcp_flags="PA"),
        make_packet(ts=101.0, src_ip="10.0.0.1", dst_ip="8.8.8.8", protocol="DNS", dst_port=53, length=80, dns_query="example.com"),
        make_packet(ts=102.0, src_ip="10.0.0.2", dst_ip="10.0.0.5", protocol="TCP", dst_port=22, length=60, tcp_flags="S"),
    ]
    df = extract_source_features(packets)
    assert len(df) == 2
    assert set(FEATURE_COLUMNS).issubset(df.columns)
    row1 = df[df["src_ip"] == "10.0.0.1"].iloc[0]
    assert row1["packet_count"] == 2.0
    assert row1["total_bytes"] == 380.0
    assert row1["unique_dst_ips"] == 2.0
    assert row1["dns_ratio"] == 0.5


def test_validate_and_sanitize_handles_invalid_values():
    messy_df = pd.DataFrame(
        [
            {"packet_count": "bad", "total_bytes": float("nan"), "avg_packet_size": float("inf")},
            {"packet_count": -5, "total_bytes": 1000, "avg_packet_size": 250},
        ]
    )
    sanitized, warnings = validate_and_sanitize_features(messy_df)
    assert list(sanitized.columns) == FEATURE_COLUMNS
    assert len(warnings) >= 2
    assert not sanitized.isna().any().any()
    assert not sanitized.map(lambda v: math.isinf(v)).any().any()
    assert sanitized.loc[0, "packet_count"] == 0.0
    assert sanitized.loc[1, "packet_count"] == 0.0  # negative clamped to 0


def test_validate_empty_input():
    sanitized, warnings = validate_and_sanitize_features([])
    assert sanitized.empty
    assert warnings
