"""Feature extraction and validation for NetSentry ML anomaly detection."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Sequence

import numpy as np
import pandas as pd

from backend.models.schemas import PacketMetadata
from detection_rules.dns_anomaly import calculate_shannon_entropy
from detection_rules.suspicious_connections import SENSITIVE_PORTS


FEATURE_COLUMNS: list[str] = [
    "packet_count",
    "total_bytes",
    "avg_packet_size",
    "std_packet_size",
    "unique_dst_ips",
    "unique_dst_ports",
    "unique_src_ports",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "dns_ratio",
    "syn_ratio",
    "rst_ratio",
    "sensitive_port_ratio",
    "dns_avg_len",
    "dns_max_entropy",
    "packets_per_second",
    "bytes_per_second",
]


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        num = float(value)
        if np.isnan(num) or np.isinf(num):
            return default
        return num
    except (TypeError, ValueError):
        return default


def extract_source_features(
    packets: Sequence[PacketMetadata | dict[str, Any]],
    min_packets: int = 1,
) -> pd.DataFrame:
    """Aggregate packets by source IP into numerical behavioral feature vectors.

    Returns a DataFrame containing `src_ip` plus all `FEATURE_COLUMNS`.
    """
    if not packets:
        return pd.DataFrame(columns=["src_ip"] + FEATURE_COLUMNS)

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for pkt in packets:
        data = pkt.to_dict() if isinstance(pkt, PacketMetadata) else pkt
        if not isinstance(data, dict):
            continue
        src = str(data.get("src_ip") or "").strip()
        if not src:
            continue
        grouped[src].append(data)

    rows: list[dict[str, Any]] = []
    for src_ip, pkts in grouped.items():
        count = len(pkts)
        if count < min_packets:
            continue

        lengths = np.array([max(0.0, _safe_float(p.get("length"), 0.0)) for p in pkts], dtype=float)
        timestamps = np.array([_safe_float(p.get("timestamp"), 0.0) for p in pkts], dtype=float)
        duration = max(float(timestamps.max() - timestamps.min()), 1.0) if count > 1 else 1.0

        total_bytes = float(lengths.sum())
        avg_size = float(lengths.mean())
        std_size = float(lengths.std()) if count > 1 else 0.0

        dst_ips = {str(p.get("dst_ip")) for p in pkts if p.get("dst_ip")}
        dst_ports = {int(p["dst_port"]) for p in pkts if p.get("dst_port") is not None}
        src_ports = {int(p["src_port"]) for p in pkts if p.get("src_port") is not None}

        protocols = [str(p.get("protocol") or "").upper() for p in pkts]
        tcp_count = sum(1 for pr in protocols if pr == "TCP")
        udp_count = sum(1 for pr in protocols if pr == "UDP")
        icmp_count = sum(1 for pr in protocols if pr == "ICMP")
        dns_count = sum(1 for pr in protocols if pr == "DNS")

        flags_list = [str(p.get("tcp_flags") or "") for p in pkts]
        syn_only_count = sum(1 for fl in flags_list if "S" in fl and "A" not in fl)
        rst_count = sum(1 for fl in flags_list if "R" in fl)
        sensitive_hits = sum(
            1
            for p in pkts
            if p.get("dst_port") is not None and int(p["dst_port"]) in SENSITIVE_PORTS
        )

        dns_queries = [str(p.get("dns_query")).strip().rstrip(".") for p in pkts if p.get("dns_query")]
        dns_avg_len = (
            float(np.mean([len(q) for q in dns_queries])) if dns_queries else 0.0
        )
        dns_max_entropy = 0.0
        for q in dns_queries:
            labels = [lbl for lbl in q.lower().split(".") if lbl]
            sub = ".".join(labels[:-2]) if len(labels) > 2 else (labels[0] if labels else "")
            if len(sub) >= 8:
                dns_max_entropy = max(dns_max_entropy, calculate_shannon_entropy(sub))

        rows.append(
            {
                "src_ip": src_ip,
                "packet_count": float(count),
                "total_bytes": total_bytes,
                "avg_packet_size": round(avg_size, 3),
                "std_packet_size": round(std_size, 3),
                "unique_dst_ips": float(len(dst_ips)),
                "unique_dst_ports": float(len(dst_ports)),
                "unique_src_ports": float(len(src_ports)),
                "tcp_ratio": round(tcp_count / count, 4),
                "udp_ratio": round(udp_count / count, 4),
                "icmp_ratio": round(icmp_count / count, 4),
                "dns_ratio": round(dns_count / count, 4),
                "syn_ratio": round(syn_only_count / count, 4),
                "rst_ratio": round(rst_count / count, 4),
                "sensitive_port_ratio": round(sensitive_hits / count, 4),
                "dns_avg_len": round(dns_avg_len, 3),
                "dns_max_entropy": round(dns_max_entropy, 3),
                "packets_per_second": round(count / duration, 3),
                "bytes_per_second": round(total_bytes / duration, 3),
            }
        )

    return pd.DataFrame(rows, columns=["src_ip"] + FEATURE_COLUMNS)


def validate_and_sanitize_features(
    df: pd.DataFrame | Sequence[dict[str, Any]],
) -> tuple[pd.DataFrame, list[str]]:
    """Validate and sanitize feature matrix so malformed input never crashes the ML model.

    Missing columns are filled with 0.0; non-numeric, NaN, and Inf values are coerced to 0.0.
    Returns (sanitized_feature_df, warnings).
    """
    warnings: list[str] = []

    if isinstance(df, pd.DataFrame):
        working = df.copy()
    else:
        working = pd.DataFrame(list(df))

    if working.empty:
        return pd.DataFrame(columns=FEATURE_COLUMNS), ["Input feature set is empty."]

    missing_cols = [col for col in FEATURE_COLUMNS if col not in working.columns]
    if missing_cols:
        warnings.append(f"Missing columns filled with 0.0: {', '.join(missing_cols)}")
        for col in missing_cols:
            working[col] = 0.0

    sanitized = pd.DataFrame(index=working.index)
    invalid_cells = 0
    for col in FEATURE_COLUMNS:
        series = pd.to_numeric(working[col], errors="coerce")
        bad_mask = series.isna() | np.isinf(series.fillna(0.0))
        invalid_cells += int(bad_mask.sum())
        series = series.replace([np.inf, -np.inf], np.nan).fillna(0.0)
        # Clamp negative values for non-negative traffic counts/ratios
        series = series.clip(lower=0.0)
        sanitized[col] = series.astype(float)

    if invalid_cells > 0:
        warnings.append(f"Replaced {invalid_cells} invalid/non-numeric/NaN/Inf cell(s) with 0.0.")

    return sanitized, warnings
