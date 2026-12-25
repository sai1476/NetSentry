"""Real-time traffic statistics and pattern analyzer."""

from __future__ import annotations

import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from backend.models.schemas import PacketMetadata


class TrafficAnalyzer:
    """Computes live and historical traffic analytics from sanitized PacketMetadata."""

    def __init__(self, max_timeline_buckets: int = 120) -> None:
        self._lock = threading.Lock()
        self._max_timeline_buckets = max_timeline_buckets
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._total_packets = 0
            self._total_bytes = 0
            self._protocols: Counter[str] = Counter()
            self._src_ips: Counter[str] = Counter()
            self._dst_ips: Counter[str] = Counter()
            self._dst_ports: Counter[int] = Counter()
            self._connections: Counter[tuple[str, str, int | None, str]] = Counter()
            self._dns_domains: Counter[str] = Counter()
            self._dns_qtypes: Counter[str] = Counter()
            self._dns_query_lengths: list[int] = []
            self._timeline: dict[int, dict[str, int]] = defaultdict(
                lambda: {"packets": 0, "bytes": 0, "dns": 0, "tcp": 0, "udp": 0, "icmp": 0}
            )
            self._data_sources: Counter[str] = Counter()

    def process_packet(self, packet: PacketMetadata) -> None:
        """Ingest one sanitized packet into aggregated analytics."""
        with self._lock:
            self._total_packets += 1
            pkt_len = max(0, int(packet.length))
            self._total_bytes += pkt_len

            proto = (packet.protocol or "OTHER").upper()
            self._protocols[proto] += 1
            self._src_ips[packet.src_ip] += 1
            self._dst_ips[packet.dst_ip] += 1
            self._data_sources[packet.data_source or "live"] += 1

            if packet.dst_port is not None:
                self._dst_ports[int(packet.dst_port)] += 1

            conn_key = (packet.src_ip, packet.dst_ip, packet.dst_port, proto)
            self._connections[conn_key] += 1

            if packet.dns_query and not packet.dns_is_response:
                domain = packet.dns_query.strip().rstrip(".").lower()
                if domain:
                    self._dns_domains[domain] += 1
                    self._dns_qtypes[(packet.dns_qtype or "A").upper()] += 1
                    self._dns_query_lengths.append(len(domain))
                    if len(self._dns_query_lengths) > 2000:
                        self._dns_query_lengths = self._dns_query_lengths[-2000:]

            # 1-second or 5-second timeline buckets (5s keeps Plotly smooth)
            bucket = int(packet.timestamp // 5) * 5
            entry = self._timeline[bucket]
            entry["packets"] += 1
            entry["bytes"] += pkt_len
            if proto == "DNS":
                entry["dns"] += 1
            elif proto == "TCP":
                entry["tcp"] += 1
            elif proto == "UDP":
                entry["udp"] += 1
            elif proto == "ICMP":
                entry["icmp"] += 1

            if len(self._timeline) > self._max_timeline_buckets * 2:
                sorted_keys = sorted(self._timeline.keys())
                for old_key in sorted_keys[: len(sorted_keys) - self._max_timeline_buckets]:
                    del self._timeline[old_key]

    def get_summary(self, top_n: int = 10) -> dict[str, Any]:
        """Return complete analytics snapshot for dashboard and reports."""
        with self._lock:
            sorted_buckets = sorted(self._timeline.keys())[-self._max_timeline_buckets :]
            timeline_series = [
                {
                    "timestamp": datetime.fromtimestamp(b, tz=timezone.utc).isoformat(),
                    "epoch": b,
                    **self._timeline[b],
                }
                for b in sorted_buckets
            ]

            avg_dns_len = (
                round(sum(self._dns_query_lengths) / len(self._dns_query_lengths), 2)
                if self._dns_query_lengths
                else 0.0
            )
            long_dns_count = sum(1 for ln in self._dns_query_lengths if ln >= 50)

            top_connections = [
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "dst_port": port,
                    "protocol": proto,
                    "count": cnt,
                }
                for (src, dst, port, proto), cnt in self._connections.most_common(top_n)
            ]

            return {
                "total_packets": self._total_packets,
                "total_bytes": self._total_bytes,
                "total_connections": len(self._connections),
                "unique_src_ips": len(self._src_ips),
                "unique_dst_ips": len(self._dst_ips),
                "protocol_distribution": dict(self._protocols),
                "data_sources": dict(self._data_sources),
                "top_source_ips": [
                    {"ip": ip, "packets": cnt} for ip, cnt in self._src_ips.most_common(top_n)
                ],
                "top_destination_ips": [
                    {"ip": ip, "packets": cnt} for ip, cnt in self._dst_ips.most_common(top_n)
                ],
                "top_destination_ports": [
                    {"port": port, "count": cnt} for port, cnt in self._dst_ports.most_common(top_n)
                ],
                "top_connections": top_connections,
                "dns_patterns": {
                    "total_queries": sum(self._dns_domains.values()),
                    "unique_domains": len(self._dns_domains),
                    "avg_domain_length": avg_dns_len,
                    "long_domain_queries": long_dns_count,
                    "query_types": dict(self._dns_qtypes),
                    "top_domains": [
                        {"domain": dom, "count": cnt}
                        for dom, cnt in self._dns_domains.most_common(top_n)
                    ],
                },
                "timeline": timeline_series,
            }
