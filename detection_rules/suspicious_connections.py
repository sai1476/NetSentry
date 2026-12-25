"""Suspicious connection pattern detection rule."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from backend.models.schemas import PacketMetadata


# Commonly targeted administrative or lateral-movement ports
SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "MS-RPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    4444: "Common C2/Metasploit default",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
}


class SuspiciousConnectionDetector:
    """Identifies high connection frequency, SYN floods, and abnormal port targeting."""

    RULE_NAME = "suspicious_connection_pattern"
    CATEGORY = "suspicious_connection"

    def __init__(
        self,
        window_seconds: int = 60,
        freq_threshold: int = 30,
        syn_ratio_threshold: float = 0.75,
        min_packets: int = 10,
        sensitive_ports: dict[int, str] | None = None,
    ) -> None:
        self.window_seconds = max(1, int(window_seconds))
        self.freq_threshold = max(5, int(freq_threshold))
        self.syn_ratio_threshold = min(1.0, max(0.3, float(syn_ratio_threshold)))
        self.min_packets = max(3, int(min_packets))
        self.sensitive_ports = sensitive_ports if sensitive_ports is not None else dict(SENSITIVE_PORTS)

        # (src_ip, dst_ip, dst_port) -> deque of (timestamp, tcp_flags)
        self._flow_events: dict[tuple[str, str, int | None], deque[tuple[float, str]]] = defaultdict(deque)
        # (src_ip, dst_ip) -> deque of (timestamp, tcp_flags, dst_port)
        self._pair_events: dict[tuple[str, str], deque[tuple[float, str, int | None]]] = defaultdict(deque)

    def reset(self) -> None:
        self._flow_events.clear()
        self._pair_events.clear()

    def update_config(
        self,
        window_seconds: int | None = None,
        freq_threshold: int | None = None,
        syn_ratio_threshold: float | None = None,
        min_packets: int | None = None,
    ) -> None:
        if window_seconds is not None:
            self.window_seconds = max(1, int(window_seconds))
        if freq_threshold is not None:
            self.freq_threshold = max(5, int(freq_threshold))
        if syn_ratio_threshold is not None:
            self.syn_ratio_threshold = min(1.0, max(0.3, float(syn_ratio_threshold)))
        if min_packets is not None:
            self.min_packets = max(3, int(min_packets))

    def _prune(self, dq: deque, cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def evaluate(self, packet: PacketMetadata) -> list[dict[str, Any]]:
        """Evaluate packet for suspicious connection frequency or abnormal flag patterns."""
        if packet.protocol not in ("TCP", "UDP"):
            return []

        now = packet.timestamp
        cutoff = now - self.window_seconds
        src_ip = packet.src_ip
        dst_ip = packet.dst_ip
        dst_port = packet.dst_port
        flags = packet.tcp_flags or ""

        findings: list[dict[str, Any]] = []

        flow_key = (src_ip, dst_ip, dst_port)
        flow_dq = self._flow_events[flow_key]
        flow_dq.append((now, flags))
        self._prune(flow_dq, cutoff)

        pair_key = (src_ip, dst_ip)
        pair_dq = self._pair_events[pair_key]
        pair_dq.append((now, flags, dst_port))
        self._prune(pair_dq, cutoff)

        # 1. Repeated attempts against sensitive administrative ports
        if dst_port in self.sensitive_ports and len(flow_dq) >= max(8, self.freq_threshold // 2):
            syn_only = sum(1 for _, fl in flow_dq if "S" in fl and "A" not in fl)
            service_label = self.sensitive_ports[dst_port]
            severity = "high" if dst_port in (23, 445, 3389, 4444) else "medium"
            if len(flow_dq) >= self.freq_threshold:
                severity = "high"
            findings.append(
                {
                    "rule_name": "repeated_sensitive_port_access",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "reason": (
                        f"High connection frequency ({len(flow_dq)} packets in {self.window_seconds}s) "
                        f"from {src_ip} to sensitive port {dst_port} ({service_label}) on {dst_ip}."
                    ),
                    "evidence": {
                        "dst_port": dst_port,
                        "service": service_label,
                        "packet_count_in_window": len(flow_dq),
                        "syn_only_count": syn_only,
                        "window_seconds": self.window_seconds,
                    },
                    "cooldown_key": f"sens_port:{src_ip}:{dst_ip}:{dst_port}",
                }
            )

        # 2. High connection frequency between host pair (non-DNS)
        elif packet.protocol == "TCP" and len(pair_dq) >= self.freq_threshold:
            syn_only = sum(1 for _, fl, _ in pair_dq if "S" in fl and "A" not in fl)
            rst_count = sum(1 for _, fl, _ in pair_dq if "R" in fl)
            syn_ratio = syn_only / len(pair_dq)
            rst_ratio = rst_count / len(pair_dq)

            if syn_ratio >= self.syn_ratio_threshold and len(pair_dq) >= self.min_packets:
                findings.append(
                    {
                        "rule_name": "high_syn_ratio_connection_burst",
                        "category": self.CATEGORY,
                        "severity": "critical" if len(pair_dq) >= self.freq_threshold * 2 else "high",
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "reason": (
                            f"Abnormal TCP SYN burst from {src_ip} to {dst_ip}: "
                            f"{len(pair_dq)} packets in {self.window_seconds}s with "
                            f"{syn_ratio:.0%} unacknowledged SYN flags."
                        ),
                        "evidence": {
                            "packet_count_in_window": len(pair_dq),
                            "syn_only_count": syn_only,
                            "syn_ratio": round(syn_ratio, 3),
                            "rst_count": rst_count,
                            "window_seconds": self.window_seconds,
                            "threshold": self.freq_threshold,
                        },
                        "cooldown_key": f"syn_burst:{src_ip}:{dst_ip}",
                    }
                )
            elif rst_ratio >= 0.45 and len(pair_dq) >= self.min_packets:
                findings.append(
                    {
                        "rule_name": "high_rst_connection_pattern",
                        "category": self.CATEGORY,
                        "severity": "medium",
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "reason": (
                            f"Elevated TCP RST ratio ({rst_ratio:.0%}) between {src_ip} and {dst_ip} "
                            f"across {len(pair_dq)} packets in {self.window_seconds}s."
                        ),
                        "evidence": {
                            "packet_count_in_window": len(pair_dq),
                            "rst_count": rst_count,
                            "rst_ratio": round(rst_ratio, 3),
                            "window_seconds": self.window_seconds,
                        },
                        "cooldown_key": f"rst_pattern:{src_ip}:{dst_ip}",
                    }
                )
            else:
                findings.append(
                    {
                        "rule_name": self.RULE_NAME,
                        "category": self.CATEGORY,
                        "severity": "medium",
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "reason": (
                            f"Elevated connection frequency from {src_ip} to {dst_ip}: "
                            f"{len(pair_dq)} TCP packets in {self.window_seconds}s "
                            f"(threshold: {self.freq_threshold})."
                        ),
                        "evidence": {
                            "packet_count_in_window": len(pair_dq),
                            "unique_dst_ports": len({p for _, _, p in pair_dq if p is not None}),
                            "window_seconds": self.window_seconds,
                            "threshold": self.freq_threshold,
                        },
                        "cooldown_key": f"conn_freq:{src_ip}:{dst_ip}",
                    }
                )

        return findings
