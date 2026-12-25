"""Port scan detection rule using sliding time windows."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from backend.models.schemas import PacketMetadata


class PortScanDetector:
    """Detects hosts probing unusually many destination ports within a time window."""

    RULE_NAME = "port_scan_sliding_window"
    CATEGORY = "port_scan"

    def __init__(
        self,
        window_seconds: int = 60,
        port_threshold: int = 15,
        critical_threshold: int = 40,
    ) -> None:
        self.window_seconds = max(1, int(window_seconds))
        self.port_threshold = max(2, int(port_threshold))
        self.critical_threshold = max(self.port_threshold + 1, int(critical_threshold))
        # (src_ip, dst_ip) -> deque of (timestamp, dst_port, tcp_flags)
        self._pair_events: dict[tuple[str, str], deque[tuple[float, int, str]]] = defaultdict(deque)
        # src_ip -> deque of (timestamp, dst_ip, dst_port, tcp_flags)
        self._src_events: dict[str, deque[tuple[float, str, int, str]]] = defaultdict(deque)

    def reset(self) -> None:
        self._pair_events.clear()
        self._src_events.clear()

    def update_config(
        self,
        window_seconds: int | None = None,
        port_threshold: int | None = None,
        critical_threshold: int | None = None,
    ) -> None:
        if window_seconds is not None:
            self.window_seconds = max(1, int(window_seconds))
        if port_threshold is not None:
            self.port_threshold = max(2, int(port_threshold))
        if critical_threshold is not None:
            self.critical_threshold = max(self.port_threshold + 1, int(critical_threshold))

    def _prune(self, dq: deque, cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def evaluate(self, packet: PacketMetadata) -> list[dict[str, Any]]:
        """Evaluate a single packet and return any triggered port-scan findings."""
        if packet.dst_port is None or packet.protocol not in ("TCP", "UDP"):
            return []

        now = packet.timestamp
        cutoff = now - self.window_seconds
        src_ip = packet.src_ip
        dst_ip = packet.dst_ip
        dst_port = int(packet.dst_port)
        flags = packet.tcp_flags or ""

        findings: list[dict[str, Any]] = []

        pair_key = (src_ip, dst_ip)
        pair_dq = self._pair_events[pair_key]
        pair_dq.append((now, dst_port, flags))
        self._prune(pair_dq, cutoff)

        unique_ports = sorted({port for _, port, _ in pair_dq})
        if len(unique_ports) >= self.port_threshold:
            syn_only_count = sum(1 for _, _, fl in pair_dq if "S" in fl and "A" not in fl)
            syn_ratio = syn_only_count / len(pair_dq) if pair_dq else 0.0
            severity = "critical" if len(unique_ports) >= self.critical_threshold else "high"
            scan_hint = "SYN scan pattern" if syn_ratio >= 0.7 else "multi-port connection sweep"
            findings.append(
                {
                    "rule_name": self.RULE_NAME,
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "reason": (
                        f"Host {src_ip} contacted {len(unique_ports)} distinct destination ports "
                        f"on {dst_ip} within {self.window_seconds}s ({scan_hint}; threshold: {self.port_threshold})."
                    ),
                    "evidence": {
                        "unique_dst_ports": len(unique_ports),
                        "sample_ports": unique_ports[:25],
                        "packet_count_in_window": len(pair_dq),
                        "syn_only_ratio": round(syn_ratio, 3),
                        "window_seconds": self.window_seconds,
                        "threshold": self.port_threshold,
                        "scan_scope": "single_target",
                        "protocol": packet.protocol,
                    },
                    "cooldown_key": f"port_scan:{src_ip}:{dst_ip}",
                }
            )
            return findings

        # Cross-target sweep detection (same src touching many ports across different hosts)
        src_dq = self._src_events[src_ip]
        src_dq.append((now, dst_ip, dst_port, flags))
        self._prune(src_dq, cutoff)

        unique_src_ports = sorted({port for _, _, port, _ in src_dq})
        unique_targets = sorted({target for _, target, _, _ in src_dq})
        cross_threshold = max(self.port_threshold + 5, int(self.port_threshold * 1.25))
        if len(unique_targets) >= 2 and len(unique_src_ports) >= cross_threshold:
            severity = "critical" if len(unique_src_ports) >= self.critical_threshold else "high"
            findings.append(
                {
                    "rule_name": "port_scan_multi_target",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "reason": (
                        f"Host {src_ip} probed {len(unique_src_ports)} distinct ports across "
                        f"{len(unique_targets)} targets within {self.window_seconds}s."
                    ),
                    "evidence": {
                        "unique_dst_ports": len(unique_src_ports),
                        "sample_ports": unique_src_ports[:25],
                        "unique_targets": len(unique_targets),
                        "sample_targets": unique_targets[:10],
                        "window_seconds": self.window_seconds,
                        "threshold": cross_threshold,
                        "scan_scope": "multi_target",
                    },
                    "cooldown_key": f"port_scan_multi:{src_ip}",
                }
            )

        return findings
