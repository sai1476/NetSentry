"""Traffic volume threshold detection rule."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from backend.models.schemas import PacketMetadata


class TrafficThresholdDetector:
    """Monitors global and per-source packet/byte volume within a sliding window."""

    RULE_NAME = "traffic_volume_threshold"
    CATEGORY = "traffic_threshold"

    def __init__(
        self,
        window_seconds: int = 30,
        packet_threshold: int = 200,
        byte_threshold: int = 250000,
        source_packet_threshold: int = 100,
    ) -> None:
        self.window_seconds = max(1, int(window_seconds))
        self.packet_threshold = max(10, int(packet_threshold))
        self.byte_threshold = max(1024, int(byte_threshold))
        self.source_packet_threshold = max(5, int(source_packet_threshold))

        self._global_events: deque[tuple[float, int]] = deque()
        self._global_bytes: int = 0
        self._source_events: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._source_bytes: dict[str, int] = defaultdict(int)

    def reset(self) -> None:
        self._global_events.clear()
        self._global_bytes = 0
        self._source_events.clear()
        self._source_bytes.clear()

    def update_config(
        self,
        window_seconds: int | None = None,
        packet_threshold: int | None = None,
        byte_threshold: int | None = None,
        source_packet_threshold: int | None = None,
    ) -> None:
        if window_seconds is not None:
            self.window_seconds = max(1, int(window_seconds))
        if packet_threshold is not None:
            self.packet_threshold = max(10, int(packet_threshold))
        if byte_threshold is not None:
            self.byte_threshold = max(1024, int(byte_threshold))
        if source_packet_threshold is not None:
            self.source_packet_threshold = max(5, int(source_packet_threshold))

    def evaluate(self, packet: PacketMetadata) -> list[dict[str, Any]]:
        """Evaluate global and per-source traffic volume thresholds."""
        now = packet.timestamp
        cutoff = now - self.window_seconds
        pkt_len = max(0, int(packet.length))
        src_ip = packet.src_ip

        findings: list[dict[str, Any]] = []

        # Update global rolling window
        self._global_events.append((now, pkt_len))
        self._global_bytes += pkt_len
        while self._global_events and self._global_events[0][0] < cutoff:
            _, old_len = self._global_events.popleft()
            self._global_bytes -= old_len

        global_count = len(self._global_events)
        if global_count >= self.packet_threshold:
            severity = "critical" if global_count >= self.packet_threshold * 2 else "high"
            findings.append(
                {
                    "rule_name": "global_packet_rate_threshold",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": None,
                    "reason": (
                        f"Total traffic exceeded packet threshold: {global_count} packets "
                        f"in {self.window_seconds}s (threshold: {self.packet_threshold})."
                    ),
                    "evidence": {
                        "packet_count_in_window": global_count,
                        "bytes_in_window": self._global_bytes,
                        "window_seconds": self.window_seconds,
                        "threshold": self.packet_threshold,
                        "scope": "global_packets",
                    },
                    "cooldown_key": "traffic:global_packets",
                }
            )
        elif self._global_bytes >= self.byte_threshold:
            severity = "high" if self._global_bytes >= self.byte_threshold * 2 else "medium"
            findings.append(
                {
                    "rule_name": "global_byte_rate_threshold",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": None,
                    "reason": (
                        f"Total traffic exceeded byte threshold: {self._global_bytes:,} bytes "
                        f"in {self.window_seconds}s (threshold: {self.byte_threshold:,} bytes)."
                    ),
                    "evidence": {
                        "packet_count_in_window": global_count,
                        "bytes_in_window": self._global_bytes,
                        "window_seconds": self.window_seconds,
                        "threshold": self.byte_threshold,
                        "scope": "global_bytes",
                    },
                    "cooldown_key": "traffic:global_bytes",
                }
            )

        # Update per-source rolling window
        src_dq = self._source_events[src_ip]
        src_dq.append((now, pkt_len))
        self._source_bytes[src_ip] += pkt_len
        while src_dq and src_dq[0][0] < cutoff:
            _, old_len = src_dq.popleft()
            self._source_bytes[src_ip] -= old_len

        src_count = len(src_dq)
        if src_count >= self.source_packet_threshold:
            severity = "high" if src_count >= self.source_packet_threshold * 2 else "medium"
            findings.append(
                {
                    "rule_name": "source_packet_spike_threshold",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": packet.dst_ip,
                    "reason": (
                        f"Source host {src_ip} generated {src_count} packets "
                        f"({self._source_bytes[src_ip]:,} bytes) in {self.window_seconds}s "
                        f"(threshold: {self.source_packet_threshold})."
                    ),
                    "evidence": {
                        "packet_count_in_window": src_count,
                        "bytes_in_window": self._source_bytes[src_ip],
                        "window_seconds": self.window_seconds,
                        "threshold": self.source_packet_threshold,
                        "scope": "per_source",
                    },
                    "cooldown_key": f"traffic:src:{src_ip}",
                }
            )

        return findings
