"""Data models and schemas for NetSentry."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


VALID_SEVERITIES = ("low", "medium", "high", "critical")
VALID_DATA_SOURCES = ("live", "pcap_replay", "sample_simulation", "zeek", "suricata")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class PacketMetadata:
    """Sanitized packet metadata (no raw payloads stored)."""

    timestamp: float
    timestamp_iso: str
    src_ip: str
    dst_ip: str
    protocol: str
    length: int
    ip_version: Optional[int] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: str = ""
    ttl: Optional[int] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    dns_query: Optional[str] = None
    dns_qtype: Optional[str] = None
    dns_is_response: bool = False
    dns_rcode: Optional[int] = None
    data_source: str = "live"
    interface: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AlertRecord:
    """Structured security alert emitted by detection rules, ML, or integrations."""

    alert_id: str
    timestamp: str
    source_ip: str
    category: str
    severity: str
    reason: str
    evidence: dict[str, Any] = field(default_factory=dict)
    destination_ip: Optional[str] = None
    rule_name: str = ""
    data_source: str = "live"
    acknowledged: bool = False

    def __post_init__(self) -> None:
        if self.severity not in VALID_SEVERITIES:
            self.severity = "medium"
        if not self.timestamp:
            self.timestamp = utc_now_iso()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "AlertRecord":
        return cls(
            alert_id=str(payload.get("alert_id", "")),
            timestamp=str(payload.get("timestamp", utc_now_iso())),
            source_ip=str(payload.get("source_ip", "unknown")),
            destination_ip=payload.get("destination_ip"),
            category=str(payload.get("category", "unknown")),
            severity=str(payload.get("severity", "medium")).lower(),
            reason=str(payload.get("reason", "")),
            evidence=payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {},
            rule_name=str(payload.get("rule_name", "")),
            data_source=str(payload.get("data_source", "live")),
            acknowledged=bool(payload.get("acknowledged", False)),
        )
