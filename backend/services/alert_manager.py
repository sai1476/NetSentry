"""Thread-safe security alert manager with filtering and JSONL persistence."""

from __future__ import annotations

import json
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.models.schemas import AlertRecord, VALID_SEVERITIES, utc_now_iso
from backend.utils.logger import get_logger

logger = get_logger("alerts")


class AlertManager:
    """Stores, filters, persists, and summarizes NetSentry security alerts."""

    def __init__(self, log_path: Path | None = None, max_memory_alerts: int = 2000) -> None:
        self._lock = threading.Lock()
        self._alerts: list[AlertRecord] = []
        self._max_memory_alerts = max_memory_alerts
        self._log_path = log_path
        self._seq = 0

    def create_alert(
        self,
        source_ip: str,
        category: str,
        severity: str,
        reason: str,
        evidence: dict[str, Any] | None = None,
        destination_ip: str | None = None,
        rule_name: str = "",
        data_source: str = "live",
        timestamp: str | None = None,
    ) -> AlertRecord:
        """Create, store, and optionally persist a new AlertRecord."""
        with self._lock:
            self._seq += 1
            date_tag = datetime.now(timezone.utc).strftime("%Y%m%d")
            alert_id = f"ALT-{date_tag}-{self._seq:04d}"

            sev = (severity or "medium").lower()
            if sev not in VALID_SEVERITIES:
                sev = "medium"

            record = AlertRecord(
                alert_id=alert_id,
                timestamp=timestamp or utc_now_iso(),
                source_ip=source_ip or "unknown",
                destination_ip=destination_ip,
                category=category or "unknown",
                severity=sev,
                reason=reason,
                evidence=evidence or {},
                rule_name=rule_name,
                data_source=data_source or "live",
                acknowledged=False,
            )
            self._alerts.append(record)
            if len(self._alerts) > self._max_memory_alerts:
                self._alerts = self._alerts[-self._max_memory_alerts :]

            if self._log_path is not None:
                try:
                    self._log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self._log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record.to_dict()) + "\n")
                except OSError as exc:
                    logger.warning("Failed writing alert to %s: %s", self._log_path, exc)

            return record

    def add_alert(self, record: AlertRecord) -> AlertRecord:
        """Insert a pre-constructed AlertRecord (e.g., from Zeek or Suricata)."""
        with self._lock:
            self._alerts.append(record)
            if len(self._alerts) > self._max_memory_alerts:
                self._alerts = self._alerts[-self._max_memory_alerts :]
            if self._log_path is not None:
                try:
                    self._log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self._log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record.to_dict()) + "\n")
                except OSError:
                    pass
            return record

    def get_alerts(
        self,
        severity: str | None = None,
        category: str | None = None,
        data_source: str | None = None,
        acknowledged: bool | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Return newest-first filtered alert dictionaries."""
        with self._lock:
            snapshot = list(reversed(self._alerts))

        sev_f = severity.strip().lower() if severity else None
        cat_f = category.strip().lower() if category else None
        src_f = data_source.strip().lower() if data_source else None
        term = search.strip().lower() if search else None

        output: list[dict[str, Any]] = []
        for alert in snapshot:
            if sev_f and sev_f != "all" and alert.severity.lower() != sev_f:
                continue
            if cat_f and cat_f != "all" and alert.category.lower() != cat_f:
                continue
            if src_f and src_f != "all" and alert.data_source.lower() != src_f:
                continue
            if acknowledged is not None and alert.acknowledged != acknowledged:
                continue
            if term:
                haystack = " ".join(
                    [
                        alert.alert_id,
                        alert.source_ip,
                        alert.destination_ip or "",
                        alert.category,
                        alert.severity,
                        alert.reason,
                        alert.rule_name,
                        json.dumps(alert.evidence),
                    ]
                ).lower()
                if term not in haystack:
                    continue
            output.append(alert.to_dict())
            if len(output) >= max(1, min(limit, 1000)):
                break

        return output

    def acknowledge_alert(self, alert_id: str, acknowledged: bool = True) -> bool:
        with self._lock:
            for alert in self._alerts:
                if alert.alert_id == alert_id:
                    alert.acknowledged = acknowledged
                    return True
        return False

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            by_severity: Counter[str] = Counter()
            by_category: Counter[str] = Counter()
            by_source: Counter[str] = Counter()
            unack = 0
            for alert in self._alerts:
                by_severity[alert.severity] += 1
                by_category[alert.category] += 1
                by_source[alert.data_source] += 1
                if not alert.acknowledged:
                    unack += 1
            return {
                "total_alerts": len(self._alerts),
                "unacknowledged": unack,
                "critical_alerts": by_severity.get("critical", 0),
                "high_alerts": by_severity.get("high", 0),
                "medium_alerts": by_severity.get("medium", 0),
                "low_alerts": by_severity.get("low", 0),
                "by_severity": {
                    "critical": by_severity.get("critical", 0),
                    "high": by_severity.get("high", 0),
                    "medium": by_severity.get("medium", 0),
                    "low": by_severity.get("low", 0),
                },
                "by_category": dict(by_category),
                "by_data_source": dict(by_source),
            }

    def clear(self) -> None:
        with self._lock:
            self._alerts.clear()
