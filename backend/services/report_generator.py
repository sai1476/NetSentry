"""Security report generator supporting JSON and CSV exports."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import EXPORTS_DIR


def _sanitize_csv_cell(value: Any) -> Any:
    """Mitigate CSV spreadsheet formula injection."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


class ReportGenerator:
    """Builds and persists downloadable JSON and CSV NetSentry security reports."""

    def __init__(self, exports_dir: Path | None = None) -> None:
        self.exports_dir = exports_dir or EXPORTS_DIR
        self.exports_dir.mkdir(parents=True, exist_ok=True)

    def build_report_payload(
        self,
        traffic_summary: dict[str, Any],
        alert_summary: dict[str, Any],
        alerts: list[dict[str, Any]],
        ml_status: dict[str, Any],
        capture_status: dict[str, Any],
    ) -> dict[str, Any]:
        now_iso = datetime.now(timezone.utc).isoformat()
        sources = list((traffic_summary.get("data_sources") or {}).keys())
        contains_simulated = any(s in ("sample_simulation", "pcap_replay") for s in sources)
        return {
            "report_metadata": {
                "application": "NetSentry",
                "generated_at": now_iso,
                "data_sources_present": sources,
                "contains_simulated_data": contains_simulated,
                "note": (
                    "This report includes simulated or replayed sample traffic."
                    if contains_simulated
                    else "Report reflects captured/ingested telemetry."
                ),
            },
            "capture_status": capture_status,
            "traffic_statistics": traffic_summary,
            "detection_summary": alert_summary,
            "ml_anomaly_summary": {
                "is_trained": ml_status.get("is_trained", False),
                "disclaimer": ml_status.get("disclaimer", ""),
                "last_analysis": ml_status.get("last_analysis", {}),
                "last_evaluation": ml_status.get("last_evaluation"),
            },
            "alerts": alerts,
        }

    def export_json(self, payload: dict[str, Any], filename: str | None = None) -> tuple[Path, str]:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_name = Path(filename or f"netsentry_report_{stamp}.json").name
        if not safe_name.endswith(".json"):
            safe_name += ".json"
        target = self.exports_dir / safe_name
        content = json.dumps(payload, indent=2)
        target.write_text(content, encoding="utf-8")
        return target, content

    def export_csv(self, payload: dict[str, Any], filename: str | None = None) -> tuple[Path, str]:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_name = Path(filename or f"netsentry_alerts_{stamp}.csv").name
        if not safe_name.endswith(".csv"):
            safe_name += ".csv"
        target = self.exports_dir / safe_name

        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "alert_id",
                "timestamp",
                "severity",
                "category",
                "rule_name",
                "source_ip",
                "destination_ip",
                "data_source",
                "acknowledged",
                "reason",
                "evidence_json",
            ]
        )

        alerts = payload.get("alerts") or []
        for alert in alerts:
            writer.writerow(
                [
                    _sanitize_csv_cell(alert.get("alert_id", "")),
                    _sanitize_csv_cell(alert.get("timestamp", "")),
                    _sanitize_csv_cell(alert.get("severity", "")),
                    _sanitize_csv_cell(alert.get("category", "")),
                    _sanitize_csv_cell(alert.get("rule_name", "")),
                    _sanitize_csv_cell(alert.get("source_ip", "")),
                    _sanitize_csv_cell(alert.get("destination_ip") or ""),
                    _sanitize_csv_cell(alert.get("data_source", "")),
                    _sanitize_csv_cell(alert.get("acknowledged", False)),
                    _sanitize_csv_cell(alert.get("reason", "")),
                    _sanitize_csv_cell(json.dumps(alert.get("evidence") or {})),
                ]
            )

        content = buffer.getvalue()
        target.write_text(content, encoding="utf-8")
        return target, content

    def list_exports(self) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        if not self.exports_dir.exists():
            return files
        for item in sorted(self.exports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if item.is_file() and item.suffix.lower() in (".json", ".csv"):
                stat = item.stat()
                files.append(
                    {
                        "filename": item.name,
                        "format": item.suffix.lstrip(".").upper(),
                        "size_bytes": stat.st_size,
                        "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    }
                )
        return files
