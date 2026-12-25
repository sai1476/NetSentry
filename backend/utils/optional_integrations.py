"""Optional adapters for Zeek JSON logs and Suricata EVE JSON alerts.

The core NetSentry application does not require Zeek or Suricata.
"""

from __future__ import annotations

import json
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.models.schemas import AlertRecord, PacketMetadata, utc_now_iso


def get_optional_tools_status() -> dict[str, Any]:
    """Detect whether optional Zeek or Suricata executables are available on PATH."""
    zeek_bin = shutil.which("zeek") or shutil.which("bro")
    suricata_bin = shutil.which("suricata")
    return {
        "zeek": {
            "installed": zeek_bin is not None,
            "binary_path": zeek_bin,
            "mode": "optional_json_adapter",
            "supported_logs": ["conn.log (JSON)", "dns.log (JSON)", "notice.log (JSON)"],
        },
        "suricata": {
            "installed": suricata_bin is not None,
            "binary_path": suricata_bin,
            "mode": "optional_eve_json_adapter",
            "supported_logs": ["eve.json (alert, dns, flow events)"],
        },
    }


def _epoch_to_iso(ts: Any) -> tuple[float, str]:
    if isinstance(ts, (int, float)):
        return float(ts), datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    if isinstance(ts, str):
        try:
            normalized = ts.replace("Z", "+00:00")
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp(), dt.isoformat()
        except ValueError:
            pass
    now = datetime.now(timezone.utc)
    return now.timestamp(), now.isoformat()


def _suricata_severity_label(sev: Any) -> str:
    """Suricata uses 1=highest, 2=medium/high, 3=medium, 4+=low."""
    try:
        val = int(sev)
    except (TypeError, ValueError):
        return "medium"
    if val <= 1:
        return "critical"
    if val == 2:
        return "high"
    if val == 3:
        return "medium"
    return "low"


def parse_zeek_json_lines(lines: list[str] | str) -> dict[str, list[Any]]:
    """Parse Zeek JSON lines into NetSentry PacketMetadata and AlertRecord objects."""
    if isinstance(lines, str):
        line_iter = lines.splitlines()
    else:
        line_iter = lines

    packets: list[PacketMetadata] = []
    alerts: list[AlertRecord] = []
    errors = 0

    for raw in line_iter:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            errors += 1
            continue
        if not isinstance(rec, dict):
            errors += 1
            continue

        ts_float, ts_iso = _epoch_to_iso(rec.get("ts"))
        src_ip = str(rec.get("id.orig_h") or rec.get("src") or "")
        dst_ip = str(rec.get("id.resp_h") or rec.get("dst") or "")
        src_port = rec.get("id.orig_p")
        dst_port = rec.get("id.resp_p")

        # Notice log entry -> alert
        if "note" in rec and "msg" in rec:
            alerts.append(
                AlertRecord(
                    alert_id=f"ZEEK-{uuid.uuid4().hex[:8].upper()}",
                    timestamp=ts_iso,
                    source_ip=src_ip or "unknown",
                    destination_ip=dst_ip or None,
                    category="zeek_notice",
                    severity="medium",
                    reason=f"Zeek notice ({rec.get('note')}): {rec.get('msg')}",
                    evidence={
                        "note": rec.get("note"),
                        "sub": rec.get("sub"),
                        "uid": rec.get("uid"),
                        "actions": rec.get("actions"),
                    },
                    rule_name=f"zeek:{rec.get('note')}",
                    data_source="zeek",
                )
            )
            continue

        proto_raw = str(rec.get("proto") or "").upper()
        if "query" in rec:
            proto = "DNS"
        elif proto_raw in ("TCP", "UDP", "ICMP"):
            proto = proto_raw
        else:
            proto = proto_raw or "OTHER"

        byte_len = int(rec.get("orig_bytes") or 0) + int(rec.get("resp_bytes") or 0)
        packets.append(
            PacketMetadata(
                timestamp=ts_float,
                timestamp_iso=ts_iso,
                src_ip=src_ip or "0.0.0.0",
                dst_ip=dst_ip or "0.0.0.0",
                protocol=proto,
                length=max(byte_len, 0),
                src_port=int(src_port) if src_port is not None else None,
                dst_port=int(dst_port) if dst_port is not None else None,
                dns_query=str(rec["query"]) if rec.get("query") else None,
                dns_qtype=str(rec["qtype_name"]) if rec.get("qtype_name") else None,
                dns_is_response=bool(rec.get("answers")),
                data_source="zeek",
            )
        )

    return {"packets": packets, "alerts": alerts, "parse_errors": [errors]}


def parse_suricata_eve_lines(lines: list[str] | str) -> dict[str, list[Any]]:
    """Parse Suricata EVE JSON lines into NetSentry PacketMetadata and AlertRecord objects."""
    if isinstance(lines, str):
        line_iter = lines.splitlines()
    else:
        line_iter = lines

    packets: list[PacketMetadata] = []
    alerts: list[AlertRecord] = []
    errors = 0

    for raw in line_iter:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            errors += 1
            continue
        if not isinstance(rec, dict):
            errors += 1
            continue

        ts_float, ts_iso = _epoch_to_iso(rec.get("timestamp"))
        event_type = str(rec.get("event_type") or "").lower()
        src_ip = str(rec.get("src_ip") or "unknown")
        dst_ip = str(rec.get("dest_ip") or "")
        src_port = rec.get("src_port")
        dst_port = rec.get("dest_port")
        proto = str(rec.get("proto") or "OTHER").upper()

        if event_type == "alert" and isinstance(rec.get("alert"), dict):
            alert_obj = rec["alert"]
            alerts.append(
                AlertRecord(
                    alert_id=f"SURI-{uuid.uuid4().hex[:8].upper()}",
                    timestamp=ts_iso or utc_now_iso(),
                    source_ip=src_ip,
                    destination_ip=dst_ip or None,
                    category="suricata_alert",
                    severity=_suricata_severity_label(alert_obj.get("severity")),
                    reason=str(alert_obj.get("signature") or "Suricata signature match"),
                    evidence={
                        "signature_id": alert_obj.get("signature_id"),
                        "category": alert_obj.get("category"),
                        "action": alert_obj.get("action"),
                        "proto": proto,
                        "src_port": src_port,
                        "dest_port": dst_port,
                    },
                    rule_name=f"suricata:sid:{alert_obj.get('signature_id', 'unknown')}",
                    data_source="suricata",
                )
            )
        elif event_type in ("dns", "flow"):
            dns_info = rec.get("dns") if isinstance(rec.get("dns"), dict) else {}
            flow_info = rec.get("flow") if isinstance(rec.get("flow"), dict) else {}
            byte_len = int(flow_info.get("bytes_toserver") or 0) + int(
                flow_info.get("bytes_toclient") or 0
            )
            packets.append(
                PacketMetadata(
                    timestamp=ts_float,
                    timestamp_iso=ts_iso,
                    src_ip=src_ip if src_ip != "unknown" else "0.0.0.0",
                    dst_ip=dst_ip or "0.0.0.0",
                    protocol="DNS" if event_type == "dns" else proto,
                    length=max(byte_len, 0),
                    src_port=int(src_port) if src_port is not None else None,
                    dst_port=int(dst_port) if dst_port is not None else None,
                    dns_query=str(dns_info.get("rrname")) if dns_info.get("rrname") else None,
                    dns_qtype=str(dns_info.get("rrtype")) if dns_info.get("rrtype") else None,
                    dns_is_response=str(dns_info.get("type", "")).lower() == "answer",
                    data_source="suricata",
                )
            )

    return {"packets": packets, "alerts": alerts, "parse_errors": [errors]}


def load_zeek_file(path: str | Path) -> dict[str, list[Any]]:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Zeek log file not found: {file_path}")
    return parse_zeek_json_lines(file_path.read_text(encoding="utf-8", errors="replace"))


def load_suricata_file(path: str | Path) -> dict[str, list[Any]]:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Suricata EVE JSON file not found: {file_path}")
    return parse_suricata_eve_lines(file_path.read_text(encoding="utf-8", errors="replace"))
