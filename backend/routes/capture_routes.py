"""Packet capture, interface discovery, sample traffic, and optional log ingestion routes."""

from __future__ import annotations

import pandas as pd
from flask import Blueprint, current_app, jsonify, request

from backend.config import Config
from backend.services.packet_parser import parse_dict_packet
from backend.utils.npcap_check import get_capture_environment_status
from backend.utils.optional_integrations import (
    get_optional_tools_status,
    parse_suricata_eve_lines,
    parse_zeek_json_lines,
)

capture_bp = Blueprint("capture", __name__, url_prefix="/api/capture")


@capture_bp.get("/environment")
def get_environment():
    """Report Npcap, Scapy, Administrator privileges, and optional Zeek/Suricata status."""
    return jsonify(
        {
            "capture": get_capture_environment_status(),
            "optional_integrations": get_optional_tools_status(),
        }
    )


@capture_bp.get("/interfaces")
def list_interfaces():
    core = current_app.extensions["netsentry_core"]
    interfaces = core.capture.list_interfaces()
    return jsonify({"interfaces": interfaces, "count": len(interfaces)})


@capture_bp.get("/status")
def capture_status():
    core = current_app.extensions["netsentry_core"]
    return jsonify(
        {
            "capture": core.capture.get_status(),
            "environment": get_capture_environment_status(),
            "traffic": core.analyzer.get_summary(top_n=10),
        }
    )


@capture_bp.post("/start")
def start_capture():
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    interface = payload.get("interface")
    bpf_filter = str(payload.get("bpf_filter") or Config.DEFAULT_BPF_FILTER)
    promisc = bool(payload.get("promisc", Config.CAPTURE_PROMISC))

    result = core.capture.start_capture(
        interface=interface,
        bpf_filter=bpf_filter,
        promisc=promisc,
    )
    status_code = 200 if result.get("started") else 400
    return jsonify(result), status_code


@capture_bp.post("/stop")
def stop_capture():
    core = current_app.extensions["netsentry_core"]
    return jsonify(core.capture.stop_capture())


@capture_bp.get("/packets")
def get_packets():
    core = current_app.extensions["netsentry_core"]
    limit = request.args.get("limit", default=200, type=int)
    protocol = request.args.get("protocol", default=None, type=str)
    data_source = request.args.get("data_source", default=None, type=str)
    search = request.args.get("search", default=None, type=str)
    packets = core.capture.get_recent_packets(
        limit=limit,
        protocol=protocol,
        data_source=data_source,
        search=search,
    )
    return jsonify({"packets": packets, "count": len(packets)})


@capture_bp.get("/summary")
def get_traffic_summary():
    core = current_app.extensions["netsentry_core"]
    top_n = request.args.get("top_n", default=10, type=int)
    return jsonify(core.analyzer.get_summary(top_n=max(1, min(top_n, 50))))


@capture_bp.post("/load-sample")
def load_sample_traffic():
    """Load simulated sample CSV dataset (clearly tagged as sample_simulation)."""
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    clear_existing = bool(payload.get("clear_existing", False))
    run_ml = bool(payload.get("run_ml", True))

    if not Config.SAMPLE_CSV_PATH.exists():
        return jsonify({"error": f"Sample dataset not found at {Config.SAMPLE_CSV_PATH}"}), 404

    if clear_existing:
        core.reset_all_data()

    df = pd.read_csv(Config.SAMPLE_CSV_PATH)
    ingested = 0
    for row in df.to_dict(orient="records"):
        meta = parse_dict_packet(row, default_source="sample_simulation")
        if meta is None:
            continue
        meta.data_source = "sample_simulation"
        core.capture.ingest_packet(meta)
        ingested += 1

    ml_result = None
    if run_ml:
        ml_result = core.anomaly.analyze_packets(
            core.capture.get_all_packets(),
            emit_alerts=True,
            data_source="sample_simulation",
        )

    return jsonify(
        {
            "loaded": True,
            "data_source": "sample_simulation",
            "simulated": True,
            "ingested_packets": ingested,
            "alerts_total": core.alerts.get_summary()["total_alerts"],
            "ml_analysis": ml_result,
            "note": "Simulated sample traffic loaded for demonstration — not live network traffic.",
        }
    )


@capture_bp.post("/replay-pcap")
def replay_sample_pcap():
    """Replay the offline sample PCAP (or uploaded PCAP) through Scapy parsing and IDS."""
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    clear_existing = bool(payload.get("clear_existing", False))
    run_ml = bool(payload.get("run_ml", True))

    pcap_path = Config.SAMPLE_PCAP_PATH
    if not pcap_path.exists():
        return jsonify({"error": f"Sample PCAP not found at {pcap_path}"}), 404

    if clear_existing:
        core.reset_all_data()

    try:
        result = core.capture.replay_pcap(pcap_path)
    except Exception as exc:
        return jsonify({"error": f"Failed to replay PCAP: {exc}"}), 500

    ml_result = None
    if run_ml:
        ml_result = core.anomaly.analyze_packets(
            core.capture.get_all_packets(),
            emit_alerts=True,
            data_source="pcap_replay",
        )

    result["simulated"] = True
    result["ml_analysis"] = ml_result
    result["alerts_total"] = core.alerts.get_summary()["total_alerts"]
    result["note"] = "Offline PCAP replay completed — not live network traffic."
    return jsonify(result)


@capture_bp.post("/import-integration")
def import_integration_log():
    """Import optional Zeek JSON lines or Suricata EVE JSON content."""
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    tool = str(payload.get("tool") or "").strip().lower()
    raw_content = str(payload.get("content") or "")

    if not raw_content.strip():
        return jsonify({"error": "No JSON log content provided."}), 400

    if tool == "zeek":
        parsed = parse_zeek_json_lines(raw_content)
    elif tool == "suricata":
        parsed = parse_suricata_eve_lines(raw_content)
    else:
        return jsonify({"error": "Unsupported tool. Expected 'zeek' or 'suricata'."}), 400

    for pkt in parsed["packets"]:
        core.capture.ingest_packet(pkt)
    for alert in parsed["alerts"]:
        core.alerts.add_alert(alert)

    return jsonify(
        {
            "imported": True,
            "tool": tool,
            "packets_imported": len(parsed["packets"]),
            "alerts_imported": len(parsed["alerts"]),
            "parse_errors": parsed["parse_errors"][0],
        }
    )


@capture_bp.post("/clear")
def clear_session_data():
    core = current_app.extensions["netsentry_core"]
    if core.capture.get_status()["running"]:
        core.capture.stop_capture()
    core.reset_all_data()
    return jsonify({"cleared": True})
