"""Security report preview, export, and download API routes."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, Response, current_app, jsonify, send_from_directory

report_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


def _build_current_payload(core):
    return core.reports.build_report_payload(
        traffic_summary=core.analyzer.get_summary(top_n=15),
        alert_summary=core.alerts.get_summary(),
        alerts=core.alerts.get_alerts(limit=1000),
        ml_status=core.anomaly.get_status(),
        capture_status=core.capture.get_status(),
    )


@report_bp.get("/preview")
def preview_report():
    core = current_app.extensions["netsentry_core"]
    payload = _build_current_payload(core)
    return jsonify(
        {
            "report": payload,
            "exports": core.reports.list_exports(),
        }
    )


@report_bp.get("/export/json")
def export_json_report():
    core = current_app.extensions["netsentry_core"]
    payload = _build_current_payload(core)
    saved_path, content = core.reports.export_json(payload)
    return Response(
        content,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{saved_path.name}"'},
    )


@report_bp.get("/export/csv")
def export_csv_report():
    core = current_app.extensions["netsentry_core"]
    payload = _build_current_payload(core)
    saved_path, content = core.reports.export_csv(payload)
    return Response(
        content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{saved_path.name}"'},
    )


@report_bp.get("/exports")
def list_exports():
    core = current_app.extensions["netsentry_core"]
    return jsonify({"exports": core.reports.list_exports()})


@report_bp.get("/exports/<filename>")
def download_export(filename: str):
    core = current_app.extensions["netsentry_core"]
    safe_name = Path(filename).name
    if safe_name != filename or Path(safe_name).suffix.lower() not in (".json", ".csv"):
        return jsonify({"error": "Invalid export filename."}), 400
    target = core.reports.exports_dir / safe_name
    if not target.exists():
        return jsonify({"error": "Export file not found."}), 404
    return send_from_directory(core.reports.exports_dir, safe_name, as_attachment=True)
