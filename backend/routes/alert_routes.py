"""Security alerts query, filtering, acknowledgment, and summary API routes."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

alert_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@alert_bp.get("")
def list_alerts():
    core = current_app.extensions["netsentry_core"]
    severity = request.args.get("severity", default=None, type=str)
    category = request.args.get("category", default=None, type=str)
    data_source = request.args.get("data_source", default=None, type=str)
    search = request.args.get("search", default=None, type=str)
    limit = request.args.get("limit", default=200, type=int)

    ack_raw = request.args.get("acknowledged", default=None, type=str)
    acknowledged = None
    if ack_raw is not None and ack_raw.lower() in ("true", "1", "yes"):
        acknowledged = True
    elif ack_raw is not None and ack_raw.lower() in ("false", "0", "no"):
        acknowledged = False

    alerts = core.alerts.get_alerts(
        severity=severity,
        category=category,
        data_source=data_source,
        acknowledged=acknowledged,
        search=search,
        limit=limit,
    )
    return jsonify(
        {
            "alerts": alerts,
            "count": len(alerts),
            "summary": core.alerts.get_summary(),
        }
    )


@alert_bp.get("/summary")
def alert_summary():
    core = current_app.extensions["netsentry_core"]
    return jsonify(core.alerts.get_summary())


@alert_bp.post("/<alert_id>/acknowledge")
def acknowledge_alert(alert_id: str):
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    ack_state = bool(payload.get("acknowledged", True))
    ok = core.alerts.acknowledge_alert(alert_id, acknowledged=ack_state)
    if not ok:
        return jsonify({"error": f"Alert '{alert_id}' not found."}), 404
    return jsonify({"updated": True, "alert_id": alert_id, "acknowledged": ack_state})


@alert_bp.post("/clear")
def clear_alerts():
    core = current_app.extensions["netsentry_core"]
    core.alerts.clear()
    return jsonify({"cleared": True})
