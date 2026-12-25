"""Detection rule configuration and ML anomaly detection API routes."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from backend.config import Config

detection_bp = Blueprint("detection", __name__, url_prefix="/api/detection")


@detection_bp.get("/rules")
def get_rules():
    core = current_app.extensions["netsentry_core"]
    return jsonify({"rules": core.engine.get_settings()})


@detection_bp.put("/rules")
def update_rules():
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    try:
        updated = core.engine.update_settings(payload)
    except (TypeError, ValueError) as exc:
        return jsonify({"error": f"Invalid rule threshold value: {exc}"}), 400
    return jsonify({"updated": True, "rules": updated})


@detection_bp.get("/ml/status")
def get_ml_status():
    core = current_app.extensions["netsentry_core"]
    return jsonify(core.anomaly.get_status())


@detection_bp.post("/ml/train")
def train_ml_model():
    core = current_app.extensions["netsentry_core"]
    if not Config.SAMPLE_TRAINING_CSV_PATH.exists():
        return (
            jsonify({"error": f"Training dataset not found: {Config.SAMPLE_TRAINING_CSV_PATH}"}),
            404,
        )
    try:
        result = core.anomaly.train_on_sample(Config.SAMPLE_TRAINING_CSV_PATH)
    except Exception as exc:
        return jsonify({"error": f"ML training failed: {exc}"}), 500
    return jsonify({"trained": True, **result})


@detection_bp.post("/ml/analyze")
def run_ml_analysis():
    core = current_app.extensions["netsentry_core"]
    payload = request.get_json(silent=True) or {}
    emit_alerts = bool(payload.get("emit_alerts", True))
    packets = core.capture.get_all_packets()
    sources = {p.data_source for p in packets}
    data_source = "live" if "live" in sources else (next(iter(sources), "live"))
    result = core.anomaly.analyze_packets(
        packets,
        emit_alerts=emit_alerts,
        data_source=data_source,
    )
    return jsonify(result)


@detection_bp.post("/ml/evaluate")
def evaluate_ml_model():
    core = current_app.extensions["netsentry_core"]
    if not Config.SAMPLE_TRAINING_CSV_PATH.exists():
        return (
            jsonify({"error": f"Evaluation dataset not found: {Config.SAMPLE_TRAINING_CSV_PATH}"}),
            404,
        )
    try:
        result = core.anomaly.evaluate(Config.SAMPLE_TRAINING_CSV_PATH)
    except Exception as exc:
        return jsonify({"error": f"ML evaluation failed: {exc}"}), 500
    return jsonify(result)
