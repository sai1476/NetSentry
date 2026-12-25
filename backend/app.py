"""NetSentry Flask application factory and entrypoint."""

from __future__ import annotations

import atexit
import sys
from pathlib import Path

# Allow running directly as `python backend/app.py` from repo root
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from flask import Flask, jsonify, render_template
from flask_cors import CORS

from backend.config import Config, STATIC_DIR, TEMPLATES_DIR, ensure_directories
from backend.models.schemas import PacketMetadata
from backend.routes.alert_routes import alert_bp
from backend.routes.capture_routes import capture_bp
from backend.routes.detection_routes import detection_bp
from backend.routes.report_routes import report_bp
from backend.services.alert_manager import AlertManager
from backend.services.anomaly_detector import AnomalyDetectorService
from backend.services.detection_engine import DetectionEngine
from backend.services.packet_capture import PacketCaptureService
from backend.services.report_generator import ReportGenerator
from backend.services.traffic_analyzer import TrafficAnalyzer
from backend.utils.logger import get_logger

logger = get_logger("app")


class NetSentryCore:
    """Coordinates capture, traffic analysis, rule-based IDS, ML anomalies, alerts, and reports."""

    def __init__(self, persist_alerts: bool = True) -> None:
        self.alerts = AlertManager(
            log_path=Config.ALERTS_LOG_PATH if persist_alerts else None
        )
        self.analyzer = TrafficAnalyzer()
        self.engine = DetectionEngine(alert_manager=self.alerts)
        self.anomaly = AnomalyDetectorService(alert_manager=self.alerts)
        self.reports = ReportGenerator()
        self.capture = PacketCaptureService(
            on_packet=self.handle_packet,
            max_stored_packets=Config.MAX_STORED_PACKETS,
        )

    def handle_packet(self, packet: PacketMetadata) -> None:
        """Pipeline callback invoked for every captured, replayed, or simulated packet."""
        self.analyzer.process_packet(packet)
        self.engine.process_packet(packet)

    def reset_all_data(self) -> None:
        self.capture.clear()
        self.analyzer.reset()
        self.engine.reset()
        self.alerts.clear()

    def shutdown(self) -> None:
        try:
            if self.capture.get_status()["running"]:
                self.capture.stop_capture()
        except Exception as exc:
            logger.debug("Error during shutdown: %s", exc)


def create_app(persist_alerts: bool = True) -> Flask:
    ensure_directories()

    app = Flask(
        __name__,
        template_folder=str(TEMPLATES_DIR),
        static_folder=str(STATIC_DIR),
    )
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["JSON_SORT_KEYS"] = False
    CORS(app, resources={r"/api/*": {"origins": ["http://127.0.0.1:5000", "http://localhost:5000"]}})

    core = NetSentryCore(persist_alerts=persist_alerts)
    app.extensions["netsentry_core"] = core
    atexit.register(core.shutdown)

    # Register API blueprints
    app.register_blueprint(capture_bp)
    app.register_blueprint(detection_bp)
    app.register_blueprint(alert_bp)
    app.register_blueprint(report_bp)

    # Frontend routes
    @app.get("/")
    def index_page():
        return render_template("index.html", active_page="overview")

    @app.get("/dashboard")
    def dashboard_page():
        return render_template("dashboard.html", active_page="overview")

    @app.get("/live-monitor")
    def live_monitor_page():
        return render_template("live_monitor.html", active_page="live")

    @app.get("/alerts")
    def alerts_page():
        return render_template("alerts.html", active_page="alerts")

    @app.get("/reports")
    def reports_page():
        return render_template("reports.html", active_page="reports")

    @app.get("/api/health")
    def health_check():
        return jsonify(
            {
                "status": "ok",
                "application": "NetSentry",
                "capture_running": core.capture.get_status()["running"],
                "ml_trained": core.anomaly.model.is_trained,
            }
        )

    @app.get("/api/dashboard/overview")
    def dashboard_overview():
        """Single lightweight endpoint for the Overview dashboard."""
        traffic = core.analyzer.get_summary(top_n=10)
        alert_summary = core.alerts.get_summary()
        recent_alerts = core.alerts.get_alerts(limit=8)
        return jsonify(
            {
                "capture": core.capture.get_status(),
                "traffic": traffic,
                "alerts": alert_summary,
                "recent_alerts": recent_alerts,
                "ml": {
                    "is_trained": core.anomaly.model.is_trained,
                    "anomalies_found": core.anomaly.get_status()["last_analysis"].get("anomalies_found", 0),
                    "hosts_scored": core.anomaly.get_status()["last_analysis"].get("hosts_scored", 0),
                    "disclaimer": core.anomaly.get_status()["disclaimer"],
                },
            }
        )

    return app


if __name__ == "__main__":
    application = create_app()
    logger.info(
        "Starting NetSentry on http://%s:%d",
        Config.FLASK_HOST,
        Config.FLASK_PORT,
    )
    application.run(
        host=Config.FLASK_HOST,
        port=Config.FLASK_PORT,
        debug=Config.FLASK_DEBUG,
        threaded=True,
        use_reloader=False,  # Prevents duplicate background sniffers
    )
