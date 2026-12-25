"""NetSentry central configuration module."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = BASE_DIR / "backend"
FRONTEND_DIR = BASE_DIR / "frontend"
TEMPLATES_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"
DATA_DIR = BASE_DIR / "data"
SAMPLE_DATA_DIR = DATA_DIR / "sample"
CAPTURES_DIR = DATA_DIR / "captures"
EXPORTS_DIR = DATA_DIR / "exports"
LOGS_DIR = BASE_DIR / "logs"
ML_ARTIFACTS_DIR = BASE_DIR / "ml" / "artifacts"

# Load .env if present
load_dotenv(BASE_DIR / ".env")


def ensure_directories() -> None:
    """Ensure all runtime directories exist."""
    for directory in (
        SAMPLE_DATA_DIR,
        CAPTURES_DIR,
        EXPORTS_DIR,
        LOGS_DIR,
        ML_ARTIFACTS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)


def _get_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class Config:
    """Application configuration loaded from environment variables with safe defaults."""

    SECRET_KEY: str = os.getenv("SECRET_KEY", "netsentry-dev-local-key-change-me")
    FLASK_HOST: str = os.getenv("FLASK_HOST", "127.0.0.1")
    FLASK_PORT: int = _get_int("FLASK_PORT", 5000)
    FLASK_DEBUG: bool = _get_bool("FLASK_DEBUG", False)

    # Capture settings
    MAX_STORED_PACKETS: int = _get_int("MAX_STORED_PACKETS", 5000)
    DEFAULT_BPF_FILTER: str = os.getenv("DEFAULT_BPF_FILTER", "")
    CAPTURE_PROMISC: bool = _get_bool("CAPTURE_PROMISC", False)

    # Port scan detection
    PORT_SCAN_WINDOW_SECONDS: int = _get_int("PORT_SCAN_WINDOW_SECONDS", 60)
    PORT_SCAN_PORT_THRESHOLD: int = _get_int("PORT_SCAN_PORT_THRESHOLD", 15)
    PORT_SCAN_CRITICAL_THRESHOLD: int = _get_int("PORT_SCAN_CRITICAL_THRESHOLD", 40)

    # Suspicious connections detection
    SUSP_CONN_WINDOW_SECONDS: int = _get_int("SUSP_CONN_WINDOW_SECONDS", 60)
    SUSP_CONN_FREQ_THRESHOLD: int = _get_int("SUSP_CONN_FREQ_THRESHOLD", 30)
    SUSP_CONN_SYN_RATIO_THRESHOLD: float = _get_float("SUSP_CONN_SYN_RATIO_THRESHOLD", 0.75)
    SUSP_CONN_MIN_PACKETS: int = _get_int("SUSP_CONN_MIN_PACKETS", 10)

    # DNS anomaly detection
    DNS_WINDOW_SECONDS: int = _get_int("DNS_WINDOW_SECONDS", 60)
    DNS_QUERY_FREQ_THRESHOLD: int = _get_int("DNS_QUERY_FREQ_THRESHOLD", 25)
    DNS_DOMAIN_LEN_THRESHOLD: int = _get_int("DNS_DOMAIN_LEN_THRESHOLD", 50)
    DNS_ENTROPY_THRESHOLD: float = _get_float("DNS_ENTROPY_THRESHOLD", 3.5)
    DNS_SUBDOMAIN_DEPTH_THRESHOLD: int = _get_int("DNS_SUBDOMAIN_DEPTH_THRESHOLD", 4)

    # Traffic threshold detection
    TRAFFIC_WINDOW_SECONDS: int = _get_int("TRAFFIC_WINDOW_SECONDS", 30)
    TRAFFIC_PACKET_THRESHOLD: int = _get_int("TRAFFIC_PACKET_THRESHOLD", 200)
    TRAFFIC_BYTE_THRESHOLD: int = _get_int("TRAFFIC_BYTE_THRESHOLD", 250000)
    TRAFFIC_SOURCE_PACKET_THRESHOLD: int = _get_int("TRAFFIC_SOURCE_PACKET_THRESHOLD", 100)

    ALERT_COOLDOWN_SECONDS: int = _get_int("ALERT_COOLDOWN_SECONDS", 30)

    # ML settings
    ML_CONTAMINATION: float = _get_float("ML_CONTAMINATION", 0.1)
    ML_N_ESTIMATORS: int = _get_int("ML_N_ESTIMATORS", 100)
    ML_RANDOM_STATE: int = _get_int("ML_RANDOM_STATE", 42)
    ML_MODEL_PATH: Path = ML_ARTIFACTS_DIR / "isolation_forest.joblib"

    # Persistence files
    ALERTS_LOG_PATH: Path = LOGS_DIR / "alerts.jsonl"
    APP_LOG_PATH: Path = LOGS_DIR / "netsentry.log"
    SAMPLE_CSV_PATH: Path = SAMPLE_DATA_DIR / "sample_traffic.csv"
    SAMPLE_TRAINING_CSV_PATH: Path = SAMPLE_DATA_DIR / "sample_training_data.csv"
    SAMPLE_PCAP_PATH: Path = SAMPLE_DATA_DIR / "sample_traffic.pcap"

    # Optional integrations
    ZEEK_LOG_DIR: str = os.getenv("ZEEK_LOG_DIR", "")
    SURICATA_EVE_PATH: str = os.getenv("SURICATA_EVE_PATH", "")

    @classmethod
    def detection_settings_dict(cls) -> dict:
        """Return mutable-safe snapshot of current detection rule thresholds."""
        return {
            "port_scan": {
                "window_seconds": cls.PORT_SCAN_WINDOW_SECONDS,
                "port_threshold": cls.PORT_SCAN_PORT_THRESHOLD,
                "critical_threshold": cls.PORT_SCAN_CRITICAL_THRESHOLD,
            },
            "suspicious_connections": {
                "window_seconds": cls.SUSP_CONN_WINDOW_SECONDS,
                "freq_threshold": cls.SUSP_CONN_FREQ_THRESHOLD,
                "syn_ratio_threshold": cls.SUSP_CONN_SYN_RATIO_THRESHOLD,
                "min_packets": cls.SUSP_CONN_MIN_PACKETS,
            },
            "dns_anomaly": {
                "window_seconds": cls.DNS_WINDOW_SECONDS,
                "query_freq_threshold": cls.DNS_QUERY_FREQ_THRESHOLD,
                "domain_len_threshold": cls.DNS_DOMAIN_LEN_THRESHOLD,
                "entropy_threshold": cls.DNS_ENTROPY_THRESHOLD,
                "subdomain_depth_threshold": cls.DNS_SUBDOMAIN_DEPTH_THRESHOLD,
            },
            "traffic_thresholds": {
                "window_seconds": cls.TRAFFIC_WINDOW_SECONDS,
                "packet_threshold": cls.TRAFFIC_PACKET_THRESHOLD,
                "byte_threshold": cls.TRAFFIC_BYTE_THRESHOLD,
                "source_packet_threshold": cls.TRAFFIC_SOURCE_PACKET_THRESHOLD,
            },
            "alert_cooldown_seconds": cls.ALERT_COOLDOWN_SECONDS,
        }
