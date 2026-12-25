"""Logging configuration for NetSentry."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from backend.config import Config, ensure_directories

_INITIALIZED = False


def get_logger(name: str = "netsentry") -> logging.Logger:
    """Return a configured logger writing to console and rotating file."""
    global _INITIALIZED
    if not _INITIALIZED:
        ensure_directories()
        root = logging.getLogger("netsentry")
        root.setLevel(logging.INFO)
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        root.addHandler(console_handler)

        try:
            file_handler = RotatingFileHandler(
                Config.APP_LOG_PATH,
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            root.addHandler(file_handler)
        except OSError:
            pass

        _INITIALIZED = True

    return logging.getLogger(name if name.startswith("netsentry") else f"netsentry.{name}")
