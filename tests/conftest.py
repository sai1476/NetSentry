"""Shared offline pytest fixtures for NetSentry."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.app import create_app
from backend.models.schemas import PacketMetadata


def make_packet(
    *,
    ts: float | None = None,
    src_ip: str = "10.0.0.10",
    dst_ip: str = "93.184.216.34",
    protocol: str = "TCP",
    length: int = 120,
    src_port: int | None = 54321,
    dst_port: int | None = 443,
    tcp_flags: str = "PA",
    dns_query: str | None = None,
    dns_qtype: str | None = None,
    dns_is_response: bool = False,
    data_source: str = "sample_simulation",
) -> PacketMetadata:
    now = ts if ts is not None else time.time()
    return PacketMetadata(
        timestamp=now,
        timestamp_iso="2026-12-25T10:00:00+00:00",
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        length=length,
        ip_version=6 if ":" in src_ip else 4,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        ttl=64,
        dns_query=dns_query,
        dns_qtype=dns_qtype,
        dns_is_response=dns_is_response,
        data_source=data_source,
    )


@pytest.fixture()
def app():
    application = create_app(persist_alerts=False)
    application.config.update(TESTING=True)
    yield application
    core = application.extensions["netsentry_core"]
    core.shutdown()


@pytest.fixture()
def client(app):
    return app.test_client()
