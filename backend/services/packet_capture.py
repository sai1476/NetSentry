"""Real-time Windows/Scapy packet capture service running safely in a background thread."""

from __future__ import annotations

import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from backend.models.schemas import PacketMetadata
from backend.services.packet_parser import parse_scapy_packet
from backend.utils.logger import get_logger
from backend.utils.npcap_check import get_capture_environment_status

logger = get_logger("capture")


class PacketCaptureService:
    """Manages interface discovery, background Scapy sniffing, and offline PCAP replay."""

    def __init__(
        self,
        on_packet: Callable[[PacketMetadata], None] | None = None,
        max_stored_packets: int = 5000,
    ) -> None:
        self._on_packet = on_packet
        self._packets: deque[PacketMetadata] = deque(maxlen=max(100, int(max_stored_packets)))
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._selected_interface: str | None = None
        self._selected_interface_label: str | None = None
        self._bpf_filter: str = ""
        self._started_at: float | None = None
        self._stopped_at: float | None = None
        self._last_error: str | None = None
        self._captured_count: int = 0
        self._dropped_non_ip: int = 0
        self._mode: str = "idle"

    def set_callback(self, callback: Callable[[PacketMetadata], None]) -> None:
        self._on_packet = callback

    def list_interfaces(self) -> list[dict[str, Any]]:
        """Enumerate network interfaces using Scapy (with psutil fallback labels)."""
        interfaces: list[dict[str, Any]] = []
        try:
            from scapy.interfaces import get_working_ifaces  # type: ignore[import-untyped]

            for iface in get_working_ifaces():
                name = str(getattr(iface, "name", "") or "")
                desc = str(getattr(iface, "description", "") or name)
                ip = str(getattr(iface, "ip", "") or "")
                mac = str(getattr(iface, "mac", "") or "")
                network_name = str(getattr(iface, "network_name", "") or name)
                if not network_name:
                    continue
                is_loopback = (
                    "loopback" in desc.lower()
                    or "loopback" in name.lower()
                    or ip == "127.0.0.1"
                )
                label = f"{name} — {desc}" if desc and desc != name else name
                if ip:
                    label = f"{label} ({ip})"
                interfaces.append(
                    {
                        "id": network_name,
                        "name": name or network_name,
                        "description": desc,
                        "label": label,
                        "ip": ip,
                        "mac": mac,
                        "is_loopback": is_loopback,
                    }
                )
        except Exception as exc:
            logger.warning("Scapy interface enumeration failed: %s", exc)

        if not interfaces:
            # Fallback to psutil so UI can still display host interfaces transparently
            try:
                import psutil

                for nic_name, addrs in psutil.net_if_addrs().items():
                    ipv4 = next(
                        (a.address for a in addrs if getattr(a, "family", None) == 2),
                        "",
                    )
                    interfaces.append(
                        {
                            "id": nic_name,
                            "name": nic_name,
                            "description": "Detected via psutil (verify Npcap access for live capture)",
                            "label": f"{nic_name} ({ipv4})" if ipv4 else nic_name,
                            "ip": ipv4,
                            "mac": "",
                            "is_loopback": "loopback" in nic_name.lower() or ipv4 == "127.0.0.1",
                        }
                    )
            except Exception as fallback_exc:
                logger.warning("psutil interface fallback failed: %s", fallback_exc)

        # Put non-loopback interfaces with an IP address first
        interfaces.sort(key=lambda item: (item["is_loopback"], not bool(item["ip"]), item["name"]))
        return interfaces

    def start_capture(
        self,
        interface: str | None = None,
        bpf_filter: str = "",
        promisc: bool = False,
    ) -> dict[str, Any]:
        """Start background Scapy live packet capture safely."""
        with self._lock:
            if self._running:
                return {
                    "started": False,
                    "error": "Live capture is already running. Stop it before starting a new session.",
                    "status": self._status_unlocked(),
                }

        env = get_capture_environment_status()
        if not env["scapy"]["available"]:
            err = f"Scapy is not available: {env['scapy']['error']}. Install Scapy with 'pip install scapy'."
            self._last_error = err
            return {"started": False, "error": err, "environment": env}

        if env["npcap"]["npcap_required"] and not env["npcap"]["npcap_installed"]:
            err = env["npcap"]["message"]
            self._last_error = err
            return {"started": False, "error": err, "environment": env}

        # Validate requested interface
        available = self.list_interfaces()
        target_iface = interface
        target_label = interface
        if interface:
            match = next(
                (i for i in available if i["id"] == interface or i["name"] == interface),
                None,
            )
            if match is None:
                err = f"Selected network interface '{interface}' is not available."
                self._last_error = err
                return {"started": False, "error": err, "available_interfaces": available}
            target_iface = match["id"]
            target_label = match["label"]
        elif available:
            target_iface = available[0]["id"]
            target_label = available[0]["label"]
        else:
            err = "No usable network interfaces were detected."
            self._last_error = err
            return {"started": False, "error": err, "environment": env}

        startup_error: dict[str, str | None] = {"message": None}
        ready_event = threading.Event()

        with self._lock:
            self._stop_event.clear()
            self._selected_interface = target_iface
            self._selected_interface_label = target_label
            self._bpf_filter = (bpf_filter or "").strip()
            self._last_error = None
            self._started_at = time.time()
            self._stopped_at = None
            self._running = True
            self._mode = "live"

        def _capture_loop() -> None:
            try:
                from scapy.sendrecv import AsyncSniffer  # type: ignore[import-untyped]

                def _handle_raw(raw_pkt: Any) -> None:
                    meta = parse_scapy_packet(
                        raw_pkt,
                        data_source="live",
                        interface=target_label or target_iface,
                    )
                    if meta is None:
                        with self._lock:
                            self._dropped_non_ip += 1
                        return
                    self.ingest_packet(meta)

                sniffer = AsyncSniffer(
                    iface=target_iface,
                    filter=self._bpf_filter or None,
                    prn=_handle_raw,
                    store=False,  # Safe setting: never retain raw packet payloads in memory
                    promisc=bool(promisc),
                )
                sniffer.start()
                ready_event.set()
                logger.info("Started live capture on interface '%s'", target_label)

                while not self._stop_event.is_set():
                    if not getattr(sniffer, "running", False):
                        break
                    self._stop_event.wait(timeout=0.3)

                try:
                    if getattr(sniffer, "running", False):
                        sniffer.stop()
                except Exception as stop_exc:
                    logger.debug("Ignoring AsyncSniffer stop exception: %s", stop_exc)
            except PermissionError as exc:
                msg = (
                    f"Permission denied starting packet capture ({exc}). "
                    "On Windows, try running NetSentry as Administrator."
                )
                startup_error["message"] = msg
                logger.error(msg)
            except Exception as exc:
                msg = (
                    f"Failed to start live capture on '{target_label}': {exc}. "
                    "Verify Npcap is installed/running and NetSentry has capture permissions."
                )
                startup_error["message"] = msg
                logger.error(msg)
            finally:
                with self._lock:
                    if startup_error["message"]:
                        self._last_error = startup_error["message"]
                    self._running = False
                    self._stopped_at = time.time()
                    self._mode = "idle"
                ready_event.set()
                logger.info("Live capture thread exited cleanly.")

        self._thread = threading.Thread(target=_capture_loop, name="NetSentry-Capture", daemon=True)
        self._thread.start()
        ready_event.wait(timeout=3.0)

        # Wait briefly to catch immediate startup failures (invalid BPF, permissions, etc.)
        time.sleep(0.15)
        if startup_error["message"] or not self._running:
            return {
                "started": False,
                "error": self._last_error or "Capture stopped immediately after start.",
                "status": self.get_status(),
            }

        return {"started": True, "error": None, "status": self.get_status()}

    def stop_capture(self) -> dict[str, Any]:
        """Signal the background capture thread to terminate cleanly."""
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=3.0)
        with self._lock:
            self._running = False
            self._stopped_at = time.time()
            self._mode = "idle"
        return {"stopped": True, "status": self.get_status()}

    def ingest_packet(self, metadata: PacketMetadata) -> None:
        """Store sanitized packet metadata and forward to downstream analyzer/IDS callback."""
        with self._lock:
            self._packets.append(metadata)
            self._captured_count += 1
        if self._on_packet is not None:
            try:
                self._on_packet(metadata)
            except Exception as exc:
                logger.exception("Error in packet callback: %s", exc)

    def replay_pcap(self, pcap_path: str | Path, max_packets: int = 2000) -> dict[str, Any]:
        """Read an offline PCAP/PCAPNG file with Scapy and feed packets through the pipeline."""
        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"PCAP file not found: {path}")

        # Import core Scapy layers first so link-layer types (e.g., Ethernet LL=1) are registered
        import scapy.layers.dns  # noqa: F401  # type: ignore[import-untyped]
        import scapy.layers.inet  # noqa: F401  # type: ignore[import-untyped]
        import scapy.layers.inet6  # noqa: F401  # type: ignore[import-untyped]
        import scapy.layers.l2  # noqa: F401  # type: ignore[import-untyped]
        from scapy.utils import rdpcap  # type: ignore[import-untyped]

        raw_packets = rdpcap(str(path))
        ingested = 0
        skipped = 0
        for raw_pkt in raw_packets[:max_packets]:
            meta = parse_scapy_packet(raw_pkt, data_source="pcap_replay", interface=path.name)
            if meta is None:
                skipped += 1
                continue
            self.ingest_packet(meta)
            ingested += 1

        return {
            "source": "pcap_replay",
            "file": path.name,
            "ingested_packets": ingested,
            "skipped_non_ip": skipped,
        }

    def get_recent_packets(
        self,
        limit: int = 200,
        protocol: str | None = None,
        data_source: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return newest-first filtered packet metadata dicts."""
        with self._lock:
            items = list(self._packets)

        proto_filter = protocol.strip().upper() if protocol else None
        src_filter = data_source.strip().lower() if data_source else None
        term = search.strip().lower() if search else None

        filtered: list[PacketMetadata] = []
        for pkt in reversed(items):
            if proto_filter and proto_filter != "ALL" and pkt.protocol.upper() != proto_filter:
                continue
            if src_filter and src_filter != "all" and pkt.data_source.lower() != src_filter:
                continue
            if term:
                haystack = " ".join(
                    str(v)
                    for v in (
                        pkt.src_ip,
                        pkt.dst_ip,
                        pkt.src_port or "",
                        pkt.dst_port or "",
                        pkt.protocol,
                        pkt.dns_query or "",
                        pkt.tcp_flags,
                    )
                ).lower()
                if term not in haystack:
                    continue
            filtered.append(pkt)
            if len(filtered) >= max(1, min(limit, 1000)):
                break

        return [p.to_dict() for p in filtered]

    def get_all_packets(self) -> list[PacketMetadata]:
        with self._lock:
            return list(self._packets)

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()
            self._captured_count = 0
            self._dropped_non_ip = 0
            self._last_error = None

    def _status_unlocked(self) -> dict[str, Any]:
        uptime = 0.0
        if self._running and self._started_at:
            uptime = max(0.0, time.time() - self._started_at)
        return {
            "running": self._running,
            "mode": self._mode,
            "selected_interface": self._selected_interface,
            "selected_interface_label": self._selected_interface_label,
            "bpf_filter": self._bpf_filter,
            "captured_packets": self._captured_count,
            "stored_packets": len(self._packets),
            "dropped_non_ip": self._dropped_non_ip,
            "uptime_seconds": round(uptime, 1),
            "last_error": self._last_error,
        }

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_unlocked()
