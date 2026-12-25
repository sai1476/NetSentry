"""Windows Npcap driver, privilege, and interface diagnostics."""

from __future__ import annotations

import ctypes
import os
import platform
import subprocess
from pathlib import Path
from typing import Any


NPCAP_PATHS = (
    Path(r"C:\Windows\System32\Npcap\wpcap.dll"),
    Path(r"C:\Windows\SysWOW64\Npcap\wpcap.dll"),
    Path(r"C:\Windows\System32\wpcap.dll"),
)


def is_windows() -> bool:
    return platform.system().lower() == "windows"


def is_admin() -> bool:
    """Check whether the current process has Administrator/root privileges."""
    if is_windows():
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def check_npcap_installed() -> dict[str, Any]:
    """Detect Npcap DLLs and Windows service state without crashing on non-Windows hosts."""
    if not is_windows():
        return {
            "platform": platform.system(),
            "npcap_required": False,
            "npcap_installed": None,
            "dll_path": None,
            "service_status": "n/a",
            "message": "Non-Windows platform detected; libpcap is used instead of Npcap.",
        }

    found_dll: str | None = None
    for candidate in NPCAP_PATHS:
        if candidate.exists():
            found_dll = str(candidate)
            break

    service_status = "unknown"
    try:
        result = subprocess.run(
            ["sc", "query", "npcap"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        output = (result.stdout or "") + (result.stderr or "")
        if "RUNNING" in output:
            service_status = "running"
        elif "STOPPED" in output:
            service_status = "stopped"
        elif "FAILED 1060" in output or "does not exist" in output.lower():
            service_status = "not_installed"
    except Exception:
        service_status = "unknown"

    installed = found_dll is not None
    if installed:
        if service_status == "stopped":
            message = (
                f"Npcap DLL found at {found_dll}, but the 'npcap' service is stopped. "
                "Start it from an elevated terminal with: net start npcap"
            )
        else:
            message = f"Npcap detected ({found_dll})."
    else:
        message = (
            "Npcap is not installed. Download and install Npcap from https://npcap.com/ "
            "with 'WinPcap API-compatible Mode' enabled for live packet capture on Windows. "
            "Offline sample traffic and PCAP replay remain available."
        )

    return {
        "platform": "Windows",
        "npcap_required": True,
        "npcap_installed": installed,
        "dll_path": found_dll,
        "service_status": service_status,
        "message": message,
    }


def check_scapy_available() -> dict[str, Any]:
    """Check whether Scapy can be imported cleanly."""
    try:
        import scapy  # type: ignore[import-untyped]

        return {
            "available": True,
            "version": getattr(scapy, "__version__", "unknown"),
            "error": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "version": None,
            "error": str(exc),
        }


def get_capture_environment_status() -> dict[str, Any]:
    """Return full diagnostic snapshot for live capture readiness."""
    npcap = check_npcap_installed()
    scapy_info = check_scapy_available()
    admin = is_admin()

    recommendations: list[str] = []
    if npcap["npcap_required"] and not npcap["npcap_installed"]:
        recommendations.append(
            "Install Npcap from https://npcap.com/ (enable 'Install Npcap in WinPcap API-compatible Mode')."
        )
    if npcap["npcap_installed"] and npcap["service_status"] == "stopped":
        recommendations.append("Run 'net start npcap' in an Administrator terminal.")
    if not admin:
        recommendations.append(
            "Run NetSentry as Administrator if live capture returns a permission error "
            "(Npcap's 'Admin-only mode' restricts non-elevated capture)."
        )
    if not scapy_info["available"]:
        recommendations.append("Install Scapy with: pip install scapy")

    ready = bool(
        scapy_info["available"]
        and (not npcap["npcap_required"] or npcap["npcap_installed"])
    )

    return {
        "ready_for_live_capture": ready,
        "is_admin": admin,
        "npcap": npcap,
        "scapy": scapy_info,
        "recommendations": recommendations,
        "offline_mode_available": True,
    }
