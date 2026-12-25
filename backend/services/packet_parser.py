"""Packet parsing service extracting safe metadata without storing raw payloads."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.models.schemas import PacketMetadata

DNS_QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


def _decode_dns_name(raw_name: Any) -> str | None:
    if raw_name is None:
        return None
    if isinstance(raw_name, bytes):
        text = raw_name.decode("utf-8", errors="ignore")
    else:
        text = str(raw_name)
    cleaned = text.strip().rstrip(".")
    return cleaned or None


def _packet_timestamp(packet: Any) -> tuple[float, str]:
    raw_ts = getattr(packet, "time", None)
    if raw_ts is not None:
        try:
            ts = float(raw_ts)
            iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
            return ts, iso
        except (TypeError, ValueError, OSError):
            pass
    now = datetime.now(timezone.utc)
    return now.timestamp(), now.isoformat()


def parse_scapy_packet(
    packet: Any,
    data_source: str = "live",
    interface: str | None = None,
) -> PacketMetadata | None:
    """Extract sanitized PacketMetadata from a Scapy packet.

    Never copies or stores raw application payload bytes.
    Returns None for non-IP packets (e.g., pure ARP/L2 frames).
    """
    try:
        from scapy.layers.dns import DNS, DNSQR  # type: ignore[import-untyped]
        from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore[import-untyped]
        from scapy.layers.inet6 import IPv6  # type: ignore[import-untyped]
    except Exception:
        return None

    ip_version: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ttl: int | None = None

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        ip_version = 4
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ttl = int(getattr(ip_layer, "ttl", 0)) if getattr(ip_layer, "ttl", None) is not None else None
    elif packet.haslayer(IPv6):
        ip6_layer = packet[IPv6]
        ip_version = 6
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)
        ttl = (
            int(getattr(ip6_layer, "hlim", 0))
            if getattr(ip6_layer, "hlim", None) is not None
            else None
        )
    else:
        return None

    ts, ts_iso = _packet_timestamp(packet)
    length = len(packet)
    protocol = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = ""
    icmp_type: int | None = None
    icmp_code: int | None = None
    dns_query: str | None = None
    dns_qtype: str | None = None
    dns_is_response = False
    dns_rcode: int | None = None

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = str(tcp.flags)
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        protocol = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        protocol = "ICMP"
        icmp_type = int(getattr(icmp, "type", 0))
        icmp_code = int(getattr(icmp, "code", 0))
    else:
        # Check IPv6 ICMPv6 if present without mandatory import failure
        layer_name = packet.lastlayer().__class__.__name__.upper()
        if "ICMP" in layer_name:
            protocol = "ICMP"

    # DNS identification (TCP or UDP DNS packets)
    if packet.haslayer(DNS):
        dns = packet[DNS]
        protocol = "DNS"
        dns_is_response = bool(getattr(dns, "qr", 0) == 1)
        rcode_val = getattr(dns, "rcode", None)
        dns_rcode = int(rcode_val) if rcode_val is not None else None
        if packet.haslayer(DNSQR):
            qr = packet[DNSQR]
            dns_query = _decode_dns_name(getattr(qr, "qname", None))
            qtype_num = int(getattr(qr, "qtype", 1) or 1)
            dns_qtype = DNS_QTYPE_MAP.get(qtype_num, str(qtype_num))

    return PacketMetadata(
        timestamp=ts,
        timestamp_iso=ts_iso,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        length=int(length),
        ip_version=ip_version,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        ttl=ttl,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        dns_query=dns_query,
        dns_qtype=dns_qtype,
        dns_is_response=dns_is_response,
        dns_rcode=dns_rcode,
        data_source=data_source,
        interface=interface,
    )


def parse_dict_packet(row: dict[str, Any], default_source: str = "sample_simulation") -> PacketMetadata | None:
    """Convert a dictionary / CSV row into PacketMetadata safely."""
    src_ip = str(row.get("src_ip") or "").strip()
    dst_ip = str(row.get("dst_ip") or "").strip()
    if not src_ip or not dst_ip:
        return None

    raw_ts = row.get("timestamp")
    try:
        ts = float(raw_ts) if raw_ts not in (None, "") else datetime.now(timezone.utc).timestamp()
    except (TypeError, ValueError):
        ts = datetime.now(timezone.utc).timestamp()

    ts_iso = str(row.get("timestamp_iso") or "").strip()
    if not ts_iso:
        ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

    def _opt_int(key: str) -> int | None:
        val = row.get(key)
        if val in (None, "", "nan", "NaN"):
            return None
        try:
            fval = float(val)
            if fval != fval:  # NaN check
                return None
            return int(fval)
        except (TypeError, ValueError):
            return None

    dns_query_raw = row.get("dns_query")
    dns_query = None
    if dns_query_raw not in (None, "", "nan", "NaN"):
        cleaned = str(dns_query_raw).strip().rstrip(".")
        dns_query = cleaned or None

    dns_qtype_raw = row.get("dns_qtype")
    dns_qtype = None
    if dns_qtype_raw not in (None, "", "nan", "NaN"):
        dns_qtype = str(dns_qtype_raw).strip() or None

    raw_resp = row.get("dns_is_response", False)
    if isinstance(raw_resp, str):
        dns_is_response = raw_resp.strip().lower() in ("1", "true", "yes")
    else:
        dns_is_response = bool(raw_resp)

    raw_flags = row.get("tcp_flags", "")
    tcp_flags = "" if raw_flags in (None, "nan", "NaN") else str(raw_flags).strip()

    try:
        length = max(0, int(float(row.get("length", 0) or 0)))
    except (TypeError, ValueError):
        length = 0

    protocol = str(row.get("protocol") or "OTHER").strip().upper()
    if protocol not in ("TCP", "UDP", "ICMP", "DNS", "OTHER"):
        protocol = "OTHER"

    return PacketMetadata(
        timestamp=ts,
        timestamp_iso=ts_iso,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        length=length,
        ip_version=_opt_int("ip_version") or (6 if ":" in src_ip else 4),
        src_port=_opt_int("src_port"),
        dst_port=_opt_int("dst_port"),
        tcp_flags=tcp_flags,
        ttl=_opt_int("ttl"),
        icmp_type=_opt_int("icmp_type"),
        icmp_code=_opt_int("icmp_code"),
        dns_query=dns_query,
        dns_qtype=dns_qtype,
        dns_is_response=dns_is_response,
        dns_rcode=_opt_int("dns_rcode"),
        data_source=str(row.get("data_source") or default_source),
        interface=str(row.get("interface")) if row.get("interface") not in (None, "", "nan") else None,
    )
