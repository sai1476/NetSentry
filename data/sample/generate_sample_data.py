"""Generate reproducible synthetic offline datasets and optional sample PCAP for NetSentry.

All generated traffic is clearly labeled as simulated sample data for testing and demos.
"""

from __future__ import annotations

import csv
import math
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.feature_extraction import FEATURE_COLUMNS

SAMPLE_DIR = Path(__file__).resolve().parent


def generate_training_dataset(output_path: Path, seed: int = 42) -> int:
    """Create a labeled synthetic feature dataset (0 = normal baseline, 1 = anomalous deviation)."""
    rng = random.Random(seed)
    rows: list[dict] = []

    # 220 baseline benign host profiles
    for _ in range(220):
        pkt_count = rng.randint(15, 65)
        avg_size = rng.uniform(120, 900)
        total_bytes = pkt_count * avg_size
        duration = rng.uniform(15, 60)
        tcp_r = rng.uniform(0.45, 0.85)
        dns_r = rng.uniform(0.05, 0.25)
        icmp_r = rng.uniform(0.0, 0.05)
        udp_r = max(0.0, 1.0 - tcp_r - dns_r - icmp_r)
        rows.append(
            {
                "packet_count": pkt_count,
                "total_bytes": round(total_bytes, 2),
                "avg_packet_size": round(avg_size, 2),
                "std_packet_size": round(rng.uniform(40, 260), 2),
                "unique_dst_ips": rng.randint(1, 8),
                "unique_dst_ports": rng.randint(1, 6),
                "unique_src_ports": rng.randint(2, 16),
                "tcp_ratio": round(tcp_r, 4),
                "udp_ratio": round(udp_r, 4),
                "icmp_ratio": round(icmp_r, 4),
                "dns_ratio": round(dns_r, 4),
                "syn_ratio": round(rng.uniform(0.02, 0.22), 4),
                "rst_ratio": round(rng.uniform(0.0, 0.08), 4),
                "sensitive_port_ratio": round(rng.uniform(0.0, 0.05), 4),
                "dns_avg_len": round(rng.uniform(10, 24), 2),
                "dns_max_entropy": round(rng.uniform(2.0, 3.2), 3),
                "packets_per_second": round(pkt_count / duration, 3),
                "bytes_per_second": round(total_bytes / duration, 2),
                "label": 0,
            }
        )

    # 35 anomalous profiles: port scanners, SYN bursts, unusual DNS patterns, volume spikes
    for i in range(35):
        kind = i % 4
        if kind == 0:  # Port scan profile
            pkt_count = rng.randint(35, 110)
            total_bytes = pkt_count * rng.uniform(54, 74)
            rows.append(
                {
                    "packet_count": pkt_count,
                    "total_bytes": round(total_bytes, 2),
                    "avg_packet_size": round(total_bytes / pkt_count, 2),
                    "std_packet_size": round(rng.uniform(0, 10), 2),
                    "unique_dst_ips": rng.randint(1, 4),
                    "unique_dst_ports": rng.randint(25, 90),
                    "unique_src_ports": rng.randint(15, 60),
                    "tcp_ratio": 1.0,
                    "udp_ratio": 0.0,
                    "icmp_ratio": 0.0,
                    "dns_ratio": 0.0,
                    "syn_ratio": round(rng.uniform(0.8, 1.0), 4),
                    "rst_ratio": round(rng.uniform(0.05, 0.35), 4),
                    "sensitive_port_ratio": round(rng.uniform(0.15, 0.5), 4),
                    "dns_avg_len": 0.0,
                    "dns_max_entropy": 0.0,
                    "packets_per_second": round(rng.uniform(8, 35), 3),
                    "bytes_per_second": round(rng.uniform(500, 2600), 2),
                    "label": 1,
                }
            )
        elif kind == 1:  # Unusual DNS profile
            pkt_count = rng.randint(30, 75)
            avg_size = rng.uniform(85, 150)
            rows.append(
                {
                    "packet_count": pkt_count,
                    "total_bytes": round(pkt_count * avg_size, 2),
                    "avg_packet_size": round(avg_size, 2),
                    "std_packet_size": round(rng.uniform(10, 40), 2),
                    "unique_dst_ips": 1,
                    "unique_dst_ports": 1,
                    "unique_src_ports": rng.randint(10, 40),
                    "tcp_ratio": 0.0,
                    "udp_ratio": 0.0,
                    "icmp_ratio": 0.0,
                    "dns_ratio": round(rng.uniform(0.85, 1.0), 4),
                    "syn_ratio": 0.0,
                    "rst_ratio": 0.0,
                    "sensitive_port_ratio": 0.0,
                    "dns_avg_len": round(rng.uniform(48, 82), 2),
                    "dns_max_entropy": round(rng.uniform(3.7, 4.6), 3),
                    "packets_per_second": round(rng.uniform(3, 18), 3),
                    "bytes_per_second": round(rng.uniform(300, 2200), 2),
                    "label": 1,
                }
            )
        elif kind == 2:  # Traffic spike / SYN flood
            pkt_count = rng.randint(140, 320)
            avg_size = rng.uniform(54, 140)
            total_bytes = pkt_count * avg_size
            rows.append(
                {
                    "packet_count": pkt_count,
                    "total_bytes": round(total_bytes, 2),
                    "avg_packet_size": round(avg_size, 2),
                    "std_packet_size": round(rng.uniform(2, 25), 2),
                    "unique_dst_ips": 1,
                    "unique_dst_ports": rng.randint(1, 3),
                    "unique_src_ports": rng.randint(60, 150),
                    "tcp_ratio": 1.0,
                    "udp_ratio": 0.0,
                    "icmp_ratio": 0.0,
                    "dns_ratio": 0.0,
                    "syn_ratio": round(rng.uniform(0.78, 0.99), 4),
                    "rst_ratio": round(rng.uniform(0.0, 0.15), 4),
                    "sensitive_port_ratio": round(rng.uniform(0.2, 0.9), 4),
                    "dns_avg_len": 0.0,
                    "dns_max_entropy": 0.0,
                    "packets_per_second": round(rng.uniform(25, 90), 3),
                    "bytes_per_second": round(rng.uniform(3000, 14000), 2),
                    "label": 1,
                }
            )
        else:  # Repeated sensitive admin port probing
            pkt_count = rng.randint(40, 90)
            avg_size = rng.uniform(60, 120)
            rows.append(
                {
                    "packet_count": pkt_count,
                    "total_bytes": round(pkt_count * avg_size, 2),
                    "avg_packet_size": round(avg_size, 2),
                    "std_packet_size": round(rng.uniform(5, 25), 2),
                    "unique_dst_ips": rng.randint(2, 8),
                    "unique_dst_ports": rng.randint(2, 5),
                    "unique_src_ports": rng.randint(20, 50),
                    "tcp_ratio": 1.0,
                    "udp_ratio": 0.0,
                    "icmp_ratio": 0.0,
                    "dns_ratio": 0.0,
                    "syn_ratio": round(rng.uniform(0.55, 0.9), 4),
                    "rst_ratio": round(rng.uniform(0.25, 0.6), 4),
                    "sensitive_port_ratio": round(rng.uniform(0.85, 1.0), 4),
                    "dns_avg_len": 0.0,
                    "dns_max_entropy": 0.0,
                    "packets_per_second": round(rng.uniform(6, 20), 3),
                    "bytes_per_second": round(rng.uniform(400, 2200), 2),
                    "label": 1,
                }
            )

    rng.shuffle(rows)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = FEATURE_COLUMNS + ["label"]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def generate_sample_packet_records(seed: int = 42) -> list[dict]:
    """Generate realistic offline packet metadata covering normal + suspicious scenarios."""
    rng = random.Random(seed)
    base_ts = math.floor(time.time()) - 120
    records: list[dict] = []

    def add(offset: float, src: str, dst: str, proto: str, length: int, sport=None, dport=None, flags="", dns_q=None, qtype=None, icmp_t=None):
        ts = base_ts + offset
        records.append(
            {
                "timestamp": round(ts, 3),
                "timestamp_iso": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
                "src_ip": src,
                "dst_ip": dst,
                "protocol": proto,
                "length": length,
                "ip_version": 4,
                "src_port": sport,
                "dst_port": dport,
                "tcp_flags": flags,
                "ttl": 64,
                "icmp_type": icmp_t,
                "icmp_code": 0 if icmp_t is not None else None,
                "dns_query": dns_q,
                "dns_qtype": qtype,
                "dns_is_response": False,
                "dns_rcode": None,
                "data_source": "sample_simulation",
                "interface": "offline_sample",
            }
        )

    # 1. Normal workstation HTTPS / HTTP / DNS / ICMP traffic
    normal_domains = ["github.com", "microsoft.com", "docs.python.org", "cloudflare.com", "wikipedia.org"]
    normal_hosts = ["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.14"]
    web_servers = ["93.184.216.34", "140.82.121.4", "1.1.1.1", "20.112.52.29"]

    for i in range(95):
        src = rng.choice(normal_hosts)
        offset = i * 1.15
        if i % 6 == 0:
            add(offset, src, "8.8.8.8", "DNS", rng.randint(68, 92), rng.randint(49152, 65000), 53, dns_q=rng.choice(normal_domains), qtype="A")
        elif i % 15 == 0:
            add(offset, src, "10.0.0.1", "ICMP", 74, icmp_t=8)
        elif i % 7 == 0:
            add(offset, src, "10.0.0.2", "UDP", rng.randint(90, 240), rng.randint(49152, 65000), 123)
        else:
            add(
                offset,
                src,
                rng.choice(web_servers),
                "TCP",
                rng.randint(140, 1420),
                rng.randint(49152, 65000),
                rng.choice([80, 443]),
                flags=rng.choice(["PA", "A", "S", "SA"]),
            )

    # 2. Simulated port scan (25 distinct ports from 192.168.1.250 -> 10.0.0.5)
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
    for idx, port in enumerate(scan_ports):
        add(30.0 + idx * 0.4, "192.168.1.250", "10.0.0.5", "TCP", 60, 40000 + idx, port, flags="S")

    # 3. Simulated suspicious high-entropy DNS queries from 10.0.0.99
    suspicious_domains = [
        "a9x7f2q8m4k1z6p3r0t5v8w2b7n4c9d1.x3k9m2.example-telemetry.test",
        "7f3b9c1a8e4d2051968473629a1b4c8d.sync.node.alpha.example.test",
        "q8w2e4r6t9y1u3i5o7p0a2s4d6f8g1h3.sub.a.b.example.test",
    ]
    for idx in range(28):
        dom = suspicious_domains[idx % len(suspicious_domains)] if idx < 6 else f"chk-{idx:02d}.api.example.test"
        add(55.0 + idx * 0.6, "10.0.0.99", "8.8.8.8", "DNS", rng.randint(96, 160), 52000 + idx, 53, dns_q=dom, qtype="TXT" if idx < 6 else "A")

    # 4. Simulated repeated SSH brute-force-like burst + SYN burst from 203.0.113.45 -> 10.0.0.5
    for idx in range(34):
        add(80.0 + idx * 0.25, "203.0.113.45", "10.0.0.5", "TCP", 64, 55000 + idx, 22, flags="S")

    # 5. Simulated traffic volume burst from 198.51.100.77 -> 10.0.0.10
    for idx in range(110):
        add(95.0 + idx * 0.1, "198.51.100.77", "10.0.0.10", "TCP", 60, 61000 + idx, 80, flags="S")

    records.sort(key=lambda r: r["timestamp"])
    return records


def write_sample_csv(records: list[dict], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(records[0].keys())
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)


def write_sample_pcap(records: list[dict], output_path: Path) -> bool:
    """Write sample records as an offline PCAP using Scapy (if installed)."""
    try:
        from scapy.layers.dns import DNS, DNSQR  # type: ignore[import-untyped]
        from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore[import-untyped]
        from scapy.layers.l2 import Ether  # type: ignore[import-untyped]
        from scapy.utils import wrpcap  # type: ignore[import-untyped]
    except Exception as exc:
        print(f"Skipping PCAP generation (Scapy not installed): {exc}")
        return False

    packets = []
    for rec in records:
        ip = IP(src=rec["src_ip"], dst=rec["dst_ip"], ttl=rec["ttl"] or 64)
        proto = rec["protocol"]
        if proto == "TCP":
            pkt = Ether() / ip / TCP(sport=int(rec["src_port"] or 12345), dport=int(rec["dst_port"] or 80), flags=rec["tcp_flags"] or "S")
        elif proto == "DNS":
            pkt = Ether() / ip / UDP(sport=int(rec["src_port"] or 53000), dport=53) / DNS(rd=1, qd=DNSQR(qname=rec["dns_query"] or "example.test"))
        elif proto == "UDP":
            pkt = Ether() / ip / UDP(sport=int(rec["src_port"] or 53000), dport=int(rec["dst_port"] or 123))
        elif proto == "ICMP":
            pkt = Ether() / ip / ICMP(type=int(rec["icmp_type"] or 8), code=0)
        else:
            pkt = Ether() / ip
        pkt.time = float(rec["timestamp"])
        packets.append(pkt)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), packets)
    return True


def main() -> None:
    train_count = generate_training_dataset(SAMPLE_DIR / "sample_training_data.csv")
    records = generate_sample_packet_records()
    write_sample_csv(records, SAMPLE_DIR / "sample_traffic.csv")
    pcap_ok = write_sample_pcap(records, SAMPLE_DIR / "sample_traffic.pcap")
    print(f"Generated {train_count} ML training rows.")
    print(f"Generated {len(records)} simulated sample packet records (CSV).")
    print(f"Sample PCAP generated: {pcap_ok}")


if __name__ == "__main__":
    main()
