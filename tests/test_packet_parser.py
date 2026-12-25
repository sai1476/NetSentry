"""Tests for packet parsing and protocol identification."""

from __future__ import annotations

import pytest

from backend.services.packet_parser import parse_dict_packet, parse_scapy_packet


def test_parse_dict_packet_tcp():
    pkt = parse_dict_packet(
        {
            "timestamp": 1700000000.5,
            "src_ip": "10.0.0.5",
            "dst_ip": "93.184.216.34",
            "protocol": "tcp",
            "length": 512,
            "src_port": 51234,
            "dst_port": 443,
            "tcp_flags": "SA",
        }
    )
    assert pkt is not None
    assert pkt.protocol == "TCP"
    assert pkt.src_ip == "10.0.0.5"
    assert pkt.dst_port == 443
    assert pkt.tcp_flags == "SA"
    assert pkt.ip_version == 4


def test_parse_dict_packet_dns_and_missing_fields():
    pkt = parse_dict_packet(
        {
            "src_ip": "10.0.0.8",
            "dst_ip": "8.8.8.8",
            "protocol": "DNS",
            "length": 88,
            "src_port": 54000,
            "dst_port": 53,
            "dns_query": "example.com.",
            "dns_qtype": "A",
        }
    )
    assert pkt is not None
    assert pkt.protocol == "DNS"
    assert pkt.dns_query == "example.com"
    assert pkt.dns_is_response is False

    assert parse_dict_packet({"src_ip": "", "dst_ip": "1.1.1.1"}) is None


def test_parse_scapy_packets_offline():
    scapy = pytest.importorskip("scapy.all")
    IP = scapy.IP
    TCP = scapy.TCP
    UDP = scapy.UDP
    ICMP = scapy.ICMP
    DNS = scapy.DNS
    DNSQR = scapy.DNSQR
    Ether = scapy.Ether
    ARP = scapy.ARP
    Raw = scapy.Raw

    # TCP with sensitive payload — verify payload is NOT stored in metadata
    tcp_pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=22, flags="S") / Raw(b"SECRET_PAYLOAD_SHOULD_NOT_APPEAR")
    meta_tcp = parse_scapy_packet(tcp_pkt, data_source="pcap_replay")
    assert meta_tcp is not None
    assert meta_tcp.protocol == "TCP"
    assert meta_tcp.src_port == 50000
    assert meta_tcp.dst_port == 22
    assert "S" in meta_tcp.tcp_flags
    assert "SECRET_PAYLOAD" not in str(meta_tcp.to_dict())

    # UDP
    udp_pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=55000, dport=123)
    meta_udp = parse_scapy_packet(udp_pkt)
    assert meta_udp is not None and meta_udp.protocol == "UDP"

    # DNS
    dns_pkt = Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=56000, dport=53) / DNS(rd=1, qd=DNSQR(qname="openai.com."))
    meta_dns = parse_scapy_packet(dns_pkt)
    assert meta_dns is not None
    assert meta_dns.protocol == "DNS"
    assert meta_dns.dns_query == "openai.com"
    assert meta_dns.dns_qtype == "A"

    # ICMP
    icmp_pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.254") / ICMP(type=8, code=0)
    meta_icmp = parse_scapy_packet(icmp_pkt)
    assert meta_icmp is not None
    assert meta_icmp.protocol == "ICMP"
    assert meta_icmp.icmp_type == 8

    # Non-IP frame (ARP) returns None safely
    arp_pkt = Ether() / ARP(pdst="10.0.0.2")
    assert parse_scapy_packet(arp_pkt) is None
