# NetSentry Architecture

## Overview

NetSentry is a modular, Windows-friendly Network Intrusion Detection System (IDS) built around a decoupled Python pipeline:

```text
Scapy + Npcap (live) / PCAP Replay / Sample CSV / Zeek & Suricata JSON
                                │
                                ▼
                  Packet Parser (Metadata Only)
          (No raw application payloads persisted)
                                │
              ┌─────────────────┼─────────────────┐
              ▼                 ▼                 ▼
      Traffic Analyzer   Detection Engine   Bounded Packet Buffer
      (KPIs, timeline,   (4 rule modules +   (Live Monitoring UI +
       ports, DNS)        cooldown dedup)     ML feature window)
                                │                 │
                                ▼                 ▼
                         Alert Manager ◄── Isolation Forest ML
                         (JSONL log)       (Anomaly scoring)
                                │
                                ▼
                     Flask REST API & Dashboard
                    (HTML/CSS/JS + Local Plotly)
                                │
                                ▼
                   Report Generator (JSON / CSV)
```

## Key Architectural Decisions

1. **Non-blocking Windows Capture**: `PacketCaptureService` wraps Scapy's `AsyncSniffer` inside a daemon thread coordinated via `threading.Event` and `threading.Lock`, with `store=False` so memory never grows unboundedly.
2. **Privacy & Safety by Default**: `packet_parser.py` extracts only IP/transport/DNS metadata (`src_ip`, `dst_ip`, ports, TCP flags, length, TTL, DNS query name/type). Raw packet payloads are never saved.
3. **Clear Data Provenance**: Every `PacketMetadata` and `AlertRecord` carries `data_source` (`live`, `pcap_replay`, `sample_simulation`, `zeek`, `suricata`). UI banners and exported reports explicitly disclose when simulated data is present.
4. **Offline-First Charts**: `plotly.min.js` is bundled under `frontend/static/js/` so interactive SOC visualizations load reliably without external internet access.
5. **Optional External Integrations**: `backend/utils/optional_integrations.py` parses Zeek JSON logs and Suricata `eve.json` alerts if supplied, while keeping the core system completely independent of Linux-only tooling.
