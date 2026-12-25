# NetSentry — Intelligent Network Intrusion Detection System

NetSentry is a complete, Windows-ready Network Intrusion Detection System (IDS) powered by **Scapy**, **Npcap**, **Pandas**, **Scikit-learn (Isolation Forest)**, **Flask**, and interactive **Plotly** visualizations.

> **Responsible Use Notice**: NetSentry is designed exclusively for monitoring networks you own or are explicitly authorized to monitor. It extracts safe packet metadata only and does not store raw application payloads.

---

## Key Features

- **Real Packet Capture (Windows / Scapy + Npcap)**
  - Enumerates available interfaces, reports Npcap DLL/service status & Administrator privileges.
  - Background threaded `AsyncSniffer` with clean start/stop controls and `store=False` safety.
  - Parses IPv4/IPv6, TCP (flags & ports), UDP, ICMP, and DNS metadata without storing raw payloads.
- **Traffic Analysis Engine**
  - Computes total packets, bytes, monitored connections, unique src/dst IPs, protocol distribution, top destination ports, DNS query patterns, and 5-second timeline buckets.
- **Independent Intrusion Detection Rules (`detection_rules/`)**
  - **Port Scan Detection** (single-target & multi-target sliding windows, SYN-ratio evidence)
  - **Suspicious Connection Detection** (sensitive admin ports, SYN bursts, elevated RST ratios, connection frequency)
  - **DNS Anomaly Detection** (query rate + transparent domain length, depth, digit ratio, and Shannon entropy heuristics)
  - **Traffic Threshold Detection** (global packet/byte limits and per-source spikes)
  - Alert cooldown deduplication and rich structured alert records (`alert_id`, `timestamp`, `source_ip`, `destination_ip`, `category`, `severity`, `reason`, `evidence`, `data_source`).
- **Machine Learning Anomaly Detection (`ml/`)**
  - Scikit-learn `StandardScaler` + `IsolationForest` on 18 extracted host-level behavioral features.
  - Strict feature validation (handles missing columns, non-numeric values, `NaN`, and `Inf` gracefully).
  - Normalized anomaly scores (`0–100`) with top `z`-score deviation explanations.
  - Transparent disclaimer: anomalies indicate statistical deviations, **not** confirmed attacks.
  - Honest evaluation module reporting measured precision, recall, F1, ROC-AUC, FPR, and confusion matrix on held-out synthetic sample data.
- **SOC-Style Interactive Dashboard**
  - Offline-ready local Plotly charts across **Overview**, **Live Monitoring**, **Security Alerts**, and **Reports**.
  - Zero hardcoded charts or fake alerts — simulated sample datasets are explicitly tagged as `SIMULATED` / `PCAP REPLAY`.
- **Optional Integrations**
  - JSON-lines adapters for **Zeek** (`conn.log`, `dns.log`, `notice.log`) and **Suricata** (`eve.json`). Core functionality requires neither tool.
- **Reports & Exports**
  - Downloadable **JSON** reports and formula-injection-safe **CSV** alert exports persisted in `data/exports/`.

---

## Project Structure

```text
NetSentry/
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── requirements.txt
│   ├── models/
│   │   ├── __init__.py
│   │   └── schemas.py
│   ├── routes/
│   │   ├── capture_routes.py
│   │   ├── detection_routes.py
│   │   ├── alert_routes.py
│   │   └── report_routes.py
│   ├── services/
│   │   ├── packet_capture.py
│   │   ├── packet_parser.py
│   │   ├── traffic_analyzer.py
│   │   ├── detection_engine.py
│   │   ├── anomaly_detector.py
│   │   ├── alert_manager.py
│   │   └── report_generator.py
│   └── utils/
│       ├── logger.py
│       ├── npcap_check.py
│       └── optional_integrations.py
├── frontend/
│   ├── templates/
│   │   ├── base.html
│   │   ├── index.html
│   │   ├── dashboard.html
│   │   ├── live_monitor.html
│   │   ├── alerts.html
│   │   └── reports.html
│   └── static/
│       ├── css/style.css
│       ├── js/{common,dashboard,live_monitor,alerts,reports,plotly.min}.js
│       └── images/netsentry-logo.svg
├── detection_rules/
│   ├── port_scan.py
│   ├── suspicious_connections.py
│   ├── dns_anomaly.py
│   └── traffic_thresholds.py
├── ml/
│   ├── feature_extraction.py
│   ├── anomaly_model.py
│   └── model_evaluation.py
├── data/
│   ├── sample/
│   │   ├── generate_sample_data.py
│   │   ├── sample_traffic.csv
│   │   ├── sample_training_data.csv
│   │   └── sample_traffic.pcap
│   ├── captures/
│   └── exports/
├── tests/
├── logs/
├── scripts/
│   ├── install.bat
│   ├── run.bat
│   └── test.bat
├── docs/
│   ├── architecture.md
│   ├── detection_methods.md
│   └── user_guide.md
├── .env.example
├── .gitignore
└── README.md
```

---

## Technology Stack

| Layer | Technology |
|---|---|
| OS | Windows 10 / 11 |
| Language | Python 3.10+ |
| Packet Capture | Scapy + Npcap |
| Data Processing | Pandas, NumPy |
| Machine Learning | Scikit-learn (`IsolationForest`, `StandardScaler`) |
| Backend | Flask, Flask-CORS |
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Charts | Plotly (bundled locally) |
| Testing | Pytest |

---

## Installation & Quick Start (Windows)

### 1. Install Npcap (for Live Capture)
1. Download Npcap from https://npcap.com/
2. Run installer with **WinPcap API-compatible Mode** enabled.
3. Optional: check whether the service is running with `sc query npcap`.

### 2. Install NetSentry
```bat
scripts\install.bat
```

### 3. Run NetSentry
```bat
scripts\run.bat
```
Open **http://127.0.0.1:5000** in your browser.

> If Npcap is configured in Admin-only mode, run `scripts\run.bat` from an **Administrator** Command Prompt / PowerShell.

### 4. Select an Interface or Use Offline Sample Data
- Go to **Live Monitoring** to choose an interface, optionally specify a BPF filter, and click **Start Capture**.
- Or click **Load Sample Traffic** / **Replay Sample PCAP** on the Overview page to inspect simulated demo traffic immediately.

### 5. Run Automated Tests
```bat
scripts\test.bat
```
All tests use offline packet fixtures and do not require live network access or admin privileges.

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Detection Methods & ML Methodology](docs/detection_methods.md)
- [Windows User Guide](docs/user_guide.md)

## Known Limitations

- **Encrypted Traffic**: HTTPS/TLS payloads are not decrypted; detection relies on packet metadata, ports, flags, timing, and DNS queries.
- **ML Baseline**: The included Isolation Forest model is trained on synthetic baseline data (`sample_training_data.csv`). For real environments, retrain on representative authorized traffic from your own network.
- **DNS Heuristics**: High entropy or long domain names alone do not confirm malware (CDNs and telemetry services can occasionally trigger them).
- **Windows Capture Privileges**: Live packet capture depends on Npcap service status and Administrator permissions if Npcap restricts non-elevated users.
- **In-Memory History**: Recent packet metadata is kept in a bounded ring buffer (`MAX_STORED_PACKETS=5000`). Alerts are appended to `logs/alerts.jsonl`.
