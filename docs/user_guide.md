# NetSentry User Guide (Windows 10/11)

## 1. Prerequisites
- Windows 10 or Windows 11
- Python 3.10+ (added to PATH)
- **Npcap** (only required for live network packet capture):
  1. Download Npcap from https://npcap.com/
  2. Run the installer as Administrator.
  3. Enable **Install Npcap in WinPcap API-compatible Mode**.
  4. If you choose *Restrict Npcap driver's access to Administrators only*, launch `scripts\run.bat` from an **Administrator Command Prompt / PowerShell**.

## 2. Installing NetSentry
Run from the project folder:
```bat
scripts\install.bat
```
This checks Python, creates `.venv`, installs dependencies from `backend\requirements.txt`, checks Npcap availability, and generates sample offline datasets.

## 3. Running NetSentry
```bat
scripts\run.bat
```
Open `http://127.0.0.1:5000` in your browser.

## 4. Dashboard Pages
- **Overview (`/dashboard`)**: KPIs, network activity timeline, protocol distribution, top destination ports, alert severity breakdown, and recent alerts.
- **Live Monitoring (`/live-monitor`)**: View Npcap/Admin diagnostics, select an active network interface (e.g. Wi-Fi or Ethernet), apply an optional BPF filter (e.g. `tcp or udp port 53`), start/stop live capture, or replay offline sample datasets.
- **Security Alerts (`/alerts`)**: Search and filter alerts by severity, category, or data source (`LIVE`, `SIMULATED`, `PCAP REPLAY`, `ZEEK`, `SURICATA`). Click **Evidence** to inspect raw metrics and trigger ML scans or optional Zeek/Suricata imports.
- **Reports (`/reports`)**: Review traffic and ML evaluation summaries, retrain/re-evaluate the Isolation Forest model, and download JSON or CSV reports saved to `data/exports/`.

## 5. Offline Demo Mode (No Live Capture Needed)
Click **Load Sample Traffic** or **Replay Sample PCAP** to populate NetSentry with clearly tagged **SIMULATED** traffic containing normal flows alongside simulated port scans, suspicious DNS queries, sensitive-port bursts, and volume spikes.

## 6. Troubleshooting Live Capture
- **Npcap not detected**: Re-run Npcap installer with WinPcap API-compatible mode.
- **Npcap service stopped**: Open an Administrator terminal and execute `net start npcap`.
- **Permission denied / interface error**: Launch `scripts\run.bat` as Administrator and ensure you selected an active interface (avoid disconnected virtual adapters).
- **Invalid BPF filter**: Clear the BPF filter field and try again.

## 7. Running Tests
```bat
scripts\test.bat
```
All automated unit and API tests run completely offline using synthetic packet fixtures.
