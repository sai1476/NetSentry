# Detection Methods & ML Methodology

## Rule-Based Intrusion Detection

All rule modules live independently under `detection_rules/` and use configurable sliding time windows. A cooldown timer in `DetectionEngine` prevents duplicate alert storms for the same source/category.

### 1. Port Scan Detection (`port_scan.py`)
- Tracks distinct destination ports contacted by each `(src_ip, dst_ip)` pair and across multiple targets (`src_ip`).
- Default thresholds: `15` unique ports in `60s` (`high`), `40` unique ports (`critical`).
- Evidence includes unique port count, sample ports, packet count, window size, and SYN-only ratio.

### 2. Suspicious Connection Detection (`suspicious_connections.py`)
- Detects elevated connection frequency to sensitive administrative ports (e.g., SSH `22`, Telnet `23`, SMB `445`, RDP `3389`, MSSQL `1433`, MySQL `3306`, Redis `6379`).
- Detects abnormal TCP SYN bursts (`syn_ratio >= 0.75`) and elevated TCP RST ratios (`>= 0.45`).

### 3. DNS Anomaly Detection (`dns_anomaly.py`)
- Tracks DNS query rate per source IP (`25` queries in `60s` default).
- Computes transparent lexical heuristics on queried domain names:
  - Total domain length (`>= 50` chars)
  - Subdomain depth (`>= 4` subdomain labels)
  - Shannon entropy of subdomain/label (`>= 3.5` bits/char)
  - Digit ratio (`>= 40%`)
  - Longest individual label (`>= 30` chars)
- **Important Disclaimer**: Unusual domain patterns are *heuristic indicators* for analyst triage and are **not** proof of malware or DNS tunneling.

### 4. Traffic Threshold Detection (`traffic_thresholds.py`)
- Tracks rolling global packet count (`200` pkts / `30s`), global byte volume (`250,000` bytes / `30s`), and per-source packet spikes (`100` pkts / `30s`).

## Machine Learning: Isolation Forest (`ml/`)

- **Feature Extraction** (`ml/feature_extraction.py`): Aggregates per-source host behavior into 18 numeric features (packet count, byte totals/averages/std, unique destination IPs/ports, source port count, TCP/UDP/ICMP/DNS ratios, SYN/RST ratios, sensitive port ratio, DNS avg length & max entropy, packet/byte rates).
- **Input Validation**: Missing columns default to `0.0`; non-numeric, `NaN`, and `Inf` entries are coerced to `0.0` so malformed input cannot crash inference.
- **Model Pipeline** (`ml/anomaly_model.py`): `StandardScaler` + `IsolationForest` trained on baseline benign traffic rows from `data/sample/sample_training_data.csv`. Produces normalized anomaly scores (`0–100`) and top standardized feature deviations (`z`-scores).
- **Evaluation** (`ml/model_evaluation.py`): Measures precision, recall, F1, ROC-AUC, false positive rate, and confusion matrix on a held-out stratified split of the synthetic sample dataset.
- **Important Disclaimer**: Isolation Forest flags **statistical deviations** from baseline behavior — not confirmed cyberattacks. Synthetic evaluation metrics do not guarantee equivalent accuracy on live production networks.
