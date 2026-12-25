"""End-to-end Flask API endpoint and page rendering tests."""

from __future__ import annotations


def test_health_and_pages(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.get_json()["application"] == "NetSentry"

    for route in ("/", "/dashboard", "/live-monitor", "/alerts", "/reports"):
        page = client.get(route)
        assert page.status_code == 200
        assert b"NetSentry" in page.data


def test_sample_traffic_alerts_ml_and_exports_flow(client):
    # Clear state first
    assert client.post("/api/capture/clear").status_code == 200

    # Load offline simulated dataset
    load_resp = client.post("/api/capture/load-sample", json={"run_ml": True, "clear_existing": True})
    assert load_resp.status_code == 200
    load_data = load_resp.get_json()
    assert load_data["simulated"] is True
    assert load_data["ingested_packets"] > 200
    assert load_data["alerts_total"] > 0

    # Verify overview reflects real ingested data
    overview = client.get("/api/dashboard/overview").get_json()
    assert overview["traffic"]["total_packets"] == load_data["ingested_packets"]
    assert overview["traffic"]["data_sources"]["sample_simulation"] == load_data["ingested_packets"]

    # Verify alert filtering and acknowledgment
    alerts_data = client.get("/api/alerts?category=port_scan").get_json()
    assert alerts_data["count"] >= 1
    alert_id = alerts_data["alerts"][0]["alert_id"]
    ack_resp = client.post(f"/api/alerts/{alert_id}/acknowledge", json={"acknowledged": True})
    assert ack_resp.status_code == 200
    assert ack_resp.get_json()["acknowledged"] is True

    # Verify rule settings read/update
    rules = client.get("/api/detection/rules").get_json()["rules"]
    assert rules["port_scan"]["port_threshold"] >= 2
    upd = client.put("/api/detection/rules", json={"port_scan": {"port_threshold": 12}})
    assert upd.status_code == 200
    assert upd.get_json()["rules"]["port_scan"]["port_threshold"] == 12

    # Verify JSON & CSV report downloads
    json_exp = client.get("/api/reports/export/json")
    assert json_exp.status_code == 200
    assert json_exp.get_json()["report_metadata"]["contains_simulated_data"] is True

    csv_exp = client.get("/api/reports/export/csv")
    assert csv_exp.status_code == 200
    assert "alert_id" in csv_exp.get_data(as_text=True)

    # Verify optional Suricata EVE import works
    imp = client.post(
        "/api/capture/import-integration",
        json={
            "tool": "suricata",
            "content": '{"event_type":"alert","src_ip":"198.51.100.99","dest_ip":"10.0.0.5","proto":"TCP","alert":{"signature":"Test SID","severity":2,"signature_id":999999}}',
        },
    )
    assert imp.status_code == 200
    assert imp.get_json()["alerts_imported"] == 1

    # Verify offline PCAP replay parses real Scapy Ethernet frames & triggers alerts
    pcap_resp = client.post("/api/capture/replay-pcap", json={"clear_existing": True, "run_ml": True})
    assert pcap_resp.status_code == 200
    pcap_data = pcap_resp.get_json()
    assert pcap_data["simulated"] is True
    assert pcap_data["ingested_packets"] > 200
    assert pcap_data["alerts_total"] > 0

    # Verify ML evaluation is populated on startup even when model loaded from disk
    ml_status = client.get("/api/detection/ml/status").get_json()
    assert ml_status["is_trained"] is True
    assert ml_status["last_evaluation"] is not None
    assert "metrics" in ml_status["last_evaluation"]

    # Verify environment & interface endpoints return cleanly
    env_resp = client.get("/api/capture/environment")
    assert env_resp.status_code == 200
    assert "npcap" in env_resp.get_json()["capture"]
