/* NetSentry Overview Dashboard */
let overviewTimer = null;

function renderTimeline(timeline) {
  const container = document.getElementById("chart-timeline");
  const totalLabel = document.getElementById("timeline-total-label");
  if (!timeline || timeline.length === 0) {
    container.innerHTML = `<div class="empty-state">Start live capture or load sample traffic to plot activity.</div>`;
    totalLabel.textContent = "No traffic yet";
    return;
  }
  const x = timeline.map((t) => new Date(t.timestamp));
  const totalPackets = timeline.reduce((acc, t) => acc + t.packets, 0);
  totalLabel.textContent = `${timeline.length} intervals / ${NetSentry.formatNumber(totalPackets)} pkts`;

  if (container.querySelector(".empty-state")) container.innerHTML = "";
  const layout = {
    ...NetSentry.plotlyLayoutBase(),
    legend: { orientation: "h", y: 1.12, x: 0 },
    yaxis: { ...NetSentry.plotlyLayoutBase().yaxis, title: "Packets" },
  };
  Plotly.react(
    container,
    [
      {
        x,
        y: timeline.map((t) => t.packets),
        name: "Total Packets",
        type: "scatter",
        mode: "lines+markers",
        line: { color: "#06b6d4", width: 2.2 },
        fill: "tozeroy",
        fillcolor: "rgba(6,182,212,0.12)",
      },
      {
        x,
        y: timeline.map((t) => t.dns),
        name: "DNS",
        type: "scatter",
        mode: "lines",
        line: { color: "#a855f7", width: 1.8, dash: "dot" },
      },
    ],
    layout,
    NetSentry.plotlyConfig()
  );
}

function renderProtocols(dist) {
  const container = document.getElementById("chart-protocols");
  const entries = Object.entries(dist || {}).filter(([, v]) => v > 0);
  if (entries.length === 0) {
    container.innerHTML = `<div class="empty-state">No packets recorded yet.</div>`;
    return;
  }
  if (container.querySelector(".empty-state")) container.innerHTML = "";
  const colorMap = { TCP: "#3b82f6", UDP: "#10b981", DNS: "#a855f7", ICMP: "#f59e0b", OTHER: "#64748b" };
  Plotly.react(
    container,
    [
      {
        labels: entries.map(([k]) => k),
        values: entries.map(([, v]) => v),
        type: "pie",
        hole: 0.56,
        marker: { colors: entries.map(([k]) => colorMap[k] || "#64748b") },
        textinfo: "label+percent",
        textfont: { color: "#e5edf8" },
      },
    ],
    {
      ...NetSentry.plotlyLayoutBase(),
      margin: { l: 10, r: 10, t: 10, b: 10 },
      showlegend: true,
      legend: { orientation: "h", y: -0.05 },
    },
    NetSentry.plotlyConfig()
  );
}

function renderTopPorts(topPorts) {
  const container = document.getElementById("chart-ports");
  if (!topPorts || topPorts.length === 0) {
    container.innerHTML = `<div class="empty-state">No port metadata yet.</div>`;
    return;
  }
  if (container.querySelector(".empty-state")) container.innerHTML = "";
  Plotly.react(
    container,
    [
      {
        x: topPorts.map((p) => `:${p.port}`),
        y: topPorts.map((p) => p.count),
        type: "bar",
        marker: { color: "#3b82f6" },
      },
    ],
    {
      ...NetSentry.plotlyLayoutBase(),
      xaxis: { ...NetSentry.plotlyLayoutBase().xaxis, title: "Destination Port" },
      yaxis: { ...NetSentry.plotlyLayoutBase().yaxis, title: "Packets" },
    },
    NetSentry.plotlyConfig()
  );
}

function renderSeverity(bySeverity) {
  const container = document.getElementById("chart-severity");
  const keys = ["critical", "high", "medium", "low"];
  const vals = keys.map((k) => Number((bySeverity || {})[k] || 0));
  if (vals.reduce((a, b) => a + b, 0) === 0) {
    container.innerHTML = `<div class="empty-state">No security alerts triggered.</div>`;
    return;
  }
  if (container.querySelector(".empty-state")) container.innerHTML = "";
  Plotly.react(
    container,
    [
      {
        x: keys.map((k) => k.toUpperCase()),
        y: vals,
        type: "bar",
        marker: { color: ["#ef4444", "#f97316", "#f59e0b", "#38bdf8"] },
      },
    ],
    {
      ...NetSentry.plotlyLayoutBase(),
      yaxis: { ...NetSentry.plotlyLayoutBase().yaxis, title: "Alerts" },
    },
    NetSentry.plotlyConfig()
  );
}

function renderRecentAlerts(alerts) {
  const tbody = document.getElementById("recent-alerts-tbody");
  if (!alerts || alerts.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No alerts yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = alerts
    .map(
      (a) => `
      <tr>
        <td class="mono">${NetSentry.escapeHtml(a.alert_id)}</td>
        <td class="mono">${NetSentry.escapeHtml(NetSentry.formatShortTime(a.timestamp))}</td>
        <td>${NetSentry.severityBadge(a.severity)}</td>
        <td>${NetSentry.escapeHtml(a.category.replace(/_/g, " "))}</td>
        <td class="mono">${NetSentry.escapeHtml(a.source_ip)} &rarr; ${NetSentry.escapeHtml(a.destination_ip || "*")}</td>
        <td>${NetSentry.sourceBadge(a.data_source)}</td>
        <td>${NetSentry.escapeHtml(a.reason)}</td>
      </tr>`
    )
    .join("");
}

function updateSourceBanner(traffic) {
  const banner = document.getElementById("source-banner");
  const sources = Object.keys(traffic.data_sources || {});
  if (sources.length === 0) {
    banner.classList.add("hidden");
    return;
  }
  const hasSim = sources.includes("sample_simulation") || sources.includes("pcap_replay");
  const hasLive = sources.includes("live");
  banner.classList.remove("hidden", "warn", "ok", "info");
  if (hasSim && hasLive) {
    banner.classList.add("warn");
    banner.textContent = "Mixed telemetry active: dashboard contains both LIVE captured packets and SIMULATED/replayed sample data.";
  } else if (hasSim) {
    banner.classList.add("warn");
    banner.textContent = "SIMULATED DATA NOTICE: Displayed metrics and alerts include offline sample/PCAP traffic — not live network traffic.";
  } else {
    banner.classList.add("ok");
    banner.textContent = `Active telemetry sources: ${sources.join(", ").toUpperCase()}.`;
  }
}

async function refreshOverview() {
  try {
    const data = await NetSentry.api("/api/dashboard/overview");
    const t = data.traffic || {};
    const a = data.alerts || {};
    const ml = data.ml || {};

    document.getElementById("kpi-packets").textContent = NetSentry.formatNumber(t.total_packets);
    document.getElementById("kpi-bytes").textContent = `${NetSentry.formatBytes(t.total_bytes)} analyzed`;
    document.getElementById("kpi-connections").textContent = NetSentry.formatNumber(t.total_connections);
    document.getElementById("kpi-hosts").textContent = `${t.unique_src_ips || 0} src / ${t.unique_dst_ips || 0} dst hosts`;
    document.getElementById("kpi-alerts").textContent = NetSentry.formatNumber(a.total_alerts);
    document.getElementById("kpi-unack").textContent = `${a.unacknowledged || 0} unacknowledged`;
    document.getElementById("kpi-critical").textContent = NetSentry.formatNumber(a.critical_alerts);
    document.getElementById("kpi-ml").textContent = `ML anomalies: ${ml.anomalies_found || 0}`;

    updateSourceBanner(t);
    NetSentry.updateSidebarStatus(data.capture, a);
    renderTimeline(t.timeline || []);
    renderProtocols(t.protocol_distribution || {});
    renderTopPorts(t.top_destination_ports || []);
    renderSeverity(a.by_severity || {});
    renderRecentAlerts(data.recent_alerts || []);

    const nextInterval = data.capture && data.capture.running ? 2000 : 5000;
    clearTimeout(overviewTimer);
    overviewTimer = setTimeout(refreshOverview, nextInterval);
  } catch (err) {
    console.error("Overview refresh error:", err);
    overviewTimer = setTimeout(refreshOverview, 5000);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btn-load-sample").addEventListener("click", async () => {
    try {
      const res = await NetSentry.api("/api/capture/load-sample", { method: "POST", body: JSON.stringify({ run_ml: true }) });
      NetSentry.showToast(`Loaded ${res.ingested_packets} simulated packets (${res.alerts_total} total alerts).`);
      refreshOverview();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-replay-pcap").addEventListener("click", async () => {
    try {
      const res = await NetSentry.api("/api/capture/replay-pcap", { method: "POST", body: JSON.stringify({ run_ml: true }) });
      NetSentry.showToast(`Replayed ${res.ingested_packets} packets from ${res.file}.`);
      refreshOverview();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-clear-session").addEventListener("click", async () => {
    try {
      await NetSentry.api("/api/capture/clear", { method: "POST" });
      NetSentry.showToast("Session packets and alerts cleared.");
      refreshOverview();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  refreshOverview();
});
