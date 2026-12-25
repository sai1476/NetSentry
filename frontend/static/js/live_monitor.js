/* NetSentry Live Monitoring Page */
let liveTimer = null;

async function loadEnvironmentAndInterfaces() {
  try {
    const envRes = await NetSentry.api("/api/capture/environment");
    const capEnv = envRes.capture;
    const banner = document.getElementById("env-banner");
    banner.classList.remove("info", "ok", "warn", "error");

    if (capEnv.ready_for_live_capture) {
      banner.classList.add(capEnv.is_admin ? "ok" : "warn");
      const npcapNote = capEnv.npcap.npcap_installed ? `Npcap detected (${capEnv.npcap.service_status})` : "libpcap ready";
      const adminNote = capEnv.is_admin
        ? "Running with Administrator privileges."
        : "Not running as Administrator — live capture may fail if Npcap restricts non-admin access.";
      banner.textContent = `${npcapNote} | Scapy ${capEnv.scapy.version} | ${adminNote}`;
    } else {
      banner.classList.add("warn");
      banner.textContent = `${capEnv.npcap.message} ${(capEnv.recommendations || []).join(" ")}`;
    }

    const ifaceRes = await NetSentry.api("/api/capture/interfaces");
    const select = document.getElementById("iface-select");
    const current = select.value;
    if (!ifaceRes.interfaces || ifaceRes.interfaces.length === 0) {
      select.innerHTML = `<option value="">No network interfaces detected</option>`;
      return;
    }
    select.innerHTML = ifaceRes.interfaces
      .map((i) => `<option value="${NetSentry.escapeHtml(i.id)}">${NetSentry.escapeHtml(i.label)}</option>`)
      .join("");
    if (current && ifaceRes.interfaces.some((i) => i.id === current)) {
      select.value = current;
    }
  } catch (err) {
    NetSentry.showToast(`Environment check failed: ${err.message}`, true);
  }
}

function renderPackets(packets) {
  const tbody = document.getElementById("live-packets-tbody");
  if (!packets || packets.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No matching packets captured yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = packets
    .map((p) => {
      const src = p.src_port != null ? `${p.src_ip}:${p.src_port}` : p.src_ip;
      const dst = p.dst_port != null ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip;
      const info = p.dns_query
        ? `${p.dns_is_response ? "RESP" : "QUERY"} ${p.dns_qtype || ""} ${p.dns_query}`
        : p.icmp_type != null
          ? `ICMP type=${p.icmp_type} code=${p.icmp_code}`
          : p.ttl != null
            ? `TTL=${p.ttl}`
            : "—";
      return `
        <tr>
          <td class="mono">${NetSentry.escapeHtml(NetSentry.formatShortTime(p.timestamp_iso))}</td>
          <td class="mono">${NetSentry.escapeHtml(src)}</td>
          <td class="mono">${NetSentry.escapeHtml(dst)}</td>
          <td>${NetSentry.protocolBadge(p.protocol)}</td>
          <td class="mono">${NetSentry.escapeHtml(p.tcp_flags || "—")}</td>
          <td class="mono">${NetSentry.formatNumber(p.length)} B</td>
          <td class="mono" style="max-width:260px; word-break:break-all;">${NetSentry.escapeHtml(info)}</td>
          <td>${NetSentry.sourceBadge(p.data_source)}</td>
        </tr>`;
    })
    .join("");
}

async function refreshLiveView() {
  try {
    const statusRes = await NetSentry.api("/api/capture/status");
    const cap = statusRes.capture;
    const traffic = statusRes.traffic;

    const running = Boolean(cap.running);
    document.getElementById("btn-start-capture").disabled = running;
    document.getElementById("btn-stop-capture").disabled = !running;
    document.getElementById("live-status-dot").className = running ? "status-dot live" : "status-dot";
    document.getElementById("live-status-text").textContent = running ? "Capturing Live" : "Idle";
    document.getElementById("stat-iface").textContent = cap.selected_interface_label || "None";
    document.getElementById("stat-captured").textContent = NetSentry.formatNumber(cap.captured_packets);
    document.getElementById("stat-src-ips").textContent = NetSentry.formatNumber(traffic.unique_src_ips);
    document.getElementById("stat-uptime").textContent = `${cap.uptime_seconds || 0}s`;

    const errBanner = document.getElementById("capture-error-banner");
    if (cap.last_error) {
      errBanner.textContent = cap.last_error;
      errBanner.classList.remove("hidden");
    } else {
      errBanner.classList.add("hidden");
    }

    const proto = document.getElementById("filter-proto").value;
    const src = document.getElementById("filter-source").value;
    const search = document.getElementById("filter-search").value.trim();
    const qs = new URLSearchParams({ limit: "150", protocol: proto, data_source: src, search });
    const pktRes = await NetSentry.api(`/api/capture/packets?${qs.toString()}`);
    renderPackets(pktRes.packets || []);

    const alertSummary = await NetSentry.api("/api/alerts/summary");
    NetSentry.updateSidebarStatus(cap, alertSummary);

    clearTimeout(liveTimer);
    liveTimer = setTimeout(refreshLiveView, running ? 1500 : 4000);
  } catch (err) {
    console.error("Live refresh error:", err);
    liveTimer = setTimeout(refreshLiveView, 4000);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadEnvironmentAndInterfaces();
  refreshLiveView();

  document.getElementById("btn-refresh-ifaces").addEventListener("click", loadEnvironmentAndInterfaces);

  document.getElementById("btn-start-capture").addEventListener("click", async () => {
    const iface = document.getElementById("iface-select").value;
    const bpf = document.getElementById("bpf-filter").value.trim();
    try {
      const res = await NetSentry.api("/api/capture/start", {
        method: "POST",
        body: JSON.stringify({ interface: iface, bpf_filter: bpf }),
      });
      NetSentry.showToast(`Live capture started on ${res.status.selected_interface_label}.`);
      refreshLiveView();
    } catch (err) {
      const errBanner = document.getElementById("capture-error-banner");
      errBanner.textContent = err.message;
      errBanner.classList.remove("hidden");
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-stop-capture").addEventListener("click", async () => {
    try {
      await NetSentry.api("/api/capture/stop", { method: "POST" });
      NetSentry.showToast("Packet capture stopped safely.");
      refreshLiveView();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-sim-load").addEventListener("click", async () => {
    try {
      const res = await NetSentry.api("/api/capture/load-sample", { method: "POST", body: JSON.stringify({ run_ml: true }) });
      NetSentry.showToast(`Loaded ${res.ingested_packets} SIMULATED packets.`);
      refreshLiveView();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-sim-pcap").addEventListener("click", async () => {
    try {
      const res = await NetSentry.api("/api/capture/replay-pcap", { method: "POST", body: JSON.stringify({ run_ml: true }) });
      NetSentry.showToast(`Replayed ${res.ingested_packets} packets from offline PCAP.`);
      refreshLiveView();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  ["filter-proto", "filter-source", "filter-search"].forEach((id) => {
    document.getElementById(id).addEventListener("change", refreshLiveView);
    if (id === "filter-search") {
      document.getElementById(id).addEventListener("keyup", refreshLiveView);
    }
  });
});
