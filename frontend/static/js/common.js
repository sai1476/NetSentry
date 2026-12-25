/* Shared NetSentry frontend helpers */
const NetSentry = {
  async api(url, options = {}) {
    const config = {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    };
    const response = await fetch(url, config);
    const contentType = response.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await response.json() : await response.text();
    if (!response.ok) {
      const msg = (data && (data.error || data.message)) || `Request failed (${response.status})`;
      throw new Error(msg);
    }
    return data;
  },

  escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  },

  formatNumber(num) {
    const n = Number(num || 0);
    return Number.isFinite(n) ? n.toLocaleString() : "0";
  },

  formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
    return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  },

  formatTime(isoStr) {
    if (!isoStr) return "—";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleTimeString([], { hour12: false }) + " " + d.toLocaleDateString();
  },

  formatShortTime(isoStr) {
    if (!isoStr) return "—";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleTimeString([], { hour12: false });
  },

  severityBadge(sev) {
    const s = String(sev || "medium").toLowerCase();
    return `<span class="badge badge-${NetSentry.escapeHtml(s)}">${NetSentry.escapeHtml(s)}</span>`;
  },

  protocolBadge(proto) {
    const p = String(proto || "OTHER").toUpperCase();
    const cls = ["TCP", "UDP", "DNS", "ICMP"].includes(p) ? p.toLowerCase() : "other";
    return `<span class="badge badge-proto-${cls}">${NetSentry.escapeHtml(p)}</span>`;
  },

  sourceBadge(src) {
    const s = String(src || "live").toLowerCase();
    if (s === "live") {
      return `<span class="badge badge-src-live">LIVE</span>`;
    }
    if (s === "sample_simulation") {
      return `<span class="badge badge-src-sim">SIMULATED</span>`;
    }
    if (s === "pcap_replay") {
      return `<span class="badge badge-src-sim">PCAP REPLAY</span>`;
    }
    return `<span class="badge badge-src-ext">${NetSentry.escapeHtml(s.toUpperCase())}</span>`;
  },

  showToast(message, isError = false) {
    const existing = document.getElementById("ns-toast");
    if (existing) existing.remove();
    const el = document.createElement("div");
    el.id = "ns-toast";
    el.className = "toast" + (isError ? " error" : "");
    el.textContent = message;
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  },

  updateSidebarStatus(captureStatus, alertSummary) {
    const dot = document.getElementById("sidebar-capture-dot");
    const text = document.getElementById("sidebar-capture-text");
    const badge = document.getElementById("sidebar-alert-count");
    if (dot && text && captureStatus) {
      if (captureStatus.running) {
        dot.className = "status-dot live";
        text.textContent = "Capturing Live";
      } else {
        dot.className = "status-dot";
        text.textContent = "Capture Idle";
      }
    }
    if (badge && alertSummary) {
      const total = Number(alertSummary.total_alerts || 0);
      badge.textContent = total > 999 ? "999+" : String(total);
      badge.classList.toggle("hidden", total === 0);
    }
  },

  plotlyLayoutBase() {
    return {
      paper_bgcolor: "rgba(0,0,0,0)",
      plot_bgcolor: "rgba(0,0,0,0)",
      font: { color: "#cbd5e1", family: "Segoe UI, system-ui, sans-serif", size: 12 },
      margin: { l: 48, r: 20, t: 18, b: 42 },
      xaxis: { gridcolor: "#1f2a40", zerolinecolor: "#1f2a40" },
      yaxis: { gridcolor: "#1f2a40", zerolinecolor: "#1f2a40" },
    };
  },

  plotlyConfig() {
    return { responsive: true, displayModeBar: false };
  },
};
