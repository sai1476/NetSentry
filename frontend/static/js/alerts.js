/* NetSentry Security Alerts Page */
let expandedAlerts = new Set();

async function loadAlerts() {
  try {
    const severity = document.getElementById("alert-severity").value;
    const category = document.getElementById("alert-category").value;
    const source = document.getElementById("alert-source").value;
    const search = document.getElementById("alert-search").value.trim();

    const qs = new URLSearchParams({ severity, category, data_source: source, search, limit: "250" });
    const data = await NetSentry.api(`/api/alerts?${qs.toString()}`);
    const summary = data.summary || {};

    document.getElementById("sev-critical").textContent = NetSentry.formatNumber(summary.critical_alerts);
    document.getElementById("sev-high").textContent = NetSentry.formatNumber(summary.high_alerts);
    document.getElementById("sev-medium").textContent = NetSentry.formatNumber(summary.medium_alerts);
    document.getElementById("sev-low").textContent = NetSentry.formatNumber(summary.low_alerts);
    document.getElementById("alerts-count-label").textContent = `${data.count} shown / ${summary.total_alerts || 0} total`;

    const capRes = await NetSentry.api("/api/capture/status");
    NetSentry.updateSidebarStatus(capRes.capture, summary);

    const tbody = document.getElementById("alerts-tbody");
    const alerts = data.alerts || [];
    if (alerts.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No alerts match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = alerts
      .map((a) => {
        const isExpanded = expandedAlerts.has(a.alert_id);
        const ackLabel = a.acknowledged ? "Acked" : "Ack";
        return `
          <tr>
            <td class="mono">${NetSentry.escapeHtml(a.alert_id)}</td>
            <td class="mono" style="white-space:nowrap;">${NetSentry.escapeHtml(NetSentry.formatTime(a.timestamp))}</td>
            <td>${NetSentry.severityBadge(a.severity)}</td>
            <td>${NetSentry.escapeHtml(a.category.replace(/_/g, " "))}</td>
            <td class="mono">${NetSentry.escapeHtml(a.source_ip)} &rarr; ${NetSentry.escapeHtml(a.destination_ip || "*")}</td>
            <td>${NetSentry.sourceBadge(a.data_source)}</td>
            <td>
              <div>${NetSentry.escapeHtml(a.reason)}</div>
              <pre class="evidence-pre ${isExpanded ? "" : "hidden"}" id="ev-${NetSentry.escapeHtml(a.alert_id)}">${NetSentry.escapeHtml(JSON.stringify({ rule: a.rule_name, evidence: a.evidence }, null, 2))}</pre>
            </td>
            <td style="white-space:nowrap;">
              <button class="btn btn-sm" data-toggle-ev="${NetSentry.escapeHtml(a.alert_id)}" type="button">${isExpanded ? "Hide" : "Evidence"}</button>
              <button class="btn btn-sm ${a.acknowledged ? "" : "btn-success"}" data-ack-id="${NetSentry.escapeHtml(a.alert_id)}" data-ack-next="${a.acknowledged ? "false" : "true"}" type="button">${ackLabel}</button>
            </td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll("[data-toggle-ev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-toggle-ev");
        const pre = document.getElementById(`ev-${id}`);
        if (expandedAlerts.has(id)) {
          expandedAlerts.delete(id);
          pre.classList.add("hidden");
          btn.textContent = "Evidence";
        } else {
          expandedAlerts.add(id);
          pre.classList.remove("hidden");
          btn.textContent = "Hide";
        }
      });
    });

    tbody.querySelectorAll("[data-ack-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-ack-id");
        const nextVal = btn.getAttribute("data-ack-next") === "true";
        try {
          await NetSentry.api(`/api/alerts/${encodeURIComponent(id)}/acknowledge`, {
            method: "POST",
            body: JSON.stringify({ acknowledged: nextVal }),
          });
          loadAlerts();
        } catch (err) {
          NetSentry.showToast(err.message, true);
        }
      });
    });
  } catch (err) {
    console.error("Alerts load error:", err);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadAlerts();

  document.getElementById("btn-apply-filters").addEventListener("click", loadAlerts);
  ["alert-severity", "alert-category", "alert-source"].forEach((id) => {
    document.getElementById(id).addEventListener("change", loadAlerts);
  });
  document.getElementById("alert-search").addEventListener("keyup", (e) => {
    if (e.key === "Enter") loadAlerts();
  });

  document.getElementById("btn-run-ml").addEventListener("click", async () => {
    try {
      const res = await NetSentry.api("/api/detection/ml/analyze", {
        method: "POST",
        body: JSON.stringify({ emit_alerts: true }),
      });
      NetSentry.showToast(`ML scan complete: ${res.hosts_scored} hosts scored, ${res.anomalies_found} anomalies flagged.`);
      loadAlerts();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-clear-alerts").addEventListener("click", async () => {
    try {
      await NetSentry.api("/api/alerts/clear", { method: "POST" });
      NetSentry.showToast("All alerts cleared.");
      loadAlerts();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });

  document.getElementById("btn-toggle-import").addEventListener("click", async () => {
    const panel = document.getElementById("integration-panel");
    panel.classList.toggle("hidden");
    if (!panel.classList.contains("hidden")) {
      try {
        const env = await NetSentry.api("/api/capture/environment");
        const oi = env.optional_integrations;
        document.getElementById("integration-status-text").textContent =
          `Zeek CLI: ${oi.zeek.installed ? "Detected" : "Not installed"} | Suricata CLI: ${oi.suricata.installed ? "Detected" : "Not installed"} (optional)`;
      } catch (_) {}
    }
  });

  document.getElementById("btn-import-log").addEventListener("click", async () => {
    const tool = document.getElementById("integration-tool").value;
    const content = document.getElementById("integration-content").value;
    try {
      const res = await NetSentry.api("/api/capture/import-integration", {
        method: "POST",
        body: JSON.stringify({ tool, content }),
      });
      NetSentry.showToast(`Imported ${res.alerts_imported} alerts and ${res.packets_imported} records from ${tool}.`);
      loadAlerts();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });
});
