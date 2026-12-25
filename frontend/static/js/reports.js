/* NetSentry Reports & ML Evaluation Page */
function renderMlEvaluation(evalData, disclaimer) {
  const container = document.getElementById("ml-eval-metrics");
  const discEl = document.getElementById("ml-disclaimer");
  discEl.textContent = (evalData && evalData.disclaimer) || disclaimer || "";

  if (!evalData || !evalData.metrics) {
    container.innerHTML = `<div class="empty-state">Model evaluation has not been run yet.</div>`;
    return;
  }
  const m = evalData.metrics;
  const cm = evalData.confusion_matrix || {};
  container.innerHTML = `
    <div class="metric-box"><div class="label">Precision</div><div class="val">${(m.precision * 100).toFixed(1)}%</div></div>
    <div class="metric-box"><div class="label">Recall</div><div class="val">${(m.recall * 100).toFixed(1)}%</div></div>
    <div class="metric-box"><div class="label">F1 Score</div><div class="val">${(m.f1_score * 100).toFixed(1)}%</div></div>
    <div class="metric-box"><div class="label">ROC AUC</div><div class="val">${m.roc_auc != null ? m.roc_auc.toFixed(3) : "N/A"}</div></div>
    <div class="metric-box"><div class="label">False Pos Rate</div><div class="val">${(m.false_positive_rate * 100).toFixed(1)}%</div></div>
    <div class="metric-box"><div class="label">Confusion (TN/FP/FN/TP)</div><div class="val" style="font-size:15px;">${cm.true_negatives}/${cm.false_positives}/${cm.false_negatives}/${cm.true_positives}</div></div>
  `;
}

function renderAnomalyScoresChart(analysis) {
  const container = document.getElementById("chart-ml-scores");
  const results = (analysis && analysis.results) || [];
  if (results.length === 0) {
    container.innerHTML = `<div class="empty-state">Run an ML anomaly scan after capturing or loading traffic.</div>`;
    return;
  }
  const top = results.slice(0, 12);
  if (container.querySelector(".empty-state")) container.innerHTML = "";
  Plotly.react(
    container,
    [
      {
        x: top.map((r) => r.src_ip),
        y: top.map((r) => r.anomaly_score),
        type: "bar",
        marker: { color: top.map((r) => (r.is_anomaly ? "#ef4444" : "#06b6d4")) },
      },
    ],
    {
      ...NetSentry.plotlyLayoutBase(),
      yaxis: { ...NetSentry.plotlyLayoutBase().yaxis, title: "Anomaly Score (0-100)", range: [0, 100] },
    },
    NetSentry.plotlyConfig()
  );
}

function renderExports(exportsList) {
  const tbody = document.getElementById("exports-tbody");
  if (!exportsList || exportsList.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No exported files yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = exportsList
    .map(
      (item) => `
      <tr>
        <td class="mono">${NetSentry.escapeHtml(item.filename)}</td>
        <td>${NetSentry.escapeHtml(item.format)}</td>
        <td class="mono">${NetSentry.formatBytes(item.size_bytes)}</td>
        <td class="mono">${NetSentry.escapeHtml(NetSentry.formatTime(item.modified_at))}</td>
        <td><a class="btn btn-sm" href="/api/reports/exports/${encodeURIComponent(item.filename)}">Download</a></td>
      </tr>`
    )
    .join("");
}

async function loadReports() {
  try {
    const data = await NetSentry.api("/api/reports/preview");
    const report = data.report || {};
    const meta = report.report_metadata || {};
    const t = report.traffic_statistics || {};
    const a = report.detection_summary || {};
    const ml = report.ml_anomaly_summary || {};
    const analysis = ml.last_analysis || {};

    document.getElementById("rep-packets").textContent = NetSentry.formatNumber(t.total_packets);
    document.getElementById("rep-bytes").textContent = `${NetSentry.formatBytes(t.total_bytes)} total`;
    document.getElementById("rep-hosts").textContent = NetSentry.formatNumber((t.unique_src_ips || 0) + (t.unique_dst_ips || 0));
    document.getElementById("rep-dns").textContent = `${(t.dns_patterns && t.dns_patterns.total_queries) || 0} DNS queries`;
    document.getElementById("rep-alerts").textContent = NetSentry.formatNumber(a.total_alerts);
    document.getElementById("rep-unack").textContent = `${a.unacknowledged || 0} unacknowledged`;
    document.getElementById("rep-ml-flagged").textContent = NetSentry.formatNumber(analysis.anomalies_found);
    document.getElementById("rep-ml-scored").textContent = `${analysis.hosts_scored || 0} hosts scored`;

    const banner = document.getElementById("report-source-banner");
    if (meta.data_sources_present && meta.data_sources_present.length > 0) {
      banner.classList.remove("hidden", "warn", "ok");
      banner.classList.add(meta.contains_simulated_data ? "warn" : "ok");
      banner.textContent = meta.note;
    } else {
      banner.classList.add("hidden");
    }

    renderMlEvaluation(ml.last_evaluation, ml.disclaimer);
    renderAnomalyScoresChart(analysis);
    renderExports(data.exports || []);
    NetSentry.updateSidebarStatus(report.capture_status, a);
  } catch (err) {
    console.error("Report load error:", err);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadReports();

  document.getElementById("btn-retrain-ml").addEventListener("click", async () => {
    try {
      const res = await NetSentry.api("/api/detection/ml/train", { method: "POST" });
      NetSentry.showToast(`Model trained on ${res.training.training_samples} baseline rows.`);
      loadReports();
    } catch (err) {
      NetSentry.showToast(err.message, true);
    }
  });
});
