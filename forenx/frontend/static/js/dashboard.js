/* Dashboard charts — all values come from /api/dashboard (database-backed). */
(function () {
  "use strict";

  const SEVERITY_COLORS = {
    critical: "#7f1d1d", high: "#ef4444", medium: "#f59e0b", low: "#22c55e", informational: "#64748b",
  };
  const PALETTE = ["#ff2d55", "#38bdf8", "#a78bfa", "#f59e0b", "#22c55e", "#f472b6", "#14b8a6", "#fb923c", "#94a3b8", "#eab308"];

  function baseOptions() {
    return {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { labels: { color: "#8b95a7", boxWidth: 10, boxHeight: 10, font: { size: 11 } } },
        tooltip: {
          backgroundColor: "#171c28", borderColor: "#343d51", borderWidth: 1,
          titleColor: "#e8ecf3", bodyColor: "#cbd5e1", padding: 10,
        },
      },
      scales: {
        x: { ticks: { color: "#5d677a", font: { size: 10 } }, grid: { color: "rgba(255,255,255,.04)" } },
        y: { ticks: { color: "#5d677a", font: { size: 10 } }, grid: { color: "rgba(255,255,255,.04)" }, beginAtZero: true },
      },
    };
  }

  function donut(canvas, labels, values, colors) {
    if (!canvas || !window.Chart) return;
    new Chart(canvas, {
      type: "doughnut",
      data: { labels, datasets: [{ data: values, backgroundColor: colors, borderColor: "#0d1017", borderWidth: 3 }] },
      options: Object.assign(baseOptions(), {
        cutout: "66%",
        scales: {},
        plugins: {
          legend: { position: "bottom", labels: { color: "#8b95a7", boxWidth: 10, boxHeight: 10, font: { size: 11 } } },
          tooltip: baseOptions().plugins.tooltip,
        },
      }),
    });
  }

  function bar(canvas, labels, values, colors) {
    if (!canvas || !window.Chart) return;
    new Chart(canvas, {
      type: "bar",
      data: { labels, datasets: [{ data: values, backgroundColor: colors, borderRadius: 5, maxBarThickness: 34 }] },
      options: Object.assign(baseOptions(), {
        plugins: { legend: { display: false }, tooltip: baseOptions().plugins.tooltip },
      }),
    });
  }

  function line(canvas, labels, values) {
    if (!canvas || !window.Chart) return;
    const context = canvas.getContext("2d");
    const gradient = context.createLinearGradient(0, 0, 0, 260);
    gradient.addColorStop(0, "rgba(255,45,85,.35)");
    gradient.addColorStop(1, "rgba(255,45,85,0)");
    new Chart(canvas, {
      type: "line",
      data: {
        labels,
        datasets: [{
          data: values, borderColor: "#ff2d55", backgroundColor: gradient, fill: true,
          tension: 0.35, pointRadius: 2, pointBackgroundColor: "#ff2d55", borderWidth: 2,
        }],
      },
      options: Object.assign(baseOptions(), {
        plugins: { legend: { display: false }, tooltip: baseOptions().plugins.tooltip },
      }),
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    try {
      const payload = await ForenX.api("/api/dashboard");
      const charts = payload.data.charts;

      const activity = charts.activity;
      line(document.getElementById("chartActivity"), activity.labels.map((d) => d.slice(5)), activity.values);

      const threat = charts.threat_distribution;
      donut(document.getElementById("chartThreat"), threat.labels, threat.values,
        ["#64748b", "#22c55e", "#f59e0b", "#ef4444", "#7f1d1d"]);

      const findings = charts.findings_by_severity;
      bar(document.getElementById("chartFindings"), findings.map((f) => f.label), findings.map((f) => f.value),
        findings.map((f) => SEVERITY_COLORS[f.label] || "#64748b"));

      const artifacts = charts.artifacts_by_category;
      bar(document.getElementById("chartArtifacts"), artifacts.map((a) => a.label), artifacts.map((a) => a.value),
        artifacts.map((_, i) => PALETTE[i % PALETTE.length]));
    } catch (err) {
      ForenX.error(err);
    }
  });
})();
