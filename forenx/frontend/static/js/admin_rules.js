/* Detection rule administration and threat-scoring weights. */
(function () {
  "use strict";

  const SEVERITIES = ["informational", "low", "medium", "high", "critical"];
  let rules = [];

  async function loadRules() {
    const body = document.getElementById("rulesBody");
    body.innerHTML = `<tr><td colspan="8" class="loading-row"><span class="spinner"></span> Loading rules…</td></tr>`;
    try {
      const payload = await ForenX.api("/api/detection-rules");
      rules = payload.data;
      document.getElementById("ruleCount").textContent = `${rules.length} rule(s) · ${rules.filter((r) => r.enabled).length} enabled`;
      body.innerHTML = rules.map((rule) => `<tr>
        <td class="mono" style="font-size:11px;color:var(--accent-2)">${ForenX.escape(rule.rule_key)}</td>
        <td><div style="max-width:280px">${ForenX.escape(rule.name)}</div>
          <div class="dim" style="font-size:11px;max-width:320px">${ForenX.escape(rule.description || "")}</div></td>
        <td class="muted">${ForenX.escape(rule.category)}</td>
        <td>${ForenX.severityBadge(rule.severity)}</td>
        <td class="num">${Number(rule.confidence || 0).toFixed(2)}</td>
        <td class="muted" style="font-size:11px">${(rule.required_artifacts || []).map((a) => ForenX.escape(a)).join(", ") || "—"}</td>
        <td><label class="checkbox"><input type="checkbox" data-toggle="${ForenX.escape(rule.rule_key)}" ${rule.enabled ? "checked" : ""}> ${rule.enabled ? "on" : "off"}</label></td>
        <td><div class="actions"><button class="btn btn-sm" data-edit="${ForenX.escape(rule.rule_key)}">Configure</button></div></td>
      </tr>`).join("");
      body.querySelectorAll("[data-toggle]").forEach((checkbox) => checkbox.addEventListener("change", () => toggleRule(checkbox.dataset.toggle, checkbox.checked, checkbox)));
      body.querySelectorAll("[data-edit]").forEach((button) => button.addEventListener("click", () => editRule(rules.find((r) => r.rule_key === button.dataset.edit))));
      if (window.lucide) window.lucide.createIcons();
    } catch (err) {
      body.innerHTML = `<tr><td colspan="8" class="table-empty">${ForenX.escape(err.message)}</td></tr>`;
    }
  }

  async function toggleRule(ruleKey, enabled, checkbox) {
    try {
      await ForenX.api("/api/detection-rules/" + encodeURIComponent(ruleKey), { method: "PATCH", body: { enabled } });
      ForenX.toast(`${ruleKey} ${enabled ? "enabled" : "disabled"}`, "success");
      const rule = rules.find((r) => r.rule_key === ruleKey);
      if (rule) rule.enabled = enabled;
      document.getElementById("ruleCount").textContent = `${rules.length} rule(s) · ${rules.filter((r) => r.enabled).length} enabled`;
    } catch (err) {
      checkbox.checked = !enabled;
      ForenX.error(err);
    }
  }

  function editRule(rule) {
    const modal = ForenX.openModal("Configure " + rule.rule_key, `
      <div class="mb-16"><strong>${ForenX.escape(rule.name)}</strong><div class="muted" style="font-size:12px">${ForenX.escape(rule.description || "")}</div></div>
      <div class="form-grid">
        <div class="field"><label for="ruleSeverity">Severity</label>
          <select id="ruleSeverity">${SEVERITIES.map((s) => `<option value="${s}" ${rule.severity === s ? "selected" : ""}>${s}</option>`).join("")}</select></div>
        <div class="field"><label for="ruleConfidence">Confidence (0–1)</label><input type="number" id="ruleConfidence" min="0" max="1" step="0.05" value="${rule.confidence}"></div>
        <div class="field full"><label for="ruleConditions">Conditions (JSON)</label>
          <textarea id="ruleConditions" class="mono" style="min-height:160px">${ForenX.escape(JSON.stringify(rule.conditions || {}, null, 2))}</textarea>
          <span class="hint">Advanced: the evaluator reads these parameters. Invalid JSON will be rejected.</span>
        </div>
        <div class="field full"><label>Explanation</label><div class="muted" style="font-size:12px">${ForenX.escape(rule.explanation || "")}</div></div>
        <div class="field full"><label>Recommendation</label><div class="muted" style="font-size:12px">${ForenX.escape(rule.recommendation || "")}</div></div>
      </div>`, { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="ruleSave">Save rule</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#ruleSave").addEventListener("click", async () => {
      let conditions;
      try {
        conditions = JSON.parse(modal.querySelector("#ruleConditions").value || "{}");
      } catch (_) {
        ForenX.toast("Conditions must be valid JSON", "warn");
        return;
      }
      const body = {
        severity: modal.querySelector("#ruleSeverity").value,
        confidence: Number(modal.querySelector("#ruleConfidence").value),
        conditions,
      };
      try {
        await ForenX.api("/api/detection-rules/" + encodeURIComponent(rule.rule_key), { method: "PATCH", body });
        ForenX.closeModal();
        ForenX.toast("Rule updated", "success");
        loadRules();
      } catch (err) { ForenX.error(err); }
    });
  }

  async function loadWeights() {
    const grid = document.getElementById("weightsGrid");
    try {
      const payload = await ForenX.api("/api/settings/scoring");
      const weights = payload.data.weights || {};
      grid.innerHTML = Object.entries(weights).map(([key, value]) => `
        <div class="field">
          <label for="weight_${ForenX.escape(key)}">${ForenX.escape(key.replace(/_/g, " "))}</label>
          <input type="number" id="weight_${ForenX.escape(key)}" data-weight="${ForenX.escape(key)}" min="0" max="1" step="0.01" value="${value}">
        </div>`).join("") || '<div class="muted">No weights configured.</div>';
    } catch (err) {
      grid.innerHTML = `<div class="error-box">${ForenX.escape(err.message)}</div>`;
    }
  }

  function collectWeights() {
    const weights = {};
    document.querySelectorAll("[data-weight]").forEach((input) => {
      weights[input.dataset.weight] = Number(input.value);
    });
    return weights;
  }

  async function saveWeights() {
    try {
      await ForenX.api("/api/settings/scoring", { method: "PUT", body: { weights: collectWeights() } });
      ForenX.toast("Scoring weights saved", "success");
    } catch (err) { ForenX.error(err); }
  }

  async function resetWeights() {
    if (!(await ForenX.confirm("Reset all scoring weights to their defaults?", { confirmLabel: "Reset" }))) return;
    try {
      await ForenX.api("/api/settings/scoring/reset", { method: "POST" });
      ForenX.toast("Scoring weights reset", "success");
      loadWeights();
    } catch (err) { ForenX.error(err); }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("refreshRules").addEventListener("click", loadRules);
    document.getElementById("saveWeights").addEventListener("click", saveWeights);
    document.getElementById("resetWeights").addEventListener("click", resetWeights);
    loadRules();
    loadWeights();
  });
})();
