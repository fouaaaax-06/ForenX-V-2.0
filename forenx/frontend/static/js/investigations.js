/* Investigations list, filters and creation. */
(function () {
  "use strict";

  const state = { page: 1, pageSize: 20, total: 0, pages: 1 };

  function params() {
    const query = new URLSearchParams();
    query.set("page", state.page);
    query.set("page_size", state.pageSize);
    const search = document.getElementById("caseSearch").value.trim();
    const status = document.getElementById("caseStatus").value;
    const severity = document.getElementById("caseSeverity").value;
    const archived = document.getElementById("caseArchived").value;
    if (search) query.set("search", search);
    if (status) query.set("status", status);
    if (severity) query.set("severity", severity);
    if (archived !== "") query.set("archived", archived);
    return query.toString();
  }

  function renderRows(items) {
    const body = document.getElementById("casesBody");
    if (!items.length) {
      body.innerHTML = `<tr><td colspan="10" class="table-empty">No investigations match the current filters.</td></tr>`;
      return;
    }
    body.innerHTML = items.map((item) => {
      const threat = item.threat_score;
      const threatClass = threat >= 80 ? "critical" : threat >= 60 ? "high" : threat >= 40 ? "medium" : threat >= 20 ? "low" : "informational";
      return `<tr>
        <td><a class="mono" href="/investigations/${encodeURIComponent(item.case_id)}">${ForenX.escape(item.case_id)}</a></td>
        <td><div style="max-width:260px" class="truncate" title="${ForenX.escape(item.name)}">${ForenX.escape(item.name)}</div>
            <div class="dim" style="font-size:11px">${ForenX.escape(item.incident_type || "")}</div></td>
        <td>${ForenX.escape(item.investigator || item.investigator_username || "—")}</td>
        <td>${ForenX.statusBadge(item.status)}</td>
        <td>${ForenX.severityBadge(item.severity)}</td>
        <td class="num">${item.evidence_count}</td>
        <td class="num">${item.artifact_count}</td>
        <td class="num">${item.finding_count}</td>
        <td>${threat === null || threat === undefined ? '<span class="dim">—</span>' : `<span class="score-mini ${threatClass}">${Math.round(threat)}</span>`}</td>
        <td class="muted nowrap">${ForenX.formatShort(item.updated_at)}</td>
      </tr>`;
    }).join("");
    if (window.lucide) window.lucide.createIcons();
  }

  function renderPagination() {
    const container = document.getElementById("casesPagination");
    container.innerHTML = `
      <span>${state.total} case(s) · page ${state.page} of ${state.pages}</span>
      <span class="pages">
        <button class="btn btn-sm" id="prevPage" ${state.page <= 1 ? "disabled" : ""}>Previous</button>
        <button class="btn btn-sm" id="nextPage" ${state.page >= state.pages ? "disabled" : ""}>Next</button>
      </span>`;
    document.getElementById("prevPage").addEventListener("click", () => { if (state.page > 1) { state.page--; load(); } });
    document.getElementById("nextPage").addEventListener("click", () => { if (state.page < state.pages) { state.page++; load(); } });
  }

  async function load() {
    const body = document.getElementById("casesBody");
    body.innerHTML = `<tr><td colspan="10" class="loading-row"><span class="spinner"></span> Loading investigations…</td></tr>`;
    try {
      const payload = await ForenX.api("/api/investigations?" + params());
      state.total = payload.meta.total;
      state.pages = payload.meta.pages;
      renderRows(payload.data);
      renderPagination();
    } catch (err) {
      body.innerHTML = `<tr><td colspan="10" class="table-empty">${ForenX.escape(err.message)}</td></tr>`;
    }
  }

  function openCreateModal() {
    const modal = ForenX.openModal("New investigation", `
      <form id="createCaseForm">
        <div class="form-grid">
          <div class="field full">
            <label for="newName">Case name *</label>
            <input type="text" id="newName" required minlength="2" maxlength="200" placeholder="e.g. Suspected credential theft — lab workstation 04">
          </div>
          <div class="field full">
            <label for="newDescription">Description</label>
            <textarea id="newDescription" maxlength="20000" placeholder="Scope, context and known facts. Do not include conclusions here."></textarea>
          </div>
          <div class="field">
            <label for="newType">Incident type</label>
            <input type="text" id="newType" maxlength="80" value="unspecified" placeholder="phishing, malware, insider, unspecified">
          </div>
          <div class="field">
            <label for="newSeverity">Initial severity</label>
            <select id="newSeverity">
              <option value="informational">Informational</option>
              <option value="low">Low</option>
              <option value="medium" selected>Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div class="field">
            <label for="newIncidentDate">Incident date (optional)</label>
            <input type="datetime-local" id="newIncidentDate">
          </div>
          <div class="field">
            <label for="newNotes">Initial notes</label>
            <input type="text" id="newNotes" maxlength="20000" placeholder="Optional">
          </div>
        </div>
        <div class="form-actions">
          <button type="button" class="btn" data-modal-close>Cancel</button>
          <button type="submit" class="btn btn-primary">Create investigation</button>
        </div>
      </form>`, { footer: false });
    modal.querySelectorAll("[data-modal-close]").forEach((button) => button.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#createCaseForm").addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {
        name: modal.querySelector("#newName").value.trim(),
        description: modal.querySelector("#newDescription").value.trim(),
        incident_type: modal.querySelector("#newType").value.trim() || "unspecified",
        severity: modal.querySelector("#newSeverity").value,
        notes: modal.querySelector("#newNotes").value.trim(),
      };
      const incident = modal.querySelector("#newIncidentDate").value;
      if (incident) body.incident_date = new Date(incident).toISOString();
      try {
        const payload = await ForenX.api("/api/investigations", { method: "POST", body });
        ForenX.closeModal();
        ForenX.toast("Investigation " + payload.data.case_id + " created", "success");
        location.href = "/investigations/" + encodeURIComponent(payload.data.case_id);
      } catch (err) {
        ForenX.error(err);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    ["caseSearch", "caseStatus", "caseSeverity", "caseArchived"].forEach((id) => {
      const element = document.getElementById(id);
      element.addEventListener("change", () => { state.page = 1; load(); });
      if (id === "caseSearch") element.addEventListener("input", ForenX.debounce(() => { state.page = 1; load(); }, 300));
    });
    document.getElementById("newCaseBtn").addEventListener("click", openCreateModal);
    if (new URLSearchParams(location.search).get("new") === "1") openCreateModal();
    load();
  });
})();
