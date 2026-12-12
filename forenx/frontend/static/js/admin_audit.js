/* Paginated, filterable audit trail. */
(function () {
  "use strict";

  const state = { page: 1, pageSize: 50, total: 0, pages: 1 };

  function query() {
    const params = new URLSearchParams();
    params.set("page", state.page);
    params.set("page_size", state.pageSize);
    const action = document.getElementById("auditAction").value.trim();
    const username = document.getElementById("auditUsername").value.trim();
    const target = document.getElementById("auditTarget").value;
    if (action) params.set("action", action);
    if (username) params.set("username", username);
    if (target) params.set("target_type", target);
    return params.toString();
  }

  function detailText(details) {
    if (!details || !Object.keys(details).length) return '<span class="dim">—</span>';
    const text = JSON.stringify(details);
    const short = text.length > 90 ? text.slice(0, 90) + "…" : text;
    return `<span class="mono" style="font-size:11px" title="${ForenX.escape(text)}">${ForenX.escape(short)}</span>`;
  }

  function renderPagination() {
    const container = document.getElementById("auditPagination");
    container.innerHTML = `
      <span>${state.total} record(s) · page ${state.page} of ${state.pages}</span>
      <span class="pages">
        <button class="btn btn-sm" id="auditPrev" ${state.page <= 1 ? "disabled" : ""}>Previous</button>
        <button class="btn btn-sm" id="auditNext" ${state.page >= state.pages ? "disabled" : ""}>Next</button>
      </span>`;
    document.getElementById("auditPrev").addEventListener("click", () => { if (state.page > 1) { state.page--; load(); } });
    document.getElementById("auditNext").addEventListener("click", () => { if (state.page < state.pages) { state.page++; load(); } });
  }

  async function load() {
    const body = document.getElementById("auditBody");
    body.innerHTML = `<tr><td colspan="6" class="loading-row"><span class="spinner"></span> Loading audit records…</td></tr>`;
    try {
      const payload = await ForenX.api("/api/audit?" + query());
      state.total = payload.meta.total;
      state.pages = payload.meta.pages;
      const rows = payload.data;
      body.innerHTML = rows.length ? rows.map((row) => `<tr>
        <td class="nowrap mono" style="font-size:11px">${ForenX.escape(ForenX.formatDate(row.timestamp))}</td>
        <td>${ForenX.escape(row.username)}</td>
        <td><span class="badge informational">${ForenX.escape(row.action)}</span></td>
        <td class="muted">${ForenX.escape(row.target_type || "—")}${row.target_id ? " · " + ForenX.escape(row.target_id) : ""}</td>
        <td>${detailText(row.details)}</td>
        <td class="mono muted" style="font-size:11px">${ForenX.escape(row.ip_address || "—")}</td>
      </tr>`).join("") : `<tr><td colspan="6" class="table-empty">No audit records match the filters.</td></tr>`;
      renderPagination();
    } catch (err) {
      body.innerHTML = `<tr><td colspan="6" class="table-empty">${ForenX.escape(err.message)}</td></tr>`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("refreshAudit").addEventListener("click", () => { state.page = 1; load(); });
    document.getElementById("auditPageSize").addEventListener("change", (event) => {
      state.pageSize = Number(event.target.value);
      state.page = 1;
      load();
    });
    ["auditAction", "auditUsername"].forEach((id) => {
      document.getElementById(id).addEventListener("input", ForenX.debounce(() => { state.page = 1; load(); }, 300));
    });
    document.getElementById("auditTarget").addEventListener("change", () => { state.page = 1; load(); });
    load();
  });
})();
