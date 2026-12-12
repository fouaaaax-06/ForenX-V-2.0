/* Investigation workspace — 16 lazily loaded sections. */
(function () {
  "use strict";

  const caseId = document.body.dataset.case;
  const workspace = document.getElementById("workspace");
  const canWrite = workspace?.dataset.canWrite === "1";
  const base = "/api/investigations/" + encodeURIComponent(caseId);
  const esc = ForenX.escape;
  const state = {
    tab: "overview",
    artifacts: { page: 1, pageSize: 50, total: 0, pages: 1 },
    evidence: [],
    overview: null,
    cy: null,
    graph: null,
  };

  function icons() { if (window.lucide) window.lucide.createIcons({ attrs: { "stroke-width": 1.8 } }); }
  function el(id) { return document.getElementById(id); }
  function setBusy(button, busy, label) {
    if (!button) return;
    if (busy) {
      button.dataset.original = button.innerHTML;
      button.disabled = true;
      button.innerHTML = `<span class="spinner"></span><span>${esc(label || "Working…")}</span>`;
    } else {
      button.disabled = false;
      if (button.dataset.original) button.innerHTML = button.dataset.original;
    }
    icons();
  }
  function fail(container, err) {
    if (typeof container === "string") container = el(container);
    if (container) container.innerHTML = `<div class="error-box">${esc(err?.message || String(err))}</div>`;
  }
  function applyWriteGuard() {
    if (canWrite) return;
    document.querySelectorAll("#evidenceForm, #pipelineForm, #aesForm, #reportForm, #caseNotesForm").forEach((form) => {
      form.querySelectorAll("input, select, textarea, button").forEach((node) => { node.disabled = true; });
      const note = document.createElement("div");
      note.className = "note amber mt-16";
      note.textContent = "Read-only account: this section is visible but cannot be modified.";
      form.appendChild(note);
    });
    ["runPipelineBtn", "generateReportBtn", "closeCaseBtn", "newHypothesisBtn"].forEach((id) => {
      const node = el(id); if (node) { node.disabled = true; node.title = "Read-only account"; }
    });
  }

  // ------------------------------------------------------------------ tabs
  function switchTab(name) {
    state.tab = name;
    document.querySelectorAll("#workspaceTabs .tab").forEach((button) => button.classList.toggle("active", button.dataset.tab === name));
    document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.toggle("active", panel.dataset.panel === name));
    loadTab(name);
  }

  function loadTab(name) {
    const loaders = {
      overview: loadOverview, evidence: loadEvidence, custody: loadCustody, pipeline: loadPipeline,
      artifacts: loadArtifacts, timeline: loadTimeline, graph: loadGraph, matrix: loadMatrix,
      findings: loadFindings, threat: loadThreat, hypotheses: loadHypotheses, aes: loadAes,
      reports: loadReports, activity: loadActivity, notes: loadNotes, export: prepareExport,
    };
    (loaders[name] || loadOverview)();
  }

  // --------------------------------------------------------------- overview
  async function loadOverview() {
    try {
      const payload = await ForenX.api(base + "/overview");
      const data = payload.data;
      state.overview = data;
      const stats = data.stats;
      el("overviewStats").innerHTML = [
        ["Evidence", stats.evidence_count, `${stats.verified_evidence} verified · ${stats.unverified_evidence} unverified`, "blue"],
        ["Artifacts", stats.artifact_count, `${stats.suspicious_artifacts} flagged for review`, "green"],
        ["Relationships", stats.relationship_count, "Evidence-supported links", "purple"],
        ["Findings", stats.finding_count, `${stats.high_risk_findings} high risk`, "amber"],
        ["Timeline", stats.timeline_events, "Normalized UTC events", ""],
        ["Hypotheses", stats.hypothesis_count, "Competing explanations", "purple"],
        ["Reports", stats.report_count, "Generated documents", "green"],
        ["Integrity", stats.verified_evidence, "Sources with verified SHA-256", "amber"],
      ].map(([label, value, hint, tone]) => `
        <div class="stat ${tone}"><div class="label">${esc(label)}</div><div class="value">${value}</div><div class="hint">${esc(hint)}</div></div>
      `).join("");

      const investigation = data.investigation;
      el("caseStatusValue").innerHTML = ForenX.statusBadge(investigation.status);
      el("caseSeverityValue").innerHTML = ForenX.severityBadge(investigation.severity);
      el("caseEvidenceValue").textContent = stats.evidence_count;
      el("caseFindingValue").textContent = stats.finding_count;
      el("caseThreatValue").innerHTML = data.latest_threat
        ? `<span class="score-mini ${ForenX.threatClass(data.latest_threat.score)}">${Math.round(data.latest_threat.score)}</span> <span class="muted" style="font-size:11px">${esc(data.latest_threat.level)}</span>`
        : '<span class="dim">Not scored</span>';
      const closeButton = el("closeCaseBtn");
      if (closeButton && canWrite) {
        closeButton.innerHTML = investigation.status === "closed"
          ? '<i data-lucide="lock-open"></i> Reopen case'
          : '<i data-lucide="lock"></i> Close case';
      }

      const run = data.latest_run;
      el("overviewRunTime").textContent = run?.started_at ? ForenX.formatShort(run.started_at) : "";
      el("overviewRun").innerHTML = run ? `
        <div class="flex between mb-16"><div>${ForenX.statusBadge(run.status)} <span class="mono" style="font-size:11px">${esc(run.run_id)}</span></div>
        <span class="muted">${esc(run.stats?.artifacts ?? "—")} artifacts · ${esc(run.stats?.findings ?? "—")} findings</span></div>
        ${run.error ? `<div class="error-box mb-16">${esc(run.error)}</div>` : ""}
        <div class="table-wrap" style="border:0">
          <table class="data"><thead><tr><th>Stage</th><th class="num">Duration</th></tr></thead><tbody>
          ${(run.stages || []).map((stage) => `<tr><td>${esc(stage.stage)}</td><td class="num">${esc(stage.duration_ms)} ms</td></tr>`).join("") || '<tr><td colspan="2" class="table-empty">No stages recorded.</td></tr>'}
          </tbody></table>
        </div>` : ForenX.empty("No analysis run", "Import evidence and run the pipeline to populate the case.", "play-circle");

      const integrity = data.integrity;
      const sources = await ForenX.api(base + "/evidence");
      el("overviewIntegrity").innerHTML = sources.data.length ? `
        <div class="integrity-strip mb-16">${sources.data.map((item) => ForenX.statusBadge(item.hash_status)).join("")}</div>
        ${sources.data.map((item) => `<div class="flex between" style="padding:7px 0;border-bottom:1px solid var(--border)">
          <span class="mono" style="font-size:11px">${esc(item.evidence_id)}</span>
          <span class="truncate muted" style="max-width:200px;font-size:11.5px" title="${esc(item.original_filename)}">${esc(item.original_filename)}</span>
          ${ForenX.statusBadge(item.hash_status)}
        </div>`).join("")}` : `<div class="note ${integrity.valid ? "green" : "amber"}">${integrity.valid ? "No integrity mismatches recorded." : "Mismatched evidence: " + integrity.mismatches.join(", ")}</div>`;

      el("overviewTimeline").innerHTML = data.recent_timeline.length ? `<div class="timeline">${data.recent_timeline.map((event) => `
        <div class="timeline-item ${esc(event.severity)}">
          <div class="timeline-time">${esc(ForenX.formatDate(event.event_time))}</div>
          <div class="timeline-title">${esc(event.title)}</div>
          <div class="timeline-desc">${esc(event.source_category)} ${ForenX.severityBadge(event.severity)}</div>
        </div>`).join("")}</div>` : ForenX.empty("No timeline events", "Run the pipeline after importing timestamped evidence.", "clock");
      icons();
    } catch (err) { fail("overviewStats", err); }
  }

  // --------------------------------------------------------------- evidence
  async function loadEvidence() {
    const body = el("evidenceTableBody");
    body.innerHTML = `<tr><td colspan="8" class="loading-row"><span class="spinner"></span> Loading evidence…</td></tr>`;
    try {
      const payload = await ForenX.api(base + "/evidence");
      state.evidence = payload.data;
      if (!payload.data.length) {
        body.innerHTML = `<tr><td colspan="8" class="table-empty">No evidence imported yet.</td></tr>`;
      } else {
        body.innerHTML = payload.data.map((item) => `<tr>
          <td class="mono">${esc(item.evidence_id)}</td>
          <td><div style="max-width:260px" class="truncate" title="${esc(item.original_filename)}">${esc(item.original_filename)}</div>
              <div class="dim" style="font-size:11px">${esc(item.description || "")}</div></td>
          <td>${esc(item.source_category)}</td>
          <td class="nowrap">${ForenX.formatBytes(item.size_bytes)}</td>
          <td>${ForenX.statusBadge(item.hash_status)}</td>
          <td>${ForenX.statusBadge(item.analysis_state)}</td>
          <td>${item.meta?.synthetic ? '<span class="badge low">synthetic</span>' : '<span class="dim">no</span>'}</td>
          <td><div class="actions">
            <button class="btn btn-sm" data-evidence-preview="${esc(item.evidence_id)}">Preview</button>
            ${canWrite ? `<button class="btn btn-sm" data-evidence-verify="${esc(item.evidence_id)}">Verify</button>` : ""}
            <a class="btn btn-sm" href="/api/evidence/${encodeURIComponent(item.evidence_id)}/download">Download</a>
            ${canWrite && item.hash_status === "mismatch" && !item.acknowledged_mismatch ? `<button class="btn btn-sm btn-danger" data-evidence-ack="${esc(item.evidence_id)}">Acknowledge</button>` : ""}
          </div></td>
        </tr>`).join("");
        body.querySelectorAll("[data-evidence-preview]").forEach((button) => button.addEventListener("click", () => previewEvidence(button.dataset.evidencePreview)));
        body.querySelectorAll("[data-evidence-verify]").forEach((button) => button.addEventListener("click", () => verifyEvidence(button.dataset.evidenceVerify, button)));
        body.querySelectorAll("[data-evidence-ack]").forEach((button) => button.addEventListener("click", () => acknowledgeEvidence(button.dataset.evidenceAck)));
      }
      fillPipelineEvidence();
      icons();
    } catch (err) { fail(body, err); }
  }

  async function previewEvidence(evidenceId) {
    try {
      const payload = await ForenX.api(`/api/evidence/${encodeURIComponent(evidenceId)}/preview`);
      const data = payload.data;
      ForenX.openModal("Evidence preview · " + evidenceId,
        data.mode === "text"
          ? `<div class="note mb-16">Read-only preview. Sensitive values are masked. ${data.truncated ? "Content truncated." : ""}</div><pre class="code">${esc(data.preview)}</pre>`
          : `<div class="note amber">${esc(data.message)}</div>`,
        { wide: true });
    } catch (err) { ForenX.error(err); }
  }

  async function verifyEvidence(evidenceId, button) {
    try {
      setBusy(button, true, "Verifying…");
      const payload = await ForenX.api(`/api/evidence/${encodeURIComponent(evidenceId)}/verify`, { method: "POST", body: { reference_sha256: null } });
      ForenX.toast("Verification result: " + payload.data.result, payload.data.result === "verified" ? "success" : "warn");
      loadEvidence();
    } catch (err) { ForenX.error(err); setBusy(button, false); }
  }

  function acknowledgeEvidence(evidenceId) {
    const modal = ForenX.openModal("Acknowledge hash mismatch", `
      <p class="mb-16">Acknowledging a mismatch permits analysis with an explicit untrusted-evidence warning. The mismatch remains recorded in the custody chain.</p>
      <div class="field"><label for="ackNote">Investigator justification *</label><textarea id="ackNote" placeholder="Explain why analysis should proceed."></textarea></div>`,
      { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-danger" id="ackConfirm">Acknowledge</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#ackConfirm").addEventListener("click", async () => {
      const note = modal.querySelector("#ackNote").value.trim();
      if (!note) { ForenX.toast("A justification note is required", "warn"); return; }
      try {
        await ForenX.api(`/api/evidence/${encodeURIComponent(evidenceId)}/acknowledge`, { method: "POST", body: { note } });
        ForenX.closeModal(); ForenX.toast("Mismatch acknowledged", "success"); loadEvidence();
      } catch (err) { ForenX.error(err); }
    });
  }

  async function uploadEvidence(event) {
    event.preventDefault();
    const button = el("evidenceSubmit");
    const file = el("evidenceFile").files[0];
    if (!file) { ForenX.toast("Select an evidence file", "warn"); return; }
    const form = new FormData();
    form.append("file", file);
    form.append("source_category", el("evidenceCategory").value);
    form.append("description", el("evidenceDescription").value);
    form.append("evidence_owner", el("evidenceOwner").value);
    form.append("synthetic", el("evidenceSynthetic").checked ? "true" : "false");
    if (el("evidenceAcquired").value) form.append("acquisition_timestamp", el("evidenceAcquired").value);
    if (el("evidenceReference").value.trim()) form.append("reference_sha256", el("evidenceReference").value.trim());
    try {
      setBusy(button, true, "Importing…");
      const payload = await ForenX.api(base + "/evidence", { method: "POST", body: form });
      ForenX.toast("Imported " + payload.data.evidence_id, "success");
      el("evidenceForm").reset();
      loadEvidence();
    } catch (err) { ForenX.error(err); }
    finally { setBusy(button, false); }
  }

  function fillPipelineEvidence() {
    const select = el("pipelineEvidence");
    if (!select) return;
    select.innerHTML = state.evidence.filter((item) => item.status !== "archived").map((item) =>
      `<option value="${esc(item.evidence_id)}">${esc(item.evidence_id)} · ${esc(item.original_filename)} (${esc(item.source_category)})</option>`
    ).join("");
  }

  // ---------------------------------------------------------------- custody
  async function loadCustody() {
    const body = el("custodyTableBody");
    body.innerHTML = `<tr><td colspan="7" class="loading-row"><span class="spinner"></span> Loading custody…</td></tr>`;
    try {
      const [records, verification] = await Promise.all([
        ForenX.api(base + "/custody"),
        ForenX.api(base + "/custody/verify"),
      ]);
      const verifyBox = el("custodyVerify");
      const result = verification.data;
      verifyBox.innerHTML = `<div class="note ${result.valid ? "green" : "amber"}">
        <strong>${result.valid ? "Chain valid" : "Chain problem detected"}</strong> · ${result.record_count} record(s)
        ${result.valid ? "" : `<ul class="mt-8">${result.issues.map((issue) => `<li>#${esc(issue.seq)} — ${esc(issue.issue)}</li>`).join("")}</ul>`}
        <div class="mono mt-8" style="font-size:10.5px;color:var(--text-dim)">Head: ${esc(result.head_hash || "—")}</div>
      </div>`;
      body.innerHTML = records.data.length ? records.data.map((record) => `<tr>
        <td class="num">${record.seq}</td>
        <td class="nowrap">${esc(ForenX.formatDate(record.timestamp))}</td>
        <td>${esc(record.actor)}</td>
        <td>${esc(record.action)}</td>
        <td class="mono">${esc(record.evidence_id || "—")}</td>
        <td><div style="max-width:420px">${esc(record.description)}</div></td>
        <td class="hash" title="${esc(record.record_hash)}">${esc((record.record_hash || "").slice(0, 18))}…</td>
      </tr>`).join("") : `<tr><td colspan="7" class="table-empty">No custody records.</td></tr>`;
    } catch (err) { fail(body, err); }
  }

  // --------------------------------------------------------------- pipeline
  async function loadPipeline() {
    const body = el("runsTableBody");
    body.innerHTML = `<tr><td colspan="7" class="loading-row"><span class="spinner"></span> Loading runs…</td></tr>`;
    try {
      const payload = await ForenX.api(base + "/activity");
      const runs = payload.data.runs;
      body.innerHTML = runs.length ? runs.map((run) => `<tr>
        <td class="mono">${esc(run.run_id)}</td>
        <td>${ForenX.statusBadge(run.status)}</td>
        <td>${esc(run.triggered_by)}</td>
        <td class="nowrap">${esc(ForenX.formatDate(run.started_at))}</td>
        <td class="nowrap">${esc(ForenX.formatDate(run.finished_at))}</td>
        <td class="muted" style="font-size:11.5px">${esc(JSON.stringify(run.stats || {}))}</td>
        <td>${run.error ? `<span class="badge high">error</span>` : '<span class="dim">—</span>'}</td>
      </tr>`).join("") : `<tr><td colspan="7" class="table-empty">No pipeline runs yet.</td></tr>`;
      const latest = runs[0];
      el("pipelineStatus").innerHTML = latest ? ForenX.statusBadge(latest.status) : "";
      el("pipelineStages").innerHTML = latest ? `
        <div class="mb-16"><span class="mono">${esc(latest.run_id)}</span> · ${esc(ForenX.formatDate(latest.started_at))}</div>
        ${latest.error ? `<div class="error-box mb-16">${esc(latest.error)}</div>` : ""}
        <div class="table-wrap" style="border:0"><table class="data"><thead><tr><th>Stage</th><th>Detail</th></tr></thead><tbody>
        ${(latest.stages || []).map((stage) => `<tr><td>${esc(stage.stage)}</td><td class="muted">${esc(JSON.stringify(stage.detail || {}))}</td></tr>`).join("") || '<tr><td colspan="2" class="table-empty">No stage detail.</td></tr>'}
        </tbody></table></div>` : `<div class="muted">No run has been executed.</div>`;
      if (!state.evidence.length) {
        try { const ev = await ForenX.api(base + "/evidence"); state.evidence = ev.data; fillPipelineEvidence(); } catch (_) {}
      }
      icons();
    } catch (err) { fail(body, err); }
  }

  async function runPipeline(event) {
    if (event) event.preventDefault();
    const button = el("pipelineSubmit");
    const selected = Array.from(el("pipelineEvidence").selectedOptions).map((option) => option.value);
    const body = {
      evidence_ids: selected.length ? selected : null,
      time_window_seconds: Number(el("pipelineWindow").value) || 300,
      min_relationship_confidence: Number(el("pipelineConfidence").value) || 0.35,
      replace_existing: true,
    };
    try {
      setBusy(button, true, "Running pipeline…");
      const payload = await ForenX.api(base + "/pipeline/run", { method: "POST", body });
      ForenX.toast("Pipeline completed: " + payload.data.summary.artifact_count + " artifacts, " + payload.data.summary.finding_count + " findings", "success");
      loadPipeline(); loadOverview();
    } catch (err) { ForenX.error(err); }
    finally { setBusy(button, false); }
  }

  // -------------------------------------------------------------- artifacts
  function artifactQuery() {
    const query = new URLSearchParams();
    query.set("page", state.artifacts.page);
    query.set("page_size", state.artifacts.pageSize);
    if (el("artifactSearch").value.trim()) query.set("search", el("artifactSearch").value.trim());
    if (el("artifactType").value.trim()) query.set("artifact_type", el("artifactType").value.trim());
    if (el("artifactSuspicious").value) query.set("suspicious", el("artifactSuspicious").value);
    return query.toString();
  }

  async function loadArtifacts() {
    const body = el("artifactsTableBody");
    body.innerHTML = `<tr><td colspan="7" class="loading-row"><span class="spinner"></span> Loading artifacts…</td></tr>`;
    try {
      const payload = await ForenX.api(base + "/artifacts?" + artifactQuery());
      state.artifacts.total = payload.meta.total;
      state.artifacts.pages = payload.meta.pages;
      body.innerHTML = payload.data.length ? payload.data.map((item) => `<tr>
        <td class="mono" style="font-size:11px">${esc(item.artifact_id)}</td>
        <td class="nowrap">${esc(ForenX.formatDate(item.timestamp))}</td>
        <td>${esc(item.artifact_type)}</td>
        <td><div style="max-width:340px" class="truncate" title="${esc(item.process_name || item.file_path || item.domain || item.ip_address || "")}">${esc(item.process_name || item.file_path || item.domain || item.ip_address || "—")}</div>
            ${item.is_suspicious ? `<div class="dim" style="font-size:11px">${esc((item.suspicion_reasons || []).slice(0, 2).join("; "))}</div>` : ""}</td>
        <td>${esc(item.source_category || "—")}</td>
        <td class="num">${Number(item.confidence || 0).toFixed(2)}</td>
        <td><div class="actions"><button class="btn btn-sm" data-artifact="${esc(item.artifact_id)}">Inspect</button></div></td>
      </tr>`).join("") : `<tr><td colspan="7" class="table-empty">No artifacts match the filters. Run the pipeline first.</td></tr>`;
      body.querySelectorAll("[data-artifact]").forEach((button) => button.addEventListener("click", () => inspectArtifact(button.dataset.artifact)));
      el("artifactPagination").innerHTML = `
        <span>${state.artifacts.total} artifact(s) · page ${state.artifacts.page} of ${state.artifacts.pages}</span>
        <span class="pages">
          <button class="btn btn-sm" id="artifactPrev" ${state.artifacts.page <= 1 ? "disabled" : ""}>Previous</button>
          <button class="btn btn-sm" id="artifactNext" ${state.artifacts.page >= state.artifacts.pages ? "disabled" : ""}>Next</button>
        </span>`;
      el("artifactPrev").addEventListener("click", () => { if (state.artifacts.page > 1) { state.artifacts.page--; loadArtifacts(); } });
      el("artifactNext").addEventListener("click", () => { if (state.artifacts.page < state.artifacts.pages) { state.artifacts.page++; loadArtifacts(); } });
      icons();
    } catch (err) { fail(body, err); }
  }

  async function inspectArtifact(artifactId) {
    try {
      const payload = await ForenX.api(base + "/artifacts/" + encodeURIComponent(artifactId));
      const data = payload.data;
      const artifact = data.artifact;
      const provenance = data.provenance;
      ForenX.openModal("Artifact " + artifact.artifact_id, `
        <div class="grid-2">
          <div>
            <div class="kv">
              <div>Type</div><div>${esc(artifact.artifact_type)}</div>
              <div>Timestamp (UTC)</div><div>${esc(ForenX.formatDate(artifact.timestamp))}</div>
              <div>Original timestamp</div><div class="mono">${esc(artifact.original_timestamp || "—")}</div>
              <div>Timezone</div><div>${esc(artifact.timezone || "—")}</div>
              <div>Process</div><div>${esc(artifact.process_name || "—")}</div>
              <div>PID / PPID</div><div>${esc(artifact.pid ?? "—")} / ${esc(artifact.ppid ?? "—")}</div>
              <div>File path</div><div class="mono-wrap">${esc(artifact.file_path || "—")}</div>
              <div>IP / port</div><div class="mono">${esc(artifact.ip_address || "—")}${artifact.port ? ":" + artifact.port : ""}</div>
              <div>Domain</div><div class="mono">${esc(artifact.domain || "—")}</div>
              <div>User</div><div>${esc(artifact.username || "—")}</div>
              <div>Confidence</div><div>${Number(artifact.confidence || 0).toFixed(2)}</div>
            </div>
          </div>
          <div>
            <h4 class="mb-8">Provenance</h4>
            <div class="kv">
              <div>Evidence</div><div class="mono">${esc(provenance.evidence_id || "—")}</div>
              <div>File</div><div>${esc(provenance.original_filename || "—")}</div>
              <div>Category</div><div>${esc(provenance.source_category || "—")}</div>
              <div>Analyzer</div><div>${esc(provenance.source_analyzer || "—")}</div>
              <div>Hash status</div><div>${ForenX.statusBadge(provenance.hash_status || "unknown")}</div>
            </div>
            ${(artifact.suspicion_reasons || []).length ? `<h4 class="mt-16 mb-8">Indicators</h4><ul class="muted">${artifact.suspicion_reasons.map((reason) => `<li>${esc(reason)}</li>`).join("")}</ul>` : ""}
          </div>
        </div>
        <h4 class="mt-16 mb-8">Raw artifact</h4>
        <pre class="code">${esc(JSON.stringify(artifact.raw || {}, null, 2))}</pre>
        ${data.related.length ? `<h4 class="mt-16 mb-8">Related artifacts</h4><div class="pill-row">${data.related.map((rel) => `<span class="badge informational">${esc(rel.relationship_type)} · ${Number(rel.confidence || 0).toFixed(2)}</span>`).join("")}</div>` : ""}
        ${data.findings.length ? `<h4 class="mt-16 mb-8">Findings</h4>${data.findings.map((finding) => `<div class="note mb-8">${esc(finding.rule_key)} — ${esc(finding.rule_name)} (${esc(finding.severity)})</div>`).join("")}` : ""}
      `, { wide: true });
    } catch (err) { ForenX.error(err); }
  }

  // --------------------------------------------------------------- timeline
  async function loadTimeline() {
    const container = el("timelineList");
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> Loading timeline…</div>`;
    try {
      const query = new URLSearchParams();
      if (el("timelineSearch").value.trim()) query.set("search", el("timelineSearch").value.trim());
      if (el("timelineSeverity").value) query.set("severity", el("timelineSeverity").value);
      const payload = await ForenX.api(base + "/timeline?" + query.toString());
      const events = payload.data;
      container.innerHTML = events.length ? `<div class="timeline">${events.map((event) => `
        <div class="timeline-item ${esc(event.severity)}">
          <div class="flex between">
            <div class="timeline-time">${esc(ForenX.formatDate(event.event_time))} · ${esc(event.source_category)}</div>
            <div class="flex">${ForenX.severityBadge(event.severity)}
              ${canWrite ? `<label class="checkbox"><input type="checkbox" data-timeline-select="${event.id}" ${event.selected_for_report ? "checked" : ""}> report</label>` : ""}
            </div>
          </div>
          <div class="timeline-title">${esc(event.title)}</div>
          <div class="timeline-desc">${esc(event.description)}</div>
          <div class="dim" style="font-size:11px">${esc(event.artifact_type)} · confidence ${Number(event.confidence || 0).toFixed(2)}${event.investigator_note ? " · note: " + esc(event.investigator_note) : ""}</div>
        </div>`).join("")}</div>` : ForenX.empty("No timeline events", "Run the pipeline or adjust the filters.", "clock");
      container.querySelectorAll("[data-timeline-select]").forEach((checkbox) => checkbox.addEventListener("change", async () => {
        try {
          await ForenX.api("/api/timeline/" + checkbox.dataset.timelineSelect, { method: "PATCH", body: { selected_for_report: checkbox.checked } });
          ForenX.toast("Report selection updated", "success");
        } catch (err) { checkbox.checked = !checkbox.checked; ForenX.error(err); }
      }));
      icons();
    } catch (err) { fail(container, err); }
  }

  // ----------------------------------------------------------------- graph
  async function loadGraph() {
    try {
      const payload = await ForenX.api(base + "/relationships");
      const graph = payload.data;
      state.graph = graph;
      el("graphStats").textContent = `${graph.stats.nodes} nodes · ${graph.stats.edges} edges · ${graph.stats.isolated} isolated`;
      if (!window.cytoscape) { el("cyGraph").innerHTML = `<div class="table-empty">Graph library unavailable.</div>`; return; }
      if (state.cy) { state.cy.destroy(); state.cy = null; }
      if (!graph.nodes.length) { el("cyGraph").innerHTML = `<div class="table-empty">No relationships. Run the pipeline first.</div>`; return; }
      const elements = [
        ...graph.nodes.map((node) => ({ data: node })),
        ...graph.edges.map((edge) => ({ data: edge })),
      ];
      state.cy = window.cytoscape({
        container: el("cyGraph"),
        elements,
        style: [
          { selector: "node", style: {
            "background-color": (node) => node.data("suspicious") ? "#ff2d55" : colorForType(node.data("type")),
            "label": "data(label)", "color": "#cbd5e1", "font-size": 9, "text-valign": "bottom",
            "text-margin-y": 5, "width": 22, "height": 22, "border-width": 1, "border-color": "#0d1017",
            "text-outline-width": 2, "text-outline-color": "#080a0f", "text-max-width": 110,
          }},
          { selector: "edge", style: {
            "width": (edge) => 1 + (edge.data("confidence") || 0) * 2.5,
            "line-color": "#3b4558", "target-arrow-color": "#3b4558", "target-arrow-shape": "triangle",
            "curve-style": "bezier", "opacity": 0.72,
          }},
          { selector: ":selected", style: { "border-width": 3, "border-color": "#fff", "line-color": "#ff2d55", "target-arrow-color": "#ff2d55" }},
        ],
        layout: { name: "cose", animate: false, padding: 30, nodeRepulsion: 9000, idealEdgeLength: 90 },
        wheelSensitivity: 0.2,
      });
      state.cy.on("tap", "node", (event) => {
        const node = event.target.data();
        el("graphDetails").innerHTML = `<div class="kv">
          <div>Artifact</div><div class="mono">${esc(node.id)}</div>
          <div>Type</div><div>${esc(node.type)}</div>
          <div>Category</div><div>${esc(node.category)}</div>
          <div>Time</div><div>${esc(ForenX.formatDate(node.timestamp))}</div>
          <div>Confidence</div><div>${Number(node.confidence || 0).toFixed(2)}</div>
        </div>`;
      });
      state.cy.on("tap", "edge", (event) => {
        const edge = event.target.data();
        el("graphDetails").innerHTML = `<div class="kv">
          <div>Relationship</div><div>${esc(edge.type)}</div>
          <div>Confidence</div><div>${Number(edge.confidence || 0).toFixed(2)}</div>
          <div>Delta</div><div>${esc(edge.delta_seconds ?? "—")} s</div>
          <div>Explanation</div><div>${esc(edge.explanation || "—")}</div>
        </div>`;
      });
      icons();
    } catch (err) { fail("graphDetails", err); }
  }

  function colorForType(type) {
    if (type === "process") return "#38bdf8";
    if (type === "file" || type === "executable" || type === "browser_download") return "#a78bfa";
    if (type === "network_connection" || type === "browser_history") return "#22c55e";
    if (type === "router_config_change" || type === "wifi_event") return "#f59e0b";
    return "#64748b";
  }

  // ---------------------------------------------------------------- matrix
  async function loadMatrix() {
    const body = el("matrixTableBody");
    body.innerHTML = `<tr><td colspan="5" class="loading-row"><span class="spinner"></span> Loading matrix…</td></tr>`;
    try {
      const payload = await ForenX.api(base + "/correlation-matrix");
      body.innerHTML = payload.data.length ? payload.data.map((row) => `<tr>
        <td class="nowrap">${esc(ForenX.formatDate(row.timestamp))}</td>
        <td>${esc(row.event)}</td>
        <td>${esc(row.process || "—")}</td>
        <td>${row.detection ? `<span class="badge high">${esc(row.detection)}</span>` : '<span class="dim">—</span>'}</td>
        <td class="num">${Number(row.confidence || 0).toFixed(2)}</td>
      </tr>`).join("") : `<tr><td colspan="5" class="table-empty">No matrix rows. Run the pipeline first.</td></tr>`;
    } catch (err) { fail(body, err); }
  }

  // -------------------------------------------------------------- findings
  async function loadFindings() {
    const container = el("findingsList");
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> Loading findings…</div>`;
    try {
      const payload = await ForenX.api(base + "/findings");
      const findings = payload.data;
      container.innerHTML = findings.length ? findings.map((finding) => `
        <div class="card mb-16" style="box-shadow:none">
          <div class="card-header">
            <div class="flex-wrap">
              <span class="mono" style="font-size:11px;color:var(--accent-2)">${esc(finding.rule_key)}</span>
              <strong>${esc(finding.rule_name)}</strong>
              ${ForenX.severityBadge(finding.severity)}
              ${ForenX.statusBadge(finding.status)}
            </div>
            <div class="flex">
              <span class="muted">confidence ${Number(finding.confidence || 0).toFixed(2)}</span>
              ${canWrite ? `<button class="btn btn-sm" data-finding-edit="${esc(finding.finding_id)}">Update</button>` : ""}
            </div>
          </div>
          <div class="card-body">
            <p>${esc(finding.explanation)}</p>
            <div class="note">Recommended next steps: ${esc(finding.recommendation)}</div>
            ${(finding.artifact_ids || []).length ? `<div class="pill-row mt-8">${finding.artifact_ids.map((id) => `<span class="badge informational">${esc(id)}</span>`).join("")}</div>` : ""}
            ${finding.notes ? `<div class="muted mt-8" style="font-size:12px">Investigator note: ${esc(finding.notes)}</div>` : ""}
          </div>
        </div>`).join("") : ForenX.empty("No findings", "Run the pipeline to evaluate detection rules.", "shield-alert");
      container.querySelectorAll("[data-finding-edit]").forEach((button) => button.addEventListener("click", () => editFinding(button.dataset.findingEdit, findings.find((f) => f.finding_id === button.dataset.findingEdit))));
      icons();
    } catch (err) { fail(container, err); }
  }

  function editFinding(findingId, finding) {
    const modal = ForenX.openModal("Update finding", `
      <div class="field mb-16"><label for="findingStatus">Status</label>
        <select id="findingStatus">
          ${["open", "confirmed", "false_positive", "needs_review"].map((value) => `<option value="${value}" ${finding.status === value ? "selected" : ""}>${value}</option>`).join("")}
        </select>
      </div>
      <div class="field"><label for="findingNotes">Investigator note</label><textarea id="findingNotes">${esc(finding.notes || "")}</textarea></div>`,
      { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="findingSave">Save</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#findingSave").addEventListener("click", async () => {
      try {
        await ForenX.api("/api/findings/" + encodeURIComponent(findingId), { method: "PATCH", body: {
          status: modal.querySelector("#findingStatus").value,
          notes: modal.querySelector("#findingNotes").value,
        }});
        ForenX.closeModal(); ForenX.toast("Finding updated", "success"); loadFindings();
      } catch (err) { ForenX.error(err); }
    });
  }

  // ---------------------------------------------------------------- threat
  async function loadThreat() {
    const container = el("threatContent");
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> Loading threat score…</div>`;
    try {
      const payload = await ForenX.api(base + "/threat-score");
      const threat = payload.data;
      const score = Number(threat.score || 0);
      const radius = 82;
      const circumference = 2 * Math.PI * radius;
      const offset = circumference * (1 - Math.min(100, Math.max(0, score)) / 100);
      const tone = ForenX.threatClass(score);
      const stroke = tone === "critical" ? "#7f1d1d" : tone === "high" ? "#ef4444" : tone === "medium" ? "#f59e0b" : tone === "low" ? "#22c55e" : "#64748b";
      container.innerHTML = `
        <div class="threat-wrap">
          <div class="gauge">
            <svg width="190" height="190" viewBox="0 0 190 190">
              <circle cx="95" cy="95" r="${radius}" fill="none" stroke="#1d2331" stroke-width="13"></circle>
              <circle cx="95" cy="95" r="${radius}" fill="none" stroke="${stroke}" stroke-width="13" stroke-linecap="round"
                stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"></circle>
            </svg>
            <div class="score"><div><div class="n">${Math.round(score)}</div><div class="l">${esc(threat.level)}</div></div></div>
          </div>
          <div class="grow">
            <h3>${esc(threat.level.toUpperCase())} · confidence ${Number(threat.confidence || 0).toFixed(2)}</h3>
            <p class="muted">Computed ${esc(ForenX.formatDate(threat.computed_at))}. The score aggregates artifact suspicion, rule severity, source diversity, temporal correlation, network evidence and integrity, minus uncertainty.</p>
            <div class="note amber">A threat score is not proof of compromise. It is an explainable prioritisation aid.</div>
            <div class="pill-row mt-8">${(threat.weights ? Object.entries(threat.weights) : []).map(([key, value]) => `<span class="badge informational">${esc(key)} ${value}</span>`).join("")}</div>
          </div>
        </div>
        <h3 class="mt-24 mb-8">Contributing factors</h3>
        <div class="table-wrap"><table class="data"><thead><tr><th>Factor</th><th class="num">Weight</th><th class="num">Raw</th><th class="num">Points</th><th>Explanation</th></tr></thead><tbody>
          ${(threat.factors || []).map((factor) => `<tr>
            <td>${esc(factor.label)}</td><td class="num">${Number(factor.weight || 0).toFixed(2)}</td>
            <td class="num">${Number(factor.raw || 0).toFixed(3)}</td>
            <td class="num">${Number(factor.contribution || 0).toFixed(2)}</td>
            <td>${esc(factor.explanation)}</td></tr>`).join("") || '<tr><td colspan="5" class="table-empty">No factors recorded.</td></tr>'}
        </tbody></table></div>
        <div class="grid-2 mt-16">
          <div><h4 class="mb-8">Positive evidence</h4>${(threat.positive_evidence || []).length ? `<ul class="muted">${threat.positive_evidence.map((item) => `<li>${esc(item.text)}</li>`).join("")}</ul>` : '<div class="muted">None recorded.</div>'}</div>
          <div><h4 class="mb-8">Negative / contradictory evidence</h4>${(threat.negative_evidence || []).length ? `<ul class="muted">${threat.negative_evidence.map((item) => `<li>${esc(item.text)}</li>`).join("")}</ul>` : '<div class="muted">None recorded.</div>'}</div>
        </div>
        <h4 class="mt-16 mb-8">Limitations</h4>
        <ul class="muted">${(threat.limitations || []).map((item) => `<li>${esc(item)}</li>`).join("") || "<li>None recorded.</li>"}</ul>`;
      icons();
    } catch (err) {
      if (err.status === 404) container.innerHTML = ForenX.empty("No threat score", "Run the pipeline to compute an explainable score.", "activity");
      else fail(container, err);
    }
  }

  // ------------------------------------------------------------- hypotheses
  async function loadHypotheses() {
    const container = el("hypothesisList");
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> Loading hypotheses…</div>`;
    try {
      const payload = await ForenX.api(base + "/hypotheses");
      const items = payload.data;
      container.innerHTML = items.length ? items.map((item) => `
        <div class="card mb-16" style="box-shadow:none">
          <div class="card-header">
            <div class="flex-wrap"><span class="mono" style="font-size:11px;color:var(--accent-2)">${esc(item.hypothesis_id)}</span>
              ${ForenX.statusBadge(item.status)} <span class="muted">confidence ${Number(item.confidence || 0).toFixed(2)}</span></div>
            ${canWrite ? `<div class="flex"><button class="btn btn-sm" data-hyp-edit="${esc(item.hypothesis_id)}">Edit</button>
              <button class="btn btn-sm" data-hyp-link="${esc(item.hypothesis_id)}">Link evidence</button>
              <button class="btn btn-sm btn-danger" data-hyp-delete="${esc(item.hypothesis_id)}">Delete</button></div>` : ""}
          </div>
          <div class="card-body">
            <p>${esc(item.description)}</p>
            ${item.notes ? `<div class="muted" style="font-size:12px">${esc(item.notes)}</div>` : ""}
            <div class="mt-8"><div class="factor-bar"><span style="width:${Math.round((item.confidence || 0) * 100)}%"></span></div></div>
            ${item.evidence.length ? `<h4 class="mt-16 mb-8">Linked evidence</h4>${item.evidence.map((link) => `
              <div class="flex between" style="padding:6px 0;border-bottom:1px solid var(--border)">
                <span class="mono" style="font-size:11px">${esc(link.artifact_id || link.finding_id || "—")}</span>
                <span class="badge ${link.stance === "supports" ? "low" : "high"}">${esc(link.stance)}</span>
                ${canWrite ? `<button class="btn btn-sm" data-hyp-unlink="${esc(item.hypothesis_id)}" data-link-id="${link.id}">Remove</button>` : ""}
              </div>`).join("")}` : '<div class="muted mt-8">No evidence linked yet.</div>'}
          </div>
        </div>`).join("") : ForenX.empty("No hypotheses", "Record at least two competing explanations where feasible.", "git-branch");
      container.querySelectorAll("[data-hyp-edit]").forEach((b) => b.addEventListener("click", () => editHypothesis(items.find((h) => h.hypothesis_id === b.dataset.hypEdit))));
      container.querySelectorAll("[data-hyp-link]").forEach((b) => b.addEventListener("click", () => linkHypothesis(b.dataset.hypLink)));
      container.querySelectorAll("[data-hyp-delete]").forEach((b) => b.addEventListener("click", async () => {
        if (!(await ForenX.confirm("Delete this hypothesis? This does not delete evidence.", { danger: true, confirmLabel: "Delete" }))) return;
        try { await ForenX.api("/api/hypotheses/" + encodeURIComponent(b.dataset.hypDelete), { method: "DELETE" }); loadHypotheses(); }
        catch (err) { ForenX.error(err); }
      }));
      container.querySelectorAll("[data-hyp-unlink]").forEach((b) => b.addEventListener("click", async () => {
        try { await ForenX.api("/api/hypotheses/" + encodeURIComponent(b.dataset.hypUnlink) + "/evidence/" + b.dataset.linkId, { method: "DELETE" }); loadHypotheses(); }
        catch (err) { ForenX.error(err); }
      }));
      icons();
    } catch (err) { fail(container, err); }
  }

  function hypothesisForm(item) {
    return `<div class="field mb-16"><label for="hypDescription">Hypothesis *</label><textarea id="hypDescription" minlength="10" maxlength="5000">${esc(item?.description || "")}</textarea></div>
      <div class="form-grid">
        <div class="field"><label for="hypConfidence">Confidence (0–1)</label><input type="number" id="hypConfidence" min="0" max="1" step="0.05" value="${item?.confidence ?? 0.3}"></div>
        <div class="field"><label for="hypStatus">Status</label><select id="hypStatus">${["proposed", "supported", "contradicted", "inconclusive"].map((value) => `<option value="${value}" ${item?.status === value ? "selected" : ""}>${value}</option>`).join("")}</select></div>
        <div class="field full"><label for="hypNotes">Notes</label><textarea id="hypNotes">${esc(item?.notes || "")}</textarea></div>
      </div>`;
  }

  function createHypothesis() {
    const modal = ForenX.openModal("Add hypothesis", hypothesisForm(null), { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="hypSave">Create</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#hypSave").addEventListener("click", async () => {
      const body = {
        description: modal.querySelector("#hypDescription").value.trim(),
        confidence: Number(modal.querySelector("#hypConfidence").value),
        status: modal.querySelector("#hypStatus").value,
        notes: modal.querySelector("#hypNotes").value,
      };
      try { await ForenX.api(base + "/hypotheses", { method: "POST", body }); ForenX.closeModal(); loadHypotheses(); }
      catch (err) { ForenX.error(err); }
    });
  }

  function editHypothesis(item) {
    const modal = ForenX.openModal("Edit hypothesis", hypothesisForm(item), { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="hypSave">Save</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#hypSave").addEventListener("click", async () => {
      const body = {
        description: modal.querySelector("#hypDescription").value.trim(),
        confidence: Number(modal.querySelector("#hypConfidence").value),
        status: modal.querySelector("#hypStatus").value,
        notes: modal.querySelector("#hypNotes").value,
      };
      try { await ForenX.api("/api/hypotheses/" + encodeURIComponent(item.hypothesis_id), { method: "PATCH", body }); ForenX.closeModal(); loadHypotheses(); }
      catch (err) { ForenX.error(err); }
    });
  }

  async function linkHypothesis(hypothesisId) {
    let artifacts = [], findings = [];
    try {
      const [a, f] = await Promise.all([
        ForenX.api(base + "/artifacts?page_size=500"),
        ForenX.api(base + "/findings"),
      ]);
      artifacts = a.data; findings = f.data;
    } catch (err) { ForenX.error(err); return; }
    const modal = ForenX.openModal("Link evidence to hypothesis", `
      <div class="form-grid">
        <div class="field"><label for="linkStance">Stance</label><select id="linkStance"><option value="supports">Supports</option><option value="contradicts">Contradicts</option></select></div>
        <div class="field"><label for="linkArtifact">Artifact</label><select id="linkArtifact"><option value="">— none —</option>${artifacts.map((a) => `<option value="${esc(a.artifact_id)}">${esc(a.artifact_id)} · ${esc(a.artifact_type)} · ${esc(a.process_name || a.file_path || a.domain || a.ip_address || "")}</option>`).join("")}</select></div>
        <div class="field"><label for="linkFinding">Finding</label><select id="linkFinding"><option value="">— none —</option>${findings.map((f) => `<option value="${esc(f.finding_id)}">${esc(f.finding_id)} · ${esc(f.rule_key)}</option>`).join("")}</select></div>
        <div class="field full"><label for="linkNote">Note</label><input type="text" id="linkNote" maxlength="2000"></div>
      </div>`, { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="linkSave">Link evidence</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#linkSave").addEventListener("click", async () => {
      const body = {
        artifact_id: modal.querySelector("#linkArtifact").value || null,
        finding_id: modal.querySelector("#linkFinding").value || null,
        stance: modal.querySelector("#linkStance").value,
        note: modal.querySelector("#linkNote").value,
      };
      if (!body.artifact_id && !body.finding_id) { ForenX.toast("Select an artifact or finding", "warn"); return; }
      try { await ForenX.api("/api/hypotheses/" + encodeURIComponent(hypothesisId) + "/evidence", { method: "POST", body }); ForenX.closeModal(); loadHypotheses(); }
      catch (err) { ForenX.error(err); }
    });
  }

  // ------------------------------------------------------------------- AES
  async function loadAes() {
    const container = el("aesList");
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> Loading validations…</div>`;
    try {
      const payload = await ForenX.api(base + "/aes");
      container.innerHTML = payload.data.length ? `<div class="table-wrap"><table class="data"><thead><tr><th>Candidate</th><th>Key</th><th>Mode</th><th>Result</th><th>Masked key</th><th>Fingerprint</th></tr></thead><tbody>
        ${payload.data.map((item) => `<tr>
          <td class="mono">${esc(item.candidate_id)}</td><td>${esc(item.key_length)}-bit</td><td>${esc(item.mode)}</td>
          <td>${ForenX.badge(item.validation_result, item.validation_result === "valid" ? "valid" : "invalid")}</td>
          <td class="mono">${esc(item.masked_key)}</td><td class="hash">${esc(item.key_fingerprint)}</td>
        </tr>`).join("")}</tbody></table></div>` : ForenX.empty("No AES validations", "Validate a candidate against artificial laboratory plaintext/ciphertext.", "key-round");
      icons();
    } catch (err) { fail(container, err); }
  }

  async function validateAes(event) {
    event.preventDefault();
    const button = el("aesSubmit");
    const body = {
      candidate_id: el("aesCandidate").value.trim() || "CAND-MANUAL-001",
      key: el("aesKey").value.trim(),
      key_encoding: el("aesKeyEncoding").value,
      mode: el("aesMode").value,
      iv: el("aesIv").value.trim() || null,
      iv_encoding: "hex",
      padding: "PKCS7",
      plaintext: el("aesPlaintext").value,
      plaintext_encoding: "utf8",
      ciphertext: el("aesCiphertext").value.trim() || null,
      ciphertext_encoding: "hex",
    };
    if (!body.key) { ForenX.toast("Enter a candidate key", "warn"); return; }
    try {
      setBusy(button, true, "Validating…");
      const payload = await ForenX.api(base + "/aes/validate", { method: "POST", body });
      ForenX.toast(payload.data.valid ? "Candidate validated against the laboratory reference" : "Candidate did not reproduce the reference", payload.data.valid ? "success" : "warn");
      el("aesKey").value = ""; el("aesIv").value = ""; el("aesCiphertext").value = "";
      loadAes();
    } catch (err) { ForenX.error(err); }
    finally { setBusy(button, false); }
  }

  // --------------------------------------------------------------- reports
  async function loadReports() {
    const body = el("reportsTableBody");
    body.innerHTML = `<tr><td colspan="6" class="loading-row"><span class="spinner"></span> Loading reports…</td></tr>`;
    try {
      const payload = await ForenX.api(base + "/reports");
      body.innerHTML = payload.data.length ? payload.data.map((report) => `<tr>
        <td class="mono">${esc(report.report_id)}</td>
        <td>${esc(report.format.toUpperCase())}</td>
        <td>${esc(report.generated_by)}</td>
        <td>${ForenX.formatBytes(report.size_bytes)}</td>
        <td class="hash" title="${esc(report.sha256)}">${esc((report.sha256 || "").slice(0, 14))}…</td>
        <td><div class="actions"><a class="btn btn-sm" href="/api/reports/${encodeURIComponent(report.report_id)}/download">Download</a></div></td>
      </tr>`).join("") : `<tr><td colspan="6" class="table-empty">No reports generated yet.</td></tr>`;
    } catch (err) { fail(body, err); }
  }

  async function generateReport(event) {
    event.preventDefault();
    const button = el("reportSubmit");
    const body = {
      format: el("reportFormat").value,
      include_full_timeline: el("reportFullTimeline").checked,
      conclusion: el("reportConclusion").value.trim() || null,
      recommendations: el("reportRecommendations").value.trim() || null,
      limitations: el("reportLimitations").value.trim() || null,
    };
    try {
      setBusy(button, true, "Generating…");
      const payload = await ForenX.api(base + "/reports", { method: "POST", body });
      ForenX.toast("Report " + payload.data.report_id + " generated", "success");
      loadReports();
    } catch (err) { ForenX.error(err); }
    finally { setBusy(button, false); }
  }

  // -------------------------------------------------------------- activity
  async function loadActivity() {
    const container = el("activityContent");
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> Loading activity…</div>`;
    try {
      const payload = await ForenX.api(base + "/activity");
      const data = payload.data;
      container.innerHTML = `
        <h4 class="mb-8">Analysis runs</h4>
        <div class="table-wrap mb-16"><table class="data"><thead><tr><th>Run</th><th>Status</th><th>Triggered by</th><th>Started</th><th>Error</th></tr></thead><tbody>
          ${data.runs.map((run) => `<tr><td class="mono">${esc(run.run_id)}</td><td>${ForenX.statusBadge(run.status)}</td><td>${esc(run.triggered_by)}</td><td>${esc(ForenX.formatDate(run.started_at))}</td><td>${esc(run.error || "—")}</td></tr>`).join("") || '<tr><td colspan="5" class="table-empty">No runs.</td></tr>'}
        </tbody></table></div>
        <h4 class="mb-8">Recent custody records</h4>
        <div class="timeline">${(data.custody || []).slice().reverse().map((record) => `
          <div class="timeline-item"><div class="timeline-time">${esc(ForenX.formatDate(record.timestamp))} · ${esc(record.actor)}</div>
          <div class="timeline-title">${esc(record.action)}</div><div class="timeline-desc">${esc(record.description)}</div></div>`).join("") || '<div class="muted">No custody records.</div>'}</div>`;
    } catch (err) { fail(container, err); }
  }

  // ----------------------------------------------------------------- notes
  async function loadNotes() {
    try {
      const payload = await ForenX.api(base);
      const item = payload.data;
      el("notesDescription").value = item.description || "";
      el("notesNotes").value = item.notes || "";
      el("notesConclusion").value = item.conclusion || "";
      el("notesSeverity").value = item.severity || "medium";
      el("notesIncidentType").value = item.incident_type || "";
    } catch (err) { ForenX.error(err); }
  }

  async function saveNotes(event) {
    event.preventDefault();
    const button = el("notesSubmit");
    try {
      setBusy(button, true, "Saving…");
      await ForenX.api(base, { method: "PATCH", body: {
        description: el("notesDescription").value,
        notes: el("notesNotes").value,
        conclusion: el("notesConclusion").value,
        severity: el("notesSeverity").value,
        incident_type: el("notesIncidentType").value,
      }});
      ForenX.toast("Case notes saved", "success");
      loadOverview();
    } catch (err) { ForenX.error(err); }
    finally { setBusy(button, false); }
  }

  // ---------------------------------------------------------------- export
  async function prepareExport() {
    el("exportPreview").textContent = "Fetching the documented result document…";
    try {
      const payload = await ForenX.api(base + "/result");
      const text = JSON.stringify(payload.data, null, 2);
      el("exportPreview").textContent = text.length > 60000 ? text.slice(0, 60000) + "\n… truncated in preview; download for the full document." : text;
    } catch (err) { el("exportPreview").textContent = err.message; }
  }

  async function downloadResultJson() {
    try {
      const payload = await ForenX.api(base + "/result");
      const blob = new Blob([JSON.stringify(payload.data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url; link.download = caseId + "_forenx_result.json";
      document.body.appendChild(link); link.click(); link.remove();
      URL.revokeObjectURL(url);
    } catch (err) { ForenX.error(err); }
  }

  // ---------------------------------------------------------- case actions
  async function toggleCloseCase() {
    const overview = state.overview;
    const status = overview?.investigation?.status;
    if (!status) { ForenX.toast("Case status not loaded yet", "warn"); return; }
    const closing = status !== "closed";
    if (!(await ForenX.confirm(closing ? "Close this investigation? Modifications will be blocked until it is reopened." : "Reopen this investigation?", { confirmLabel: closing ? "Close case" : "Reopen" }))) return;
    try {
      await ForenX.api(base + "/status", { method: "POST", body: { status: closing ? "closed" : "evidence_imported", note: "Status changed from the workspace." } });
      ForenX.toast("Case " + (closing ? "closed" : "reopened"), "success");
      loadOverview();
    } catch (err) { ForenX.error(err); }
  }

  // ------------------------------------------------------------------ init
  document.addEventListener("DOMContentLoaded", () => {
    if (!caseId) return;
    applyWriteGuard();
    document.querySelectorAll("#workspaceTabs .tab").forEach((button) => button.addEventListener("click", () => switchTab(button.dataset.tab)));
    document.querySelectorAll("[data-goto-tab]").forEach((button) => button.addEventListener("click", () => switchTab(button.dataset.gotoTab)));
    el("runPipelineBtn")?.addEventListener("click", () => switchTab("pipeline"));
    el("generateReportBtn")?.addEventListener("click", () => switchTab("reports"));
    el("closeCaseBtn")?.addEventListener("click", toggleCloseCase);
    el("evidenceForm")?.addEventListener("submit", uploadEvidence);
    el("refreshEvidence")?.addEventListener("click", loadEvidence);
    el("verifyCustody")?.addEventListener("click", loadCustody);
    el("exportCustodyJson")?.addEventListener("click", () => ForenX.download(base + "/custody/export?format=json"));
    el("exportCustodyCsv")?.addEventListener("click", () => ForenX.download(base + "/custody/export?format=csv"));
    el("pipelineForm")?.addEventListener("submit", runPipeline);
    ["artifactSearch", "artifactType", "artifactSuspicious"].forEach((id) => {
      const node = el(id); if (!node) return;
      node.addEventListener("change", () => { state.artifacts.page = 1; loadArtifacts(); });
      if (id === "artifactSearch") node.addEventListener("input", ForenX.debounce(() => { state.artifacts.page = 1; loadArtifacts(); }, 300));
    });
    el("exportArtifacts")?.addEventListener("click", () => ForenX.download(base + "/artifacts/export"));
    el("exportArtifacts2")?.addEventListener("click", () => ForenX.download(base + "/artifacts/export"));
    el("timelineSearch")?.addEventListener("input", ForenX.debounce(loadTimeline, 300));
    el("timelineSeverity")?.addEventListener("change", loadTimeline);
    el("exportTimeline")?.addEventListener("click", () => ForenX.download(base + "/timeline/export"));
    el("exportTimeline2")?.addEventListener("click", () => ForenX.download(base + "/timeline/export"));
    el("refreshFindings")?.addEventListener("click", loadFindings);
    el("exportFindings")?.addEventListener("click", () => ForenX.download(base + "/findings/export"));
    el("exportFindings2")?.addEventListener("click", () => ForenX.download(base + "/findings/export"));
    el("newHypothesisBtn")?.addEventListener("click", createHypothesis);
    el("aesForm")?.addEventListener("submit", validateAes);
    el("reportForm")?.addEventListener("submit", generateReport);
    el("caseNotesForm")?.addEventListener("submit", saveNotes);
    el("exportResultJson")?.addEventListener("click", downloadResultJson);
    el("exportCustody2")?.addEventListener("click", () => ForenX.download(base + "/custody/export?format=json"));
    switchTab("overview");
  });
})();
