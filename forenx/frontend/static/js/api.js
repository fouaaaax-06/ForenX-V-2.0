/* ForenX shared client helpers: API access, formatting, toasts and modals. */
(function () {
  "use strict";

  const ForenX = {};

  function readCookie(name) {
    const prefix = name + "=";
    return document.cookie.split("; ").find((row) => row.startsWith(prefix))?.slice(prefix.length) || "";
  }

  ForenX.csrfToken = function () {
    return readCookie("forenx_csrf") || document.body.dataset.csrf || "";
  };

  ForenX.api = async function (path, options) {
    options = options || {};
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    const init = { method, credentials: "same-origin", headers };
    if (options.body !== undefined && options.body !== null) {
      if (options.body instanceof FormData) {
        init.body = options.body;
      } else {
        headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(options.body);
      }
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      headers["X-CSRF-Token"] = ForenX.csrfToken();
    }
    const response = await fetch(path, init);
    let payload = null;
    const text = await response.text();
    if (text) {
      try { payload = JSON.parse(text); } catch (_) { payload = { ok: false, error: { message: text.slice(0, 500) } }; }
    }
    if (response.status === 401 && options.redirectOn401 !== false) {
      const next = encodeURIComponent(location.pathname + location.search);
      location.href = "/login?next=" + next;
      throw new Error("Authentication required");
    }
    if (!response.ok || (payload && payload.ok === false)) {
      const message = payload?.error?.message || payload?.detail || response.statusText || "Request failed";
      const error = new Error(message);
      error.status = response.status;
      error.payload = payload;
      throw error;
    }
    return payload;
  };

  ForenX.escape = function (value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  };

  ForenX.formatDate = function (value, fallback) {
    if (!value) return fallback || "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };

  ForenX.formatShort = function (value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  };

  ForenX.formatBytes = function (bytes) {
    if (bytes === null || bytes === undefined || bytes === "") return "—";
    const n = Number(bytes);
    if (!Number.isFinite(n)) return String(bytes);
    if (n < 1024) return n + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let value = n / 1024, index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index++; }
    return value.toFixed(value >= 10 ? 1 : 2) + " " + units[index];
  };

  ForenX.badge = function (value, extra) {
    const text = String(value === null || value === undefined ? "unknown" : value).toLowerCase();
    const label = String(value === null || value === undefined ? "unknown" : value);
    return `<span class="badge ${ForenX.escape(text)} ${extra || ""}">${ForenX.escape(label)}</span>`;
  };

  ForenX.severityBadge = function (value) { return ForenX.badge(value || "informational"); };

  ForenX.statusBadge = function (value) {
    const map = {
      created: "informational", evidence_imported: "pending", analysis_in_progress: "running",
      correlation_completed: "low", report_generated: "low", closed: "closed",
      verified: "verified", unverified: "unverified", mismatch: "mismatch",
      parsed: "parsed", pending: "pending", blocked: "blocked", failed: "failed",
      unsupported: "unsupported", imported: "pending", archived: "archived",
      compromised: "compromised", unverified_acknowledged: "unverified",
      running: "running", completed: "completed", open: "open",
    };
    return ForenX.badge(value || "unknown", map[value] || "");
  };

  ForenX.threatClass = function (score) {
    const n = Number(score) || 0;
    if (n >= 80) return "critical";
    if (n >= 60) return "high";
    if (n >= 40) return "medium";
    if (n >= 20) return "low";
    return "informational";
  };

  ForenX.toast = function (message, type) {
    const root = document.getElementById("toastRoot");
    if (!root) return;
    const node = document.createElement("div");
    node.className = "toast " + (type || "");
    node.innerHTML = `<div>${ForenX.escape(message)}</div>`;
    root.appendChild(node);
    setTimeout(() => { node.style.opacity = "0"; node.style.transition = "opacity .3s"; setTimeout(() => node.remove(), 320); }, type === "error" ? 7000 : 4200);
  };

  ForenX.error = function (err) {
    console.error(err);
    ForenX.toast(err?.message || String(err), "error");
  };

  ForenX.openModal = function (title, bodyHtml, options) {
    options = options || {};
    const root = document.getElementById("modalRoot");
    if (!root) return;
    root.innerHTML = `
      <div class="modal ${options.wide ? "wide" : ""}" role="dialog" aria-modal="true">
        <div class="modal-head">
          <h3>${ForenX.escape(title)}</h3>
          <button class="icon-btn" data-modal-close aria-label="Close"><i data-lucide="x"></i></button>
        </div>
        <div class="modal-body">${bodyHtml}</div>
        ${options.footer === false ? "" : `<div class="modal-foot">${options.footer || '<button class="btn" data-modal-close>Close</button>'}</div>`}
      </div>`;
    root.classList.remove("hidden");
    root.querySelectorAll("[data-modal-close]").forEach((button) => button.addEventListener("click", ForenX.closeModal));
    root.addEventListener("click", (event) => { if (event.target === root) ForenX.closeModal(); }, { once: true });
    if (window.lucide) window.lucide.createIcons();
    return root.querySelector(".modal");
  };

  ForenX.closeModal = function () {
    const root = document.getElementById("modalRoot");
    if (root) { root.classList.add("hidden"); root.innerHTML = ""; }
  };

  ForenX.confirm = function (message, options) {
    options = options || {};
    return new Promise((resolve) => {
      const modal = ForenX.openModal(options.title || "Confirm action", `<p>${ForenX.escape(message)}</p>`, {
        footer: `<button class="btn" data-cancel>Cancel</button><button class="btn ${options.danger ? "btn-danger" : "btn-primary"}" data-confirm>${ForenX.escape(options.confirmLabel || "Confirm")}</button>`,
      });
      modal.querySelector("[data-cancel]").addEventListener("click", () => { ForenX.closeModal(); resolve(false); });
      modal.querySelector("[data-confirm]").addEventListener("click", () => { ForenX.closeModal(); resolve(true); });
    });
  };

  ForenX.loading = function (container, label) {
    if (typeof container === "string") container = document.querySelector(container);
    if (!container) return;
    container.innerHTML = `<div class="loading-row"><span class="spinner"></span> ${ForenX.escape(label || "Loading…")}</div>`;
  };

  ForenX.empty = function (title, message, icon) {
    return `<div class="empty-state"><i data-lucide="${icon || "inbox"}"></i><h4>${ForenX.escape(title)}</h4><p>${ForenX.escape(message || "")}</p></div>`;
  };

  ForenX.debounce = function (fn, wait) {
    let timer;
    return function (...args) {
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(this, args), wait || 250);
    };
  };

  ForenX.download = function (path) {
    const link = document.createElement("a");
    link.href = path;
    link.rel = "noopener";
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  window.ForenX = ForenX;
})();
