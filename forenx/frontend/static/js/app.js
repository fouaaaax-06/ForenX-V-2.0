/* Application shell behaviour shared by every authenticated page. */
(function () {
  "use strict";

  function initIcons() {
    if (window.lucide) window.lucide.createIcons({ attrs: { "stroke-width": 1.8 } });
  }

  function initSidebar() {
    const toggle = document.getElementById("sidebarToggle");
    const sidebar = document.getElementById("sidebar");
    if (!toggle || !sidebar) return;
    toggle.addEventListener("click", () => sidebar.classList.toggle("open"));
    document.addEventListener("click", (event) => {
      if (window.innerWidth > 900) return;
      if (!sidebar.contains(event.target) && !toggle.contains(event.target)) sidebar.classList.remove("open");
    });
  }

  function initLogout() {
    const button = document.getElementById("logoutBtn");
    if (!button) return;
    button.addEventListener("click", async () => {
      try {
        await ForenX.api("/api/auth/logout", { method: "POST" });
        location.href = "/login";
      } catch (err) {
        ForenX.error(err);
      }
    });
  }

  function initModalEscape() {
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") ForenX.closeModal();
    });
  }

  function initFlash() {
    const node = document.getElementById("flashMessage");
    if (node) ForenX.toast(node.dataset.message || node.textContent, node.dataset.type || "success");
  }

  document.addEventListener("DOMContentLoaded", () => {
    initIcons();
    initSidebar();
    initLogout();
    initModalEscape();
    initFlash();
  });

  window.refreshIcons = initIcons;
})();
