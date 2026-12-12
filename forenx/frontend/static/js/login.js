/* Login form. */
(function () {
  "use strict";

  async function ensureCsrf() {
    if (ForenX.csrfToken()) return;
    await fetch("/api/auth/csrf", { credentials: "same-origin" });
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (window.lucide) window.lucide.createIcons();
    const form = document.getElementById("loginForm");
    const errorBox = document.getElementById("loginError");
    const submit = document.getElementById("loginSubmit");
    if (!form) return;

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      errorBox.classList.remove("show");
      submit.disabled = true;
      const original = submit.innerHTML;
      submit.innerHTML = '<span class="spinner"></span><span>Signing in…</span>';
      try {
        await ensureCsrf();
        await ForenX.api("/api/auth/login", {
          method: "POST",
          redirectOn401: false,
          body: {
            username: document.getElementById("username").value.trim(),
            password: document.getElementById("password").value,
          },
        });
        const next = document.body.dataset.next || "/dashboard";
        location.href = next.startsWith("/") ? next : "/dashboard";
      } catch (err) {
        errorBox.textContent = err?.message || "Sign in failed";
        errorBox.classList.add("show");
        submit.disabled = false;
        submit.innerHTML = original;
        if (window.lucide) window.lucide.createIcons();
      }
    });
  });
})();
