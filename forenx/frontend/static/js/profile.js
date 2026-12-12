/* Profile update and password rotation. */
(function () {
  "use strict";

  function initProfile() {
    const form = document.getElementById("profileForm");
    const submit = document.getElementById("profileSubmit");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = {
        full_name: document.getElementById("profileFullName").value.trim(),
        email: document.getElementById("profileEmail").value.trim() || null,
      };
      try {
        submit.disabled = true;
        await ForenX.api("/api/auth/profile", { method: "PATCH", body });
        ForenX.toast("Profile updated", "success");
        setTimeout(() => location.reload(), 700);
      } catch (err) {
        ForenX.error(err);
      } finally {
        submit.disabled = false;
      }
    });
  }

  function initPassword() {
    const form = document.getElementById("passwordForm");
    const submit = document.getElementById("passwordSubmit");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const current = document.getElementById("currentPassword").value;
      const next = document.getElementById("newPassword").value;
      const confirm = document.getElementById("confirmPassword").value;
      if (next !== confirm) {
        ForenX.toast("New passwords do not match", "warn");
        return;
      }
      try {
        submit.disabled = true;
        await ForenX.api("/api/auth/change-password", {
          method: "POST",
          body: { current_password: current, new_password: next },
        });
        form.reset();
        ForenX.toast("Password changed; other sessions revoked", "success");
      } catch (err) {
        ForenX.error(err);
      } finally {
        submit.disabled = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initProfile();
    initPassword();
  });
})();
