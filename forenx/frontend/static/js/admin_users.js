/* Administrator user management. */
(function () {
  "use strict";

  const ROLE_OPTIONS = ["admin", "investigator", "reviewer"];

  function roleBadge(role) {
    const tone = role === "admin" ? "high" : role === "reviewer" ? "informational" : "low";
    return `<span class="badge ${tone}">${ForenX.escape(role)}</span>`;
  }

  async function loadUsers() {
    const body = document.getElementById("usersBody");
    body.innerHTML = `<tr><td colspan="8" class="loading-row"><span class="spinner"></span> Loading users…</td></tr>`;
    try {
      const payload = await ForenX.api("/api/users");
      const users = payload.data;
      document.getElementById("userCount").textContent = `${payload.meta.total} account(s)`;
      body.innerHTML = users.map((user) => `<tr>
        <td class="mono">${ForenX.escape(user.username)}</td>
        <td>${ForenX.escape(user.full_name || "—")}</td>
        <td class="muted">${ForenX.escape(user.email || "—")}</td>
        <td>${roleBadge(user.role)}</td>
        <td>${user.is_active ? '<span class="badge low">active</span>' : '<span class="badge high">disabled</span>'}</td>
        <td class="muted nowrap">${ForenX.formatShort(user.created_at)}</td>
        <td class="muted nowrap">${ForenX.formatShort(user.last_login_at)}</td>
        <td><div class="actions">
          <button class="btn btn-sm" data-edit="${user.id}">Edit</button>
          <button class="btn btn-sm" data-reset="${user.id}">Reset password</button>
          <button class="btn btn-sm ${user.is_active ? "btn-danger" : ""}" data-toggle="${user.id}">${user.is_active ? "Deactivate" : "Activate"}</button>
        </div></td>
      </tr>`).join("");
      body.querySelectorAll("[data-edit]").forEach((button) => button.addEventListener("click", () => editUser(users.find((u) => String(u.id) === button.dataset.edit))));
      body.querySelectorAll("[data-reset]").forEach((button) => button.addEventListener("click", () => resetPassword(users.find((u) => String(u.id) === button.dataset.reset))));
      body.querySelectorAll("[data-toggle]").forEach((button) => button.addEventListener("click", () => toggleActive(users.find((u) => String(u.id) === button.dataset.toggle))));
      if (window.lucide) window.lucide.createIcons();
    } catch (err) {
      body.innerHTML = `<tr><td colspan="8" class="table-empty">${ForenX.escape(err.message)}</td></tr>`;
    }
  }

  function createUser() {
    const modal = ForenX.openModal("Create user", `
      <form id="createUserForm">
        <div class="form-grid">
          <div class="field"><label for="newUsername">Username *</label><input type="text" id="newUsername" required minlength="3" maxlength="64" pattern="[A-Za-z0-9_.-]+"></div>
          <div class="field"><label for="newRole">Role</label><select id="newRole">${ROLE_OPTIONS.map((r) => `<option value="${r}" ${r === "investigator" ? "selected" : ""}>${r}</option>`).join("")}</select></div>
          <div class="field"><label for="newFullName">Full name</label><input type="text" id="newFullName" maxlength="160"></div>
          <div class="field"><label for="newEmail">Email</label><input type="email" id="newEmail" maxlength="255"></div>
          <div class="field full"><label for="newPassword">Initial password * (min. 10 characters)</label><input type="password" id="newPassword" required minlength="10" autocomplete="new-password"></div>
        </div>
      </form>`, { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="createUserSave">Create user</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#createUserSave").addEventListener("click", async () => {
      const body = {
        username: modal.querySelector("#newUsername").value.trim(),
        full_name: modal.querySelector("#newFullName").value.trim(),
        email: modal.querySelector("#newEmail").value.trim() || null,
        password: modal.querySelector("#newPassword").value,
        role: modal.querySelector("#newRole").value,
      };
      if (!body.username || body.password.length < 10) { ForenX.toast("Username and a 10+ character password are required", "warn"); return; }
      try {
        await ForenX.api("/api/users", { method: "POST", body });
        ForenX.closeModal();
        ForenX.toast("User created", "success");
        loadUsers();
      } catch (err) { ForenX.error(err); }
    });
  }

  function editUser(user) {
    const modal = ForenX.openModal("Edit " + user.username, `
      <div class="form-grid">
        <div class="field"><label for="editFullName">Full name</label><input type="text" id="editFullName" maxlength="160" value="${ForenX.escape(user.full_name || "")}"></div>
        <div class="field"><label for="editEmail">Email</label><input type="email" id="editEmail" maxlength="255" value="${ForenX.escape(user.email || "")}"></div>
        <div class="field"><label for="editRole">Role</label><select id="editRole">${ROLE_OPTIONS.map((r) => `<option value="${r}" ${user.role === r ? "selected" : ""}>${r}</option>`).join("")}</select></div>
        <div class="field"><label>Status</label><label class="checkbox" style="margin-top:8px"><input type="checkbox" id="editActive" ${user.is_active ? "checked" : ""}> Account active</label></div>
      </div>`, { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-primary" id="editUserSave">Save</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#editUserSave").addEventListener("click", async () => {
      const body = {
        full_name: modal.querySelector("#editFullName").value.trim(),
        email: modal.querySelector("#editEmail").value.trim() || null,
        role: modal.querySelector("#editRole").value,
        is_active: modal.querySelector("#editActive").checked,
      };
      try {
        await ForenX.api("/api/users/" + user.id, { method: "PATCH", body });
        ForenX.closeModal();
        ForenX.toast("User updated", "success");
        loadUsers();
      } catch (err) { ForenX.error(err); }
    });
  }

  function resetPassword(user) {
    const modal = ForenX.openModal("Reset password · " + user.username, `
      <p class="muted mb-16">All sessions for this account will be revoked. Communicate the new password out of band.</p>
      <div class="field"><label for="resetPasswordValue">New password * (min. 10 characters)</label><input type="password" id="resetPasswordValue" minlength="10" autocomplete="new-password"></div>`,
      { footer: `<button class="btn" data-modal-close>Cancel</button><button class="btn btn-danger" id="resetPasswordSave">Reset password</button>` });
    modal.querySelectorAll("[data-modal-close]").forEach((b) => b.addEventListener("click", ForenX.closeModal));
    modal.querySelector("#resetPasswordSave").addEventListener("click", async () => {
      const value = modal.querySelector("#resetPasswordValue").value;
      if (value.length < 10) { ForenX.toast("Password must be at least 10 characters", "warn"); return; }
      try {
        await ForenX.api("/api/users/" + user.id + "/reset-password", { method: "POST", body: { new_password: value } });
        ForenX.closeModal();
        ForenX.toast("Password reset; sessions revoked", "success");
      } catch (err) { ForenX.error(err); }
    });
  }

  async function toggleActive(user) {
    const deactivate = user.is_active;
    if (!(await ForenX.confirm(
      deactivate ? `Deactivate ${user.username}? All sessions will be revoked.` : `Activate ${user.username}?`,
      { danger: deactivate, confirmLabel: deactivate ? "Deactivate" : "Activate" }
    ))) return;
    try {
      await ForenX.api("/api/users/" + user.id, { method: "PATCH", body: { is_active: !deactivate } });
      ForenX.toast("User " + (deactivate ? "deactivated" : "activated"), "success");
      loadUsers();
    } catch (err) { ForenX.error(err); }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("newUserBtn").addEventListener("click", createUser);
    loadUsers();
  });
})();
