"""Authentication, session security and CSRF tests."""

from __future__ import annotations

from tests.conftest import ADMIN, csrf


def test_login_sets_httponly_samesite_session_and_csrf_cookies(client):
    client.get("/api/auth/csrf")
    response = client.post(
        "/api/auth/login",
        json={"username": ADMIN[0], "password": ADMIN[1]},
        headers=csrf(client),
    )
    assert response.status_code == 200
    set_cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in set_cookies if c.startswith("forenx_session="))
    csrf_cookie = next(c for c in set_cookies if c.startswith("forenx_csrf="))
    assert "HttpOnly" in session_cookie
    assert "SameSite=lax" in session_cookie or "SameSite=Lax" in session_cookie
    assert "HttpOnly" not in csrf_cookie  # frontend must read CSRF token
    body = response.json()
    assert body["ok"] is True
    assert body["data"]["user"]["role"] == "admin"
    assert "password_hash" not in body["data"]["user"]


def test_login_rejects_invalid_credentials(client):
    client.get("/api/auth/csrf")
    response = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "definitely-wrong"},
        headers=csrf(client),
    )
    assert response.status_code == 401


def test_unknown_user_and_known_user_share_status(client):
    client.get("/api/auth/csrf")
    missing = client.post("/api/auth/login", json={"username": "ghost", "password": "x"}, headers=csrf(client))
    known = client.post("/api/auth/login", json={"username": "admin", "password": "x"}, headers=csrf(client))
    assert missing.status_code == known.status_code == 401


def test_me_requires_authentication(client):
    assert client.get("/api/auth/me").status_code == 401


def test_logout_revokes_session(admin_client):
    assert admin_client.get("/api/auth/me").status_code == 200
    out = admin_client.post("/api/auth/logout", headers=csrf(admin_client))
    assert out.status_code == 200
    assert admin_client.get("/api/auth/me").status_code == 401


def test_change_password_then_relogin_with_new_password(admin_client):
    response = admin_client.post(
        "/api/auth/change-password",
        json={"current_password": ADMIN[1], "new_password": "ForenX-Admin-2026-New"},
        headers=csrf(admin_client),
    )
    assert response.status_code == 200, response.text
    admin_client.post("/api/auth/logout", headers=csrf(admin_client))
    admin_client.get("/api/auth/csrf")  # fresh CSRF after logout
    relogin = admin_client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "ForenX-Admin-2026-New"},
        headers=csrf(admin_client),
    )
    assert relogin.status_code == 200
    # old password no longer works
    admin_client.post("/api/auth/logout", headers=csrf(admin_client))
    admin_client.get("/api/auth/csrf")
    stale = admin_client.post(
        "/api/auth/login",
        json={"username": "admin", "password": ADMIN[1]},
        headers=csrf(admin_client),
    )
    assert stale.status_code == 401


def test_change_password_rejects_wrong_current(admin_client):
    response = admin_client.post(
        "/api/auth/change-password",
        json={"current_password": "wrong-current", "new_password": "SomethingElse123"},
        headers=csrf(admin_client),
    )
    assert response.status_code == 400


# ------------------------------------------------------------------------ CSRF
def test_mutation_without_csrf_token_rejected(admin_client):
    response = admin_client.post("/api/investigations", json={"name": "No CSRF"})
    assert response.status_code == 403


def test_mutation_with_mismatched_csrf_token_rejected(admin_client):
    response = admin_client.post(
        "/api/investigations",
        json={"name": "Bad CSRF"},
        headers={"X-CSRF-Token": "not-the-cookie-value"},
    )
    assert response.status_code == 403


def test_safe_get_does_not_require_csrf(admin_client):
    assert admin_client.get("/api/investigations").status_code == 200


def test_csrf_endpoint_issues_token(client):
    response = client.get("/api/auth/csrf")
    assert response.status_code == 200
    assert response.json()["data"]["csrf_token"]
    assert client.cookies.get("forenx_csrf")
