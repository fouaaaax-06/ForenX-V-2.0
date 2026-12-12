"""Role-based access control and modification guards."""

from __future__ import annotations

from tests.conftest import CASE_PAYLOAD, csrf, create_case


def _create_user(admin_client, username: str, role: str = "investigator", password="ForenX-Second-2026"):
    response = admin_client.post(
        "/api/users",
        json={"username": username, "password": password, "full_name": username, "role": role},
        headers=csrf(admin_client),
    )
    assert response.status_code == 200, response.text
    return response.json()["data"]


# ----------------------------------------------------------------- reviewer RO
def test_reviewer_can_read_all_cases(reviewer_client):
    assert reviewer_client.get("/api/investigations").status_code == 200
    assert reviewer_client.get("/api/dashboard").status_code == 200
    assert reviewer_client.get("/api/detection-rules").status_code == 200


def test_reviewer_cannot_modify(reviewer_client):
    denied_create = reviewer_client.post("/api/investigations", json=CASE_PAYLOAD, headers=csrf(reviewer_client))
    assert denied_create.status_code == 403


def test_reviewer_cannot_run_pipeline_or_upload(reviewer_client, investigator_client):
    case_id = create_case(investigator_client)
    # reviewer can read
    assert reviewer_client.get(f"/api/investigations/{case_id}").status_code == 200
    # but not run pipeline
    run = reviewer_client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": None, "time_window_seconds": 300,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(reviewer_client),
    )
    assert run.status_code == 403
    # but not upload evidence
    upload = reviewer_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("x.json", b"{}", "application/json")},
        data={"source_category": "aes"},
        headers=csrf(reviewer_client),
    )
    assert upload.status_code == 403


def test_reviewer_cannot_access_admin_endpoints(reviewer_client):
    assert reviewer_client.get("/api/users").status_code == 403
    assert reviewer_client.get("/api/audit").status_code == 403
    assert reviewer_client.patch(
        "/api/detection-rules/FX-R001", json={"enabled": False}, headers=csrf(reviewer_client)
    ).status_code == 403


def test_non_admin_cannot_access_admin_endpoints(investigator_client):
    assert investigator_client.get("/api/users").status_code == 403
    assert investigator_client.get("/api/audit").status_code == 403


# ------------------------------------------------------------- ownership/admin
def test_only_owner_or_admin_can_modify(admin_client, investigator_client):
    # admin creates a second investigator; investigator owns a case
    _create_user(admin_client, "second_investigator")
    case_id = create_case(investigator_client, name="Owned by investigator")

    # second investigator (non-owner) can READ but not modify
    from tests.conftest import make_client

    other = make_client(admin_client.app, ("second_investigator", "ForenX-Second-2026"))
    assert other.get(f"/api/investigations/{case_id}").status_code == 200  # read all
    blocked = other.patch(f"/api/investigations/{case_id}", json={"name": "Hijack"}, headers=csrf(other))
    assert blocked.status_code == 403

    # owner can modify
    owner_ok = investigator_client.patch(f"/api/investigations/{case_id}", json={"name": "Renamed"}, headers=csrf(investigator_client))
    assert owner_ok.status_code == 200

    # admin can modify anyone's case
    admin_ok = admin_client.patch(f"/api/investigations/{case_id}", json={"name": "Admin edit"}, headers=csrf(admin_client))
    assert admin_ok.status_code == 200


def test_closed_case_blocks_modification(investigator_client):
    case_id = create_case(investigator_client, name="Closable")
    close = investigator_client.post(f"/api/investigations/{case_id}/status", json={"status": "closed", "note": "done"},
                                     headers=csrf(investigator_client))
    assert close.status_code == 200
    # can still read
    assert investigator_client.get(f"/api/investigations/{case_id}").status_code == 200
    # cannot modify
    patch = investigator_client.patch(f"/api/investigations/{case_id}", json={"name": "xx"}, headers=csrf(investigator_client))
    assert patch.status_code == 409
    ev = investigator_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("x.json", b"{}", "application/json")},
        data={"source_category": "aes"},
        headers=csrf(investigator_client),
    )
    assert ev.status_code == 409
