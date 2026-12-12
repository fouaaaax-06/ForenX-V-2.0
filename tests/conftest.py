"""Shared pytest fixtures.

A throwaway SQLite database and storage directory are used. Tests seed only the
laboratory demo accounts and built-in detection rules — no demo case, no real
data. Each test starts from a clean schema, and each role client has an isolated
cookie jar sharing the same application instance and database.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="forenx-pytest-")
os.environ["FORENX_ENV"] = "testing"
os.environ["FORENX_INSTANCE_DIR"] = str(Path(_TMP) / "instance")
os.environ["FORENX_STORAGE_DIR"] = str(Path(_TMP) / "storage")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP) / "instance" / "test.db").as_posix()

from fastapi.testclient import TestClient  # noqa: E402

from forenx.app.database import Base, SessionLocal, engine  # noqa: E402
from forenx.app.main import app  # noqa: E402
from forenx.app.seed import seed_detection_rules, seed_users  # noqa: E402
from forenx.app.synthetic import aes_document  # noqa: E402

ADMIN = ("admin", "ForenX-Admin-2026")
INVESTIGATOR = ("investigator", "ForenX-Investigator-2026")
REVIEWER = ("reviewer", "ForenX-Reviewer-2026")

CASE_PAYLOAD = {
    "name": "Pytest laboratory case",
    "description": "Synthetic test case.",
    "incident_type": "testing",
    "severity": "medium",
}


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    shutil.rmtree(_TMP, ignore_errors=True)


def reset_database() -> None:
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed_detection_rules(db)
        seed_users(db)


def csrf(test_client: TestClient) -> dict[str, str]:
    token = test_client.cookies.get("forenx_csrf") or ""
    return {"X-CSRF-Token": token}


def login(test_client: TestClient, credentials: tuple[str, str]) -> None:
    test_client.get("/api/auth/csrf")  # ensure a CSRF cookie exists for the login POST
    response = test_client.post(
        "/api/auth/login",
        json={"username": credentials[0], "password": credentials[1]},
        headers=csrf(test_client),
    )
    assert response.status_code == 200, response.text


def make_client(application, credentials: tuple[str, str] | None = None) -> TestClient:
    test_client = TestClient(application)
    test_client.cookies.clear()
    if credentials:
        login(test_client, credentials)
    return test_client


@pytest.fixture()
def app_clean():
    """Fresh schema + seed data; triggers app lifespan once, then re-cleans."""
    reset_database()
    with TestClient(app) as bootstrap_client:  # run lifespan
        bootstrap_client.cookies.clear()
    reset_database()  # discard anything startup seeding added (e.g. demo case)
    return app


@pytest.fixture()
def client(app_clean) -> TestClient:
    return make_client(app_clean)


@pytest.fixture()
def admin_client(app_clean) -> TestClient:
    return make_client(app_clean, ADMIN)


@pytest.fixture()
def investigator_client(app_clean) -> TestClient:
    return make_client(app_clean, INVESTIGATOR)


@pytest.fixture()
def reviewer_client(app_clean) -> TestClient:
    return make_client(app_clean, REVIEWER)


def create_case(test_client: TestClient, name: str = "Pytest laboratory case") -> str:
    payload = dict(CASE_PAYLOAD, name=name)
    response = test_client.post("/api/investigations", json=payload, headers=csrf(test_client))
    assert response.status_code == 200, response.text
    return response.json()["data"]["case_id"]


def upload_evidence(
    test_client: TestClient,
    case_id: str,
    filename: str,
    content: bytes,
    category: str = "aes",
) -> dict:
    response = test_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": (filename, content, "application/json")},
        data={"source_category": category, "description": "test evidence"},
        headers=csrf(test_client),
    )
    assert response.status_code == 200, response.text
    return response.json()["data"]


@pytest.fixture()
def lab_aes_candidate() -> dict:
    return aes_document()["candidates"][0]
