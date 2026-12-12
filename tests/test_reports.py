"""Report generation (PDF/HTML/JSON/CSV), integrity and security."""

from __future__ import annotations

import json

from forenx.app import synthetic
from tests.conftest import create_case, csrf, upload_evidence


def _prepare(client):
    case_id = create_case(client)
    upload_evidence(client, case_id, "memory.json", json.dumps(synthetic.memory_document()).encode(), category="memory")
    upload_evidence(client, case_id, "disk.json", json.dumps(synthetic.disk_document()).encode(), category="disk")
    client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": None, "time_window_seconds": 600,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(client),
    )
    return case_id


def test_pdf_report_generated_and_downloadable(investigator_client):
    case_id = _prepare(investigator_client)
    response = investigator_client.post(
        f"/api/investigations/{case_id}/reports",
        json={"format": "pdf", "include_full_timeline": True},
        headers=csrf(investigator_client),
    )
    assert response.status_code == 200, response.text
    report = response.json()["data"]
    assert report["format"] == "pdf"
    assert report["size_bytes"] > 0
    assert len(report["sha256"]) == 64

    download = investigator_client.get(f"/api/reports/{report['report_id']}/download")
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/pdf"
    assert download.content.startswith(b"%PDF")

    import hashlib
    assert hashlib.sha256(download.content).hexdigest() == report["sha256"]


def test_all_formats(investigator_client):
    case_id = _prepare(investigator_client)
    for fmt, marker in (("html", b"<html"), ("json", b"{"), ("csv", b"")):
        response = investigator_client.post(
            f"/api/investigations/{case_id}/reports", json={"format": fmt}, headers=csrf(investigator_client)
        )
        assert response.status_code == 200, response.text
        rid = response.json()["data"]["report_id"]
        download = investigator_client.get(f"/api/reports/{rid}/download")
        assert download.status_code == 200 and download.content
        if marker:
            assert download.content.lower().startswith(marker.lower()) or marker in download.content


def test_json_report_is_documented_result(investigator_client):
    case_id = _prepare(investigator_client)
    response = investigator_client.post(
        f"/api/investigations/{case_id}/reports", json={"format": "json"}, headers=csrf(investigator_client)
    )
    rid = response.json()["data"]["report_id"]
    download = investigator_client.get(f"/api/reports/{rid}/download")
    doc = json.loads(download.content)
    # no secret keys in the export
    text = download.content.decode()
    assert "00112233445566778899aabbccddeeff" not in text
    assert doc  # non-empty


def test_report_listing(investigator_client):
    case_id = _prepare(investigator_client)
    investigator_client.post(f"/api/investigations/{case_id}/reports", json={"format": "pdf"}, headers=csrf(investigator_client))
    listing = investigator_client.get(f"/api/investigations/{case_id}/reports").json()["data"]
    assert listing and listing[0]["format"] == "pdf"


def test_invalid_format_rejected(investigator_client):
    case_id = _prepare(investigator_client)
    response = investigator_client.post(
        f"/api/investigations/{case_id}/reports", json={"format": "docx"}, headers=csrf(investigator_client)
    )
    assert response.status_code == 422


def test_reviewer_cannot_generate_report(reviewer_client, investigator_client):
    case_id = _prepare(investigator_client)
    response = reviewer_client.post(
        f"/api/investigations/{case_id}/reports", json={"format": "pdf"}, headers=csrf(reviewer_client)
    )
    assert response.status_code == 403
