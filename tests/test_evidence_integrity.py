"""Evidence integrity, hash matching, mismatch acknowledgement and safe preview."""

from __future__ import annotations

import hashlib
import json

from forenx.app.database import SessionLocal
from forenx.app.models import EvidenceSource
from tests.conftest import create_case, csrf, upload_evidence

LAB_DOC = {"schema": "aes", "candidates": []}
RAW = json.dumps(LAB_DOC).encode()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_upload_computes_sha256_and_verifies(investigator_client):
    case_id = create_case(investigator_client)
    evidence = upload_evidence(investigator_client, case_id, "lab.json", RAW, category="aes")
    assert evidence["sha256"] == _sha256(RAW)
    assert evidence["size_bytes"] == len(RAW)
    assert evidence["hash_status"] in ("verified", "unverified")

    verify = investigator_client.post(
        f"/api/evidence/{evidence['evidence_id']}/verify",
        json={"reference_sha256": _sha256(RAW)},
        headers=csrf(investigator_client),
    )
    assert verify.status_code == 200
    assert verify.json()["data"]["result"] == "verified"
    assert verify.json()["data"]["hash_status"] == "verified"


def test_reference_hash_mismatch_flagged(investigator_client):
    case_id = create_case(investigator_client)
    wrong_reference = "0" * 64
    response = investigator_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("lab.json", RAW, "application/json")},
        data={"source_category": "aes", "reference_sha256": wrong_reference},
        headers=csrf(investigator_client),
    )
    assert response.status_code == 200
    evidence = response.json()["data"]
    assert evidence["hash_status"] == "mismatch"
    assert evidence["analysis_blocked"] is True


def test_tampered_storage_detected_on_verify(investigator_client):
    case_id = create_case(investigator_client)
    evidence = upload_evidence(investigator_client, case_id, "lab.json", RAW, category="aes")

    # tamper with the stored original on disk
    with SessionLocal() as db:
        record = db.query(EvidenceSource).filter(EvidenceSource.evidence_id == evidence["evidence_id"]).one()
        storage_path = record.storage_path
    from forenx.app.config import get_settings
    path = get_settings().evidence_dir / storage_path
    path.write_bytes(RAW + b"tampered")

    verify = investigator_client.post(f"/api/evidence/{evidence['evidence_id']}/verify", json={}, headers=csrf(investigator_client))
    assert verify.status_code == 200
    body = verify.json()["data"]
    # stored file no longer matches the import hash
    assert body["result"] in ("vault_mismatch", "mismatch")
    assert body["hash_status"] == "mismatch"


def test_mismatch_blocks_analysis_until_acknowledged(investigator_client):
    case_id = create_case(investigator_client)
    response = investigator_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("lab.json", RAW, "application/json")},
        data={"source_category": "aes", "reference_sha256": "1" * 64},
        headers=csrf(investigator_client),
    )
    evidence_id = response.json()["data"]["evidence_id"]

    run = investigator_client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": [evidence_id], "time_window_seconds": 300,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(investigator_client),
    )
    # unacknowledged mismatch blocks analysis
    assert run.status_code in (409, 422)

    ack = investigator_client.post(
        f"/api/evidence/{evidence_id}/acknowledge",
        json={"note": "Mismatch reviewed; known laboratory variation."},
        headers=csrf(investigator_client),
    )
    assert ack.status_code == 200


def test_path_traversal_in_filename_blocked(investigator_client):
    case_id = create_case(investigator_client)
    response = investigator_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("../../../etc/passwd.json", b"{}", "application/json")},
        data={"source_category": "aes"},
        headers=csrf(investigator_client),
    )
    # Either rejected, or stored under a safe generated name (never the traversal path)
    assert response.status_code in (200, 422, 400)
    if response.status_code == 200:
        evidence = response.json()["data"]
        assert ".." not in evidence["original_filename"] or "/" not in evidence["original_filename"]
        with SessionLocal() as db:
            record = db.query(EvidenceSource).filter(EvidenceSource.evidence_id == evidence["evidence_id"]).one()
            assert ".." not in record.storage_path
            assert not record.storage_path.startswith("/")


def test_upload_extension_allowlist(investigator_client):
    case_id = create_case(investigator_client)
    response = investigator_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("evil.exe", b"MZ", "application/octet-stream")},
        data={"source_category": "aes"},
        headers=csrf(investigator_client),
    )
    assert response.status_code in (415, 422)


def test_preview_is_read_only_and_masks_secrets(investigator_client):
    case_id = create_case(investigator_client)
    secret_doc = json.dumps({"schema": "aes", "key": "00112233445566778899aabbccddeeff",
                             "password": "supersecret", "nested": {"api_key": "AKIAREALKEY1234"}}).encode()
    evidence = upload_evidence(investigator_client, case_id, "secret.json", secret_doc, category="aes")
    preview = investigator_client.get(f"/api/evidence/{evidence['evidence_id']}/preview")
    assert preview.status_code == 200
    body = preview.text
    assert "supersecret" not in body
    # original file untouched
    assert investigator_client.get(f"/api/evidence/{evidence['evidence_id']}/download").status_code == 200
