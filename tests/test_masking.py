"""Secret masking and key non-disclosure."""

from __future__ import annotations

import json

from forenx.app import synthetic
from forenx.app.utils.jsonutil import mask_mapping, mask_secret
from tests.conftest import create_case, csrf, upload_evidence

LAB_KEY = "00112233445566778899aabbccddeeff"


def test_mask_secret_never_returns_full_value():
    assert mask_secret(LAB_KEY) != LAB_KEY
    assert mask_secret("abc") == "****"
    assert mask_secret(None) == "—"
    assert len(mask_secret(LAB_KEY)) < len(LAB_KEY)


def test_mask_mapping_masks_sensitive_keys():
    masked = mask_mapping({
        "password": "hunter2secret",
        "api_key": "AKIA1234567890",
        "nested": {"token": "tok_secret_value", "harmless": "ok"},
        "list": [{"secret": "s", "name": "n"}],
    })
    assert masked["password"] != "hunter2secret"
    assert masked["api_key"] != "AKIA1234567890"
    assert masked["nested"]["token"] != "tok_secret_value"
    assert masked["nested"]["harmless"] == "ok"
    assert masked["list"][0]["name"] == "n"


def test_evidence_preview_masks_secrets(investigator_client):
    case_id = create_case(investigator_client)
    doc = json.dumps({
        "schema": "aes",
        "key": LAB_KEY,
        "password": "should-not-leak",
        "nested": {"api_key": "LEAKME1234567890"},
    }).encode()
    evidence = upload_evidence(investigator_client, case_id, "secret.json", doc, category="aes")
    preview = investigator_client.get(f"/api/evidence/{evidence['evidence_id']}/preview").text
    assert "should-not-leak" not in preview
    assert "LEAKME1234567890" not in preview


def test_result_export_contains_no_raw_key(investigator_client):
    case_id = create_case(investigator_client)
    upload_evidence(investigator_client, case_id, "aes.json", json.dumps(synthetic.aes_document()).encode(), category="aes")
    investigator_client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": None, "time_window_seconds": 300,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(investigator_client),
    )
    result = investigator_client.get(f"/api/investigations/{case_id}/result").text
    assert LAB_KEY not in result
    # the public lab key from synthetic data must not appear in full
    assert "00112233445566778899aabbccddeeff" not in result
