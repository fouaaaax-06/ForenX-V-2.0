"""Controlled AES laboratory validation tests."""

from __future__ import annotations

from tests.conftest import create_case, csrf

LAB_KEY = "00112233445566778899aabbccddeeff"


def test_aes_valid_lab_key(investigator_client, lab_aes_candidate):
    case_id = create_case(investigator_client)
    body = {
        "candidate_id": "PYTEST-001",
        "key": lab_aes_candidate["key"],
        "key_encoding": lab_aes_candidate["key_encoding"],
        "mode": lab_aes_candidate["mode"],
        "iv": lab_aes_candidate["iv"],
        "iv_encoding": lab_aes_candidate["iv_encoding"],
        "padding": lab_aes_candidate["padding"],
        "plaintext": lab_aes_candidate["plaintext"],
        "plaintext_encoding": lab_aes_candidate["plaintext_encoding"],
        "ciphertext": lab_aes_candidate["ciphertext"],
        "ciphertext_encoding": lab_aes_candidate["ciphertext_encoding"],
    }
    response = investigator_client.post(f"/api/investigations/{case_id}/aes/validate", json=body, headers=csrf(investigator_client))
    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert data["valid"] is True
    assert data["validation"]["validation_result"] == "valid"
    assert data["validation"]["key_length"] == 128
    assert data["masked_key"]
    assert data["key_fingerprint"]
    # key material is never returned or stored
    serialized = response.text
    assert lab_aes_candidate["key"] not in serialized
    assert data["masked_key"] != lab_aes_candidate["key"]


def test_aes_wrong_key_invalid(investigator_client, lab_aes_candidate):
    case_id = create_case(investigator_client)
    body = {
        "candidate_id": "PYTEST-002",
        "key": "ff" * 16,  # valid length, wrong key
        "key_encoding": "hex",
        "mode": lab_aes_candidate["mode"],
        "iv": lab_aes_candidate["iv"],
        "iv_encoding": "hex",
        "padding": "PKCS7",
        "plaintext": lab_aes_candidate["plaintext"],
        "plaintext_encoding": "utf8",
        "ciphertext": lab_aes_candidate["ciphertext"],
        "ciphertext_encoding": "hex",
    }
    response = investigator_client.post(f"/api/investigations/{case_id}/aes/validate", json=body, headers=csrf(investigator_client))
    assert response.status_code == 200
    assert response.json()["data"]["valid"] is False


def test_aes_requires_both_plaintext_and_ciphertext(investigator_client):
    case_id = create_case(investigator_client)
    body = {
        "candidate_id": "PYTEST-003",
        "key": LAB_KEY,
        "key_encoding": "hex",
        "mode": "CBC",
        "iv": "0f0e0d0c0b0a09080706050403020100",
        "iv_encoding": "hex",
        "padding": "PKCS7",
        "plaintext": "only plaintext, no ciphertext",
        "plaintext_encoding": "utf8",
    }
    response = investigator_client.post(f"/api/investigations/{case_id}/aes/validate", json=body, headers=csrf(investigator_client))
    assert response.status_code == 200
    assert response.json()["data"]["valid"] is False


def test_aes_rejects_bad_key_length(investigator_client, lab_aes_candidate):
    case_id = create_case(investigator_client)
    body = {
        "candidate_id": "PYTEST-004",
        "key": "abcd",  # 2 bytes
        "key_encoding": "hex",
        "mode": "CBC",
        "iv": lab_aes_candidate["iv"],
        "iv_encoding": "hex",
        "padding": "PKCS7",
        "plaintext": lab_aes_candidate["plaintext"],
        "plaintext_encoding": "utf8",
        "ciphertext": lab_aes_candidate["ciphertext"],
        "ciphertext_encoding": "hex",
    }
    response = investigator_client.post(f"/api/investigations/{case_id}/aes/validate", json=body, headers=csrf(investigator_client))
    assert response.status_code == 200
    assert response.json()["data"]["valid"] is False


def test_aes_key_never_persisted(investigator_client, lab_aes_candidate):
    case_id = create_case(investigator_client)
    body = {
        "candidate_id": "PYTEST-005",
        "key": lab_aes_candidate["key"],
        "key_encoding": "hex",
        "mode": "CBC",
        "iv": lab_aes_candidate["iv"],
        "iv_encoding": "hex",
        "padding": "PKCS7",
        "plaintext": lab_aes_candidate["plaintext"],
        "plaintext_encoding": "utf8",
        "ciphertext": lab_aes_candidate["ciphertext"],
        "ciphertext_encoding": "hex",
    }
    investigator_client.post(f"/api/investigations/{case_id}/aes/validate", json=body, headers=csrf(investigator_client))
    listed = investigator_client.get(f"/api/investigations/{case_id}/aes").json()["data"]
    serialized = investigator_client.get(f"/api/investigations/{case_id}/aes").text
    assert lab_aes_candidate["key"] not in serialized
    for item in listed:
        assert "key" not in item or item.get("key") in (None, "")
        assert item["masked_key"] != lab_aes_candidate["key"]
