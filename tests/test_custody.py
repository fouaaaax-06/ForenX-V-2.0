"""Custody chain-of-custody tamper evidence tests."""

from __future__ import annotations

import json

from forenx.app.database import SessionLocal
from forenx.app.models import ChainOfCustody
from tests.conftest import create_case, csrf, upload_evidence

RAW = json.dumps({"schema": "aes", "candidates": []}).encode()


def test_custody_chain_valid_and_exportable(investigator_client):
    case_id = create_case(investigator_client)
    upload_evidence(investigator_client, case_id, "lab.json", RAW, category="aes")

    records = investigator_client.get(f"/api/investigations/{case_id}/custody").json()["data"]
    assert records
    seqs = [r["seq"] for r in records]
    assert seqs == sorted(seqs) and seqs[0] == 1
    # hash chaining
    for previous, current in zip(records, records[1:]):
        assert current["prev_hash"] == previous["record_hash"]

    verify = investigator_client.get(f"/api/investigations/{case_id}/custody/verify").json()["data"]
    assert verify["valid"] is True
    assert verify["record_count"] == len(records)

    for fmt in ("json", "csv"):
        export = investigator_client.get(f"/api/investigations/{case_id}/custody/export?format={fmt}")
        assert export.status_code == 200
        assert export.content


def test_custody_detects_tampering(investigator_client):
    case_id = create_case(investigator_client)
    upload_evidence(investigator_client, case_id, "lab.json", RAW, category="aes")

    assert investigator_client.get(f"/api/investigations/{case_id}/custody/verify").json()["data"]["valid"] is True

    # tamper directly with the database record
    with SessionLocal() as db:
        target = db.query(ChainOfCustody).order_by(ChainOfCustody.id.asc()).first()
        target.description = "FORGED custody entry"
        db.commit()

    verify = investigator_client.get(f"/api/investigations/{case_id}/custody/verify").json()["data"]
    assert verify["valid"] is False
    assert verify["issues"]
