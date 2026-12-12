"""Case isolation: no cross-case leakage of evidence, artifacts, findings or custody."""

from __future__ import annotations

import json

from forenx.app import synthetic
from tests.conftest import create_case, csrf, upload_evidence

RAW = json.dumps(synthetic.memory_document()).encode()


def _two_cases(client):
    case_a = create_case(client, name="Case Alpha")
    case_b = create_case(client, name="Case Beta")
    ev_a = upload_evidence(client, case_a, "memory.json", RAW, category="memory")
    return case_a, case_b, ev_a


def test_artifacts_findings_scoped_to_case(investigator_client):
    case_a, case_b, _ = _two_cases(investigator_client)
    investigator_client.post(
        f"/api/investigations/{case_a}/pipeline/run",
        json={"evidence_ids": None, "time_window_seconds": 300,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(investigator_client),
    )
    a_artifacts = investigator_client.get(f"/api/investigations/{case_a}/artifacts?page_size=500").json()["data"]
    b_artifacts = investigator_client.get(f"/api/investigations/{case_b}/artifacts?page_size=500").json()["data"]
    assert a_artifacts
    assert b_artifacts == []
    result = investigator_client.get(f"/api/investigations/{case_a}/result").json()["data"]
    assert all(a["case_id"] == case_a for a in result["artifacts"])


def test_cannot_reference_other_cases_evidence(investigator_client):
    case_a, case_b, ev_a = _two_cases(investigator_client)
    # evidence list of B does not contain A's evidence
    b_evidence = investigator_client.get(f"/api/investigations/{case_b}/evidence").json()["data"]
    assert all(item["evidence_id"] != ev_a["evidence_id"] for item in b_evidence)
    # cannot run B pipeline against A's evidence id
    run = investigator_client.post(
        f"/api/investigations/{case_b}/pipeline/run",
        json={"evidence_ids": [ev_a["evidence_id"]], "time_window_seconds": 300,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(investigator_client),
    )
    assert run.status_code in (404, 422)


def test_custody_scoped_to_case(investigator_client):
    case_a, case_b, _ = _two_cases(investigator_client)
    a_custody = investigator_client.get(f"/api/investigations/{case_a}/custody").json()["data"]
    b_custody = investigator_client.get(f"/api/investigations/{case_b}/custody").json()["data"]
    a_evidence_ids = {r["evidence_id"] for r in a_custody if r["evidence_id"]}
    b_evidence_ids = {r["evidence_id"] for r in b_custody if r["evidence_id"]}
    assert not (a_evidence_ids & b_evidence_ids)
    # seq numbering restarts per case
    assert b_custody[0]["seq"] == 1


def test_all_authenticated_can_read_all_cases(admin_client, reviewer_client, investigator_client):
    case_id = create_case(investigator_client, name="Shared read")
    assert reviewer_client.get(f"/api/investigations/{case_id}").status_code == 200
    assert admin_client.get(f"/api/investigations/{case_id}").status_code == 200
