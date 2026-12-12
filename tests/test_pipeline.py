"""Seven-stage pipeline tests on synthetic evidence."""

from __future__ import annotations

import json

from forenx.app import synthetic
from tests.conftest import create_case, csrf, upload_evidence

SYNTHETIC_DOCS = [
    ("memory.json", "memory", synthetic.memory_document),
    ("disk.json", "disk", synthetic.disk_document),
    ("browser.json", "browser", synthetic.browser_document),
    ("wifi.json", "wifi", synthetic.wifi_document),
    ("router.json", "router", synthetic.router_document),
    ("firewall.json", "firewall", synthetic.firewall_document),
    ("aes.json", "aes", synthetic.aes_document),
]


def _seed_multi_source(client, case_id: str) -> None:
    for filename, category, factory in SYNTHETIC_DOCS:
        upload_evidence(client, case_id, filename, json.dumps(factory()).encode(), category=category)


def _run(client, case_id: str):
    return client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": None, "time_window_seconds": 600,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(client),
    )


def test_pipeline_end_to_end(investigator_client):
    case_id = create_case(investigator_client)
    _seed_multi_source(investigator_client, case_id)

    response = _run(investigator_client, case_id)
    assert response.status_code == 200, response.text
    data = response.json()["data"]
    summary = data["summary"]
    assert summary["artifact_count"] > 10
    assert summary["finding_count"] > 0
    assert summary["relationship_count"] > 0
    assert summary["timeline_event_count"] > 0
    assert 0 <= summary["threat_score"] <= 100
    assert summary["threat_level"] in ("informational", "low", "medium", "high", "critical")
    assert summary["evidence_count"] == len(SYNTHETIC_DOCS)
    # no silent rule failures
    assert data["warnings"] == [] or all("failed" not in w for w in data["warnings"])

    # sub-resources
    for suffix in ("artifacts", "relationships", "timeline", "findings", "threat-score", "correlation-matrix", "result"):
        assert investigator_client.get(f"/api/investigations/{case_id}/{suffix}").status_code == 200

    # stage timings recorded
    stage_names = [stage["stage"] for stage in data["analysis_run"]["stages"]]
    assert any("stage1" in s or "input" in s.lower() for s in stage_names) or len(stage_names) >= 5


def test_pipeline_replaces_derived_and_retains_aes(investigator_client):
    case_id = create_case(investigator_client)
    _seed_multi_source(investigator_client, case_id)

    first = _run(investigator_client, case_id).json()["data"]["summary"]
    aes_first = len(investigator_client.get(f"/api/investigations/{case_id}/aes").json()["data"])
    second = _run(investigator_client, case_id).json()["data"]["summary"]
    aes_second = len(investigator_client.get(f"/api/investigations/{case_id}/aes").json()["data"])

    # derived artifacts/findings are replaced, not duplicated
    assert first["artifact_count"] == second["artifact_count"]
    assert first["finding_count"] == second["finding_count"]
    assert first["relationship_count"] == second["relationship_count"]
    # AES validations are deduplicated, not duplicated across reruns
    assert aes_first == aes_second


def test_findings_have_explanation_confidence_recommendation(investigator_client):
    case_id = create_case(investigator_client)
    _seed_multi_source(investigator_client, case_id)
    _run(investigator_client, case_id)
    findings = investigator_client.get(f"/api/investigations/{case_id}/findings").json()["data"]
    assert findings
    for finding in findings:
        assert finding["explanation"]
        assert finding["recommendation"]
        assert 0.0 <= finding["confidence"] <= 1.0
        assert finding["artifact_ids"]
        assert finding["rule_key"].startswith("FX-R")


def test_threat_score_is_explainable_not_proof(investigator_client):
    case_id = create_case(investigator_client)
    _seed_multi_source(investigator_client, case_id)
    _run(investigator_client, case_id)
    threat = investigator_client.get(f"/api/investigations/{case_id}/threat-score").json()["data"]
    assert threat["is_proof_of_compromise"] is False
    assert isinstance(threat["factors"], list) and threat["factors"]
    assert threat["limitations"]
    assert threat["weights"]
    for factor in threat["factors"]:
        assert factor["explanation"]


def test_evidence_selection_subset(investigator_client):
    case_id = create_case(investigator_client)
    _seed_multi_source(investigator_client, case_id)
    evidence = investigator_client.get(f"/api/investigations/{case_id}/evidence").json()["data"]
    chosen = [e["evidence_id"] for e in evidence if e["source_category"] == "memory"]
    response = investigator_client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": chosen, "time_window_seconds": 300,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(investigator_client),
    )
    assert response.status_code == 200
    summary = response.json()["data"]["summary"]
    assert summary["evidence_count"] == len(chosen)


def test_raw_windows_memory_image_runs_through_volatility_adapter(
    investigator_client, monkeypatch
):
    case_id = create_case(investigator_client)
    document = {
        "schema": "volatility3",
        "plugins": {
            "windows.pslist": [{"PID": 4, "PPID": 0, "ImageFileName": "System"}],
            "windows.netscan": [],
        },
    }
    monkeypatch.setattr(
        "forenx.app.pipeline.input_loader.analyze_windows_memory_image",
        lambda path, timeout: (document, []),
    )
    evidence = upload_evidence(
        investigator_client, case_id, "capture.raw", b"synthetic-memory-image", category="memory"
    )

    response = _run(investigator_client, case_id)

    assert response.status_code == 200, response.text
    assert response.json()["data"]["summary"]["artifact_count"] == 1
    evidence_after = investigator_client.get(
        f"/api/investigations/{case_id}/evidence"
    ).json()["data"]
    imported = next(item for item in evidence_after if item["evidence_id"] == evidence["evidence_id"])
    assert imported["analysis_state"] == "parsed"


def test_adapter_status_discloses_offline_memory_analysis(investigator_client):
    response = investigator_client.get("/api/adapters")

    assert response.status_code == 200
    data = response.json()["data"]
    memory_adapter = next(
        item for item in data["native_parsers"] if item["category"] == "memory"
    )
    assert "offline" in memory_adapter["name"]
    assert "raw_memory_analysis" in data["policy"]
    assert "raw_disk_analysis" in data["policy"]
