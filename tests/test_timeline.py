"""Timeline normalization, ordering, filtering and report selection."""

from __future__ import annotations

import json

from forenx.app import synthetic
from tests.conftest import create_case, csrf, upload_evidence


def _seed(client, case_id):
    for filename, category, factory in (
        ("memory.json", "memory", synthetic.memory_document),
        ("disk.json", "disk", synthetic.disk_document),
        ("browser.json", "browser", synthetic.browser_document),
        ("firewall.json", "firewall", synthetic.firewall_document),
    ):
        upload_evidence(client, case_id, filename, json.dumps(factory()).encode(), category=category)
    client.post(
        f"/api/investigations/{case_id}/pipeline/run",
        json={"evidence_ids": None, "time_window_seconds": 600,
              "min_relationship_confidence": 0.3, "replace_existing": True},
        headers=csrf(client),
    )


def test_timeline_is_sorted_utc_and_preserves_original(investigator_client):
    case_id = create_case(investigator_client)
    _seed(investigator_client, case_id)
    events = investigator_client.get(f"/api/investigations/{case_id}/timeline").json()["data"]
    assert events
    times = [e["event_time"] for e in events if e["event_time"]]
    assert times == sorted(times)  # ISO UTC sorts chronologically
    # original timestamp preserved
    assert any(e.get("original_timestamp") for e in events)


def test_timeline_filters_and_search(investigator_client):
    case_id = create_case(investigator_client)
    _seed(investigator_client, case_id)
    base = f"/api/investigations/{case_id}/timeline"
    assert investigator_client.get(base + "?severity=critical").status_code == 200
    assert investigator_client.get(base + "?source=memory").status_code == 200
    assert investigator_client.get(base + "?artifact_type=process").status_code == 200
    assert investigator_client.get(base + "?start=2020-01-01T00:00:00Z&end=2030-01-01T00:00:00Z").status_code == 200
    assert investigator_client.get(base + "?search=powershell").status_code == 200
    # invalid timestamp rejected
    assert investigator_client.get(base + "?start=not-a-date").status_code == 422


def test_timeline_selection_for_report(investigator_client):
    case_id = create_case(investigator_client)
    _seed(investigator_client, case_id)
    events = investigator_client.get(f"/api/investigations/{case_id}/timeline").json()["data"]
    assert events
    event_id = events[0]["id"]
    response = investigator_client.patch(
        f"/api/timeline/{event_id}",
        json={"selected_for_report": True, "investigator_note": "key event"},
        headers=csrf(investigator_client),
    )
    assert response.status_code == 200
    assert response.json()["data"]["selected_for_report"] is True
    selected = investigator_client.get(f"/api/investigations/{case_id}/timeline?selected=true").json()["data"]
    assert any(e["id"] == event_id for e in selected)


def test_timeline_export_csv(investigator_client):
    case_id = create_case(investigator_client)
    _seed(investigator_client, case_id)
    export = investigator_client.get(f"/api/investigations/{case_id}/timeline/export")
    assert export.status_code == 200
    assert export.headers["content-type"].startswith("text/csv")
    assert b"time_utc" in export.content
