"""End-to-end smoke test used during development.

Runs against a throwaway SQLite database and storage directory so it never
touches the real workspace. Exercises bootstrap, authentication, the full
pipeline, evidence integrity, AES validation and report generation.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

BASE = Path(tempfile.mkdtemp(prefix="forenx-smoke-"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["FORENX_ENV"] = "development"
os.environ["FORENX_INSTANCE_DIR"] = str(BASE / "instance")
os.environ["FORENX_STORAGE_DIR"] = str(BASE / "storage")
os.environ["DATABASE_URL"] = "sqlite:///" + (BASE / "instance" / "smoke.db").as_posix()

from fastapi.testclient import TestClient  # noqa: E402

from forenx.app.main import app  # noqa: E402


def main() -> int:
    failures: list[str] = []

    with TestClient(app) as client:
        # --- authentication -------------------------------------------------
        csrf = client.get("/api/auth/csrf").json()["data"]["csrf_token"]
        headers = {"X-CSRF-Token": csrf}

        bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}, headers=headers)
        if bad.status_code != 401:
            failures.append(f"bad login expected 401, got {bad.status_code}")

        login = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "ForenX-Admin-2026"},
            headers=headers,
        )
        if login.status_code != 200:
            failures.append(f"admin login failed: {login.status_code} {login.text[:200]}")
            return report(failures)
        csrf = client.cookies.get("forenx_csrf")
        headers = {"X-CSRF-Token": csrf}

        me = client.get("/api/auth/me")
        if me.status_code != 200 or me.json()["data"]["user"]["role"] != "admin":
            failures.append("auth/me did not return the admin user")

        # --- dashboard / pages ---------------------------------------------
        for path in ("/api/dashboard", "/api/health", "/api/adapters", "/dashboard",
                     "/investigations", "/profile", "/admin/users", "/admin/audit", "/admin/rules"):
            response = client.get(path)
            if response.status_code != 200:
                failures.append(f"GET {path} -> {response.status_code}")

        # --- case + evidence ------------------------------------------------
        cases = client.get("/api/investigations").json()["data"]
        if not cases:
            failures.append("no seeded demo case")
            return report(failures)
        case_id = cases[0]["case_id"]

        detail = client.get(f"/api/investigations/{case_id}").json()["data"]
        if detail["evidence_count"] < 7:
            failures.append(f"expected >=7 seeded evidence sources, got {detail['evidence_count']}")

        evidence = client.get(f"/api/investigations/{case_id}/evidence").json()["data"]
        verified = [item for item in evidence if item["hash_status"] == "verified"]
        if len(verified) != len(evidence):
            failures.append(f"seeded evidence not all verified: {len(verified)}/{len(evidence)}")

        # --- pipeline -------------------------------------------------------
        run = client.post(
            f"/api/investigations/{case_id}/pipeline/run",
            json={"evidence_ids": None, "time_window_seconds": 600,
                  "min_relationship_confidence": 0.3, "replace_existing": True},
            headers=headers,
        )
        if run.status_code != 200:
            failures.append(f"pipeline run failed: {run.status_code} {run.text[:400]}")
            return report(failures)
        summary = run.json()["data"]["summary"]
        if summary["artifact_count"] < 10:
            failures.append(f"pipeline produced too few artifacts: {summary['artifact_count']}")
        if summary["finding_count"] < 1:
            failures.append("pipeline produced no findings")

        overview = client.get(f"/api/investigations/{case_id}/overview").json()["data"]
        if overview["stats"]["relationship_count"] < 1:
            failures.append("no relationships built")
        if not overview["latest_threat"]:
            failures.append("no threat score computed")

        for suffix in ("artifacts?page_size=5", "timeline", "findings",
                       "relationships", "correlation-matrix", "threat-score", "result"):
            response = client.get(f"/api/investigations/{case_id}/{suffix}")
            if response.status_code != 200:
                failures.append(f"GET {suffix} -> {response.status_code} {response.text[:160]}")

        # --- AES validation -------------------------------------------------
        # Use the artificial synthetic laboratory reference shipped with ForenX.
        from forenx.app.synthetic import aes_document

        lab_candidate = aes_document()["candidates"][0]
        aes = client.post(
            f"/api/investigations/{case_id}/aes/validate",
            json={
                "candidate_id": "SMOKE-001",
                "key": lab_candidate["key"],
                "key_encoding": lab_candidate["key_encoding"],
                "mode": lab_candidate["mode"],
                "iv": lab_candidate["iv"],
                "iv_encoding": lab_candidate["iv_encoding"],
                "padding": lab_candidate["padding"],
                "plaintext": lab_candidate["plaintext"],
                "plaintext_encoding": lab_candidate["plaintext_encoding"],
                "ciphertext": lab_candidate["ciphertext"],
                "ciphertext_encoding": lab_candidate["ciphertext_encoding"],
            },
            headers=headers,
        )
        if aes.status_code != 200:
            failures.append(f"AES validation failed: {aes.status_code} {aes.text[:300]}")
        elif not aes.json()["data"].get("valid"):
            failures.append("AES validation did not validate the lab key")
        else:
            body = aes.json()["data"]
            if body.get("key") or body.get("raw_key"):
                failures.append("AES response leaked key material")
            if not body.get("masked_key"):
                failures.append("AES response missing masked key")

        # --- custody --------------------------------------------------------
        custody = client.get(f"/api/investigations/{case_id}/custody/verify").json()["data"]
        if not custody["valid"]:
            failures.append(f"custody chain invalid: {custody.get('issues')}")

        # --- reports --------------------------------------------------------
        for fmt in ("pdf", "html", "json", "csv"):
            response = client.post(
                f"/api/investigations/{case_id}/reports",
                json={"format": fmt, "include_full_timeline": True},
                headers=headers,
            )
            if response.status_code != 200:
                failures.append(f"report {fmt} failed: {response.status_code} {response.text[:300]}")
                continue
            report_id = response.json()["data"]["report_id"]
            download = client.get(f"/api/reports/{report_id}/download")
            if download.status_code != 200 or not download.content:
                failures.append(f"report {fmt} download failed")

        # --- RBAC -----------------------------------------------------------
        reviewer_csrf = client.get("/api/auth/csrf").json()["data"]["csrf_token"]
        client.post("/api/auth/logout", headers={"X-CSRF-Token": client.cookies.get("forenx_csrf")})
        reviewer_csrf = client.get("/api/auth/csrf").json()["data"]["csrf_token"]
        reviewer_login = client.post(
            "/api/auth/login",
            json={"username": "reviewer", "password": "ForenX-Reviewer-2026"},
            headers={"X-CSRF-Token": reviewer_csrf},
        )
        if reviewer_login.status_code != 200:
            failures.append("reviewer login failed")
        else:
            reviewer_headers = {"X-CSRF-Token": client.cookies.get("forenx_csrf")}
            denied = client.post(
                f"/api/investigations/{case_id}/pipeline/run",
                json={"evidence_ids": None, "time_window_seconds": 300,
                      "min_relationship_confidence": 0.3, "replace_existing": True},
                headers=reviewer_headers,
            )
            if denied.status_code not in (403, 409):
                failures.append(f"reviewer write expected 403/409, got {denied.status_code}")
            admin_only = client.get("/api/users")
            if admin_only.status_code != 403:
                failures.append(f"reviewer /api/users expected 403, got {admin_only.status_code}")

        # --- CSRF -----------------------------------------------------------
        missing = client.post(f"/api/investigations/{case_id}/pipeline/run", json={})
        if missing.status_code != 403:
            failures.append(f"missing CSRF expected 403, got {missing.status_code}")

    return report(failures)


def report(failures: list[str]) -> int:
    if failures:
        print("\nSMOKE TEST FAILURES:")
        for failure in failures:
            print(" -", failure)
        return 1
    print("\nSMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(BASE, ignore_errors=True)
