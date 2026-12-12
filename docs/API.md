# REST API

Base `/api`. JSON envelope: `{ "ok": true, "data": ..., "meta": ... }` or
`{ "ok": false, "error": { "code": ..., "message": ... } }`. Interactive docs:
`GET /api/docs`, schema `GET /api/openapi.json`, root `GET /api`. Auth via
HttpOnly session cookie; CSRF `X-CSRF-Token`. Roles enforced server-side.

## Authentication (`/api/auth`)

| Method | Path | Notes |
|--------|------|-------|
| GET | `/api/auth/csrf` | issue double-submit token |
| POST | `/api/auth/login` | `{username,password}` → session cookies + csrf |
| POST | `/api/auth/logout` | revoke session |
| GET | `/api/auth/me` | current user + permissions |
| PATCH | `/api/auth/profile` | update `full_name`,`email` (not role/active) |
| POST | `/api/auth/change-password` | revoke others + rotate session |

## Administration (`admin`)

`GET /api/users`, `POST /api/users`, `PATCH /api/users/{id}`,
`POST /api/users/{id}/reset-password`, `GET /api/audit?page&page_size&action&username&target_type`.
Detection rules: `GET /api/detection-rules`, `PATCH /api/detection-rules/{rule_key}`.
Scoring: `GET /api/settings/scoring`, `PUT /api/settings/scoring`,
`POST /api/settings/scoring/reset`,
`GET /api/investigations/{case}/detection-rules/test?rule_key=`.

## Investigations

`GET/POST /api/investigations`, `GET/PATCH /api/investigations/{case}`,
`POST /api/investigations/{case}/status`, `POST /api/investigations/{case}/archive`,
`GET /api/investigations/{case}/overview`, `GET /api/investigations/{case}/activity`.
`GET /api/investigations?page&page_size&search&status&severity&archived`.
Status values: created, evidence_imported, analysis_in_progress,
correlation_completed, report_generated, closed.

## Evidence

`GET/POST /api/investigations/{case}/evidence`, `GET/PATCH /api/evidence/{id}`,
`POST /api/evidence/{id}/verify`, `POST /api/evidence/{id}/acknowledge`,
`POST /api/evidence/{id}/archive`, `GET /api/evidence/{id}/preview`,
`GET /api/evidence/{id}/download`, `GET /api/evidence/{id}/custody`.
Upload `multipart`: `file`, `source_category`, `description`, `evidence_owner`,
`acquisition_timestamp`, `reference_sha256`, `synthetic`.
Categories: disk, memory, browser, wifi, router, firewall, aes, generic_json,
csv, text, archive.

## Custody

`GET /api/investigations/{case}/custody`, `.../custody/verify`,
`.../custody/export?format=json|csv`, `GET /api/evidence/{id}/custody`.

## Analysis pipeline

`POST /api/investigations/{case}/pipeline/run`
`{evidence_ids?, time_window_seconds, min_relationship_confidence, replace_existing}`.
`GET /api/investigations/{case}/result` (forenx.result.v1),
`.../artifacts`, `.../artifacts/{artifact_id}`, `.../artifacts/export`,
`.../relationships`, `.../timeline`, `.../timeline/export`, `.../findings`,
`.../findings/export`, `.../threat-score`, `.../correlation-matrix`.
`PATCH /api/timeline/{id}`, `PATCH /api/findings/{id}`.
`GET /api/investigations/{case}/artifacts/export?...` CSV.

## Hypotheses

`GET/POST /api/investigations/{case}/hypotheses`, `PATCH/DELETE /api/hypotheses/{id}`,
`POST/DELETE /api/hypotheses/{id}/evidence`.

## AES laboratory

`POST /api/investigations/{case}/aes/validate`
`{candidate_id, key, key_encoding, mode, iv, iv_encoding, padding, plaintext,
plaintext_encoding, ciphertext, ciphertext_encoding, evidence_id?, notes}`.
Returns `{validation, valid, masked_key, key_fingerprint, error, details}`.
`GET /api/investigations/{case}/aes`, `GET /api/aes/{validation_id}`.
**Keys are never stored or returned.** Both plaintext + ciphertext required.

## Reports

`POST /api/investigations/{case}/reports`
`{format: pdf|html|json|csv, include_full_timeline, selected_timeline_ids?,
conclusion?, recommendations?, limitations?}`,
`GET /api/investigations/{case}/reports`, `GET /api/reports/{id}`,
`GET /api/reports/{id}/download`. PDF cover + sections 1–19; SHA-256 recorded.

## Health & adapters

`GET /api/health`, `GET /api/adapters`, `GET /api/dashboard`.
Adapters report availability. An explicit pipeline run may invoke the fixed,
offline Volatility 3 Windows `pslist` and `netscan` plugins for memory images.
Raw disk images are not parsed; import prepared Autopsy/TSK output.
`recovers_real_credentials: false`.

## Errors

`401` unauthenticated, `403` forbidden/CSRF/read-only, `404` not found,
`409` conflict (closed/ownership), `415` unsupported evidence type,
`422` validation, `429` rate-limited login, `500` internal. See `docs/SECURITY.md`.
