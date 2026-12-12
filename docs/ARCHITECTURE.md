# Architecture

## Overview

ForenX is a FastAPI modular monolith with a SQLAlchemy persistence layer and a
vanilla-JS dark frontend. The same REST API powers the UI and integrations.

```
Client â”€â”€ HTTPS â”€â”€â–¶ FastAPI app
                      â”œâ”€â”€ security middleware (security headers + CSRF)
                      â”œâ”€â”€ RBAC dependencies (owner/admin/reviewer/closed)
                      â”œâ”€â”€ REST routers (/api/*)
                      â”œâ”€â”€ server-rendered pages (HTML5 shells)
                      â””â”€â”€ 7-stage pipeline (forensic analysis)
                           â””â”€â”€ persistence (SQLAlchemy; SQLite/PostgreSQL)
```

## Request security

- **Sessions:** opaque random token; only `SHA-256(token)` stored; HttpOnly,
  `SameSite=Lax` cookie (`Secure` when `FORENX_COOKIE_SECURE=1`); server-side
  expiry & revocation. No signed self-contained token.
- **CSRF:** double-submit cookie; `X-CSRF-Token` header required on all mutating
  `/api` requests; constant-time compare. `GET /api/auth/csrf` issues a token.
- **Passwords:** bcrypt rounds=12 over a SHA-256 pre-hash (defeats bcrypt's
  72-byte limit); no plaintext storage/logging; strength checks.
- **RBAC:** readable by any authenticated user; modifiable by owner or admin;
  reviewer read-only; closed cases immutable; admin-only user/audit/rule/
  scoring endpoints.
- **Security headers:** CSP `default-src 'self'` (no inline scripts; vendored
  libs), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`, `no-store`.
- **Audit:** every authn/authz event, case/evidence/finding/custody/rule change
  written to `audit_logs`.
- **Custody:** hash-chained `chain_of_custody`.
- **Upload safety:** extension allowlist, size limits, safe filename, no
  execution, ZIP slip protection + entry/size caps, generated storage names,
  path confinement, stored read-only.
- **Case isolation:** all queries scoped by `investigation_id`; cross-case
  evidence references rejected.

## The seven pipeline stages

Implemented in `forenx/app/pipeline/`. Originals are read-only; derived data is
replaced on rerun; AES validations deduped & retained.

1. **Input loading & validation** (`input_loader`) â€” JSON/CSV/TXT/LOG/ZIP;
   archive hardening; Windows memory images may invoke fixed offline
   Volatility `pslist`/`netscan` plugins; raw disk images require prepared
   output. Per-document warnings; CSV adapters; `InputDocument` Pydantic
   validation; unknown fields preserved.
2. **Schema mapping** (`schema_mapper`) â€” adapters for canonical `forenx.v1`,
   Volatility 3, Autopsy/TSK, browser, Wi-Fi, router, firewall, AES; original
   fields preserved in `raw`; secrets masked.
3. **Normalization** (`normalizer`) â€” stable artifact type vocabulary; naive
   **UTC** timestamps; original timestamp + timezone preserved; **Chrome/WebKit
   epoch + FILETIME** support; malformed timestamps â†’ null + warning (not
   invented); `timestamp_assumptions`; field-level provenance.
4. **Artifact extraction & enrichment** (`artifact_extractor`) â€” per-analyzer
   enrichment (disk/memory/browser/wifi/router/firewall/aes); suspicion
   reasons; secrets masked; source analyzer.
5. **Detection** (`detection_rules`, `detection_engine`) â€” configurable rules
   loaded from DB; finding drafts with severity/confidence/explanation/
   recommendation/contributing artifacts; rule failures isolated; dedupe.
6. **Correlation** (`artifact_linker`) â€” temporal (window), PIDâ†”process,
   downloadâ†’file, parentâ†’child, browserâ†’endpoint, firewallâ†”network,
   router-change correlation; confidence + explanation; NetworkX components.
7. **Persistence & result assembly** (`result_builder`, `orchestrator`) â€”
   replace derived; timeline; correlation matrix; `forenx.result.v1`; threat
   scoring (`threat_scoring`); analysis run with per-stage timing; custody +
   audit; integrity gating; atomic-ish transaction with rollback on failure.

### Built-in detection rules

`FX-R001â€¦FX-R012`, seeded idempotently (admin edits preserved): suspicious
process/persistence, encoded PowerShell, executable from temp/downloads,
suspicious parentâ†’child, PowerShellâ†’network, processâ†’network, router security
change, open Wi-Fi, firewall allow/deny anomaly, AES validated, exfiltration
volume, browser executable download/stored-credential reference. Rules are
indicators, **not verdicts**.

### Threat scoring

0â€“100 = Î£ weighted factors (artifact suspicion, rule severity, source
diversity, temporal correlation, network evidence, evidence integrity) âˆ’
uncertainty penalty. Weights persisted in `instance/scoring.json` (admin
tunable, validated 0â€“1). Levels: informational/low/medium/high/critical.
Always `is_proof_of_compromise: false`; limitations listed.

## Analyzers

`analyzers/{disk,memory,browser,wifi,router,firewall,aes}`. The pipeline may
run only the fixed offline Volatility Windows `pslist`/`netscan` plugins for
raw memory images; disk images require prepared Autopsy/TSK exports. AES uses
`cryptography`; key never retained; only masked + SHA-256 fingerprint.

## Data model

SQLAlchemy 2; `JSON` columns; naive UTC; originals preserved. Tables:

- **users**, **user_sessions** (`sessions`)
- **investigations** (case)
- **evidence_sources** (+ `storage_path`, sha256, reference, hash_status,
  acknowledged_mismatch, meta)
- **chain_of_custody** (seq, prev_hash, record_hash, payload)
- **artifacts**, **artifact_relationships**
- **detection_rules**, **detection_findings**, **threat_scores**
- **timeline_events**
- **hypotheses**, **hypothesis_evidence**
- **aes_validations** (masked + fingerprint only; no key)
- **reports**
- **audit_logs**, **analysis_runs**

See `forenx/app/models/`. Alembic in `alembic/`; `init_db()` for SQLite.

## Frontend

Server-rendered **HTML5 shells** (Jinja2); all data from REST via
`ForenX.api` (adds CSRF); **dark forensic UI**, neon-red accent, green/amber/
red status, responsive sidebar; **16 workspace tabs**; no fabricated stats;
**Chart.js** + **Cytoscape.js** + **Lucide** vendored under
`frontend/static/vendor`; CSP self-only. Pages require auth (session cookie).

## Reports

``forenx/app/reports/`. PDF (ReportLab) with **cover + sections 1â€“19**; HTML (Jinja2,
self-contained); JSON (`forenx.result.v1` + custody); CSV. SHA-256 recorded;
custody + audit; no secret key material. See `docs/API.md`.

## Testing

pytest. Fresh temp SQLite per test; seeded users + rules only; synthetic
evidence only. Covers auth, RBAC, hashing, integrity/mismatch, upload safety,
path traversal, custody tamper, pipeline, timeline, AES, reports, isolation,
masking. `scripts/smoke_test.py` end-to-end.

## Deployment

Uvicorn; Dockerfile + compose; non-root; volumes; `FORENX_ENV=production`; no
demo seeding; TLS reverse proxy; `alembic upgrade head`; health endpoint.
```

## PDF report sections (cover + 1â€“19)

Cover; 1 Investigation Context; 2 Objectives; 3 Evidence Inventory; 4 Chain of Custody; 5 Integrity Verification; 6 Methodology; 7 Tools and Versions; 8 Observations; 9 Artifact Analysis; 10 Timeline; 11 Correlation Matrix; 12 AES Laboratory Validation; 13 Detection Findings; 14 Hypotheses; 15 Threat Assessment; 16 Conclusion; 17 Limitations; 18 Recommendations; 19 Technical Annexes. See `forenx/app/reports/pdf_generator.py`.


