# ForenX — Digital Forensics & Incident Investigation Platform

ForenX is a modular, explainable digital forensics and incident investigation
platform for a Master 2 Cybersecurity laboratory. It ingests prepared
disk/memory/browser/Wi-Fi/router/firewall artifacts and controlled AES
laboratory references, normalizes them with full provenance, builds a
time-ordered UTC timeline, correlates artifacts into a relationship graph,
applies configurable detection rules, computes an **explainable** threat score,
tracks competing hypotheses against evidence, maintains a tamper-evident chain
of custody, and produces PDF/HTML/JSON/CSV forensic reports.

> **Findings are investigative aids, not proof of compromise.** A threat score
> is a prioritisation aid. Corroborate every finding with independent evidence.

---

## What ForenX deliberately does NOT do

- It **never executes uploaded files**.
- It **never connects to endpoints or URLs extracted from artifacts**.
- It **never recovers real credentials, keys, passwords or secrets**; sensitive
  values are masked and only a SHA-256 fingerprint is retained.
- It does not execute uploaded files. Windows memory images can be read by
  Volatility 3 using fixed, offline `pslist`/`netscan` plugins during an
  explicit pipeline run. Raw disk images are retained for custody; analyze
  them in Autopsy/TSK and import prepared output.
- **AES validation is controlled**: a candidate key is checked **only** against
  investigator-supplied *artificial laboratory* plaintext/ciphertext. Keys are
  never stored; only a masked value + SHA-256 fingerprint is kept.
- It is **not** a replacement for a validated forensic toolchain; results must
  be reviewed by a qualified investigator.

See [docs/SECURITY.md](docs/SECURITY.md).

---

## Stack

| Layer | Technology |
|-------|------------|
| Backend | Python 3.12+, FastAPI, Pydantic 2, SQLAlchemy 2, Alembic, Uvicorn |
| Database | SQLite (default) or PostgreSQL |
| Analysis | pandas, NetworkX, cryptography; ReportLab; Jinja2 |
| Frontend | HTML5, CSS3, vanilla ES6+; **vendored** Chart.js 4.4.4, Cytoscape.js 3.30.2, Lucide 0.468.0 (no CDN; CSP `default-src 'self'`) |
| Tests | pytest, httpx/FastAPI TestClient |

---

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   POSIX: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env            # edit secrets for any real deployment

python run.py                   # http://127.0.0.1:8000
```

- Workspace: <http://127.0.0.1:8000/>
- API docs (Swagger): <http://127.0.0.1:8000/api/docs>
- Health: `GET /api/health` · Adapters: `GET /api/adapters`

### Demo accounts (non-production only)

Startup seeds these laboratory accounts **and** a synthetic demo case when
`FORENX_ENV != production`. **Change them before any real use.**

| Role | Username | Password |
|------|----------|----------|
| Administrator | `admin` | `ForenX-Admin-2026` |
| Investigator | `investigator` | `ForenX-Investigator-2026` |
| Reviewer (read-only) | `reviewer` | `ForenX-Reviewer-2026` |

Synthetic evidence lives in [`evidence/synthetic/`](evidence/synthetic/) —
everything there is artificial. See
[evidence/synthetic/README_SYNTHETIC_DATA.md](evidence/synthetic/README_SYNTHETIC_DATA.md).

### Database migrations (Alembic)

```bash
alembic upgrade head        # apply migrations
alembic stamp head          # mark an existing create_all database as current
```

SQLite development databases are created automatically; Alembic is provided for
managed/PostgreSQL environments. See [docs/INSTALLATION.md](docs/INSTALLATION.md).

### Docker

```bash
docker compose build
docker compose up -d        # http://127.0.0.1:8000
```

In production mode no demo accounts are seeded. See
[docs/INSTALLATION.md](docs/INSTALLATION.md#production).

### Tests

```bash
python -m pytest -q
```

The suite covers authentication, RBAC, password hashing, evidence
integrity/mismatch, upload safety, path-traversal protection, custody-chain
tamper evidence, the full pipeline, timeline normalization, AES validation,
reports, case isolation and secret masking. A standalone end-to-end smoke test
also exists: `python scripts/smoke_test.py`.

---

## Core concepts

- **Investigation (case).** Isolated by `case_id`. Everything (evidence,
  artifacts, relationships, findings, timeline, custody, hypotheses, reports)
  is scoped to a single case. All authenticated users can **read** any case;
  only the **owner** or an **admin** can **modify**; **closed** cases block
  modification. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Evidence source.** An immutable stored original + SHA-256 + metadata.
  Integrity is re-verified; a mismatch blocks analysis until explicitly
  acknowledged with justification.
- **Artifact.** A normalized forensic event/fact extracted from evidence, with
  **provenance** (source evidence, analyzer, original timestamp, raw fields)
  and a normalized **naive-UTC** timestamp. Original timestamps are preserved.
- **Relationship.** An evidence-supported, confidence-scored link between two
  artifacts (temporal, PID, download-execution, …).
- **Detection finding.** A rule match with rule id, severity, confidence,
  explanation, contributing artifacts and recommended next steps.
- **Threat score.** 0–100, explainable: per-factor contributions, positive /
  negative evidence, weights, limitations, confidence. Not proof.
- **Hypothesis.** Competing explanation linked to supporting/contradicting
  artifacts/findings.
- **Chain of custody.** Hash-chained, sequenced records; tampering invalidates
  verification. CSV/JSON export.
- **AES validation.** Laboratory candidate-key check; key never stored.
- **Report.** PDF (sections 1–19 + cover), HTML, JSON, CSV; SHA-256 recorded.

### The seven pipeline stages

1. Input loading & validation
2. Schema mapping
3. Normalization
4. Artifact extraction & enrichment
5. Detection (configurable rules)
6. Correlation / relationship linking
7. Persistence + timeline + result assembly + threat scoring

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Sixteen workspace tabs

Overview · Evidence · Custody · Pipeline · Artifacts · Timeline · Relationships
(graph) · Correlation matrix · Findings · Threat score · Hypotheses · AES lab ·
Reports · Activity · Case notes · Export. See
[docs/USER_GUIDE.md](docs/USER_GUIDE.md).

---

## Documentation

- [docs/INSTALLATION.md](docs/INSTALLATION.md) — install, configure, migrate, deploy
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — investigating a case end to end
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — modules, data model, pipeline, security
- [docs/API.md](docs/API.md) — REST API reference
- [docs/SECURITY.md](docs/SECURITY.md) — security posture and limitations

## Project layout

```
run.py                      entry point
forenx/app/
  main.py                   app factory, middleware, error handling, lifespan
  config.py                 settings (env), secret key
  database.py               engine, SQLite pragmas, session
  security/                 passwords, sessions, csrf, deps (RBAC)
  models/                   SQLAlchemy models
  schemas/                  Pydantic v2 schemas
  analyzers/                disk, memory, browser, wifi, router, firewall, aes, common
  pipeline/                 7-stage pipeline + detection + threat scoring
  services/                 evidence, custody, analysis, report, audit, dashboard, config
  reports/                  PDF / HTML / JSON / CSV generators
  api/                      REST routers + server-rendered pages
  seed.py                   idempotent seeding
  synthetic.py              synthetic dataset generator
forenx/frontend/
  templates/                HTML5 shells (dark forensic UI)
  static/{css,js,vendor}/   CSS3, ES6, vendored Chart.js/Cytoscape/Lucide
evidence/synthetic/         artificial laboratory dataset
tests/                      pytest suite
alembic/                    migrations
docs/                       documentation
```

## Disclaimer

ForenX is an **academic research and training** tool. Findings are investigative
aids. It is not a validated digital-forensic product and must not be used as the
sole basis for legal, employment or compliance decisions. Use only on data you
are authorised to examine. Synthetic datasets are artificial.
