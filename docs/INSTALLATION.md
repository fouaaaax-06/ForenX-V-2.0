# Installation

ForenX runs on **Python 3.12+** (developed/tested on 3.15). No external
forensic tools are required; frontend libraries are vendored locally.

## 1. Install

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# POSIX:               source .venv/bin/activate

pip install -r requirements.txt
```

## 2. Configure

```bash
cp .env.example .env
```

Key environment variables (see `.env.example` for all):

| Variable | Default | Purpose |
|----------|---------|---------|
| `FORENX_ENV` | `development` | `production` disables demo seeding & extra checks |
| `FORENX_SECRET_KEY` | generated `instance/secret.key` | session signing key; **set in production** |
| `DATABASE_URL` | `sqlite:///instance/forenx.db` | SQLite or `postgresql+psycopg://user:pass@host/db` |
| `FORENX_INSTANCE_DIR` | `instance` | DB + secret + scoring config |
| `FORENX_STORAGE_DIR` | `storage` | evidence vault, reports, exports, tmp |
| `FORENX_SESSION_TTL_HOURS` | `8` | session lifetime |
| `FORENX_MAX_UPLOAD_BYTES` | `52428800` | per-file upload limit |
| `FORENX_MAX_ARCHIVE_BYTES` | `209715200` | total archive size limit |
| `FORENX_VOLATILITY_TIMEOUT_SECONDS` | `600` | timeout per offline Volatility plugin run |
| `FORENX_DEFAULT_TIMEZONE` | `UTC` | tz applied to naive timestamps (recorded) |
| `FORENX_COOKIE_SECURE` | `0` | `1` for HTTPS `Secure` cookies |
| `FORENX_ADMIN_PASSWORD` / `FORENX_INVESTIGATOR_PASSWORD` / `FORENX_REVIEWER_PASSWORD` | lab defaults | seed passwords (non-production) |

Secrets are never logged. In development a random key is written to
`instance/secret.key` (mode 0600) on first start.

Volatility 3 is optional and must be installed in the same Python environment
as ForenX. Windows memory analysis uses only offline `windows.pslist` and
`windows.netscan` plugins; required symbol files must already be cached. Raw
disk images are not processed by the app: use Autopsy or The Sleuth Kit
separately, then import a prepared CSV/JSON export.

## 3. Database

**SQLite** works out of the box. `init_db()` creates tables on startup; SQLite
`PRAGMA foreign_keys=ON` and `journal_mode=WAL` are applied.

**PostgreSQL:**

```bash
DATABASE_URL=postgresql+psycopg://forenx:forenx@localhost:5432/forenx
pip install "psycopg[binary]"
```

**Alembic migrations** (recommended for managed databases):

```bash
alembic upgrade head     # apply migrations on an empty database
alembic stamp head       # mark an existing create_all database as current
alembic revision -m "..." --autogenerate
```

## 4. Run

```bash
python run.py                 # http://127.0.0.1:8000
python run.py --host 0.0.0.0 --port 8080 --reload
# or:
uvicorn forenx.app.main:app --host 0.0.0.0 --port 8000 --workers 2
```

Generate the synthetic dataset manually: `python -m forenx.app.synthetic`.
Run seeding manually: `python -m forenx.app.seed` (`FORENX_SEED_DEMO=0` to skip
the demo case).

## Production

```bash
export FORENX_ENV=production
export FORENX_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(48))")
export FORENX_COOKIE_SECURE=1
export DATABASE_URL=postgresql+psycopg://...
# do NOT seed demo accounts in production. Create an admin explicitly.
```

When `FORENX_ENV=production`, startup seeds only built-in detection rules — no
demo users and no synthetic case. Create the first administrator with a small
one-off script using `forenx.app.security.passwords.hash_password`, or use a
controlled migration. Serve behind a TLS-terminating reverse proxy and run
`alembic upgrade head` before starting.

### Create a production admin (one-off)

```python
from forenx.app.database import SessionLocal, init_db
from forenx.app.models import User
from forenx.app.security.passwords import hash_password

init_db()
with SessionLocal() as db:
    db.add(User(username="admin", email="admin@example.org", full_name="Admin",
                password_hash=hash_password("CHANGE-ME-strong-passphrase"),
                role="admin", is_active=True))
    db.commit()
```

## Docker

```bash
docker compose build
docker compose up -d
```

State is persisted in `forenx-instance` / `forenx-storage` volumes. The
container runs as a non-root user and exposes `GET /api/health`. See
`docker-compose.yml`. Production mode is set in the image.

## Verify

```bash
python -m pytest -q          # full suite
python scripts/smoke_test.py # end-to-end smoke test (throwaway DB)
```

`GET /api/health`, `GET /api/adapters`, `GET /api/openapi.json`.
