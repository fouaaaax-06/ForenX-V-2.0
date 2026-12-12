"""Application configuration.

Secrets are never logged. In development, if no secret key is supplied, a
random key is generated once and stored in ``instance/secret.key`` so that
sessions survive restarts.
"""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parents[2]
load_dotenv(ROOT_DIR / ".env")


class Settings:
    def __init__(self) -> None:
        self.app_name = "ForenX"
        self.tagline = "Every trace tells a story."
        self.version = "1.0.0"
        self.environment = os.getenv("FORENX_ENV", "development").strip().lower()
        self.is_testing = self.environment == "testing"

        self.root_dir = ROOT_DIR
        self.instance_dir = self._path("FORENX_INSTANCE_DIR", ROOT_DIR / "instance")
        self.storage_dir = self._path("FORENX_STORAGE_DIR", ROOT_DIR / "storage")
        self.evidence_dir = self.storage_dir / "evidence"
        self.report_dir = self.storage_dir / "reports"
        self.export_dir = self.storage_dir / "exports"
        self.tmp_dir = self.storage_dir / "tmp"

        for directory in (
            self.instance_dir,
            self.storage_dir,
            self.evidence_dir,
            self.report_dir,
            self.export_dir,
            self.tmp_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

        self.database_url = os.getenv("DATABASE_URL") or (
            "sqlite:///" + (self.instance_dir / "forenx.db").as_posix()
        )

        self.session_cookie = "forenx_session"
        self.csrf_cookie = "forenx_csrf"
        self.session_ttl_hours = int(os.getenv("FORENX_SESSION_TTL_HOURS", "8"))
        self.cookie_secure = os.getenv("FORENX_COOKIE_SECURE", "0") == "1"
        self.cookie_samesite = "lax"

        self.max_upload_bytes = int(os.getenv("FORENX_MAX_UPLOAD_BYTES", str(50 * 1024 * 1024)))
        self.max_archive_bytes = int(os.getenv("FORENX_MAX_ARCHIVE_BYTES", str(200 * 1024 * 1024)))
        self.volatility_timeout_seconds = int(os.getenv("FORENX_VOLATILITY_TIMEOUT_SECONDS", "600"))
        self.default_timezone = os.getenv("FORENX_DEFAULT_TIMEZONE", "UTC")
        self.max_zip_entries = 200

        self.frontend_dir = self.root_dir / "forenx" / "frontend"
        self.templates_dir = self.frontend_dir / "templates"
        self.static_dir = self.frontend_dir / "static"
        self.synthetic_dir = self.root_dir / "evidence" / "synthetic"
        self.scoring_config_path = self.instance_dir / "scoring.json"
        self.secret_key = self._load_secret()

        self.allowed_evidence_extensions = {
            ".json", ".csv", ".txt", ".log", ".zip", ".xml", ".ini", ".cfg",
            ".conf", ".txt", ".md", ".img", ".raw", ".dd", ".mem", ".vmem",
            ".e01", ".001", ".dmp", ".pcap", ".pcapng", ".sqlite", ".db",
        }
        self.analyzable_extensions = {".json", ".csv", ".txt", ".log", ".ini", ".cfg", ".conf", ".zip"}

    @staticmethod
    def _path(env_name: str, default: Path) -> Path:
        value = os.getenv(env_name)
        if not value:
            return default.resolve()
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = ROOT_DIR / candidate
        return candidate.resolve()

    def _load_secret(self) -> str:
        env_secret = os.getenv("FORENX_SECRET_KEY", "").strip()
        if env_secret:
            return env_secret
        key_file = self.instance_dir / "secret.key"
        if key_file.exists():
            value = key_file.read_text(encoding="utf-8").strip()
            if value:
                return value
        value = secrets.token_hex(48)
        key_file.write_text(value, encoding="utf-8")
        try:  # best-effort restrictive permissions on POSIX
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
