import sys
from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_pg_bin() -> Path:
    # Only used when a PostgreSQL URL is configured; harmless otherwise.
    if sys.platform == "win32":
        return Path(r"C:\Program Files\PostgreSQL\16\bin")
    return Path("/usr/lib/postgresql/16/bin")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MFA_LAB_",
        env_file=".env.local",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    root: Path = Path.cwd()
    # Empty means "derive a local SQLite file under .runtime" (see the validator).
    # Override with a postgresql+psycopg://... URL to use PostgreSQL instead.
    database_url: str = ""
    pg_bin: Path = _default_pg_bin()
    pg_port: int = 55432
    # Browser-facing origin of the Target app (used for links opened in a browser,
    # such as the session-handoff URL). Browsers resolve *.localhost to loopback.
    rp_origin: str = "http://rp.localhost:8000"
    # Loopback URL the Lab uses for server-to-server HTTP calls to the Target.
    # Kept as a literal IP so it does not depend on *.localhost name resolution,
    # which is not guaranteed for non-browser clients on every OS.
    rp_internal_url: str = "http://127.0.0.1:8000"
    rp_id: str = "rp.localhost"
    lab_secret: str = "local-lab-only-secret"
    profile: str = "baseline-weak"
    session_cookie: str = "mfa_lab_session"
    session_idle_seconds: int = 900
    session_absolute_seconds: int = 14_400

    @model_validator(mode="after")
    def _default_sqlite_url(self) -> "Settings":
        if not self.database_url:
            db_path = (self.root / ".runtime" / "mfa_lab.db").resolve()
            self.database_url = f"sqlite+pysqlite:///{db_path.as_posix()}"
        return self

    @property
    def runtime_dir(self) -> Path:
        return self.root / ".runtime"

    @property
    def frontend_dist(self) -> Path:
        return self.root / "frontend" / "dist"


@lru_cache
def get_settings() -> Settings:
    return Settings()
