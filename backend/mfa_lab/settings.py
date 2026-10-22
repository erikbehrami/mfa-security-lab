from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MFA_LAB_",
        env_file=".env.local",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    root: Path = Path.cwd()
    database_url: str = "postgresql+psycopg://mfa_lab_owner@/mfa_lab"
    pg_bin: Path = Path("/usr/lib/postgresql/16/bin")
    pg_port: int = 55432
    rp_origin: str = "http://rp.localhost:8000"
    rp_id: str = "rp.localhost"
    lab_secret: str = "local-lab-only-secret"
    profile: str = "baseline-weak"
    session_cookie: str = "mfa_lab_session"
    session_idle_seconds: int = 900
    session_absolute_seconds: int = 14_400

    @property
    def runtime_dir(self) -> Path:
        return self.root / ".runtime"

    @property
    def frontend_dist(self) -> Path:
        return self.root / "frontend" / "dist"


@lru_cache
def get_settings() -> Settings:
    return Settings()

