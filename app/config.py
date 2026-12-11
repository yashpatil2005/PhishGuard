"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Runtime settings for PhishGuard API, security, sandbox, and ML pipeline."""

    app_name: str = "PhishGuard"
    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = f"sqlite:///{(ROOT_DIR / 'data' / 'phishguard.db').as_posix()}"
    model_path: str = str(ROOT_DIR / "models" / "phishguard_model.joblib")

    api_key: str = "change-me-local-dev-key"
    require_api_key: bool = True
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    admin_auth_enabled: bool = False
    admin_username: str = "admin"
    admin_password: str = "change-me-admin-pass"

    enable_sandbox_fetch: bool = True
    sandbox_timeout_seconds: float = 6.0
    sandbox_browser_url: str | None = None
    chromium_binary: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
