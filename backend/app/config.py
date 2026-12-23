"""Application configuration loaded from environment variables."""

from __future__ import annotations

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PhishGuard API"
    app_version: str = "1.0.0"

    # Cache
    redis_url: str | None = None
    cache_ttl_seconds: int = 900  # 15 minutes

    # Database
    sqlite_db_path: str = str(BACKEND_DIR / "phishguard.db")

    # ML Artifact
    model_path: str = str(BACKEND_DIR / "ml" / "model.joblib")

    # Timeouts (seconds)
    check_timeout_seconds: float = 4.0
    max_redirects: int = 10

    # CORS
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        return origins or ["*"]


settings = Settings()
