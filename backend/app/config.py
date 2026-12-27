from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: str = "development"
    # DB_PATH is the preferred name; API_KEY_DB is accepted so existing .env files keep working.
    db_path: Path = Field(
        default=BACKEND_DIR / ".data" / "app.db",
        validation_alias=AliasChoices("DB_PATH", "API_KEY_DB"),
    )
    repo_cache_dir: Path = BACKEND_DIR / ".cache" / "repos"
    max_zip_mb: int = Field(default=50, ge=1, le=50)
    max_source_files: int = Field(default=2000, ge=1, le=2000)
    max_repo_bytes: int = Field(default=100 * 1024 * 1024, ge=1024)
    max_file_bytes: int = Field(default=2 * 1024 * 1024, ge=1)
    max_clone_bytes: int = Field(default=200 * 1024 * 1024, ge=1024)
    max_static_findings: int = Field(default=500, ge=1, le=2000)
    max_rg_lines: int = Field(default=500, ge=1, le=5000)
    cache_max_bytes: int = Field(default=1024 * 1024 * 1024, ge=1)
    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    cors_origins: str = "http://localhost:3000"
    enable_guest_access: bool = False
    # Conversation persistence
    max_sessions_per_key: int = Field(default=50, ge=1, le=1000)
    max_messages_per_session: int = Field(default=200, ge=2, le=10000)
    session_retention_days: int = Field(default=30, ge=1, le=3650)
    history_max_messages: int = Field(default=12, ge=1, le=100)
    history_max_chars: int = Field(default=8000, ge=500, le=100000)
    # Review streaming
    review_timeout_seconds: float = Field(default=300, ge=5, le=900)
    # Optional scanners
    semgrep_rules: Path | None = None
    oxlint_enabled: bool = True
    oxlint_version: str = "1.99.0"
    gemini_api_key: SecretStr | None = None
    gemini_primary_model: str = "gemini-3.8-flash"
    gemini_router_model: str = "gemini-3.5-flash-lite"
    gemini_fallback_model: str = "gemini-3.5-flash-lite"
    groq_api_key: SecretStr | None = None
    groq_model: str = "openai/gpt-oss-120b"
    openrouter_api_key: SecretStr | None = None
    openrouter_model: str = "openrouter/free"
    llm_timeout_seconds: float = Field(default=45, ge=1, le=180)

    @field_validator("db_path", "repo_cache_dir")
    @classmethod
    def resolve_backend_paths(cls, value: Path) -> Path:
        if value.is_absolute():
            return value
        return (BACKEND_DIR / value).resolve()

    @model_validator(mode="after")
    def restrict_production_cors(self) -> "Settings":
        if self.environment == "production":
            origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
            if not origins or any("*" in origin for origin in origins):
                raise ValueError(
                    "production requires an explicit CORS allow-list; wildcard origins are refused"
                )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
