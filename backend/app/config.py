from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    api_key_db: Path = BACKEND_DIR / ".data" / "api_keys.db"
    repo_cache_dir: Path = BACKEND_DIR / ".cache" / "repos"
    max_zip_mb: int = Field(default=50, ge=1, le=50)
    max_source_files: int = Field(default=2000, ge=1, le=2000)
    max_repo_bytes: int = Field(default=100 * 1024 * 1024, ge=1024)
    max_static_findings: int = Field(default=500, ge=1, le=2000)
    max_rg_lines: int = Field(default=500, ge=1, le=5000)
    cache_max_bytes: int = Field(default=1024 * 1024 * 1024, ge=1)
    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    cors_origins: str = "http://localhost:3000"
    gemini_api_key: SecretStr | None = None
    gemini_primary_model: str = "gemini-3.8-flash"
    gemini_router_model: str = "gemini-3.5-flash-lite"
    groq_api_key: SecretStr | None = None
    groq_model: str = "openai/gpt-oss-120b"
    openrouter_api_key: SecretStr | None = None
    openrouter_model: str = "openrouter/free"
    llm_timeout_seconds: float = Field(default=45, ge=1, le=180)

    @field_validator("api_key_db", "repo_cache_dir")
    @classmethod
    def resolve_backend_paths(cls, value: Path) -> Path:
        if value.is_absolute():
            return value
        return (BACKEND_DIR / value).resolve()


@lru_cache
def get_settings() -> Settings:
    return Settings()
