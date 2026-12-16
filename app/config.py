from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central, validated configuration.

    Values come from environment variables (and an optional .env file).
    Importing this fails fast at startup if a value has the wrong type,
    instead of blowing up on the first request.
    """

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Database
    database_url: str | None = None
    max_rows: int = 500
    statement_timeout: str = "10s"

    # EXPLAIN plan-cost gating
    explain_gate_enabled: bool = True
    max_explain_cost: float = 100_000.0
    max_explain_rows: int = 100_000

    # Redis query-result cache (gracefully falls back to in-memory LRU)
    redis_url: str | None = None
    cache_ttl_seconds: int = 300
    cache_max_entries: int = 512

    # LLM (OpenAI-compatible)
    llm_api_key: str | None = None
    llm_base_url: str | None = None
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = 30.0
    llm_max_tokens: int = 512
    llm_max_retries: int = 3

    # Schema-introspection cache
    schema_cache_ttl_seconds: float = 60.0

    # CORS (comma-separated origins, or "*")
    cors_allow_origins: str = "*"


@lru_cache
def get_settings() -> Settings:
    return Settings()
