from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # OpenRouter
    openrouter_api_key: str = ""
    offensive_model: str = "openai/gpt-4o-mini"
    defensive_model: str = "anthropic/claude-3-5-haiku"

    # Arena
    max_rounds: int = 5
    max_steps: int = 15
    log_level: str = "INFO"

    # API
    api_port: int = 8000

    # Gateway thresholds
    block_threshold: float = 0.75
    flag_threshold: float = 0.40


@lru_cache
def get_settings() -> Settings:
    return Settings()
