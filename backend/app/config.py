"""Environment settings (from .env / container env)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Config(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    database_url: str = "postgresql+psycopg://jassi:jassi@localhost:5432/jassi"
    app_secret: str = "change-me-insecure-dev-secret"
    app_base_url: str = "http://localhost:8080"
    cookie_secure: bool = False
    http_timeout: float = 60.0


@lru_cache
def get_config() -> Config:
    return Config()
